//! Karantina: dosya çalıştırılamaz biçimde saklanır, istenirse aynen geri konur.
//!
//! Kural: asıl dosya ancak doğrulanmış kopyası ve bilgisi diske yazıldıktan
//! sonra kaldırılır. Bir adım başarısız olursa asıl dosyaya dokunulmaz.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, FileTimes, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{fchown, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::packages::{Check, PackageDb};
use crate::scan::{O_NOFOLLOW, O_NONBLOCK};
use crate::sha256::{hex, Sha256};

/// Saklanan içerik ne çalışabilsin ne de başka antivirüslere takılsın.
const MASK: u8 = 0x5A;
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
const O_DIRECTORY: i32 = 0o40000;
#[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
const O_DIRECTORY: i32 = 0o200000;

pub struct Store {
    dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub id: String,
    pub path: PathBuf,
    pub sha256: String,
    pub reason: String,
    pub size: u64,
    /// Karantinaya alındığı an, Unix zamanı.
    pub time: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
}

/// Klasörün kendisine bağlı bir tutamaç. Dosya işlemleri bunun üzerinden
/// yapılır; böylece saldırgan yolun ortasına bir bağ koyarak root yetkili
/// silme ya da yazmayı başka bir klasöre yönlendiremez.
struct Folder {
    handle: File,
}

impl Folder {
    fn open(path: &Path) -> io::Result<Self> {
        let handle = OpenOptions::new().read(true).custom_flags(O_DIRECTORY | O_NOFOLLOW).open(path)?;
        let folder = Folder { handle };
        if fs::read_link(folder.link())? != path {
            return Err(io::Error::other("klasör yolu işlem sırasında değişti"));
        }
        Ok(folder)
    }

    fn link(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.handle.as_raw_fd()))
    }

    fn entry(&self, name: &std::ffi::OsStr) -> PathBuf {
        self.link().join(name)
    }
}

fn split(path: &Path) -> io::Result<(&Path, &std::ffi::OsStr)> {
    path.parent().zip(path.file_name()).ok_or_else(|| io::Error::other("geçerli bir dosya yolu değil"))
}

impl Store {
    /// root için sistem, diğer kullanıcılar için kendi ev klasöründeki depo.
    pub fn default_dir() -> io::Result<PathBuf> {
        if is_root() {
            return Ok("/var/lib/antilirus/karantina".into());
        }
        let data = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".local/share")))
            .ok_or_else(|| io::Error::other("ev klasörü bulunamadı"))?;
        Ok(data.join("antilirus/karantina"))
    }

    pub fn at(dir: PathBuf) -> Self {
        Store { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn create(&self) -> io::Result<()> {
        // Üst klasörde herkesin okuyabildiği zararlı listesi de durur.
        if let Some(parent) = self.dir.parent() {
            DirBuilder::new().recursive(true).mode(0o755).create(parent)?;
        }
        DirBuilder::new().recursive(true).mode(0o700).create(&self.dir)?;
        fs::set_permissions(&self.dir, Permissions::from_mode(0o700))
    }

    /// `expected_sha`: taranan içerik. Dosya taramadan sonra değiştiyse işlem durur.
    pub fn add(&self, path: &Path, expected_sha: Option<&str>, reason: &str) -> io::Result<Entry> {
        let path = split(path)?.0.canonicalize()?.join(split(path)?.1);
        if path.starts_with(&self.dir) {
            return Err(io::Error::other("dosya zaten karantinada"));
        }
        self.create()?;
        let (parent, name) = split(&path)?;
        let folder = Folder::open(parent)?;
        let mut source =
            OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK).open(folder.entry(name))?;
        let meta = source.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("yalnızca normal dosyalar karantinaya alınabilir"));
        }

        let id = self.new_id(&path)?;
        let (data, info) = (self.data_path(&id), self.info_path(&id));
        let result = (|| {
            let mut copy = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&data)?;
            let sha256 = transfer(&mut source, &mut copy, Plain::Input)?;
            copy.sync_all()?;
            if expected_sha.is_some_and(|e| e != sha256) {
                return Err(io::Error::other("dosya taramadan sonra değişti"));
            }
            if transfer(&mut File::open(&data)?, &mut io::sink(), Plain::Output)? != sha256 {
                return Err(io::Error::other("karantina kopyası doğrulanamadı"));
            }
            let entry = Entry {
                id: id.clone(),
                path: path.clone(),
                sha256,
                reason: reason.replace('\n', " "),
                size: meta.len(),
                time: now(),
                mode: meta.mode() & 0o7777,
                uid: meta.uid(),
                gid: meta.gid(),
                mtime: meta.mtime().max(0) as u64,
            };
            let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&info)?;
            file.write_all(entry.encode().as_bytes())?;
            file.sync_all()?;
            File::open(&self.dir)?.sync_all()?;

            let current = fs::symlink_metadata(folder.entry(name))?;
            if (current.dev(), current.ino()) != (meta.dev(), meta.ino()) {
                return Err(io::Error::other("dosya işlem sırasında başkasıyla değiştirildi"));
            }
            fs::remove_file(folder.entry(name))?;
            Ok(entry)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&data);
            let _ = fs::remove_file(&info);
        }
        result
    }

    pub fn list(&self) -> io::Result<Vec<Entry>> {
        let entries = match fs::read_dir(&self.dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            other => other?,
        };
        let mut out = Vec::new();
        for entry in entries {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "bilgi") {
                let id = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
                out.extend(Entry::decode(&id, &fs::read_to_string(&path)?));
            }
        }
        out.sort_by(|a: &Entry, b| a.time.cmp(&b.time).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn find(&self, id: &str) -> io::Result<Entry> {
        self.list()?.into_iter().find(|e| e.id == id).ok_or_else(|| io::Error::other(format!("karantinada '{id}' numaralı dosya yok")))
    }

    /// Dosyayı izinleri, sahibi ve tarihiyle geri koyar. Var olan dosyanın üzerine yazmaz.
    pub fn restore(&self, id: &str, target: Option<&Path>) -> io::Result<PathBuf> {
        let entry = self.find(id)?;
        let target = match target {
            Some(t) => {
                let (parent, name) = split(t)?;
                let parent = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
                parent.canonicalize()?.join(name)
            }
            None => entry.path.clone(),
        };
        let (parent, name) = split(&target)?;
        let folder = Folder::open(parent)?;
        let place = folder.entry(name);
        let mut out = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&place).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => io::Error::other("aynı yerde bir dosya var; --hedef ile başka yer ver"),
            _ => e,
        })?;
        let result = (|| {
            let mut data = File::open(self.data_path(id))?;
            if transfer(&mut data, &mut out, Plain::Output)? != entry.sha256 {
                return Err(io::Error::other("karantinadaki kopya bozulmuş"));
            }
            if is_root() {
                fchown(&out, Some(entry.uid), Some(entry.gid))?;
            }
            out.set_permissions(Permissions::from_mode(entry.mode))?;
            out.set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(entry.mtime)))?;
            out.sync_all()
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&place);
            return Err(e);
        }
        // Kullanıcı bu dosyaya güvendiğini söyledi; yeniden karantinaya alınmasın.
        // `out` henüz açık: canlı koruma dosya kapanınca bakar ve izni görür.
        self.allow(&entry.sha256)?;
        self.delete(id)?;
        Ok(target)
    }

    pub fn delete(&self, id: &str) -> io::Result<()> {
        self.find(id)?;
        fs::remove_file(self.info_path(id))?;
        fs::remove_file(self.data_path(id))
    }

    fn allow(&self, sha256: &str) -> io::Result<()> {
        if self.allowed()?.contains(sha256) {
            return Ok(());
        }
        let mut file = OpenOptions::new().append(true).create(true).mode(0o600).open(self.dir.join("izinli"))?;
        writeln!(file, "{sha256}")
    }

    /// Geri konmuş, yani kullanıcının güvendiği içeriklerin özetleri.
    pub fn allowed(&self) -> io::Result<HashSet<String>> {
        match fs::read_to_string(self.dir.join("izinli")) {
            Ok(text) => Ok(text.lines().map(String::from).collect()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(HashSet::new()),
            Err(e) => Err(e),
        }
    }

    fn new_id(&self, path: &Path) -> io::Result<String> {
        for attempt in 0..100u32 {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
            let mut h = Sha256::new();
            h.update(path.as_os_str().as_bytes());
            h.update(&nanos.to_le_bytes());
            h.update(&attempt.to_le_bytes());
            let id = hex(&h.finish())[..8].to_string();
            if !self.data_path(&id).exists() && !self.info_path(&id).exists() {
                return Ok(id);
            }
        }
        Err(io::Error::other("karantina numarası üretilemedi"))
    }

    fn data_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.veri"))
    }

    fn info_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bilgi"))
    }
}

/// Özet, maskelenmemiş taraftan alınır.
#[derive(PartialEq)]
enum Plain {
    Input,
    Output,
}

/// Maskeyi uygulayarak kopyalar ve asıl içeriğin SHA-256 özetini döndürür.
fn transfer(from: &mut impl Read, to: &mut impl Write, plain: Plain) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut buf = vec![0; 1 << 20];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => return Ok(hex(&hash.finish())),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let chunk = &mut buf[..n];
        if plain == Plain::Input {
            hash.update(chunk);
        }
        chunk.iter_mut().for_each(|b| *b ^= MASK);
        if plain == Plain::Output {
            hash.update(chunk);
        }
        to.write_all(chunk)?;
    }
}

/// Arşivde başka dosyalar da vardır ve içindeki zararlı kendiliğinden çalışamaz.
pub const ARCHIVE_REASON: &str = "zararlı dosya arşivin içinde; arşivi silmek ya da 'karantina ekle' ile almak sana kaldı";

/// Dosya kendiliğinden karantinaya alınmamalıysa nedenini söyler. Bu dosyaların
/// kaybı sistemi ya da oturumu bozabilir; karar kullanıcıya bırakılır.
pub fn keep_reason(path: &Path, packages: Option<&PackageDb>) -> Option<&'static str> {
    if packages.is_some_and(|p| p.check(path) != Check::Unknown) {
        return Some("sistem paketine ait; paketi yeniden kurmak gerekir");
    }
    let system = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/etc"].iter().any(|d| path.starts_with(d));
    if system && !path.starts_with("/usr/local") {
        return Some("sistem klasöründe; kaldırmak sistemi bozabilir");
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    if [".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zprofile", ".zshenv"].contains(&name.as_ref()) {
        return Some("oturum ayar dosyası; zararlı satırı elle silmek gerekir");
    }
    if std::env::current_exe().is_ok_and(|own| own == path) {
        return Some("AntiLiRus'un kendisi");
    }
    None
}

/// Bu dosyadan çalışmakta olan süreçler. Karantina onları durdurmaz.
pub fn running_from(dev: u64, ino: u64) -> Vec<u32> {
    let mut out: Vec<u32> = fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let pid = e.file_name().to_str()?.parse().ok()?;
            let m = fs::metadata(e.path().join("exe")).ok()?;
            ((m.dev(), m.ino()) == (dev, ino)).then_some(pid)
        })
        .collect();
    out.sort();
    out
}

pub fn is_root() -> bool {
    fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

impl Entry {
    fn encode(&self) -> String {
        // Dosya adında satır sonu ya da UTF-8 olmayan bayt olabilir.
        let path: String = self.path.as_os_str().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "yol={path}\nsha256={}\nneden={}\nboyut={}\nzaman={}\nizin={:o}\nuid={}\ngid={}\ndegisme={}\n",
            self.sha256, self.reason, self.size, self.time, self.mode, self.uid, self.gid, self.mtime
        )
    }

    fn decode(id: &str, text: &str) -> Option<Self> {
        let get = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('='));
        let hex_path = get("yol")?;
        let path = (0..hex_path.len() / 2).map(|i| u8::from_str_radix(hex_path.get(i * 2..i * 2 + 2)?, 16).ok()).collect::<Option<Vec<u8>>>()?;
        Some(Entry {
            id: id.into(),
            path: OsString::from_vec(path).into(),
            sha256: get("sha256")?.into(),
            reason: get("neden")?.into(),
            size: get("boyut")?.parse().ok()?,
            time: get("zaman")?.parse().ok()?,
            mode: u32::from_str_radix(get("izin")?, 8).ok()?,
            uid: get("uid")?.parse().ok()?,
            gid: get("gid")?.parse().ok()?,
            mtime: get("degisme")?.parse().ok()?,
        })
    }
}
