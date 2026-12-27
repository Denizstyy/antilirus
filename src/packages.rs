//! Paket yöneticisinin (dpkg, pacman ya da rpm) kayıtlarıyla dosya doğrulama.
//!
//! Kayıtlar aynı diskte durur: root yetkisi almış bir saldırgan onları da
//! değiştirebilir. Uyuşmazlık güçlü bir işarettir, uyuşma kesin kanıt değildir.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::sha256::Sha256;
use crate::{archive, md5, sha256, sqlite};

/// Açılmış bir pacman dosya listesinin üst sınırı.
const MTREE_LIMIT: usize = 64 * 1024 * 1024;

pub struct PackageDb {
    root: PathBuf,
    /// Baştaki `/` olmadan yol -> özet (uzunluğuna göre MD5 ya da SHA-256)
    files: HashMap<String, String>,
    /// `/usr/sbin` yalnızca `/usr/bin` için bir bağ (Arch, yeni Fedora).
    one_bin: bool,
}

#[derive(Debug, PartialEq)]
pub enum Check {
    Matches,
    Differs,
    Unknown,
}

impl PackageDb {
    /// Tanınan bir paket kaydı yoksa `None`.
    pub fn load(root: &Path) -> Option<Self> {
        // Debian'da rpm, Fedora'da dpkg araç olarak kurulabilir; dolu olan ilk kayıt geçerlidir.
        let files = [dpkg, pacman, rpm].iter().map(|read| read(root)).find(|f| !f.is_empty())?;
        let one_bin = fs::symlink_metadata(root.join("usr/sbin")).is_ok_and(|m| m.is_symlink());
        Some(PackageDb { root: root.to_path_buf(), files, one_bin })
    }

    fn sum(&self, name: &str) -> Option<&String> {
        let name = merged(name);
        self.files.get(name).or_else(|| {
            let other = if let Some(rest) = name.strip_prefix("bin/") { format!("sbin/{rest}") } else { format!("bin/{}", name.strip_prefix("sbin/")?) };
            self.one_bin.then(|| self.files.get(&other))?
        })
    }

    pub fn check(&self, path: &Path) -> Check {
        let name = path.strip_prefix(&self.root).unwrap_or(path).to_string_lossy();
        let Some(sum) = self.sum(&name) else {
            return Check::Unknown;
        };
        match fs::read(path) {
            Ok(data) if digest(&data, sum.len()) == *sum => Check::Matches,
            Ok(_) => Check::Differs,
            Err(_) => Check::Unknown,
        }
    }

    /// Ele geçirildiğinde sistemin geri kalanına güvenilemeyecek dosyalar.
    pub fn critical(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> =
            self.files.keys().filter(|p| is_critical(p)).map(|p| self.locate(p)).collect();
        out.sort();
        out
    }

    /// `bin/ls` hem `/usr/bin/ls` hem de birleştirilmemiş sistemde `/bin/ls` olabilir.
    fn locate(&self, name: &str) -> PathBuf {
        let usr = self.root.join("usr").join(name);
        if fs::symlink_metadata(&usr).is_ok() {
            usr
        } else {
            self.root.join(name)
        }
    }
}

type Files = HashMap<String, String>;

fn digest(data: &[u8], len: usize) -> String {
    if len == 32 {
        return md5::hex(&md5::md5(data));
    }
    let mut hash = Sha256::new();
    hash.update(data);
    sha256::hex(&hash.finish())
}

fn dpkg(root: &Path) -> Files {
    let mut files = Files::new();
    for entry in fs::read_dir(root.join("var/lib/dpkg/info")).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "md5sums") {
            let text = String::from_utf8_lossy(&fs::read(&path).unwrap_or_default()).into_owned();
            for (sum, name) in text.lines().filter_map(|l| l.split_once("  ")) {
                files.insert(merged(name).to_string(), sum.to_string());
            }
        }
    }
    // dpkg-divert ile yeri değiştirilen dosyanın kaydı yeni konuma aittir.
    let diversions = fs::read_to_string(root.join("var/lib/dpkg/diversions")).unwrap_or_default();
    let lines: Vec<&str> = diversions.lines().collect();
    for entry in lines.chunks_exact(3) {
        if let Some(sum) = files.remove(merged(entry[0].trim_start_matches('/'))) {
            files.insert(merged(entry[1].trim_start_matches('/')).to_string(), sum);
        }
    }
    files
}

/// Her paketin dosya listesi gzip'li bir `mtree` dosyasıdır.
fn pacman(root: &Path) -> Files {
    let mut files = Files::new();
    for entry in fs::read_dir(root.join("var/lib/pacman/local")).into_iter().flatten().flatten() {
        let Ok(packed) = fs::read(entry.path().join("mtree")) else { continue };
        let list = archive::gunzip(&packed, MTREE_LIMIT);
        for line in String::from_utf8_lossy(&list).lines() {
            let mut fields = line.split(' ');
            let Some(name) = fields.next().and_then(|n| n.strip_prefix("./")) else { continue };
            if let Some(sum) = fields.find_map(|f| f.strip_prefix("sha256digest=")) {
                files.insert(merged(&unescape(name)).to_string(), sum.to_string());
            }
        }
    }
    files
}

/// mtree, boşluk gibi karakterleri `\040` biçiminde yazar.
fn unescape(name: &str) -> String {
    let b = name.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let code = if b[i] == b'\\' { b.get(i + 1..i + 4).and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok()) } else { None };
        out.push(code.unwrap_or(b[i]));
        i += if code.is_some() { 4 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Fedora ve benzerleri: her paketin başlığı SQLite'taki `Packages` tablosundadır.
fn rpm(root: &Path) -> Files {
    let mut files = Files::new();
    for dir in ["usr/lib/sysimage/rpm", "var/lib/rpm"] {
        let path = root.join(dir).join("rpmdb.sqlite");
        let Ok(data) = fs::read(&path) else { continue };
        // Henüz ana dosyaya işlenmemiş değişiklikler.
        let wal = fs::read(path.with_extension("sqlite-wal")).unwrap_or_default();
        for blob in sqlite::blobs(&data, &wal, "Packages") {
            let _ = rpm_header(&blob, &mut files);
        }
        break;
    }
    files
}

const RPM_FILEDIGESTS: u32 = 1035;
const RPM_FILEFLAGS: u32 = 1037;
const RPM_DIRINDEXES: u32 = 1116;
const RPM_BASENAMES: u32 = 1117;
const RPM_DIRNAMES: u32 = 1118;
/// Ayar dosyaları ve pakette bulunmayan (ghost) dosyalar elle değişebilir.
const RPM_CONFIG_OR_GHOST: u32 = 1 | 64;

fn rpm_header(blob: &[u8], files: &mut Files) -> Option<()> {
    let word = |data: &[u8], at: usize| data.get(at..at.checked_add(4)?).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    let entries = word(blob, 0)? as usize;
    let store = blob.get(8usize.checked_add(entries.checked_mul(16)?)?..)?;
    let find = |tag: u32| {
        (0..entries).map(|i| 8 + i * 16).find(|&at| word(blob, at) == Some(tag)).and_then(|at| {
            Some((store.get(word(blob, at + 8)? as usize..)?, word(blob, at + 12)? as usize))
        })
    };
    let strings = |tag| {
        find(tag).map(|(data, count)| data.split(|&b| b == 0).take(count).map(|s| String::from_utf8_lossy(s).into_owned()).collect::<Vec<_>>())
    };
    let numbers = |tag| find(tag).map(|(data, count)| (0..count).map_while(|i| word(data, i * 4)).collect::<Vec<_>>());

    let (names, dirs) = (strings(RPM_BASENAMES)?, strings(RPM_DIRNAMES)?);
    let (sums, index) = (strings(RPM_FILEDIGESTS)?, numbers(RPM_DIRINDEXES)?);
    let flags = numbers(RPM_FILEFLAGS).unwrap_or_default();
    for (i, ((name, sum), dir)) in names.iter().zip(&sums).zip(&index).enumerate() {
        let changeable = flags.get(i).is_some_and(|f| f & RPM_CONFIG_OR_GHOST != 0);
        // Klasör ve bağların özeti yoktur.
        if changeable || !matches!(sum.len(), 32 | 64) {
            continue;
        }
        let path = format!("{}{name}", dirs.get(*dir as usize)?);
        files.insert(merged(path.trim_start_matches('/')).to_string(), sum.to_ascii_lowercase());
    }
    Some(())
}

/// `/bin` ve `/usr/bin` ayrımını kaldırır: iki biçim de aynı anahtara iner.
fn merged(name: &str) -> &str {
    match name.strip_prefix("usr/") {
        Some(rest) if ["bin/", "sbin/", "lib"].iter().any(|p| rest.starts_with(p)) => rest,
        _ => name,
    }
}

fn is_critical(name: &str) -> bool {
    if name.starts_with("bin/") || name.starts_with("sbin/") {
        return true;
    }
    if !name.starts_with("lib") {
        return false;
    }
    let base = name.rsplit('/').next().unwrap_or(name);
    name.contains("/security/pam_")
        || name.starts_with("lib/systemd/systemd")
        || name.starts_with("lib/openssh/")
        || ["libc.so", "libc-", "ld-linux", "libpam", "libcrypto", "libssl", "libkeyutils", "libselinux", "libnss_", "libsystemd", "libproc"]
            .iter()
            .any(|p| base.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtree_names_are_unescaped() {
        assert_eq!(unescape(r"usr/share/bos\040luk/\303\247ay"), "usr/share/bos luk/çay");
        assert_eq!(unescape(r"a\"), r"a\");
    }

    #[test]
    fn rpm_header_skips_config_files() {
        // İki dosya: /usr/bin/ls ve ayar dosyası /etc/a
        let sum = "b".repeat(64);
        let store: Vec<(u32, u32, Vec<u8>)> = vec![
            (RPM_BASENAMES, 2, b"ls\0a\0".to_vec()),
            (RPM_DIRNAMES, 2, b"/usr/bin/\0/etc/\0".to_vec()),
            (RPM_DIRINDEXES, 2, vec![0, 0, 0, 0, 0, 0, 0, 1]),
            (RPM_FILEDIGESTS, 2, format!("{sum}\0{sum}\0").into_bytes()),
            (RPM_FILEFLAGS, 2, vec![0, 0, 0, 0, 0, 0, 0, 1]),
        ];
        let (mut index, mut data) = (Vec::new(), Vec::<u8>::new());
        for (tag, count, bytes) in &store {
            for word in [*tag, 0, data.len() as u32, *count] {
                index.extend(word.to_be_bytes());
            }
            data.extend(bytes);
        }
        let mut blob = [(store.len() as u32).to_be_bytes(), (data.len() as u32).to_be_bytes()].concat();
        blob.extend(index);
        blob.extend(data);
        let mut files = Files::new();
        rpm_header(&blob, &mut files).unwrap();
        assert_eq!(files, Files::from([("bin/ls".to_string(), sum)]));
        for end in 0..blob.len() {
            rpm_header(&blob[..end], &mut Files::new());
        }
    }
}
