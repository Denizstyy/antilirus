//! Canlı koruma.
//!
//! root ile fanotify kullanılır: bütün diskler izlenir ve zararlı program daha
//! başlamadan engellenir. Zararlı bulunan betiğin `bash dosya.sh` gibi yollarla
//! açılması da engellenir; ayrıca sistem düzenli aralıklarla denetlenir. root olmadan inotify ile seçilen klasörler izlenir;
//! bu durumda yalnızca haber verilebilir ya da dosya karantinaya alınabilir.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::packages::{Check, PackageDb};
use crate::quarantine::{keep_reason, Entry, Store, ARCHIVE_REASON};
use crate::scan::{is_script, Report, Scanner, Verdict};
use crate::sys::{self, FanEvent};
use crate::system::{self, Item};
use crate::walk::walk;

/// Aynı dosyaya art arda yazılırsa tek tarama yeter.
const SETTLE: Duration = Duration::from_millis(300);
const EXEC_WORKERS: usize = 4;
const CACHE_LIMIT: usize = 50_000;
/// Taranmayı beklerken açık tutulan en çok dosya.
const MAX_HELD: usize = 256;
/// Açılış yoğunluğu geçsin diye ilk sistem denetimi biraz bekler.
const FIRST_AUDIT: Duration = Duration::from_secs(60);
const AUDIT_EVERY: Duration = Duration::from_secs(15 * 60);
/// Açılması engellenen dosya bu süre içinde bir kez bildirilir.
const REPEAT_AFTER: Duration = Duration::from_secs(60);

/// Dosya barındıran yerel dosya sistemleri.
const DISKS: [&str; 16] = [
    "ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "tmpfs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "overlay", "zfs", "bcachefs", "hfsplus",
];

pub enum Event<'a> {
    Started { blocking: bool, places: usize },
    Detected { path: &'a Path, report: &'a Report, blocked: bool },
    Quarantined(&'a Entry),
    Kept { path: &'a Path, reason: String },
    /// Düzenli sistem denetiminin yeni bulgusu.
    System(&'a Item),
    Warning(String),
}

pub struct Guard<'a> {
    pub scanner: &'a Scanner,
    pub store: &'a Store,
    /// Zararlı bulunan dosyayı karantinaya al.
    pub quarantine: bool,
    /// Boşsa bütün diskler (root) ya da varsayılan klasörler izlenir.
    pub paths: Vec<PathBuf>,
    pub notify: &'a (dyn Fn(Event) + Sync),
}

/// İçerik değişmedikçe aynı kalan kimlik.
type Key = (u64, u64, u64, i64, i64, i64, i64);

fn key(file: &File) -> io::Result<Key> {
    let m = file.metadata()?;
    Ok((m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()))
}

impl Guard<'_> {
    pub fn run(&self) -> io::Result<()> {
        if crate::quarantine::is_root() {
            self.run_fanotify()
        } else {
            self.run_inotify()
        }
    }

    /// Bozuk ya da düşmanca dosya korumayı durduramaz.
    fn scan(&self, inspect: impl FnOnce() -> io::Result<Report>) -> io::Result<Report> {
        let mut report = catch_unwind(AssertUnwindSafe(inspect)).unwrap_or_else(|_| Err(io::Error::other("inceleme sırasında iç hata")))?;
        // Liste koruma açıkken de değişir; bu yüzden her bulguda yeniden okunur.
        if report.verdict() != Verdict::Clean && self.store.allowed().is_ok_and(|a| a.contains(&report.sha256)) {
            report.findings.clear();
            report.score = 0;
        }
        Ok(report)
    }

    /// Bulguyu bildirir, gerekiyorsa karantinaya alır.
    fn handle(&self, path: &Path, report: &Report, blocked: bool) {
        if report.verdict() == Verdict::Clean {
            return;
        }
        let packages = PackageDb::load(Path::new("/"));
        if report.verdict() == Verdict::Suspicious && packages.as_ref().is_some_and(|p| p.check(path) == Check::Matches) {
            return;
        }
        (self.notify)(Event::Detected { path, report, blocked });
        if !self.quarantine || report.verdict() != Verdict::Malicious {
            return;
        }
        let kept = if report.inside { Some(ARCHIVE_REASON) } else { keep_reason(path, packages.as_ref()) };
        if let Some(reason) = kept {
            return (self.notify)(Event::Kept { path, reason: reason.into() });
        }
        let reason = report.findings.first().map_or("", |f| f.id.as_str());
        match self.store.add(path, Some(&report.sha256), reason) {
            Ok(entry) => (self.notify)(Event::Quarantined(&entry)),
            // Aynı dosyayı başka bir iş parçacığı az önce almış olabilir.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => (self.notify)(Event::Kept { path, reason: e.to_string() }),
        }
    }

    fn run_fanotify(&self) -> io::Result<()> {
        let exec = sys::fanotify(true)?;
        let writes = sys::fanotify(false)?;
        // İşaretlemeden önce açılır ki aradaki değişiklik de haber verilsin.
        let mountinfo = File::open("/proc/self/mountinfo")?;
        let mut warned = HashSet::new();
        let places = self.mark_disks(&exec, &writes, &mut warned)?;
        if places == 0 {
            return Err(io::Error::other("izlenebilecek bir disk bulunamadı"));
        }
        (self.notify)(Event::Started { blocking: true, places });

        let cache = Cache::default();
        let requests = Queue::default();
        let pending = Pending::default();
        std::thread::scope(|s| {
            for _ in 0..EXEC_WORKERS {
                s.spawn(|| loop {
                    self.decide(&exec, requests.pop(), &cache, &pending);
                });
            }
            s.spawn(|| loop {
                if let Some((path, blocked)) = pending.next() {
                    self.check_written(&path, blocked, &cache, Some(&exec));
                }
            });
            if self.paths.is_empty() {
                s.spawn(|| self.scan_existing(all_users_folders(), &cache, Some(&exec)));
                s.spawn(|| self.audit());
            }
            s.spawn(|| loop {
                match sys::read_fan_events(&exec) {
                    Ok(events) => events.into_iter().for_each(|e| requests.push(e)),
                    Err(e) => self.read_failed(&e),
                }
            });
            loop {
                let ready = match sys::wait_events(&writes, &mountinfo) {
                    Ok(r) => r,
                    Err(e) => {
                        self.read_failed(&e);
                        continue;
                    }
                };
                if ready.mounts {
                    if let Err(e) = self.mark_disks(&exec, &writes, &mut warned) {
                        (self.notify)(Event::Warning(format!("yeni diskler denetlenemedi: {e}")));
                    }
                }
                if ready.events {
                    match sys::read_fan_events(&writes) {
                        Ok(events) => events.into_iter().for_each(|e| self.written(e, &pending, &exec)),
                        Err(e) => self.read_failed(&e),
                    }
                }
            }
        })
    }

    fn read_failed(&self, e: &io::Error) {
        (self.notify)(Event::Warning(format!("olaylar okunamadı: {e}")));
        // Kalıcı bir hatada işlemciyi tüketmemek için.
        std::thread::sleep(Duration::from_millis(500));
    }

    /// İşaretlemek yinelenebilir bir işlemdir; her seferinde bütün diskler
    /// işaretlenir ki yeniden takılan disk atlanmasın.
    fn mark_disks(&self, exec: &File, writes: &File, warned: &mut HashSet<PathBuf>) -> io::Result<usize> {
        let mounts = if self.paths.is_empty() { disks(&fs::read_to_string("/proc/self/mountinfo")?) } else { self.paths.clone() };
        let mut places = 0;
        for mount in mounts {
            let result = sys::mark_filesystem(exec, sys::FAN_OPEN_EXEC_PERM, &mount)
                .and_then(|()| sys::mark_filesystem(writes, sys::FAN_CLOSE_WRITE, &mount));
            match result {
                Ok(()) => places += 1,
                Err(e) => {
                    let text = format!("{} izlenemiyor: {e}", mount.display());
                    if warned.insert(mount) {
                        (self.notify)(Event::Warning(text));
                    }
                }
            }
        }
        Ok(places)
    }

    /// fanotify diskin tamamını bildirir; klasör verildiyse gerisi elenir.
    fn in_scope(&self, path: &Path) -> bool {
        self.paths.is_empty() || self.paths.iter().any(|p| path.starts_with(p))
    }

    /// Çalıştırma isteğine izin verir ya da reddeder. Ne olursa olsun yanıt
    /// verilmelidir; yanıtsız kalan program sonsuza dek bekler.
    fn decide(&self, group: &File, event: FanEvent, cache: &Cache, pending: &Pending) {
        let Some(file) = event.file else { return };
        let mut verdict = Verdict::Clean;
        let path = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap_or_default();
        // Yalnızca işaretlenmiş dosyalarda gelir; programı değil okumayı ilgilendirir.
        let reading = event.mask & sys::FAN_OPEN_EXEC_PERM == 0;
        let ours = event.pid == std::process::id() || (reading && is_own_program(event.pid));
        if !ours && self.in_scope(&path) {
            let id = key(&file).ok();
            verdict = id.and_then(|k| cache.get(&k)).unwrap_or_else(|| {
                let report = file.try_clone().and_then(|f| self.scan(|| self.scanner.scan_open(f, &path)));
                match (report, id) {
                    (Ok(r), Some(k)) => {
                        // Tarama sırasında değişen dosyanın sonucu saklanmaz.
                        if key(&file).is_ok_and(|now| now == k) {
                            cache.put(k, r.verdict());
                        }
                        r.verdict()
                    }
                    (Ok(r), None) => r.verdict(),
                    (Err(_), _) => Verdict::Clean,
                }
            });
        }
        let block = verdict == Verdict::Malicious;
        if let Err(e) = sys::respond(group, &file, if block { sys::FAN_DENY } else { sys::FAN_ALLOW }) {
            (self.notify)(Event::Warning(format!("{} için yanıt verilemedi: {e}", path.display())));
        }
        if block && (!reading || cache.not_recent(&path)) {
            pending.push(path, true, None);
        }
    }

    fn written(&self, event: FanEvent, pending: &Pending, exec: &File) {
        if event.mask & sys::FAN_Q_OVERFLOW != 0 {
            (self.notify)(Event::Warning("çok fazla dosya değişti, bir kısmı kaçırılmış olabilir".into()));
        }
        let Some(file) = event.file else { return };
        let Some(meta) = file.metadata().ok().filter(|m| m.is_file() && m.len() > 0) else { return };
        if event.pid == std::process::id() {
            return;
        }
        let link = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        let Ok(path) = fs::read_link(&link) else { return };
        if !self.in_scope(&path) || path.starts_with(self.store.dir()) {
            return;
        }
        // Yeni betik, taraması bitene dek yorumlayıcıya da açılmaz.
        let mut head = [0; 4096];
        let n = file.read_at(&mut head, 0).unwrap_or(0);
        if is_script(&head[..n], &path, meta.mode()) {
            let _ = sys::mark_open(exec, &link, true, true);
        }
        pending.push(path, false, Some(file));
    }

    /// Koruma başlamadan önce inmiş dosyalar.
    fn scan_existing(&self, folders: Vec<PathBuf>, cache: &Cache, exec: Option<&File>) {
        let skip = [self.store.dir().to_path_buf()];
        walk(&folders, &skip, |path| self.check_written(&path, false, cache, exec), |_, _| {});
    }

    /// Sistemi düzenli aralıklarla denetler, yalnızca yeni bulguları bildirir.
    fn audit(&self) {
        let file = self.store.dir().with_file_name("denetim");
        // Şüpheli bulgular her açılışta yinelenmez; zararlı olanlar yinelenir.
        let mut known: HashSet<String> = fs::read_to_string(&file).unwrap_or_default().lines().map(String::from).collect();
        std::thread::sleep(FIRST_AUDIT);
        loop {
            match catch_unwind(AssertUnwindSafe(|| system::inspect(Path::new("/"), self.scanner))) {
                Ok(report) => {
                    let found: Vec<&Item> = report.items.iter().filter(|i| i.verdict() != Verdict::Clean).collect();
                    for item in found.iter().filter(|i| !known.contains(&i.key())) {
                        (self.notify)(Event::System(item));
                    }
                    known = found.iter().map(|i| i.key()).collect();
                    let lasting: Vec<String> = found.iter().filter(|i| i.verdict() == Verdict::Suspicious).map(|i| i.key()).collect();
                    if let Err(e) = save_known(&file, &lasting) {
                        (self.notify)(Event::Warning(format!("denetim kaydı yazılamadı: {e}")));
                    }
                }
                Err(_) => (self.notify)(Event::Warning("sistem denetimi iç hata yüzünden yarım kaldı".into())),
            }
            std::thread::sleep(AUDIT_EVERY);
        }
    }

    fn check_written(&self, path: &Path, blocked: bool, cache: &Cache, exec: Option<&File>) {
        // Silinmiş dosyada yapılacak bir şey yok.
        let Ok(report) = self.scan(|| self.scanner.scan_file(path)) else { return };
        if let Some(exec) = exec {
            // İşaret olmayan dosyadan kaldırmak zararsız bir hatadır.
            let dangerous = report.verdict() == Verdict::Malicious && !report.inside;
            let _ = sys::mark_open(exec, path, dangerous, false);
        }
        // Engellenen program her denemede yeniden bildirilir, diğerleri bir kez.
        let first = cache.first_report(&report.sha256, path);
        if blocked || first {
            self.handle(path, &report, blocked);
        }
    }

    fn run_inotify(&self) -> io::Result<()> {
        let group = sys::inotify()?;
        let mut watched = HashMap::new();
        let roots = if self.paths.is_empty() { default_folders() } else { self.paths.clone() };
        let mut failed = 0;
        for root in &roots {
            failed += watch_tree(&group, root, &mut watched, &mut |_| {});
        }
        if watched.is_empty() {
            return Err(io::Error::other("izlenebilecek bir klasör bulunamadı"));
        }
        if failed > 0 {
            (self.notify)(Event::Warning(format!("{failed} klasör izlenemiyor (izin yok ya da sistem sınırı doldu)")));
        }
        (self.notify)(Event::Started { blocking: false, places: watched.len() });

        let cache = Cache::default();
        let pending = Pending::default();
        std::thread::scope(|s| {
            s.spawn(|| loop {
                if let Some((path, _)) = pending.next() {
                    self.check_written(&path, false, &cache, None);
                }
            });
            if self.paths.is_empty() {
                s.spawn(|| self.scan_existing(default_folders(), &cache, None));
            }
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = match (&group).read(&mut buf) {
                    Ok(n) => n,
                    Err(e) => {
                        self.read_failed(&e);
                        continue;
                    }
                };
                for (wd, mask, name) in inotify_events(&buf[..n]) {
                    if mask & sys::IN_Q_OVERFLOW != 0 {
                        (self.notify)(Event::Warning("çok fazla dosya değişti, bir kısmı kaçırılmış olabilir".into()));
                    }
                    if mask & sys::IN_IGNORED != 0 {
                        watched.remove(&wd);
                    }
                    let Some(path) = watched.get(&wd).map(|d| d.join(std::ffi::OsStr::from_bytes(name))) else { continue };
                    if path.starts_with(self.store.dir()) {
                        continue;
                    }
                    if mask & sys::IN_ISDIR != 0 {
                        // Klasör izlemeye alınana dek içine yazılanlar da taranır.
                        let failed = watch_tree(&group, &path, &mut watched, &mut |p| pending.push(p, false, None));
                        if failed > 0 {
                            (self.notify)(Event::Warning(format!("{} izlenemiyor", path.display())));
                        }
                    } else if mask & (sys::IN_CLOSE_WRITE | sys::IN_MOVED_TO) != 0 {
                        pending.push(path, false, None);
                    }
                }
            }
        })
    }
}

/// mountinfo içindeki yazılabilir ya da program barındırabilecek diskler.
fn disks(mountinfo: &str) -> Vec<PathBuf> {
    mountinfo
        .lines()
        .filter_map(|l| {
            let (left, right) = l.split_once(" - ")?;
            let kind = right.split(' ').next()?;
            let point = unescape(left.split(' ').nth(4)?);
            let system = ["/proc", "/sys", "/run/credentials"].iter().any(|d| point.starts_with(d));
            (DISKS.contains(&kind) && !system).then_some(point)
        })
        .collect()
}

/// Çekirdek yoldaki boşluğu `\040` biçiminde yazar.
fn unescape(text: &str) -> PathBuf {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let octal = (b[i] == b'\\').then(|| text.get(i + 1..i + 4).and_then(|d| u8::from_str_radix(d, 8).ok())).flatten();
        out.push(octal.unwrap_or(b[i]));
        i += if octal.is_some() { 4 } else { 1 };
    }
    PathBuf::from(std::ffi::OsStr::from_bytes(&out))
}

/// Komut bizim programımızdan mı geliyor? Karantina ve tarama komutları
/// engellenmiş dosyayı açabilmelidir.
fn is_own_program(pid: u32) -> bool {
    let id = |p: String| fs::metadata(p).map(|m| (m.dev(), m.ino())).ok();
    let own = id("/proc/self/exe".into());
    own.is_some() && own == id(format!("/proc/{pid}/exe"))
}

fn save_known(path: &Path, keys: &[String]) -> io::Result<()> {
    let new = path.with_extension("yeni");
    let _ = fs::remove_file(&new);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    io::Write::write_all(&mut file, keys.join("\n").as_bytes())?;
    fs::rename(new, path)
}

/// Zararlıların en çok indiği ve yerleştiği klasörler.
fn default_folders() -> Vec<PathBuf> {
    hot_folders(std::env::var_os("HOME").map(PathBuf::from).into_iter())
}

/// Aynı klasörler, bilgisayardaki bütün kullanıcılar için.
fn all_users_folders() -> Vec<PathBuf> {
    let homes = fs::read_dir("/home").into_iter().flatten().flatten().map(|e| e.path());
    hot_folders(homes.chain([PathBuf::from("/root")]))
}

fn hot_folders(homes: impl Iterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = vec!["/tmp".into(), "/var/tmp".into(), "/dev/shm".into()];
    for home in homes {
        // Klasör adları dile göre değişir: "İndirilenler", "Downloads"...
        let config = fs::read_to_string(home.join(".config/user-dirs.dirs")).unwrap_or_default();
        out.extend(
            config
                .lines()
                .filter_map(|l| l.split_once('=')?.1.trim().trim_matches('"').strip_prefix("$HOME/").map(|d| home.join(d)))
                .filter(|d| *d != home.join("")),
        );
        out.extend(["Downloads", "Desktop", ".local/bin", ".config/autostart", ".config/systemd/user"].map(|d| home.join(d)));
    }
    out.retain(|p| p.is_dir());
    out.sort();
    out.dedup();
    out
}

/// Klasörü ve altındakileri izlemeye alır, izlenemeyenlerin sayısını döndürür.
fn watch_tree(group: &File, root: &Path, watched: &mut HashMap<i32, PathBuf>, on_file: &mut dyn FnMut(PathBuf)) -> usize {
    let mut failed = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        match sys::watch_dir(group, &dir) {
            Ok(wd) => {
                watched.insert(wd, dir.clone());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                failed += 1;
                continue;
            }
        }
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            match entry.file_type() {
                Ok(t) if t.is_dir() => stack.push(entry.path()),
                Ok(t) if t.is_file() => on_file(entry.path()),
                _ => {}
            }
        }
    }
    failed
}

fn inotify_events(mut buf: &[u8]) -> Vec<(i32, u32, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 16 {
        let word = |i: usize| [buf[i], buf[i + 1], buf[i + 2], buf[i + 3]];
        let len = u32::from_ne_bytes(word(12)) as usize;
        let Some(name) = buf.get(16..16 + len) else { break };
        let end = name.iter().position(|&b| b == 0).unwrap_or(len);
        out.push((i32::from_ne_bytes(word(0)), u32::from_ne_bytes(word(4)), &name[..end]));
        buf = &buf[16 + len..];
    }
    out
}

#[derive(Default)]
struct Queue {
    items: Mutex<VecDeque<FanEvent>>,
    ready: Condvar,
}

impl Queue {
    fn push(&self, event: FanEvent) {
        self.items.lock().expect("istek kilidi").push_back(event);
        self.ready.notify_one();
    }

    fn pop(&self) -> FanEvent {
        let mut items = self.items.lock().expect("istek kilidi");
        loop {
            if let Some(event) = items.pop_front() {
                return event;
            }
            items = self.ready.wait(items).expect("istek kilidi");
        }
    }
}

struct Waiting {
    since: Instant,
    blocked: bool,
    /// Dosya beklerken başka ada taşınabilir (tarayıcıların `.part` dosyası);
    /// açık tutulursa yeni yeri bulunur.
    file: Option<File>,
}

/// Taranmayı bekleyen dosyalar; aynı yol bir kez durur.
#[derive(Default)]
struct Pending {
    items: Mutex<HashMap<PathBuf, Waiting>>,
    ready: Condvar,
}

impl Pending {
    fn push(&self, path: PathBuf, blocked: bool, file: Option<File>) {
        let mut items = self.items.lock().expect("bekleyen kilidi");
        let file = file.filter(|_| items.len() < MAX_HELD);
        let item = items.entry(path).or_insert(Waiting { since: Instant::now(), blocked: false, file: None });
        item.blocked |= blocked;
        if file.is_some() {
            item.file = file;
        }
        self.ready.notify_one();
    }

    /// En eski kaydı, yazma bitsin diye kısa süre bekletip verir. Bu arada
    /// silinmişse `None` döner.
    fn next(&self) -> Option<(PathBuf, bool)> {
        let mut items = self.items.lock().expect("bekleyen kilidi");
        loop {
            let oldest = items.iter().min_by_key(|(_, w)| w.since).map(|(p, w)| (p.clone(), w.since));
            items = match oldest {
                None => self.ready.wait(items).expect("bekleyen kilidi"),
                Some((path, since)) => match SETTLE.checked_sub(since.elapsed()) {
                    Some(left) if !left.is_zero() => self.ready.wait_timeout(items, left).expect("bekleyen kilidi").0,
                    _ => {
                        let item = items.remove(&path)?;
                        let Some(file) = item.file else { return Some((path, item.blocked)) };
                        if file.metadata().ok()?.nlink() == 0 {
                            return None;
                        }
                        let now = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
                        return Some((now, item.blocked));
                    }
                },
            };
        }
    }
}

#[derive(Default)]
struct Cache {
    verdicts: Mutex<HashMap<Key, Verdict>>,
    reported: Mutex<HashSet<(String, PathBuf)>>,
    denied: Mutex<HashMap<PathBuf, Instant>>,
}

impl Cache {
    fn get(&self, key: &Key) -> Option<Verdict> {
        self.verdicts.lock().expect("önbellek kilidi").get(key).copied()
    }

    fn put(&self, key: Key, verdict: Verdict) {
        let mut map = self.verdicts.lock().expect("önbellek kilidi");
        if map.len() >= CACHE_LIMIT {
            map.clear();
        }
        map.insert(key, verdict);
    }

    /// Dosya yöneticileri engellenen dosyayı art arda açmayı deneyebilir.
    fn not_recent(&self, path: &Path) -> bool {
        let mut map = self.denied.lock().expect("önbellek kilidi");
        map.retain(|_, t| t.elapsed() < REPEAT_AFTER);
        let new = !map.contains_key(path);
        if new {
            map.insert(path.into(), Instant::now());
        }
        new
    }

    fn first_report(&self, sha256: &str, path: &Path) -> bool {
        let mut set = self.reported.lock().expect("önbellek kilidi");
        if set.len() >= CACHE_LIMIT {
            set.clear();
        }
        set.insert((sha256.into(), path.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_selection() {
        let info = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:4 / /proc rw - proc proc rw\n\
                    3 1 8:2 / /media/kullanici/USB\\040Bellek rw - vfat /dev/sdb1 rw\n4 1 0:9 / /mnt/ag rw - nfs4 x rw\n5 1 0:7 / /sys/fs/x rw - tmpfs x rw";
        assert_eq!(disks(info), [Path::new("/"), Path::new("/media/kullanici/USB Bellek")]);
    }

    #[test]
    fn inotify_buffer() {
        let mut b = Vec::new();
        for (wd, name) in [(1i32, &b"a\0\0\0"[..]), (2, b"")] {
            b.extend(wd.to_ne_bytes());
            b.extend(8u32.to_ne_bytes());
            b.extend(0u32.to_ne_bytes());
            b.extend((name.len() as u32).to_ne_bytes());
            b.extend(name);
        }
        assert_eq!(inotify_events(&b), [(1, 8, &b"a"[..]), (2, 8, &b""[..])]);
        assert_eq!(inotify_events(&b[..18]).len(), 0);
    }

    #[test]
    fn renamed_file_is_found_and_deleted_one_is_skipped() {
        let dir = std::env::temp_dir().join(format!("antilirus-bekleyen-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (part, done) = (dir.join("a.part"), dir.join("a.sh"));
        fs::write(&part, "x").unwrap();
        let pending = Pending::default();
        pending.push(part.clone(), false, Some(File::open(&part).unwrap()));
        fs::rename(&part, &done).unwrap();
        assert_eq!(pending.next(), Some((done.canonicalize().unwrap(), false)));

        pending.push(done.clone(), false, Some(File::open(&done).unwrap()));
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(pending.next(), None);
    }
}
