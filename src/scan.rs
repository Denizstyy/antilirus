//! Tek dosyanın taranması ve kararın verilmesi.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::rules::RuleSet;
use crate::sha256::{hex, Sha256};
use crate::{elf, script};

/// Bundan büyük dosyaların tamamının özeti alınır ama yalnızca bu kadarı incelenir.
pub const CONTENT_LIMIT: u64 = 64 * 1024 * 1024;
const SCRIPT_LIMIT: usize = 8 * 1024 * 1024;
const MAX_DEPTH: u32 = 3;

pub const SUSPICIOUS: u32 = 50;
pub const MALICIOUS: u32 = 100;

#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
pub(crate) const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
pub(crate) const O_NOFOLLOW: i32 = 0o400000;
pub(crate) const O_NONBLOCK: i32 = 0o4000;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum FileKind {
    Elf,
    Script,
    Other,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub id: String,
    pub score: u32,
    pub description: String,
}

impl Finding {
    pub fn new(id: &str, score: u32, description: &str) -> Self {
        Finding { id: id.into(), score, description: description.into() }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
}

impl Verdict {
    pub fn from_score(score: u32) -> Self {
        match score {
            MALICIOUS.. => Verdict::Malicious,
            SUSPICIOUS.. => Verdict::Suspicious,
            _ => Verdict::Clean,
        }
    }
}

#[derive(Debug)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub score: u32,
    pub sha256: String,
    pub size: u64,
    /// İçeriğin yalnızca bir bölümü incelendi.
    pub partial: bool,
}

impl Report {
    pub fn verdict(&self) -> Verdict {
        Verdict::from_score(self.score)
    }
}

pub struct Scanner {
    pub rules: RuleSet,
    /// sha256 -> zararlı adı
    pub hashes: HashMap<String, String>,
    /// Kullanıcının karantinadan geri koyduğu, güvendiği içeriklerin özetleri.
    pub allowed: HashSet<String>,
}

/// Her satırı `<sha256> <ad>` olan özet listesini okur.
pub fn parse_hashes(text: &str) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hash, name) = line.split_once(char::is_whitespace).unwrap_or((line, "Bilinen.Zararli"));
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("{}. satır: geçerli bir SHA-256 değil", i + 1));
        }
        map.insert(hash.to_ascii_lowercase(), name.trim().to_string());
    }
    Ok(map)
}

impl Scanner {
    pub fn scan_file(&self, path: &Path) -> io::Result<Report> {
        // O_NOFOLLOW ve O_NONBLOCK: gezinme ile açma arasında dosya bir bağla
        // ya da FIFO ile değiştirilirse yanlış yere gitmeyiz, takılmayız.
        let file = OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK).open(path)?;
        self.scan_open(file, path)
    }

    /// Açılmış dosyayı tarar; `path` yalnızca adı ve konumu değerlendirmek içindir.
    pub fn scan_open(&self, mut file: File, path: &Path) -> io::Result<Report> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "normal dosya değil"));
        }
        let (data, digest, size) = read_and_hash(&mut file, meta.len())?;
        let mut report = self.scan_bytes(&data, path, meta.mode(), meta.uid(), size);
        if let Some(name) = self.hashes.get(&digest) {
            let f = Finding::new(name, 100, "Bilinen zararlı dosyanın birebir aynısı");
            report.findings.insert(0, f);
            report.score = report.score.saturating_add(100);
        }
        if self.allowed.contains(&digest) {
            report.findings = vec![Finding::new("Izinli", 0, "Karantinadan geri koyduğun için güvenilir sayıldı")];
            report.score = 0;
        }
        report.sha256 = digest;
        Ok(report)
    }

    /// Uzantısına bakmadan metni betik olarak inceler (servis, cron, udev kaydı).
    pub fn scan_text(&self, data: &[u8]) -> Vec<Finding> {
        unique(self.inspect(data, FileKind::Script, data.len() as u64, true, 0))
    }

    fn scan_bytes(&self, data: &[u8], path: &Path, mode: u32, uid: u32, size: u64) -> Report {
        let kind = classify(data, path, mode);
        let complete = data.len() as u64 == size;
        let mut findings = self.inspect(data, kind, size, complete, 0);
        findings.extend(check_location(path, kind, mode, uid));
        let seen = unique(findings);
        let score = seen.iter().map(|f| f.score).sum();
        let partial = !complete || (kind == FileKind::Script && data.len() > SCRIPT_LIMIT);
        Report { findings: seen, score, sha256: String::new(), size, partial }
    }

    fn inspect(&self, data: &[u8], kind: FileKind, size: u64, complete: bool, depth: u32) -> Vec<Finding> {
        let mut out = self.rules.check(data, kind, size);
        match kind {
            FileKind::Elf => out.extend(elf::analyse(data, complete)),
            FileKind::Script => {
                let text = String::from_utf8_lossy(&data[..data.len().min(SCRIPT_LIMIT)]);
                out.extend(script::analyse(&text));
                if depth < MAX_DEPTH {
                    for payload in script::payloads(&text) {
                        out.extend(self.inspect_payload(&payload, depth + 1));
                    }
                }
            }
            FileKind::Other => {}
        }
        out
    }

    fn inspect_payload(&self, payload: &[u8], depth: u32) -> Vec<Finding> {
        let kind = if elf::is_elf(payload) { FileKind::Elf } else { FileKind::Script };
        let mut found = self.inspect(payload, kind, payload.len() as u64, true, depth);
        for f in &mut found {
            if !f.description.starts_with("Gizlenmiş içerikte: ") {
                f.description.insert_str(0, "Gizlenmiş içerikte: ");
            }
        }
        if kind == FileKind::Elf {
            found.push(Finding::new("Betik.GomuluProgram", 60, "Metin olarak gizlenmiş çalıştırılabilir program içeriyor"));
        } else if !found.is_empty() {
            found.push(Finding::new("Betik.GizliIcerik", 25, "Şüpheli komutları kodlayarak gizliyor"));
        }
        found
    }
}

/// Aynı işareti bir kez sayar.
pub fn unique(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen: Vec<Finding> = Vec::new();
    for f in findings {
        if !seen.iter().any(|s| s.id == f.id) {
            seen.push(f);
        }
    }
    seen
}

fn read_and_hash(file: &mut File, expected: u64) -> io::Result<(Vec<u8>, String, u64)> {
    let mut data = Vec::with_capacity(expected.min(CONTENT_LIMIT) as usize);
    file.take(CONTENT_LIMIT).read_to_end(&mut data)?;
    let mut hash = Sha256::new();
    hash.update(&data);
    let mut size = data.len() as u64;
    if size == CONTENT_LIMIT {
        let mut buf = vec![0; 1 << 20];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    hash.update(&buf[..n]);
                    size += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok((data, hex(&hash.finish()), size))
}

fn extension(path: &Path) -> String {
    path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
}

fn classify(data: &[u8], path: &Path, mode: u32) -> FileKind {
    if elf::is_elf(data) {
        return FileKind::Elf;
    }
    let head = &data[..data.len().min(4096)];
    if head.starts_with(b"#!") || head.windows(5).any(|w| w.eq_ignore_ascii_case(b"<?php")) {
        return FileKind::Script;
    }
    if head.contains(&0) {
        return FileKind::Other;
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let by_extension = matches!(
        extension(path).as_str(),
        "sh" | "bash" | "zsh" | "py" | "pl" | "rb" | "php" | "phtml" | "js" | "desktop" | "service"
    );
    let startup = matches!(
        name.as_ref(),
        ".bashrc" | ".bash_profile" | ".bash_login" | ".bash_logout" | ".profile" | ".zshrc" | ".zprofile" | ".zshenv" | "rc.local"
    );
    let cron = path.parent().is_some_and(|p| p.starts_with("/var/spool/cron") || p.to_string_lossy().starts_with("/etc/cron"))
        || path == Path::new("/etc/crontab");
    if by_extension || startup || cron || (mode & 0o111 != 0 && !head.is_empty()) {
        FileKind::Script
    } else {
        FileKind::Other
    }
}

/// Dosyanın içeriğinden bağımsız, adı ve yeriyle ilgili işaretler.
fn check_location(path: &Path, kind: FileKind, mode: u32, uid: u32) -> Vec<Finding> {
    let mut out = Vec::new();
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let runnable = kind == FileKind::Elf || (kind == FileKind::Script && mode & 0o111 != 0);
    if !runnable {
        return out;
    }
    let temporary = ["/tmp", "/var/tmp", "/dev/shm"].iter().any(|d| path.starts_with(d));
    if temporary {
        out.push(Finding::new("Konum.GeciciKlasor", 10, "Geçici klasörde duran çalıştırılabilir dosya"));
        if name.starts_with('.') {
            out.push(Finding::new("Konum.Gizli", 25, "Adı gizli dosya olacak şekilde verilmiş"));
        }
    }
    if kind == FileKind::Elf
        && matches!(extension(path).as_str(), "jpg" | "jpeg" | "png" | "gif" | "pdf" | "txt" | "doc" | "docx" | "odt" | "mp3" | "mp4")
    {
        out.push(Finding::new("Konum.SahteUzanti", 60, "Belge ya da resim gibi adlandırılmış çalıştırılabilir program"));
    }
    if name.contains('\u{202e}') {
        out.push(Finding::new("Konum.TersYazi", 60, "Adında gerçek uzantıyı gizleyen görünmez karakter var"));
    }
    if mode & 0o4000 != 0 && uid == 0 && (temporary || path.starts_with("/home")) {
        out.push(Finding::new("Konum.SetuidRoot", 60, "Kullanıcı klasöründe root yetkisiyle çalışan program"));
    }
    out
}
