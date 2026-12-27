//! Çalışan sistemin denetimi. Yalnızca okur.
//!
//! Bütün yollar `root` altından okunur; testler sahte bir sistem ağacı kurar.

mod accounts;
mod kernel;
mod process;
mod startup;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use crate::elf;
use crate::packages::{Check, PackageDb};
use crate::scan::{unique, Finding, Scanner, Verdict};

pub struct Item {
    pub area: &'static str,
    pub subject: String,
    pub findings: Vec<Finding>,
}

impl Item {
    pub fn score(&self) -> u32 {
        self.findings.iter().map(|f| f.score).sum()
    }

    pub fn verdict(&self) -> Verdict {
        Verdict::from_score(self.score())
    }
}

impl Item {
    /// Aynı bulguyu sonraki denetimde tanımak için. Süreç numarası her
    /// başlatmada değiştiğinden sayılmaz.
    pub fn key(&self) -> String {
        let subject = match self.subject.split_once("süreç ") {
            Some((before, after)) => format!("{before}süreç {}", after.trim_start_matches(|c: char| c.is_ascii_digit())),
            None => self.subject.clone(),
        };
        let mut ids: Vec<&str> = self.findings.iter().map(|f| f.id.as_str()).collect();
        ids.sort_unstable();
        format!("{}|{subject}|{}", self.area, ids.join(",")).replace(char::is_control, " ")
    }
}

#[derive(Default)]
pub struct SystemReport {
    pub items: Vec<Item>,
    /// Yapılan denetimlerin kısa dökümü.
    pub checked: Vec<String>,
    /// Kullanıcının tanıyıp tanımadığına bakması gereken kayıtlar.
    pub inventory: Vec<String>,
    /// Yapılamayan ya da eksik kalan denetimler.
    pub incomplete: Vec<String>,
}

impl SystemReport {
    fn add(&mut self, area: &'static str, subject: impl Into<String>, findings: Vec<Finding>) {
        let subject = subject.into();
        if findings.is_empty() {
            return;
        }
        match self.items.iter_mut().find(|i| i.area == area && i.subject == subject) {
            Some(item) => {
                item.findings.extend(findings);
                item.findings = unique(std::mem::take(&mut item.findings));
            }
            None => self.items.push(Item { area, subject, findings: unique(findings) }),
        }
    }
}

pub fn inspect(root: &Path, scanner: &Scanner) -> SystemReport {
    let mut report = SystemReport::default();
    let packages = PackageDb::load(root);
    process::check(root, scanner, packages.as_ref(), &mut report);
    kernel::check(root, &mut report);
    startup::check(root, scanner, packages.as_ref(), &mut report);
    accounts::check(root, &mut report);
    verify_packages(packages.as_ref(), &mut report);
    report.items.sort_by_key(|i| std::cmp::Reverse(i.score()));
    report
}

fn verify_packages(packages: Option<&PackageDb>, report: &mut SystemReport) {
    let Some(db) = packages else {
        report.incomplete.push("Sistem programlarının özgünlüğü doğrulanamadı: bu denetim Debian, Ubuntu, Arch, Fedora ve benzerlerinde çalışır".into());
        return;
    };
    let files = db.critical();
    let results = parallel(&files, |path| db.check(path));
    let mut verified = 0;
    for (path, result) in files.iter().zip(results) {
        match result {
            Check::Matches => verified += 1,
            Check::Unknown => {}
            Check::Differs => {
                let program = fs::read(path).is_ok_and(|d| elf::is_elf(&d));
                let finding = if program {
                    Finding::new("Sistem.DegismisProgram", 70, "Sistem programı paketinden çıkan özgün dosyayla aynı değil")
                } else {
                    Finding::new("Sistem.DegismisBetik", 40, "Sistem betiği paketinden çıkan özgün dosyayla aynı değil")
                };
                report.add("dosya", path.to_string_lossy(), vec![finding]);
            }
        }
    }
    report.checked.push(format!("{verified} kritik sistem dosyasının özgün olduğu doğrulandı"));
}

/// Diskteki bir programı tarar. Paketten geldiği doğrulanan dosyada yalnızca
/// yapısal şüphe varsa bu şüphe sayılmaz.
fn scan_program(scanner: &Scanner, packages: Option<&PackageDb>, path: &Path) -> Vec<Finding> {
    let Ok(real) = path.canonicalize() else { return Vec::new() };
    let Ok(report) = scanner.scan_file(&real) else { return Vec::new() };
    if report.verdict() == Verdict::Clean {
        return Vec::new();
    }
    if report.verdict() == Verdict::Suspicious && packages.is_some_and(|p| p.check(&real) == Check::Matches) {
        return Vec::new();
    }
    report.findings
}

fn is_temporary(path: &str) -> bool {
    ["/tmp/", "/var/tmp/", "/dev/shm/"].iter().any(|d| path.starts_with(d))
}

/// `root` altındaki mutlak yol.
fn at(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// `at` işleminin tersi: kullanıcıya gösterilecek yol.
fn display(root: &Path, path: &Path) -> String {
    match path.strip_prefix(root) {
        Ok(rest) => format!("/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

fn read_lossy(path: &Path) -> Option<String> {
    fs::read(path).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn parallel<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::with_capacity(items.len()));
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(8);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                while let Some((i, item)) = Some(next.fetch_add(1, Ordering::Relaxed)).and_then(|i| Some((i, items.get(i)?))) {
                    let result = f(item);
                    done.lock().expect("sonuç kilidi").push((i, result));
                }
            });
        }
    });
    let mut done = done.into_inner().expect("sonuç kilidi");
    done.sort_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, r)| r).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restarted_process_keeps_its_key() {
        let item = |pid: u32| Item { area: "süreç", subject: format!("x (süreç {pid}): /tmp/x1"), findings: vec![Finding::new("A", 60, "")] };
        assert_eq!(item(12).key(), item(3456).key());
        assert_eq!(item(12).key(), "süreç|x (süreç ): /tmp/x1|A");
    }
}
