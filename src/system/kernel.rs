//! Çekirdek modülleri ve dosya sistemindeki rootkit izleri.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::{at, display, read_lossy, SystemReport};
use crate::scan::Finding;

const KNOWN_ROOTKITS: [&str; 5] = ["diamorphine", "reptile", "suterusu", "adore", "kbeast"];
/// Dosya, süreç ve bağlantı gizlemek için ele geçirilen çekirdek işlevleri.
const HOOK_TARGETS: [&str; 8] = [
    "__x64_sys_getdents", "__x64_sys_getdents64", "__arm64_sys_getdents64", "__x64_sys_kill", "tcp4_seq_show", "tcp6_seq_show", "udp4_seq_show",
    "filldir64",
];

pub fn check(root: &Path, report: &mut SystemReport) {
    check_modules(root, report);
    check_hooks(root, report);
    check_dev(root, report);
    check_hidden_dirs(root, report);
}

/// /proc/modules içindeki adlar; modül desteği yoksa `None`.
fn listed(root: &Path) -> Option<HashSet<String>> {
    let text = read_lossy(&at(root, "proc/modules"))?;
    Some(text.lines().filter_map(|l| l.split(' ').next()).map(String::from).collect())
}

/// Sonradan yüklenen modüllerin /sys altında `initstate` dosyası vardır,
/// çekirdeğe gömülü olanların yoktur.
fn in_sysfs(root: &Path) -> HashSet<String> {
    fs::read_dir(at(root, "sys/module"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join("initstate").exists())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

fn check_modules(root: &Path, report: &mut SystemReport) {
    let modules = in_sysfs(root);
    let Some(first) = listed(root) else {
        if !modules.is_empty() {
            report.incomplete.push("Çekirdek modülü listesi okunamadı".into());
        }
        return;
    };
    // İki liste arasında yüklenen modül yanlış alarm vermesin diye yeniden okunur.
    let second = listed(root).unwrap_or_default();
    let again = in_sysfs(root);
    for name in modules.iter().filter(|m| !first.contains(*m) && !second.contains(*m) && again.contains(*m)) {
        report.add("çekirdek", name, vec![Finding::new("Rootkit.GizliModul", 100, "Çekirdek modülü yüklü ama modül listesinden gizlenmiş")]);
    }
    for name in first.union(&modules).filter(|m| KNOWN_ROOTKITS.contains(&m.as_str())) {
        report.add("çekirdek", name, vec![Finding::new("Rootkit.BilinenModul", 100, "Bilinen bir rootkitin çekirdek modülü")]);
    }

    let taint: u64 = read_lossy(&at(root, "proc/sys/kernel/tainted")).and_then(|t| t.trim().parse().ok()).unwrap_or(0);
    let flags: String = modules.iter().filter_map(|m| read_lossy(&at(root, "sys/module").join(m).join("taint"))).collect();
    if (taint & (1 << 13) != 0 && !flags.contains('E')) || (taint & (1 << 12) != 0 && !flags.contains('O')) {
        let text = "Çekirdeğe dışarıdan ya da imzasız bir modül yüklenmiş ama şu an görünmüyor; kaldırılmış da olabilir, gizlenmiş de";
        report.add("çekirdek", "modül kaydı", vec![Finding::new("Cekirdek.KayipModul", 40, text)]);
    }
    report.checked.push(format!("{} çekirdek modülü incelendi", first.len()));
}

fn check_hooks(root: &Path, report: &mut SystemReport) {
    let path = ["sys/kernel/tracing/enabled_functions", "sys/kernel/debug/tracing/enabled_functions"];
    let Some(text) = path.iter().find_map(|p| read_lossy(&at(root, p))) else {
        report.incomplete.push("Çekirdek işlev kancaları okunamadı".into());
        return;
    };
    for name in text.lines().filter_map(|l| l.split([' ', '\t']).next()).filter(|n| HOOK_TARGETS.contains(n)) {
        let text = "Dosya, süreç ya da bağlantı gizlemeye yarayan çekirdek işlevine kanca takılmış; güvenlik izleme aracı kullanmıyorsan rootkit işaretidir";
        report.add("çekirdek", name, vec![Finding::new("Rootkit.IslevKancasi", 60, text)]);
    }
    report.checked.push("Çekirdek işlev kancaları incelendi".into());
}

/// /dev aygıt dosyaları içindir; normal dosya saklamak eski bir rootkit yöntemidir.
fn check_dev(root: &Path, report: &mut SystemReport) {
    let mut stack = vec![at(root, "dev")];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            let shown = display(root, &path);
            if ["/dev/shm", "/dev/mqueue", "/dev/hugepages", "/dev/pts"].contains(&shown.as_str()) {
                continue;
            }
            match entry.file_type() {
                Ok(t) if t.is_dir() => stack.push(path),
                Ok(t) if t.is_file() => report.add(
                    "dosya",
                    shown,
                    vec![Finding::new("Rootkit.DevDosyasi", 50, "Aygıt klasörüne saklanmış normal dosya")],
                ),
                _ => {}
            }
        }
    }
}

/// Klasörün bağ sayısı alt klasör sayısını verir (ext4, xfs, tmpfs). Listede
/// daha az klasör görünüyorsa biri gizlenmiştir.
fn check_hidden_dirs(root: &Path, report: &mut SystemReport) {
    let mut checked = 0;
    for dir in ["", "etc", "usr", "usr/bin", "usr/lib", "usr/share", "usr/local", "tmp", "var", "var/tmp", "var/lib", "dev/shm", "home", "root", "opt"] {
        let path = at(root, dir);
        match missing_dirs(&path) {
            Some(0) => checked += 1,
            // Aradaki değişikliği elemek için bir kez daha bakılır.
            Some(_) => {
                checked += 1;
                if let Some(n @ 1..) = missing_dirs(&path) {
                    let text = format!("Bu klasörün içinde listede görünmeyen {n} alt klasör var");
                    report.add("dosya", display(root, &path), vec![Finding::new("Rootkit.GizliKlasor", 60, &text)]);
                }
            }
            None => {}
        }
    }
    report.checked.push(format!("{checked} ana klasörde gizli alt klasör arandı"));
}

fn missing_dirs(path: &Path) -> Option<u64> {
    let entries = fs::read_dir(path).ok()?;
    let visible = entries.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).count() as u64;
    // btrfs ve overlay her klasör için 1 bildirir; orada bu yöntem çalışmaz.
    let links = fs::symlink_metadata(path).ok()?.nlink();
    (links >= 2).then(|| (links - 2).saturating_sub(visible))
}
