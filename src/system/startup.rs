//! Açılışta ya da düzenli aralıklarla kendiliğinden çalışan her şey.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::accounts::{read_users, User};
use super::{at, display, is_temporary, read_lossy, scan_program, SystemReport};
use crate::packages::{Check, PackageDb};
use crate::scan::{Finding, Scanner};

const SYSTEM_DIRS: [&str; 18] = [
    "etc/systemd/system", "etc/systemd/user", "run/systemd/system", "usr/lib/systemd/system", "usr/lib/systemd/user", "lib/systemd/system",
    "etc/init.d", "etc/cron.d", "etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly", "var/spool/cron", "etc/profile.d",
    "etc/xdg/autostart", "etc/udev/rules.d", "etc/update-motd.d", "etc/NetworkManager/dispatcher.d",
];
const SYSTEM_FILES: [&str; 6] = ["etc/crontab", "etc/rc.local", "etc/profile", "etc/bash.bashrc", "etc/bashrc", "etc/environment"];
const USER_DIRS: [&str; 2] = [".config/systemd/user", ".config/autostart"];
const USER_FILES: [&str; 8] =
    [".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zprofile", ".zshenv"];

pub fn check(root: &Path, scanner: &Scanner, packages: Option<&PackageDb>, report: &mut SystemReport) {
    let users = read_users(root);
    let mut files = Vec::new();
    let mut unreadable = 0;
    for dir in SYSTEM_DIRS {
        collect(&at(root, dir), 0, &mut files, &mut unreadable);
    }
    files.extend(SYSTEM_FILES.map(|f| at(root, f)));
    let homes: HashSet<&PathBuf> = users.iter().filter(|u: &&User| u.has_real_home()).map(|u| &u.home).collect();
    for home in homes {
        for dir in USER_DIRS {
            collect(&home.join(dir), 0, &mut files, &mut unreadable);
        }
        files.extend(USER_FILES.map(|f| home.join(f)));
    }

    let mut seen = HashSet::new();
    let mut programs: HashSet<PathBuf> = HashSet::new();
    let mut count = 0;
    for file in files {
        // Etkin servisler bağdır; hedef bir kez incelenir. Kapalı servisler /dev/null'a gider.
        let Ok(real) = file.canonicalize() else { continue };
        let Ok(meta) = fs::metadata(&real) else { continue };
        if !meta.is_file() || meta.len() > 4 << 20 || !seen.insert(real.clone()) {
            continue;
        }
        let Ok(data) = fs::read(&real) else {
            unreadable += 1;
            continue;
        };
        count += 1;
        let shown = display(root, &real);
        let text = String::from_utf8_lossy(&data);
        let mut findings = scanner.scan_text(&data);
        if meta.permissions().mode() & 0o002 != 0 {
            findings.push(Finding::new("Acilis.HerkesYazabilir", 60, "Kendiliğinden çalışan bu dosyayı herkes değiştirebiliyor"));
        }
        if is_cron(&shown) && findings.iter().any(|f| f.id == "Betik.IndirCalistir" || f.id == "Betik.IPdenIndirme") {
            findings.push(Finding::new("Acilis.CronIndirme", 40, "Düzenli aralıklarla internetten kod indiren görev"));
        }
        for program in commands(&shown, &text) {
            if is_temporary(&program) {
                findings.push(Finding::new("Acilis.GeciciProgram", 60, "Geçici klasördeki bir programı kendiliğinden başlatıyor"));
            } else if hidden_in_system(&program) {
                findings.push(Finding::new("Acilis.GizliProgram", 50, "Gizli bir klasördeki ya da gizli adlı bir programı başlatıyor"));
            }
            programs.insert(at(root, &program));
        }
        let score: u32 = findings.iter().map(|f| f.score).sum();
        let trusted = score < 100 && packages.is_some_and(|p| p.check(&real) == Check::Matches);
        if !trusted {
            report.add("açılış", shown.clone(), findings);
        }
        if ["/etc/systemd/", "/var/spool/cron", "/etc/rc.local"].iter().any(|p| shown.starts_with(p))
            || USER_DIRS.iter().any(|d| shown.contains(d))
        {
            report.inventory.push(format!("Kendiliğinden çalışan kayıt: {shown}"));
        }
    }

    let programs: Vec<PathBuf> = programs.into_iter().collect();
    let results = super::parallel(&programs, |p| scan_program(scanner, packages, p));
    for (path, findings) in programs.iter().zip(results) {
        report.add("açılış", display(root, path), findings);
    }
    check_preload(root, scanner, packages, report);
    report.checked.push(format!("{count} açılış kaydı ve başlattıkları {} program incelendi", programs.len()));
    if unreadable > 0 {
        report.incomplete.push(format!("{unreadable} açılış kaydı okunamadı"));
    }
}

fn collect(dir: &Path, depth: u32, out: &mut Vec<PathBuf>, unreadable: &mut u32) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            *unreadable += 1;
            return;
        }
        Err(_) => return,
    };
    for entry in entries.flatten() {
        match entry.file_type() {
            Ok(t) if t.is_dir() && depth < 3 => collect(&entry.path(), depth + 1, out, unreadable),
            Ok(t) if !t.is_dir() => out.push(entry.path()),
            _ => {}
        }
    }
}

/// Satırları zaman alanıyla başlayan crontab biçimindeki dosyalar.
fn is_cron(file: &str) -> bool {
    file.starts_with("/etc/cron.d/") || file == "/etc/crontab" || file.starts_with("/var/spool/cron")
}

/// Servis, masaüstü, udev ve cron kayıtlarının başlattığı programların mutlak yolları.
fn commands(file: &str, text: &str) -> Vec<String> {
    let cron = is_cron(file);
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.starts_with(['#', ';'])) {
        let command = if cron {
            // Zaman alanları ve kullanıcı adı `/` ile başlamaz (`*/5` da öyle).
            Some(line)
        } else if let Some((key, value)) = line.split_once('=').filter(|(k, _)| k.starts_with("Exec")) {
            (!key.contains(' ')).then_some(value)
        } else {
            line.find("RUN").and_then(|i| line[i..].split_once('=')).map(|(_, v)| v)
        };
        let words = command.unwrap_or("").split(|c: char| c.is_whitespace() || "\"';|&()".contains(c));
        // systemd komut önüne -, @, +, ! gibi işaretler koyabilir.
        out.extend(words.map(|w| w.trim_start_matches(['-', '@', '+', '!', ':'])).filter(|w| w.starts_with('/') && w.len() > 1).map(String::from));
    }
    out
}

fn hidden_in_system(path: &str) -> bool {
    !path.starts_with("/home/") && !path.starts_with("/root/") && path.split('/').any(|c| c.starts_with('.') && c.len() > 2)
}

/// Bu dosyadaki kütüphaneler sistemdeki her programa yüklenir.
fn check_preload(root: &Path, scanner: &Scanner, packages: Option<&PackageDb>, report: &mut SystemReport) {
    let Some(text) = read_lossy(&at(root, "etc/ld.so.preload")) else { return };
    let subject = "/etc/ld.so.preload";
    for library in text.lines().filter(|l| !l.trim_start().starts_with('#')).flat_map(|l| l.split([' ', ':', '\t'])).filter(|l| !l.is_empty()) {
        let path = at(root, library);
        let mut findings = vec![Finding::new("Acilis.LdPreload", 50, "Her programa zorla bir kütüphane yükleniyor; bunu sen ayarlamadıysan rootkit işaretidir")];
        if !library.contains('$') && fs::symlink_metadata(&path).is_err() {
            findings.push(Finding::new("Rootkit.GizliKutuphane", 40, &format!("Yüklenen {library} dosyası görünmüyor; silinmiş ya da gizlenmiş")));
        }
        findings.extend(scan_program(scanner, packages, &path));
        report.add("açılış", subject, findings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_extraction() {
        assert_eq!(commands("/etc/systemd/system/a.service", "[Service]\nExecStart=-/usr/bin/a --x\nUser=b\n#ExecStart=/no"), ["/usr/bin/a"]);
        assert_eq!(commands("/etc/cron.d/x", "*/5 * * * * root cd /tmp && /tmp/.x/run"), ["/tmp", "/tmp/.x/run"]);
        assert_eq!(commands("/etc/udev/rules.d/1.rules", "ACTION==\"add\", RUN+=\"/opt/.a/b c\""), ["/opt/.a/b"]);
        assert!(commands("/etc/profile", "PATH=/usr/bin").is_empty());
    }
}
