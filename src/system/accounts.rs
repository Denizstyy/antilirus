//! Kullanıcı hesapları, SSH anahtarları ve sunucu ayarları.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::{at, display, read_lossy, SystemReport};
use crate::scan::Finding;

pub struct User {
    pub name: String,
    pub uid: u32,
    pub home: PathBuf,
    shell: String,
}

impl User {
    pub fn has_real_home(&self) -> bool {
        self.uid == 0 || self.uid >= 1000 || self.can_login()
    }

    fn can_login(&self) -> bool {
        !["nologin", "false", "sync", "shutdown", "halt"].contains(&self.shell.rsplit('/').next().unwrap_or(""))
    }
}

pub fn read_users(root: &Path) -> Vec<User> {
    let text = read_lossy(&at(root, "etc/passwd")).unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some(User { name: f.first()?.to_string(), uid: f.get(2)?.parse().ok()?, home: at(root, f.get(5)?), shell: f.get(6)?.to_string() })
        })
        .collect()
}

pub fn check(root: &Path, report: &mut SystemReport) {
    let users = read_users(root);
    for u in &users {
        if u.uid == 0 && u.name != "root" {
            report.add("hesap", &u.name, vec![Finding::new("Hesap.IkinciRoot", 80, "root dışında tam yetkili ikinci bir hesap")]);
        }
        check_keys(root, u, report);
    }
    match read_lossy(&at(root, "etc/shadow")) {
        Some(text) => {
            for name in text.lines().filter_map(|l| {
                let mut f = l.split(':');
                let name = f.next()?;
                f.next()?.is_empty().then_some(name)
            }) {
                let login = users.iter().any(|u| u.name == name && u.can_login());
                if login {
                    report.add("hesap", name, vec![Finding::new("Hesap.ParolaYok", 60, "Hesaba parolasız giriş yapılabiliyor")]);
                }
            }
        }
        None => report.incomplete.push("Parolasız hesap denetimi yapılamadı".into()),
    }
    for file in ["etc/passwd", "etc/shadow", "etc/sudoers", "etc/ssh/sshd_config", "etc/ld.so.conf"] {
        let path = at(root, file);
        if fs::metadata(&path).is_ok_and(|m| m.permissions().mode() & 0o002 != 0) {
            report.add("hesap", display(root, &path), vec![Finding::new("Hesap.HerkesYazabilir", 100, "Kritik sistem dosyasını herkes değiştirebiliyor")]);
        }
    }
    check_sshd(root, report);
    report.checked.push(format!("{} hesap ve SSH ayarları incelendi", users.len()));
}

fn check_keys(root: &Path, user: &User, report: &mut SystemReport) {
    for file in [".ssh/authorized_keys", ".ssh/authorized_keys2"] {
        let path = user.home.join(file);
        let text = match fs::read(&path) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied && user.has_real_home() {
                    report.incomplete.push(format!("{} kullanıcısının SSH anahtarları okunamadı", user.name));
                    return;
                }
                continue;
            }
        };
        let keys: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        if keys.is_empty() {
            continue;
        }
        let shown = display(root, &path);
        let mut findings = Vec::new();
        if fs::metadata(&path).is_ok_and(|m| m.permissions().mode() & 0o022 != 0) {
            findings.push(Finding::new("SSH.AnahtarIzni", 50, "Başka kullanıcılar bu dosyaya giriş anahtarı ekleyebiliyor"));
        }
        if !user.has_real_home() {
            findings.push(Finding::new("SSH.ServisHesabi", 60, "Giriş yapmaması gereken bir servis hesabına SSH anahtarı eklenmiş"));
        }
        report.add("hesap", shown.clone(), findings);
        for key in keys {
            // Anahtarın kendisi değil, yalnızca kime ait olduğunu söyleyen notu yazılır.
            let mut words = key.split_whitespace().skip_while(|w| !w.starts_with("AAAA")).skip(1);
            let note = words.next().unwrap_or("adsız");
            report.inventory.push(format!("SSH ile giriş izni ({}): {note}", user.name));
        }
    }
}

fn check_sshd(root: &Path, report: &mut SystemReport) {
    let mut files = vec![at(root, "etc/ssh/sshd_config")];
    files.extend(fs::read_dir(at(root, "etc/ssh/sshd_config.d")).into_iter().flatten().flatten().map(|e| e.path()));
    for path in files {
        let text = read_lossy(&path).unwrap_or_default().to_ascii_lowercase();
        let mut findings = Vec::new();
        for line in text.lines() {
            let mut words = line.split(|c: char| c.is_whitespace() || c == '=').filter(|w| !w.is_empty());
            match (words.next(), words.next()) {
                (Some("permitemptypasswords"), Some("yes")) => {
                    findings.push(Finding::new("SSH.BosParola", 60, "SSH ile parolasız girişe izin veriliyor"))
                }
                (Some("permitrootlogin"), Some("yes")) => {
                    findings.push(Finding::new("SSH.RootGirisi", 20, "root hesabına SSH ile parolayla girilebiliyor"))
                }
                (Some("authorizedkeysfile"), Some(file)) if is_odd_key_file(file) => {
                    findings.push(Finding::new("SSH.AnahtarYeri", 40, "Giriş anahtarları alışılmadık bir dosyadan okunuyor"))
                }
                _ => {}
            }
        }
        report.add("hesap", display(root, &path), findings);
    }
}

fn is_odd_key_file(file: &str) -> bool {
    file.starts_with('/') && !file.starts_with("/etc/ssh/") || super::is_temporary(file)
}
