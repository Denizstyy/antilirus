//! Paket yöneticisinin (dpkg) kayıtlarıyla dosya doğrulama.
//!
//! Kayıtlar aynı diskte durur: root yetkisi almış bir saldırgan onları da
//! değiştirebilir. Uyuşmazlık güçlü bir işarettir, uyuşma kesin kanıt değildir.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::md5::{hex, md5};

pub struct PackageDb {
    root: PathBuf,
    /// Baştaki `/` olmadan yol -> md5
    files: HashMap<String, String>,
}

#[derive(Debug, PartialEq)]
pub enum Check {
    Matches,
    Differs,
    Unknown,
}

impl PackageDb {
    /// dpkg kullanılmayan sistemlerde `None`.
    pub fn load(root: &Path) -> Option<Self> {
        let info = fs::read_dir(root.join("var/lib/dpkg/info")).ok()?;
        let mut files = HashMap::new();
        for entry in info.flatten() {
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
        (!files.is_empty()).then(|| PackageDb { root: root.to_path_buf(), files })
    }

    pub fn check(&self, path: &Path) -> Check {
        let name = path.strip_prefix(&self.root).unwrap_or(path).to_string_lossy();
        let Some(sum) = self.files.get(merged(&name)) else {
            return Check::Unknown;
        };
        match fs::read(path) {
            Ok(data) if hex(&md5(&data)) == *sum => Check::Matches,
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
