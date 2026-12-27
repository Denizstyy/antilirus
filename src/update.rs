//! Bilinen zararlı özetlerinin güncellenmesi.
//!
//! Kaynak abuse.ch MalwareBazaar'dır ve her kullanıcının kendi ücretsiz
//! anahtarını ister. Şifreli bağlantı için sistemdeki `curl` kullanılır.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::scan::parse_hashes;

pub const HASH_FILE: &str = "/var/lib/antilirus/ozetler";
pub const KEY_FILE: &str = "/etc/antilirus/anahtar";
const MAX_DOWNLOAD: u64 = 200 * 1024 * 1024;

/// Linux'ta çalışabilen dosya türleri; Windows zararlıları listeyi şişirmesin.
const TYPES: [&str; 13] = ["elf", "sh", "so", "ko", "deb", "rpm", "py", "pl", "php", "jar", "js", "rb", "appimage"];

pub struct Outcome {
    pub added: usize,
    pub total: usize,
}

pub fn valid_key(key: &str) -> bool {
    (16..=128).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Anahtarı yalnızca root'un okuyabileceği dosyaya yazar.
pub fn save_key(path: &Path, key: &str) -> io::Result<()> {
    if !valid_key(key) {
        return Err(io::Error::other("anahtar yalnızca harf ve rakamlardan oluşmalı"));
    }
    replace(path, key.as_bytes(), 0o600)
}

pub fn update(key_file: &Path, hash_file: &Path) -> io::Result<Outcome> {
    let key = match fs::read_to_string(key_file) {
        Ok(k) if valid_key(k.trim()) => k.trim().to_string(),
        Ok(_) => return Err(io::Error::other("kayıtlı anahtar geçersiz; 'antilirus anahtar' ile yeniden gir")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(io::Error::other("güncelleme için ücretsiz abuse.ch anahtarı gerekiyor; https://auth.abuse.ch adresinden alıp 'antilirus anahtar' ile gir"))
        }
        Err(e) => return Err(e),
    };
    let new = parse_feed(&download(&format!("https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"))?).map_err(io::Error::other)?;
    let old = match fs::read_to_string(hash_file) {
        Ok(text) => parse_hashes(&text).unwrap_or_default(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => HashMap::new(),
        Err(e) => return Err(e),
    };
    let before = old.len();
    let mut all: BTreeMap<String, String> = old.into_iter().collect();
    all.extend(new);
    let text: String = all.iter().map(|(h, n)| format!("{h} {n}\n")).collect();
    replace(hash_file, text.as_bytes(), 0o644)?;
    Ok(Outcome { added: all.len() - before, total: all.len() })
}

fn download(url: &str) -> io::Result<String> {
    let mut child = Command::new("curl")
        .args(["--silent", "--show-error", "--fail", "--proto", "=https", "--max-time", "180", "--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| if e.kind() == io::ErrorKind::NotFound { io::Error::other("güncelleme için curl kurulu olmalı") } else { e })?;
    // Adres anahtarı içerir; süreç listesinde görünmesin diye girdiden verilir.
    child.stdin.take().expect("curl girdisi").write_all(format!("url = \"{url}\"\n").as_bytes())?;
    let mut body = Vec::new();
    child.stdout.take().expect("curl çıktısı").take(MAX_DOWNLOAD + 1).read_to_end(&mut body)?;
    if body.len() as u64 > MAX_DOWNLOAD {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("indirilen liste beklenenden büyük"));
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        // curl iletisi adresi, dolayısıyla anahtarı içerebilir; yalnızca kodu yazılır.
        return Err(io::Error::other(match output.status.code() {
            Some(22) => "sunucu isteği reddetti; anahtar yanlış olabilir".into(),
            Some(6 | 7 | 28) => "sunucuya ulaşılamadı; internet bağlantını denetle".into(),
            code => format!("indirme başarısız (curl {})", code.unwrap_or(-1)),
        }));
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Sütunların yeri, dosyanın kendi başlık satırından bulunur.
pub fn parse_feed(text: &str) -> Result<HashMap<String, String>, String> {
    let mut columns: Option<(usize, usize, usize)> = None;
    let mut out = HashMap::new();
    for line in text.lines() {
        let fields = split_csv(line.trim_start_matches(['#', ' ']));
        let position = |name: &str| fields.iter().position(|f| f == name);
        if columns.is_none() {
            columns = position("sha256_hash").zip(position("file_type_guess").zip(position("signature"))).map(|(a, (b, c))| (a, b, c));
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let Some((hash, kind, name)) = columns else { continue };
        let (Some(hash), Some(kind), Some(name)) = (fields.get(hash), fields.get(kind), fields.get(name)) else { continue };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) || !TYPES.contains(&kind.to_ascii_lowercase().as_str()) {
            continue;
        }
        let safe: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).take(60).collect();
        let name = if safe.is_empty() || safe == "na" { "Bilinen.Zararli".into() } else { format!("Bilinen.{safe}") };
        out.insert(hash.to_ascii_lowercase(), name);
    }
    match columns {
        Some(_) => Ok(out),
        None => Err("sunucudan beklenen biçimde bir liste gelmedi; eski liste korundu".into()),
    }
}

fn split_csv(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                fields.last_mut().expect("en az bir alan").push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => fields.push(String::new()),
            c => fields.last_mut().expect("en az bir alan").push(c),
        }
    }
    fields.iter().map(|f| f.trim().to_string()).collect()
}

/// Yarım kalan yazma eski dosyayı bozmasın diye yanına yazıp yerine taşır.
fn replace(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let dir = path.parent().ok_or_else(|| io::Error::other("geçersiz yol"))?;
    DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
    let mut name = path.as_os_str().to_owned();
    name.push(".yeni");
    let temp = PathBuf::from(name);
    match fs::remove_file(&temp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(&temp)?;
    file.write_all(data)?;
    file.set_permissions(Permissions::from_mode(mode))?;
    file.sync_all()?;
    fs::rename(&temp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "AA7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const B: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn feed_columns_come_from_the_header() {
        let text = format!(
            "################\n# MalwareBazaar, recent (CSV) #\n#\n# \"first_seen_utc\",\"sha256_hash\",\"file_name\",\"file_type_guess\",\"signature\"\n\
             \"2026-01-01\", \"{A}\", \"a, \"\"b\"\".elf\", \"elf\", \"Mirai\"\n\"2026-01-01\", \"{B}\", \"x\", \"exe\", \"Emotet\"\n\
             \"2026-01-01\", \"{B}\", \"x\", \"sh\", \"n/a\"\nbozuk satır\n# bitti\n"
        );
        let got = parse_feed(&text).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[&A.to_lowercase()], "Bilinen.Mirai");
        assert_eq!(got[B], "Bilinen.Zararli");
    }

    #[test]
    fn unexpected_answers_are_rejected() {
        assert!(parse_feed("<html>Giriş yap</html>").is_err());
        assert!(parse_feed("").is_err());
    }

    #[test]
    fn keys() {
        assert!(valid_key("0123456789abcdef0123456789abcdef"));
        assert!(!valid_key("kisa"));
        assert!(!valid_key("0123456789abcdef\"\nurl=file:///"));
    }
}
