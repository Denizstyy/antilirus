//! Canlı korumanın olay kaydı ve masaüstü bildirimleri.
//!
//! Koruma root, bildirimler ise oturumu açık kullanıcı olarak çalışır; ikisi
//! yalnızca bu dosya üzerinden haberleşir. Her satır sekmeyle ayrılmış
//! `zaman tür karar engellendi yol açıklama` alanlarından oluşur.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sys;

pub const LOG_FILE: &str = "/var/log/antilirus/olaylar.log";
const MAX_SIZE: u64 = 5 * 1024 * 1024;

#[derive(Debug, PartialEq, Default)]
pub struct Record {
    pub time: u64,
    /// `basladi`, `bulgu`, `sistem`, `karantina` ya da `uyari`
    pub kind: String,
    /// `zararli`, `supheli` ya da boş
    pub verdict: String,
    pub blocked: bool,
    pub path: String,
    pub text: String,
}

/// Satırı ya da sütunu bölebilecek karakterler dosya adında bulunabilir.
fn field(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { '\u{fffd}' } else { c }).collect()
}

impl Record {
    pub fn encode(&self) -> String {
        let blocked = if self.blocked { "1" } else { "0" };
        format!("{}\t{}\t{}\t{blocked}\t{}\t{}\n", self.time, field(&self.kind), field(&self.verdict), field(&self.path), field(&self.text))
    }

    pub fn decode(line: &str) -> Option<Self> {
        let f: Vec<&str> = line.split('\t').collect();
        let [time, kind, verdict, blocked, path, text] = f.as_slice() else { return None };
        Some(Record {
            time: time.parse().ok()?,
            kind: kind.to_string(),
            verdict: verdict.to_string(),
            blocked: *blocked == "1",
            path: path.to_string(),
            text: text.to_string(),
        })
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Dosya her kayıtta kapatılır; izleyenler kapanışla haber alır.
pub fn append(path: &Path, record: &Record) -> io::Result<()> {
    if fs::metadata(path).is_ok_and(|m| m.len() > MAX_SIZE) {
        fs::rename(path, path.with_extension("log.1"))?;
    }
    let mut file = OpenOptions::new().append(true).create(true).mode(0o640).open(path)?;
    file.write_all(record.encode().as_bytes())
}

/// Bundan sonra eklenen kayıtları sırayla verir; geri dönmez.
pub fn follow(path: &Path, mut on_record: impl FnMut(Record)) -> io::Result<()> {
    let dir = path.parent().ok_or_else(|| io::Error::other("geçersiz yol"))?;
    let watch = sys::inotify()?;
    sys::watch_dir(&watch, dir)?;
    let mut offset = fs::metadata(path).map_or(0, |m| m.len());
    let mut buf = [0u8; 8192];
    loop {
        match read_from(path, &mut offset) {
            Ok(text) => text.lines().filter_map(Record::decode).for_each(&mut on_record),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        (&watch).read(&mut buf)?;
    }
}

/// Yalnızca tamamlanmış satırları okur.
fn read_from(path: &Path, offset: &mut u64) -> io::Result<String> {
    let mut file = File::open(path)?;
    if file.metadata()?.len() < *offset {
        *offset = 0;
    }
    file.seek(SeekFrom::Start(*offset))?;
    let mut data = Vec::new();
    file.take(MAX_SIZE * 2).read_to_end(&mut data)?;
    data.truncate(data.iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1));
    *offset += data.len() as u64;
    Ok(String::from_utf8_lossy(&data).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_survive_hostile_names() {
        let r = Record { time: 5, kind: "bulgu".into(), verdict: "zararli".into(), blocked: true, path: "/a\tb\n9\tx".into(), text: "ğ".into() };
        let line = r.encode();
        assert_eq!(line.matches('\n').count(), 1);
        let back = Record::decode(line.trim_end()).unwrap();
        assert_eq!((back.path.as_str(), back.blocked), ("/a\u{fffd}b\u{fffd}9\u{fffd}x", true));
        assert_eq!(Record::decode("eksik\tsatır"), None);
    }

    #[test]
    fn partial_lines_wait() {
        let path = std::env::temp_dir().join(format!("antilirus-kayit-{}", std::process::id()));
        fs::write(&path, "bir\niki").unwrap();
        let mut offset = 0;
        assert_eq!(read_from(&path, &mut offset).unwrap(), "bir\n");
        fs::write(&path, "bir\niki\n").unwrap();
        assert_eq!(read_from(&path, &mut offset).unwrap(), "iki\n");
        fs::write(&path, "yeni\n").unwrap();
        assert_eq!(read_from(&path, &mut offset).unwrap(), "yeni\n", "dosya yenilenince baştan okunmalı");
        fs::remove_file(&path).unwrap();
    }
}
