//! Arşivlerin içindeki dosyaları tarayıcıya verir: zip, 7z, tar, deb,
//! gzip, xz, zstd ve bzip2.
//!
//! Küçük bir dosya terabaytlarca veriye açılabilir ("zip bombası"). Bu yüzden
//! açılan toplam veri ve dosya sayısı `Budget` ile sınırlıdır; sınır aşılırsa
//! o ana kadar açılan kısım taranır ve arşiv "tamamı incelenmedi" sayılır.

mod bzip2;
mod filter;
mod inflate;
mod sevenz;
mod xz;
mod zstd;

use std::borrow::Cow;

/// Bir arşivden toplam en çok bu kadar veri açılır.
const MAX_BYTES: usize = 128 * 1024 * 1024;
const MAX_ENTRIES: usize = 20_000;

pub struct Budget {
    bytes: usize,
    entries: usize,
    /// Bozuk, parolalı, desteklenmeyen ya da sınırı aşan bir bölüm vardı.
    pub incomplete: bool,
}

impl Default for Budget {
    fn default() -> Self {
        Budget { bytes: MAX_BYTES, entries: MAX_ENTRIES, incomplete: false }
    }
}

pub struct Member<'a> {
    pub name: String,
    pub mode: u32,
    pub data: Cow<'a, [u8]>,
}

/// Boyutu sınırlı çıktı. Sınır dolunca yazma `None` döner ve çözme durur.
pub(crate) struct Output {
    pub data: Vec<u8>,
    limit: usize,
}

impl Output {
    fn new(limit: usize) -> Self {
        Output { data: Vec::new(), limit }
    }

    #[inline]
    fn push(&mut self, byte: u8) -> Option<()> {
        (self.data.len() < self.limit).then(|| self.data.push(byte))
    }

    fn extend(&mut self, bytes: &[u8]) -> Option<()> {
        let room = self.limit - self.data.len();
        self.data.extend_from_slice(&bytes[..bytes.len().min(room)]);
        (bytes.len() <= room).then_some(())
    }

    /// `distance` bayt geriden kopyalar; kaynak ile hedef örtüşebilir.
    /// Çağıran, uzaklığın yazılmış veriyi aşmadığını denetlemiş olmalı.
    fn copy(&mut self, distance: usize, len: usize) -> Option<()> {
        let take = len.min(self.limit - self.data.len());
        let from = self.data.len() - distance;
        if distance >= take {
            self.data.extend_from_within(from..from + take);
        } else {
            for i in from..from + take {
                self.data.push(self.data[i]);
            }
        }
        (take == len).then_some(())
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Format {
    Zip,
    SevenZip,
    Gzip,
    Xz,
    Zstd,
    Bzip2,
    Tar,
    Deb,
}

fn format(data: &[u8]) -> Option<Format> {
    match data {
        _ if data.starts_with(b"PK\x03\x04") => Some(Format::Zip),
        _ if data.starts_with(b"\x1f\x8b\x08") => Some(Format::Gzip),
        _ if data.starts_with(xz::MAGIC) => Some(Format::Xz),
        _ if data.starts_with(zstd::MAGIC) => Some(Format::Zstd),
        _ if data.starts_with(sevenz::MAGIC) => Some(Format::SevenZip),
        _ if bzip2::is_bzip2(data) => Some(Format::Bzip2),
        // Diğer `ar` dosyaları (.a) derleyici ara ürünüdür.
        _ if data.starts_with(b"!<arch>\ndebian-binary") => Some(Format::Deb),
        _ if data.get(257..262) == Some(b"ustar") && tar_checksum(data) => Some(Format::Tar),
        _ => None,
    }
}

pub fn is_archive(data: &[u8]) -> bool {
    format(data).is_some()
}

/// Arşivdeki her dosyayı `visit` ile verir. `name` arşivin kendi adıdır.
pub fn open(name: &str, data: &[u8], budget: &mut Budget, visit: &mut dyn FnMut(Member, &mut Budget)) {
    match format(data) {
        Some(Format::Zip) => zip(data, budget, visit),
        Some(Format::SevenZip) => sevenz::open(data, budget, visit),
        Some(Format::Tar) => tar(data, budget, visit),
        Some(Format::Deb) => deb(data, budget, visit),
        Some(kind) => {
            let mut out = Output::new(budget.bytes);
            let complete = match kind {
                Format::Gzip => gunzip_into(data, &mut out),
                Format::Xz => xz::unpack(data, &mut out),
                Format::Bzip2 => bzip2::unpack(data, &mut out),
                _ => zstd::unpack(data, &mut out),
            };
            budget.incomplete |= !complete;
            budget.bytes -= out.data.len();
            if budget.entry() {
                visit(Member { name: stem(name), mode: 0, data: Cow::Owned(out.data) }, budget);
            }
        }
        None => {}
    }
}

/// gzip verisini en çok `limit` bayta kadar açar; bozuk verinin açılabilen kısmı döner.
pub fn gunzip(data: &[u8], limit: usize) -> Vec<u8> {
    let mut out = Output::new(limit);
    gunzip_into(data, &mut out);
    out.data
}

impl Budget {
    fn entry(&mut self) -> bool {
        if self.entries == 0 {
            self.incomplete = true;
            return false;
        }
        self.entries -= 1;
        true
    }
}

fn stem(name: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or(name);
    match base.rsplit_once('.') {
        Some((stem, "tgz" | "txz" | "tbz2" | "tbz" | "tzst")) => format!("{stem}.tar"),
        Some((stem, _)) if !stem.is_empty() => stem.into(),
        _ => base.into(),
    }
}

fn gunzip_into(data: &[u8], out: &mut Output) -> bool {
    let mut rest = data;
    // Arka arkaya eklenmiş gzip parçaları tek dosya sayılır.
    while rest.starts_with(b"\x1f\x8b\x08") {
        let Some(start) = gzip_header(rest) else { return false };
        let (used, ok) = inflate::inflate(&rest[start..], out);
        if !ok {
            return false;
        }
        rest = rest.get(start + used + 8..).unwrap_or_default();
    }
    true
}

fn gzip_header(data: &[u8]) -> Option<usize> {
    let flags = *data.get(3)?;
    let mut pos = 10;
    if flags & 4 != 0 {
        pos += 2 + usize::from(u16::from_le_bytes([*data.get(pos)?, *data.get(pos + 1)?]));
    }
    for bit in [8, 16] {
        if flags & bit != 0 {
            pos += data.get(pos..)?.iter().position(|&b| b == 0)? + 1;
        }
    }
    if flags & 2 != 0 {
        pos += 2;
    }
    (pos <= data.len()).then_some(pos)
}

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    data.get(at..at + 2).map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
}

fn u32_at(data: &[u8], at: usize) -> Option<usize> {
    data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
}

fn zip(data: &[u8], budget: &mut Budget, visit: &mut dyn FnMut(Member, &mut Budget)) {
    let directory = zip_directory(data);
    if directory.is_empty() {
        // Dizini kesilmiş ya da bozulmuş arşiv: dosya başlıkları sırayla izlenir.
        budget.incomplete = true;
        let mut pos = 0;
        while let Some(entry) = zip_local(data, pos) {
            let Some(end) = zip_member(data, &entry, budget, visit) else { return };
            let Some(next) = data[end..].windows(4).position(|w| w == b"PK\x03\x04") else { return };
            pos = end + next;
        }
        return;
    }
    for entry in &directory {
        if zip_member(data, entry, budget, visit).is_none() {
            return;
        }
    }
}

struct ZipEntry {
    name: String,
    mode: u32,
    flags: usize,
    method: usize,
    packed: usize,
    header: usize,
}

fn zip_directory(data: &[u8]) -> Vec<ZipEntry> {
    let tail = data.len().saturating_sub(65_557);
    let Some(end) = data[tail..].windows(4).rposition(|w| w == b"PK\x05\x06") else { return Vec::new() };
    let mut pos = u32_at(data, tail + end + 16).unwrap_or(usize::MAX);
    let mut out = Vec::new();
    while data.get(pos..).is_some_and(|d| d.starts_with(b"PK\x01\x02")) && out.len() <= MAX_ENTRIES {
        let Some(entry) = zip_central(data, pos) else { break };
        let skip = [28, 30, 32].iter().filter_map(|o| u16_at(data, pos + o)).sum::<usize>();
        pos += 46 + skip;
        out.push(entry);
    }
    out
}

fn zip_central(data: &[u8], pos: usize) -> Option<ZipEntry> {
    let name = data.get(pos + 46..pos + 46 + u16_at(data, pos + 28)?)?;
    Some(ZipEntry {
        name: String::from_utf8_lossy(name).into_owned(),
        mode: (u32_at(data, pos + 38)? >> 16) as u32,
        flags: u16_at(data, pos + 8)?,
        method: u16_at(data, pos + 10)?,
        packed: u32_at(data, pos + 20)?,
        header: u32_at(data, pos + 42)?,
    })
}

fn zip_local(data: &[u8], pos: usize) -> Option<ZipEntry> {
    let name = data.get(pos + 30..pos + 30 + u16_at(data, pos + 26)?)?;
    let flags = u16_at(data, pos + 6)?;
    let packed = u32_at(data, pos + 18)?;
    Some(ZipEntry {
        name: String::from_utf8_lossy(name).into_owned(),
        mode: 0,
        flags,
        method: u16_at(data, pos + 8)?,
        // Boyut sonradan yazılmışsa çözücü sonu kendisi bulur.
        packed: if flags & 8 != 0 && packed == 0 { usize::MAX } else { packed },
        header: pos,
    })
}

/// Dosyanın verisinin bittiği yeri döndürür; bütçe biterse `None`.
fn zip_member(data: &[u8], entry: &ZipEntry, budget: &mut Budget, visit: &mut dyn FnMut(Member, &mut Budget)) -> Option<usize> {
    if !budget.entry() {
        return None;
    }
    let start = u16_at(data, entry.header + 26).zip(u16_at(data, entry.header + 28)).map(|(n, x)| entry.header + 30 + n + x);
    let Some(body) = start.and_then(|s| data.get(s..)) else {
        budget.incomplete = true;
        return Some(data.len());
    };
    let start = data.len() - body.len();
    let body = &body[..body.len().min(entry.packed)];
    let member = |data| Member { name: entry.name.clone(), mode: entry.mode, data };
    if entry.flags & 1 != 0 || !matches!(entry.method, 0 | 8) {
        budget.incomplete = true;
        return Some(start + body.len());
    }
    if entry.method == 0 {
        visit(member(Cow::Borrowed(body)), budget);
        return Some(start + body.len());
    }
    let mut out = Output::new(budget.bytes);
    let (used, complete) = inflate::inflate(body, &mut out);
    budget.incomplete |= !complete;
    budget.bytes -= out.data.len();
    visit(member(Cow::Owned(out.data)), budget);
    Some(start + used)
}

fn tar_checksum(header: &[u8]) -> bool {
    let Some(header) = header.get(..512) else { return false };
    let sum: u64 = header.iter().enumerate().map(|(i, &b)| if (148..156).contains(&i) { 32 } else { u64::from(b) }).sum();
    octal(&header[148..156]) == Some(sum)
}

/// Sayılar sekizlik metindir; büyük dosyalarda GNU ikilik biçimi kullanılır.
fn octal(field: &[u8]) -> Option<u64> {
    if field[0] & 0x80 != 0 {
        return field[1..].iter().try_fold(u64::from(field[0] & 0x7f), |v, &b| v.checked_mul(256)?.checked_add(u64::from(b)));
    }
    let text: String = field.iter().map(|&b| b as char).collect();
    let text = text.trim_matches([' ', '\0']);
    if text.is_empty() { Some(0) } else { u64::from_str_radix(text, 8).ok() }
}

fn text(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn tar(data: &[u8], budget: &mut Budget, visit: &mut dyn FnMut(Member, &mut Budget)) {
    let mut pos = 0;
    let mut long_name: Option<String> = None;
    while let Some(header) = data.get(pos..pos + 512) {
        if header.iter().all(|&b| b == 0) {
            return;
        }
        let size = octal(&header[124..136]).and_then(|s| usize::try_from(s).ok());
        let (true, Some(size)) = (tar_checksum(header), size) else { break };
        let rest = &data[pos + 512..];
        let body = &rest[..size.min(rest.len())];
        match header[156] {
            b'L' => long_name = Some(text(body)),
            b'x' => long_name = pax_path(body).or(long_name),
            b'0' | 0 | b'7' => {
                if !budget.entry() {
                    return;
                }
                let name = long_name.take().unwrap_or_else(|| {
                    let prefix = if &header[257..263] == b"ustar\0" { text(&header[345..500]) } else { String::new() };
                    let name = text(&header[..100]);
                    if prefix.is_empty() { name } else { format!("{prefix}/{name}") }
                });
                let mode = octal(&header[100..108]).unwrap_or(0) as u32;
                visit(Member { name, mode, data: Cow::Borrowed(body) }, budget);
            }
            _ => long_name = None,
        }
        let Some(next) = size.checked_next_multiple_of(512).and_then(|s| pos.checked_add(512 + s)) else { break };
        pos = next;
    }
    budget.incomplete = true;
}

fn pax_path(body: &[u8]) -> Option<String> {
    let mut rest = body;
    while let Some(space) = rest.iter().position(|&b| b == b' ') {
        let len: usize = std::str::from_utf8(&rest[..space]).ok()?.parse().ok()?;
        let record = rest.get(space + 1..len)?;
        if let Some(path) = record.strip_prefix(b"path=") {
            return Some(String::from_utf8_lossy(path).trim_end_matches('\n').into());
        }
        rest = &rest[len..];
    }
    None
}

fn deb(data: &[u8], budget: &mut Budget, visit: &mut dyn FnMut(Member, &mut Budget)) {
    let mut pos = 8;
    while let Some(header) = data.get(pos..pos + 60) {
        let name = text(&header[..16]).trim_end_matches([' ', '/']).to_string();
        let size = text(&header[48..58]).trim().parse::<usize>().ok();
        let Some(body) = size.and_then(|s| data.get(pos + 60..(pos + 60).checked_add(s)?)) else {
            budget.incomplete = true;
            return;
        };
        if !budget.entry() {
            return;
        }
        // Eski .tar.lzma açılamıyor.
        budget.incomplete |= name.contains(".tar.") && !is_archive(body);
        visit(Member { name, mode: 0, data: Cow::Borrowed(body) }, budget);
        pos += 60 + body.len() + body.len() % 2;
    }
}
