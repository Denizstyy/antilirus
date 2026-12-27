//! SQLite dosyasından bir tablonun blob'larını okuyan küçük, salt okunur çözücü.
//! rpm kayıtları için yeterlidir. Bozuk dosyada okunabilen kısım döner.

use std::collections::HashMap;

const MAX_DEPTH: u32 = 20;
const MAX_BLOB: usize = 256 * 1024 * 1024;

struct Db<'a> {
    data: &'a [u8],
    /// WAL dosyasında daha yeni hâli bulunan sayfalar.
    newer: HashMap<u32, &'a [u8]>,
    page: usize,
    usable: usize,
}

enum Value<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Other,
}

/// `table` içindeki her satırın ilk blob sütunu.
pub fn blobs(data: &[u8], wal: &[u8], table: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Some(db) = Db::open(data, wal) else { return out };
    let mut root = None;
    // sqlite_schema: type, name, tbl_name, rootpage, sql
    db.rows(1, 0, &mut |row| {
        let values = columns(row);
        if let [Value::Bytes(b"table"), Value::Bytes(name), _, Value::Int(page), ..] = values.as_slice() {
            if *name == table.as_bytes() {
                root = u32::try_from(*page).ok();
            }
        }
    });
    if let Some(root) = root {
        db.rows(root, 0, &mut |row| {
            out.extend(columns(row).into_iter().find_map(|v| if let Value::Bytes(b) = v { Some(b.to_vec()) } else { None }));
        });
    }
    out
}

fn be(data: &[u8], at: usize, len: usize) -> Option<u64> {
    Some(data.get(at..at.checked_add(len)?)?.iter().fold(0, |v, &b| v << 8 | u64::from(b)))
}

fn varint(data: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0;
    for i in 0..9 {
        let b = *data.get(*at)?;
        *at += 1;
        if i == 8 {
            return Some(v << 8 | u64::from(b));
        }
        v = v << 7 | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            break;
        }
    }
    Some(v)
}

impl<'a> Db<'a> {
    fn open(data: &'a [u8], wal: &'a [u8]) -> Option<Self> {
        if !data.starts_with(b"SQLite format 3\0") {
            return None;
        }
        let page = match be(data, 16, 2)? as usize {
            1 => 65_536,
            n if n >= 512 && n.is_power_of_two() => n,
            _ => return None,
        };
        let usable = page.checked_sub(usize::from(data[20])).filter(|&u| u >= 480)?;
        Some(Db { data, newer: wal_pages(wal, page), page, usable })
    }

    fn page(&self, number: u32) -> Option<&'a [u8]> {
        if let Some(page) = self.newer.get(&number) {
            return Some(page);
        }
        let start = (number as usize).checked_sub(1)?.checked_mul(self.page)?;
        self.data.get(start..start + self.page)
    }

    fn rows(&self, number: u32, depth: u32, visit: &mut dyn FnMut(&[u8])) {
        if depth > MAX_DEPTH {
            return;
        }
        let Some(page) = self.page(number) else { return };
        // İlk sayfanın başında 100 baytlık dosya başlığı vardır.
        let head = if number == 1 { 100 } else { 0 };
        let count = be(page, head + 3, 2).unwrap_or(0) as usize;
        match page[head] {
            13 => {
                for i in 0..count {
                    if let Some(row) = be(page, head + 8 + i * 2, 2).and_then(|at| self.cell(page, at as usize)) {
                        visit(&row);
                    }
                }
            }
            5 => {
                let children = (0..count).map(|i| be(page, be(page, head + 12 + i * 2, 2)? as usize, 4));
                for child in children.chain([be(page, head + 8, 4)]).flatten() {
                    self.rows(child as u32, depth + 1, visit);
                }
            }
            _ => {}
        }
    }

    /// Satırın verisi; sayfaya sığmayan kısmı taşma sayfalarından toplanır.
    fn cell(&self, page: &[u8], mut at: usize) -> Option<Vec<u8>> {
        let size = usize::try_from(varint(page, &mut at)?).ok().filter(|&s| s <= MAX_BLOB)?;
        varint(page, &mut at)?;
        let most = self.usable - 35;
        let local = if size <= most {
            size
        } else {
            let least = (self.usable - 12) * 32 / 255 - 23;
            let fit = least + (size - least) % (self.usable - 4);
            if fit <= most { fit } else { least }
        };
        let mut out = page.get(at..at + local)?.to_vec();
        let mut next = if local < size { be(page, at + local, 4)? as u32 } else { 0 };
        while out.len() < size {
            let page = self.page(next)?;
            next = be(page, 0, 4)? as u32;
            let take = (size - out.len()).min(self.usable - 4);
            out.extend_from_slice(&page[4..4 + take]);
        }
        Some(out)
    }
}

/// WAL içindeki, tamamlanmış (commit edilmiş) işlemlerin sayfaları.
fn wal_pages(wal: &[u8], page: usize) -> HashMap<u32, &[u8]> {
    let mut done = HashMap::new();
    let mut open = Vec::new();
    let (Some(salt), Some(frames)) = (wal.get(16..24), wal.get(32..)) else { return done };
    for frame in frames.chunks_exact(24 + page) {
        // Eski tuzlu kareler önceki kullanımdan kalmadır.
        if &frame[8..16] != salt {
            break;
        }
        open.push((be(frame, 0, 4).unwrap_or(0) as u32, &frame[24..]));
        if frame[4..8] != [0; 4] {
            done.extend(open.drain(..));
        }
    }
    done
}

fn columns(row: &[u8]) -> Vec<Value<'_>> {
    let mut out = Vec::new();
    let mut at = 0;
    let Some(end) = varint(row, &mut at) else { return out };
    let mut body = end as usize;
    while at < end as usize {
        let Some(kind) = varint(row, &mut at) else { break };
        let len = match kind {
            0 | 8 | 9 => 0,
            1..=4 => kind as usize,
            5 => 6,
            6 | 7 => 8,
            _ => (kind.saturating_sub(12) / 2) as usize,
        };
        let Some(bytes) = body.checked_add(len).and_then(|e| row.get(body..e)) else { break };
        body += len;
        out.push(match kind {
            1..=6 => {
                let shift = 64 - 8 * len as u32;
                Value::Int((be(bytes, 0, len).unwrap_or(0) << shift) as i64 >> shift)
            }
            12.. => Value::Bytes(bytes),
            _ => Value::Other,
        });
    }
    out
}
