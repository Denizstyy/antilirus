//! bzip2 çözücü.

use super::Output;

pub const MAGIC: &[u8] = b"BZh";
const BLOCK: u64 = 0x3141_5926_5359;
const END: u64 = 0x1772_4538_5090;
const MAX_LEN: usize = 20;

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    acc: u64,
    count: u32,
}

impl Bits<'_> {
    /// En çok 32 bit; en anlamlı bit önce gelir.
    fn take(&mut self, n: u32) -> Option<u32> {
        while self.count < n {
            self.acc = self.acc << 8 | u64::from(*self.data.get(self.pos)?);
            self.pos += 1;
            self.count += 8;
        }
        self.count -= n;
        Some((self.acc >> self.count & ((1u64 << n) - 1)) as u32)
    }

    fn bit(&mut self) -> Option<bool> {
        self.take(1).map(|b| b == 1)
    }
}

struct Huffman {
    /// Her uzunluk için: ilk kod, kod sayısı, `symbols` içindeki yeri.
    first: [u32; MAX_LEN + 1],
    count: [u32; MAX_LEN + 1],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Self {
        let mut h = Huffman { first: [0; MAX_LEN + 1], count: [0; MAX_LEN + 1], symbols: Vec::with_capacity(lengths.len()) };
        let mut code = 0u32;
        for len in 1..=MAX_LEN {
            code <<= 1;
            h.first[len] = code;
            for (symbol, _) in lengths.iter().enumerate().filter(|(_, &l)| usize::from(l) == len) {
                h.symbols.push(symbol as u16);
                h.count[len] += 1;
            }
            code = code.wrapping_add(h.count[len]);
        }
        h
    }

    fn decode(&self, bits: &mut Bits) -> Option<u16> {
        let (mut code, mut index) = (0u32, 0u32);
        for len in 1..=MAX_LEN {
            code = code << 1 | bits.take(1)?;
            if let Some(k) = code.checked_sub(self.first[len]).filter(|&k| k < self.count[len]) {
                return self.symbols.get((index + k) as usize).copied();
            }
            index += self.count[len];
        }
        None
    }
}

pub fn is_bzip2(data: &[u8]) -> bool {
    data.starts_with(MAGIC) && matches!(data.get(3), Some(b'1'..=b'9')) && matches!(data.get(4..10), Some(b"\x31\x41\x59\x26\x53\x59" | b"\x17\x72\x45\x38\x50\x90"))
}

/// Verinin sonuna sorunsuz gelindiyse `true`; değilse açılabilen kısım `out` içindedir.
pub fn unpack(data: &[u8], out: &mut Output) -> bool {
    let mut rest = data;
    // Paralel sıkıştırıcılar arka arkaya akışlar üretir.
    while is_bzip2(rest) {
        let mut bits = Bits { data: rest, pos: 4, acc: 0, count: 0 };
        if stream(&mut bits, usize::from(rest[3] - b'0') * 100_000, out).is_none() {
            return false;
        }
        rest = &rest[bits.pos - (bits.count / 8) as usize..];
    }
    true
}

fn stream(bits: &mut Bits, size: usize, out: &mut Output) -> Option<()> {
    loop {
        let magic = u64::from(bits.take(24)?) << 24 | u64::from(bits.take(24)?);
        bits.take(32)?;
        match magic {
            BLOCK => block(bits, size, out)?,
            END => return Some(()),
            _ => return None,
        }
    }
}

fn block(bits: &mut Bits, size: usize, out: &mut Output) -> Option<()> {
    if bits.bit()? {
        // Eski "rastgeleleştirme" yöntemi 1996'dan beri kullanılmıyor.
        return None;
    }
    let origin = bits.take(24)? as usize;
    let mut table = symbols_in_use(bits)?;
    let alphabet = table.len() + 2;
    let (selectors, codes) = coding_tables(bits, alphabet)?;

    let mut cells: Vec<u32> = Vec::with_capacity(size);
    let mut counts = [0u32; 256];
    let (mut run, mut weight) = (0usize, 1usize);
    'groups: for &selector in &selectors {
        let code = &codes[usize::from(selector)];
        for _ in 0..50 {
            let symbol = usize::from(code.decode(bits)?);
            if symbol < 2 {
                // Yinelenme sayısı iki tabanlı özel bir düzende yazılır.
                run += weight << symbol;
                weight <<= 1;
                if run > size {
                    return None;
                }
                continue;
            }
            if run > 0 {
                let byte = table[0];
                if cells.len() + run > size {
                    return None;
                }
                counts[usize::from(byte)] += run as u32;
                cells.resize(cells.len() + run, u32::from(byte));
                (run, weight) = (0, 1);
            }
            if symbol == alphabet - 1 {
                return expand(&mut cells, &counts, origin, out);
            }
            if cells.len() == size {
                break 'groups;
            }
            table[..symbol].rotate_right(1);
            counts[usize::from(table[0])] += 1;
            cells.push(u32::from(table[0]));
        }
    }
    None
}

fn symbols_in_use(bits: &mut Bits) -> Option<Vec<u8>> {
    let groups = bits.take(16)?;
    let mut out = Vec::new();
    for g in (0..16u8).filter(|g| groups >> (15 - g) & 1 == 1) {
        let used = bits.take(16)?;
        out.extend((0..16u8).filter(|i| used >> (15 - i) & 1 == 1).map(|i| g * 16 + i));
    }
    (!out.is_empty()).then_some(out)
}

fn coding_tables(bits: &mut Bits, alphabet: usize) -> Option<(Vec<u8>, Vec<Huffman>)> {
    let tables = bits.take(3)? as usize;
    let count = bits.take(15)?;
    if !(2..=6).contains(&tables) || count == 0 {
        return None;
    }
    let mut order = [0u8, 1, 2, 3, 4, 5];
    let mut selectors = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let mut k = 0;
        while bits.bit()? {
            k += 1;
            if k >= tables {
                return None;
            }
        }
        order[..=k].rotate_right(1);
        selectors.push(order[0]);
    }
    let mut codes = Vec::with_capacity(tables);
    for _ in 0..tables {
        let mut len = bits.take(5)?;
        let mut lengths = Vec::with_capacity(alphabet);
        for _ in 0..alphabet {
            while bits.bit()? {
                len = if bits.bit()? { len.checked_sub(1)? } else { len + 1 };
            }
            if !(1..=MAX_LEN as u32).contains(&len) {
                return None;
            }
            lengths.push(len as u8);
        }
        codes.push(Huffman::new(&lengths));
    }
    Some((selectors, codes))
}

/// Burrows-Wheeler dönüşümünü ve ilk aşamadaki yineleme sıkıştırmasını geri alır.
fn expand(cells: &mut [u32], counts: &[u32; 256], origin: usize, out: &mut Output) -> Option<()> {
    let mut start = [0u32; 256];
    for i in 1..256 {
        start[i] = start[i - 1] + counts[i - 1];
    }
    for i in 0..cells.len() {
        let slot = &mut start[(cells[i] & 0xff) as usize];
        cells[*slot as usize] |= (i as u32) << 8;
        *slot += 1;
    }
    let mut next = *cells.get(origin)? >> 8;
    let (mut same, mut last) = (0, None);
    for _ in 0..cells.len() {
        let cell = cells[next as usize];
        next = cell >> 8;
        let byte = cell as u8;
        if same == 4 {
            for _ in 0..byte {
                out.push(last?)?;
            }
            (same, last) = (0, None);
            continue;
        }
        same = if last == Some(byte) { same + 1 } else { 1 };
        last = Some(byte);
        out.push(byte)?;
    }
    Some(())
}
