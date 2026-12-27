//! DEFLATE (RFC 1951) çözücü. Girdi düşmanca olabilir: çıktı her zaman sınırlıdır.

use super::Output;

/// Bu uzunluğa kadar olan kodlar tek tablo bakışıyla çözülür.
const FAST: u32 = 10;

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    acc: u64,
    count: u32,
}

impl Bits<'_> {
    fn fill(&mut self) {
        while self.count <= 56 {
            let Some(&b) = self.data.get(self.pos) else { break };
            self.acc |= u64::from(b) << self.count;
            self.pos += 1;
            self.count += 8;
        }
    }

    fn take(&mut self, n: u32) -> Option<u32> {
        if self.count < n {
            self.fill();
            if self.count < n {
                return None;
            }
        }
        let v = (self.acc & ((1u64 << n) - 1)) as u32;
        self.acc >>= n;
        self.count -= n;
        Some(v)
    }

    /// Bayt sınırına geçer ve okunmamış ilk baytın yerini verir.
    fn align(&mut self) -> usize {
        self.pos -= (self.count / 8) as usize;
        self.acc = 0;
        self.count = 0;
        self.pos
    }
}

struct Huffman {
    /// Alt 4 bit uzunluk, üstü sembol; 0 ise kod uzundur ya da geçersizdir.
    fast: Vec<u16>,
    count: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Option<Self> {
        let mut count = [0u16; 16];
        for &l in lengths {
            count[usize::from(l)] += 1;
        }
        count[0] = 0;
        let mut left = 1i32;
        let mut start = [0u16; 16];
        let mut codes = [0u32; 16];
        for len in 1..16 {
            left = left * 2 - i32::from(count[len]);
            if left < 0 {
                return None;
            }
            start[len] = start[len - 1] + count[len - 1];
            codes[len] = (codes[len - 1] + u32::from(count[len - 1])) << 1;
        }
        let mut symbols = vec![0; lengths.len()];
        let mut fast = vec![0; 1 << FAST];
        for (symbol, &len) in lengths.iter().enumerate().filter(|(_, &l)| l > 0) {
            let l = usize::from(len);
            symbols[usize::from(start[l])] = symbol as u16;
            start[l] += 1;
            let code = codes[l];
            codes[l] += 1;
            if u32::from(len) <= FAST {
                let mut i = (code.reverse_bits() >> (32 - u32::from(len))) as usize;
                while i < 1 << FAST {
                    fast[i] = (symbol as u16) << 4 | u16::from(len);
                    i += 1 << len;
                }
            }
        }
        Some(Huffman { fast, count, symbols })
    }

    fn decode(&self, bits: &mut Bits) -> Option<u16> {
        if bits.count < 15 {
            bits.fill();
        }
        let hit = self.fast[(bits.acc & ((1 << FAST) - 1)) as usize];
        if hit != 0 {
            bits.take(u32::from(hit & 15))?;
            return Some(hit >> 4);
        }
        let (mut code, mut first, mut index) = (0u32, 0u32, 0u32);
        for len in 1..16 {
            code |= (bits.acc >> (len - 1)) as u32 & 1;
            let count = u32::from(self.count[len as usize]);
            if code < first + count {
                bits.take(len)?;
                return Some(self.symbols[(index + code - first) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

const LENGTH_BASE: [u16; 29] =
    [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289,
    16385, 24577,
];

/// `out` içine en çok `limit` bayta kadar açar. Dönen değer: tüketilen girdi
/// ve verinin sonuna sorunsuz gelinip gelinmediği.
pub fn inflate(data: &[u8], out: &mut Output) -> (usize, bool) {
    let mut bits = Bits { data, pos: 0, acc: 0, count: 0 };
    let base = out.data.len();
    let ok = blocks(&mut bits, out, base).is_some();
    (bits.align(), ok)
}

fn blocks(bits: &mut Bits, out: &mut Output, base: usize) -> Option<()> {
    loop {
        let last = bits.take(1)? == 1;
        match bits.take(2)? {
            0 => {
                let at = bits.align();
                let head = bits.data.get(at..at + 4)?;
                let len = u16::from_le_bytes([head[0], head[1]]);
                if len != !u16::from_le_bytes([head[2], head[3]]) {
                    return None;
                }
                let end = at + 4 + usize::from(len);
                out.extend(bits.data.get(at + 4..end.min(bits.data.len()))?)?;
                if end > bits.data.len() {
                    return None;
                }
                bits.pos = end;
            }
            1 => {
                let mut lengths = [8u8; 288];
                lengths[144..256].fill(9);
                lengths[256..280].fill(7);
                codes(bits, out, base, &Huffman::new(&lengths)?, &Huffman::new(&[5; 30])?)?;
            }
            2 => {
                let (literals, distances) = dynamic(bits)?;
                codes(bits, out, base, &literals, &distances)?;
            }
            _ => return None,
        }
        if last {
            return Some(());
        }
    }
}

fn dynamic(bits: &mut Bits) -> Option<(Huffman, Huffman)> {
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let literals = bits.take(5)? as usize + 257;
    let distances = bits.take(5)? as usize + 1;
    let mut first = [0u8; 19];
    for &i in &ORDER[..bits.take(4)? as usize + 4] {
        first[i] = bits.take(3)? as u8;
    }
    let first = Huffman::new(&first)?;
    let mut lengths = Vec::with_capacity(320);
    while lengths.len() < literals + distances {
        let (value, times) = match first.decode(bits)? {
            v @ 0..=15 => (v as u8, 1),
            16 => (*lengths.last()?, 3 + bits.take(2)?),
            17 => (0, 3 + bits.take(3)?),
            _ => (0, 11 + bits.take(7)?),
        };
        lengths.extend(std::iter::repeat_n(value, times as usize));
    }
    if lengths.len() > literals + distances || literals > 286 {
        return None;
    }
    Some((Huffman::new(&lengths[..literals])?, Huffman::new(&lengths[literals..])?))
}

fn codes(bits: &mut Bits, out: &mut Output, base: usize, literals: &Huffman, distances: &Huffman) -> Option<()> {
    loop {
        let symbol = usize::from(literals.decode(bits)?);
        match symbol {
            0..=255 => out.push(symbol as u8)?,
            256 => return Some(()),
            _ => {
                let i = symbol - 257;
                let len = usize::from(*LENGTH_BASE.get(i)?) + bits.take(u32::from(LENGTH_EXTRA[i]))? as usize;
                let d = usize::from(distances.decode(bits)?);
                let extra = (d as u32 / 2).saturating_sub(1);
                let distance = usize::from(*DIST_BASE.get(d)?) + bits.take(extra)? as usize;
                if distance > out.data.len() - base {
                    return None;
                }
                out.copy(distance, len)?;
            }
        }
    }
}
