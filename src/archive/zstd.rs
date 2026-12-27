//! Zstandard (RFC 8878) çözücü. Sözlük gerektiren veri açılmaz.

use super::Output;

pub const MAGIC: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];
/// Tek blok ve onun sabit metin bölümü bundan büyük olamaz.
const MAX_BLOCK: usize = 128 * 1024;

/// Verinin sonuna sorunsuz gelindiyse `true`; değilse açılabilen kısım `out` içindedir.
pub fn unpack(data: &[u8], out: &mut Output) -> bool {
    let mut pos = 0;
    while pos < data.len() {
        match frame(data, pos, out) {
            Some(end) => pos = end,
            None => return false,
        }
    }
    true
}

fn le(data: &[u8], at: usize, len: usize) -> Option<usize> {
    Some(data.get(at..at + len)?.iter().rev().fold(0, |v, &b| v << 8 | usize::from(b)))
}

fn frame(data: &[u8], start: usize, out: &mut Output) -> Option<usize> {
    let magic = le(data, start, 4)?;
    if magic & !15 == 0x184d_2a50 {
        // Atlanabilir çerçeve.
        return (start + 8).checked_add(le(data, start + 4, 4)?);
    }
    if !data[start..].starts_with(MAGIC) {
        return None;
    }
    let flags = usize::from(*data.get(start + 4)?);
    let single = flags & 0x20 != 0;
    let mut pos = start + 5 + usize::from(!single);
    if flags & 3 != 0 {
        let len = [0, 1, 2, 4][flags & 3];
        if le(data, pos, len)? != 0 {
            return None;
        }
        pos += len;
    }
    pos += match flags >> 6 {
        0 => usize::from(single),
        n => 1 << n,
    };
    let mut state = State { base: out.data.len(), reps: [1, 4, 8], huffman: None, tables: [None, None, None] };
    loop {
        let head = le(data, pos, 3)?;
        pos += 3;
        let size = head >> 3;
        match head >> 1 & 3 {
            0 => {
                out.extend(data.get(pos..pos + size)?)?;
                pos += size;
            }
            1 => {
                let byte = *data.get(pos)?;
                for _ in 0..size {
                    out.push(byte)?;
                }
                pos += 1;
            }
            2 => {
                state.block(data.get(pos..pos + size)?, out)?;
                pos += size;
            }
            _ => return None,
        }
        if head & 1 == 1 {
            return Some(pos + if flags & 4 != 0 { 4 } else { 0 });
        }
    }
}

/// Sondan başa okunan bit dizisi. Başlangıcın önüne taşan bitler sıfırdır.
struct Backward<'a> {
    data: &'a [u8],
    /// Okunmamış bit sayısı; taşmada eksiye düşer.
    left: isize,
}

impl<'a> Backward<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        let last = *data.last().filter(|&&b| b != 0)?;
        Some(Backward { data, left: data.len() as isize * 8 - 1 - last.leading_zeros() as isize })
    }

    /// Sıradaki `n` bite (en çok 32) ilerlemeden bakar.
    fn peek(&self, n: u32) -> usize {
        let from = self.left - n as isize;
        let at = from.div_euclid(8);
        let mut word = [0u8; 8];
        for (i, slot) in word.iter_mut().enumerate() {
            if let Ok(k) = usize::try_from(at + i as isize) {
                *slot = self.data.get(k).copied().unwrap_or(0);
            }
        }
        // Bitiş işareti ve üstü, `from + n == left` olduğu için maskeyle elenir.
        (u64::from_le_bytes(word) >> from.rem_euclid(8) & ((1u64 << n) - 1)) as usize
    }

    fn take(&mut self, n: u32) -> usize {
        let v = self.peek(n);
        self.left -= n as isize;
        v
    }
}

#[derive(Clone, Copy, Default)]
struct Cell {
    symbol: u8,
    bits: u8,
    base: u16,
}

#[derive(Clone)]
struct Fse {
    cells: Vec<Cell>,
    log: u32,
}

impl Fse {
    fn new(counts: &[i16], log: u32) -> Option<Self> {
        let size = 1usize << log;
        let mut cells = vec![Cell::default(); size];
        let mut next: Vec<u16> = Vec::with_capacity(counts.len());
        let mut high = size;
        for (symbol, &count) in counts.iter().enumerate() {
            if count == -1 {
                high = high.checked_sub(1)?;
                cells[high].symbol = symbol as u8;
            }
            next.push(count.unsigned_abs());
        }
        let step = (size >> 1) + (size >> 3) + 3;
        let mut pos = 0;
        for (symbol, &count) in counts.iter().enumerate() {
            for _ in 0..count.max(0) {
                cells[pos].symbol = symbol as u8;
                loop {
                    pos = (pos + step) & (size - 1);
                    if pos < high || high == 0 {
                        break;
                    }
                }
            }
        }
        for cell in &mut cells {
            let n = &mut next[usize::from(cell.symbol)];
            if *n == 0 {
                return None;
            }
            let bits = log - n.ilog2();
            cell.bits = bits as u8;
            cell.base = ((usize::from(*n) << bits) - size) as u16;
            *n += 1;
        }
        Some(Fse { cells, log })
    }

    fn single(symbol: u8) -> Self {
        Fse { cells: vec![Cell { symbol, bits: 0, base: 0 }], log: 0 }
    }

    /// Sıkıştırılmış dağılımı okur; tablo ile tüketilen bayt sayısını verir.
    fn read(data: &[u8], max_log: u32, max_symbol: usize) -> Option<(Self, usize)> {
        let mut at = 0usize;
        let mut bits = |n: u32, advance: bool| {
            let v = (0..n as usize).fold(0usize, |v, i| {
                let k = at + i;
                v | usize::from(data.get(k / 8).copied().unwrap_or(0) >> (k % 8) & 1) << i
            });
            if advance {
                at += n as usize;
            }
            v
        };
        let log = bits(4, true) as u32 + 5;
        if log > max_log {
            return None;
        }
        let mut left = (1i32 << log) + 1;
        let mut counts: Vec<i16> = Vec::new();
        while left > 1 {
            if counts.len() > max_symbol {
                return None;
            }
            // Kalan değer aralığı ikinin kuvveti değilse küçük değerler bir bit kısadır.
            let width = (left as u32).ilog2() + 1;
            let short = (1usize << width) - 1 - left as usize;
            let mut value = bits(width - 1, false);
            if value < short {
                bits(width - 1, true);
            } else {
                value = bits(width, true);
                if value >= 1 << (width - 1) {
                    value -= short;
                }
            }
            let count = value as i32 - 1;
            left -= count.abs();
            counts.push(count as i16);
            if count == 0 {
                loop {
                    let zeros = bits(2, true);
                    counts.extend(std::iter::repeat_n(0, zeros));
                    if zeros < 3 {
                        break;
                    }
                    if counts.len() > max_symbol {
                        return None;
                    }
                }
            }
        }
        let used = at.div_ceil(8);
        if left != 1 || counts.len() > max_symbol + 1 || used > data.len() {
            return None;
        }
        Some((Fse::new(&counts, log)?, used))
    }
}

struct Huffman {
    /// (sembol, uzunluk)
    table: Vec<(u8, u8)>,
    log: u32,
}

impl Huffman {
    fn read(data: &[u8]) -> Option<(Self, usize)> {
        let head = usize::from(*data.first()?);
        let (mut weights, used) = if head >= 128 {
            let count = head - 127;
            let bytes = data.get(1..1 + count.div_ceil(2))?;
            let all = bytes.iter().flat_map(|b| [b >> 4, b & 15]).take(count).collect();
            (all, 1 + bytes.len())
        } else {
            (Self::packed_weights(data.get(1..1 + head)?)?, 1 + head)
        };
        let total: usize = weights.iter().filter(|&&w| w > 0).map(|&w| 1usize << (w - 1)).sum();
        if total == 0 || weights.len() > 255 {
            return None;
        }
        // Son sembolün ağırlığı yazılmaz: toplamı ikinin kuvvetine tamamlar.
        let log = total.ilog2() + 1;
        let rest = (1usize << log) - total;
        if log > 11 || !rest.is_power_of_two() {
            return None;
        }
        weights.push(rest.ilog2() as u8 + 1);
        let mut table = Vec::with_capacity(1 << log);
        for weight in 1..=log as u8 {
            for (symbol, _) in weights.iter().enumerate().filter(|(_, &w)| w == weight) {
                table.extend(std::iter::repeat_n((symbol as u8, log as u8 + 1 - weight), 1 << (weight - 1)));
            }
        }
        (table.len() == 1 << log).then_some((Huffman { table, log }, used))
    }

    fn packed_weights(data: &[u8]) -> Option<Vec<u8>> {
        let (fse, used) = Fse::read(data, 6, 12)?;
        let mut bits = Backward::new(&data[used..])?;
        let mut states = [bits.take(fse.log), bits.take(fse.log)];
        let mut out = Vec::new();
        for turn in (0..2).cycle() {
            let cell = fse.cells[states[turn]];
            out.push(cell.symbol);
            if bits.left < isize::from(cell.bits) {
                out.push(fse.cells[states[1 - turn]].symbol);
                break;
            }
            states[turn] = usize::from(cell.base) + bits.take(u32::from(cell.bits));
            if out.len() > 254 {
                return None;
            }
        }
        Some(out)
    }

    fn decode(&self, data: &[u8], count: usize, out: &mut Vec<u8>) -> Option<()> {
        let mut bits = Backward::new(data)?;
        for _ in 0..count {
            let (symbol, len) = self.table[bits.peek(self.log)];
            bits.left -= isize::from(len);
            out.push(symbol);
        }
        (bits.left == 0).then_some(())
    }
}

/// Bir kod türünün (sabit uzunluğu, uzaklık, kopya uzunluğu) değişmezleri.
struct Kind {
    max_log: u32,
    max_symbol: usize,
    default_log: u32,
    default: &'static [i16],
}

const KINDS: [Kind; 3] = [
    Kind {
        max_log: 9,
        max_symbol: 35,
        default_log: 6,
        default: &[4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1],
    },
    Kind {
        max_log: 8,
        max_symbol: 31,
        default_log: 5,
        default: &[1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1],
    },
    Kind {
        max_log: 9,
        max_symbol: 52,
        default_log: 6,
        default: &[
            1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
        ],
    },
];

const LITERAL_BASE: [u32; 20] = [16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];
const LITERAL_BITS: [u32; 20] = [1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const MATCH_BASE: [u32; 21] =
    [35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539];
const MATCH_BITS: [u32; 21] = [1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

struct State {
    /// Çerçevenin çıktıdaki başlangıcı; uzaklıklar bunun önüne geçemez.
    base: usize,
    reps: [usize; 3],
    huffman: Option<Huffman>,
    tables: [Option<Fse>; 3],
}

impl State {
    fn block(&mut self, data: &[u8], out: &mut Output) -> Option<()> {
        let (literals, mut pos) = self.literals(data)?;
        let first = usize::from(*data.get(pos)?);
        pos += 1;
        let count = match first {
            0..=127 => first,
            128..=254 => {
                pos += 1;
                (first - 128) << 8 | le(data, pos - 1, 1)?
            }
            _ => {
                pos += 2;
                le(data, pos - 2, 2)? + 0x7f00
            }
        };
        if count == 0 {
            return out.extend(&literals);
        }
        let modes = *data.get(pos)?;
        pos += 1;
        for (i, kind) in KINDS.iter().enumerate() {
            match modes >> (6 - 2 * i) & 3 {
                0 => self.tables[i] = Some(Fse::new(kind.default, kind.default_log)?),
                1 => {
                    let symbol = *data.get(pos)?;
                    if usize::from(symbol) > kind.max_symbol {
                        return None;
                    }
                    self.tables[i] = Some(Fse::single(symbol));
                    pos += 1;
                }
                2 => {
                    let (table, used) = Fse::read(data.get(pos..)?, kind.max_log, kind.max_symbol)?;
                    self.tables[i] = Some(table);
                    pos += used;
                }
                _ => {}
            }
        }
        self.sequences(&literals, Backward::new(data.get(pos..)?)?, count, out)
    }

    fn sequences(&mut self, literals: &[u8], mut bits: Backward, count: usize, out: &mut Output) -> Option<()> {
        let [Some(ll), Some(of), Some(ml)] = &self.tables else { return None };
        let (mut ls, mut os, mut ms) = (bits.take(ll.log), bits.take(of.log), bits.take(ml.log));
        let mut rest = literals;
        for i in 0..count {
            let (lc, oc, mc) = (ll.cells[ls], of.cells[os], ml.cells[ms]);
            let offset = (1usize << oc.symbol) + bits.take(u32::from(oc.symbol));
            let mut length = usize::from(mc.symbol) + 3;
            if let Some(k) = usize::from(mc.symbol).checked_sub(32) {
                length = MATCH_BASE[k] as usize + bits.take(MATCH_BITS[k]);
            }
            let mut fresh = usize::from(lc.symbol);
            if let Some(k) = fresh.checked_sub(16) {
                fresh = LITERAL_BASE[k] as usize + bits.take(LITERAL_BITS[k]);
            }
            if i + 1 < count {
                ls = usize::from(lc.base) + bits.take(u32::from(lc.bits));
                ms = usize::from(mc.base) + bits.take(u32::from(mc.bits));
                os = usize::from(oc.base) + bits.take(u32::from(oc.bits));
            }
            if bits.left < 0 {
                return None;
            }
            let distance = repeat(&mut self.reps, offset, fresh == 0)?;
            out.extend(rest.get(..fresh)?)?;
            rest = &rest[fresh..];
            if distance > out.data.len() - self.base {
                return None;
            }
            out.copy(distance, length)?;
        }
        if bits.left != 0 {
            return None;
        }
        out.extend(rest)
    }

    fn literals(&mut self, data: &[u8]) -> Option<(Vec<u8>, usize)> {
        let head = *data.first()?;
        let format = head >> 2 & 3;
        if head & 3 < 2 {
            let len = [1, 2, 1, 3][usize::from(format)];
            let size = le(data, 0, len)? >> if len == 1 { 3 } else { 4 };
            if size > MAX_BLOCK {
                return None;
            }
            return if head & 3 == 0 {
                Some((data.get(len..len + size)?.to_vec(), len + size))
            } else {
                Some((vec![*data.get(len)?; size], len + 1))
            };
        }
        let (len, width) = [(3, 10), (3, 10), (4, 14), (5, 18)][usize::from(format)];
        let word = le(data, 0, len)? >> 4;
        let size = word & ((1 << width) - 1);
        let packed = word >> width;
        if size > MAX_BLOCK {
            return None;
        }
        let end = len + packed;
        let mut body = data.get(len..end)?;
        if head & 3 == 2 {
            let (table, used) = Huffman::read(body)?;
            self.huffman = Some(table);
            body = &body[used..];
        }
        let huffman = self.huffman.as_ref()?;
        let mut out = Vec::with_capacity(size);
        if format == 0 {
            huffman.decode(body, size, &mut out)?;
        } else {
            // Dört akış; ilk üçünün boyutu başta yazılıdır.
            let part = size.div_ceil(4);
            let mut at = 6;
            for i in 0..4 {
                let stop = if i < 3 { at + le(body, i * 2, 2)? } else { body.len() };
                let count = if i < 3 { part } else { size.checked_sub(part * 3)? };
                huffman.decode(body.get(at..stop)?, count, &mut out)?;
                at = stop;
            }
        }
        Some((out, end))
    }
}

/// 1-3 arası değerler son kullanılan uzaklıkları gösterir.
fn repeat(reps: &mut [usize; 3], offset: usize, no_literals: bool) -> Option<usize> {
    if offset > 3 {
        *reps = [offset - 3, reps[0], reps[1]];
        return Some(reps[0]);
    }
    let index = offset - 1 + usize::from(no_literals);
    let distance = if index == 3 { reps[0].checked_sub(1).filter(|&d| d > 0)? } else { reps[index] };
    if index > 0 {
        reps[..=index.min(2)].rotate_right(1);
        reps[0] = distance;
    }
    Some(distance)
}
