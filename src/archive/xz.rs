//! XZ kapsayıcısı, LZMA2 ve LZMA çözücü. Blokta x86 ve delta süzgeci olabilir.

use super::{filter, Output};

pub const MAGIC: &[u8] = b"\xfd7zXZ\0";

/// Verinin sonuna sorunsuz gelindiyse `true`; değilse açılabilen kısım `out` içindedir.
pub fn unpack(data: &[u8], out: &mut Output) -> bool {
    let mut pos = 0;
    loop {
        match stream(data, pos, out) {
            Some(end) => pos = end,
            None => return false,
        }
        while data.get(pos..pos + 4) == Some(&[0; 4]) {
            pos += 4;
        }
        if pos >= data.len() {
            return true;
        }
    }
}

fn stream(data: &[u8], start: usize, out: &mut Output) -> Option<usize> {
    if !data.get(start..)?.starts_with(MAGIC) {
        return None;
    }
    let check = match data.get(start + 7)? & 15 {
        0 => 0,
        n => 4usize << ((n - 1) / 3),
    };
    let mut pos = start + 12;
    loop {
        let size = usize::from(*data.get(pos)?);
        if size == 0 {
            break;
        }
        let header = data.get(pos..pos + (size + 1) * 4)?;
        pos += header.len();
        let flags = header[1];
        let mut at = 2;
        for bit in [0x40, 0x80] {
            if flags & bit != 0 {
                number(header, &mut at)?;
            }
        }
        // LZMA2 (0x21) en sonda olmalı; öncekiler açıldıktan sonra uygulanır.
        let mut filters = Vec::new();
        for i in 0..=flags & 3 {
            let id = number(header, &mut at)?;
            let len = number(header, &mut at)? as usize;
            let props = header.get(at..at.checked_add(len)?)?;
            at += len;
            match (id, props) {
                (0x21, [_]) if i == flags & 3 => {}
                (3, [distance]) if i < flags & 3 => filters.push(Some(usize::from(*distance) + 1)),
                (4, []) if i < flags & 3 => filters.push(None),
                _ => return None,
            }
        }
        let begin = pos;
        let from = out.data.len();
        let end = lzma2(data, pos, out);
        for f in filters.iter().rev() {
            match f {
                Some(distance) => filter::delta(&mut out.data[from..], *distance),
                None => filter::x86(&mut out.data[from..]),
            }
        }
        pos = end?;
        pos += (4 - (pos - begin) % 4) % 4 + check;
    }
    let begin = pos;
    pos += 1;
    for _ in 0..number(data, &mut pos)? {
        number(data, &mut pos)?;
        number(data, &mut pos)?;
    }
    pos += (4 - (pos - begin) % 4) % 4;
    // Dizin özeti ve akış sonu.
    Some(pos + 4 + 12)
}

fn number(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0;
    for shift in 0..9 {
        let b = *data.get(*pos)?;
        *pos += 1;
        value |= u64::from(b & 0x7f) << (7 * shift);
        if b & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// Kapsayıcısız LZMA verisi; açılmış boyutu bilinmelidir.
pub fn lzma(data: &[u8], props: u8, size: usize, out: &mut Output) -> Option<()> {
    let dict = out.data.len();
    Lzma::new(props)?.run(data, out, dict, size)
}

pub fn lzma2(data: &[u8], mut pos: usize, out: &mut Output) -> Option<usize> {
    let mut dict = out.data.len();
    let mut lzma: Option<Lzma> = None;
    loop {
        let control = *data.get(pos)?;
        if control == 0 {
            return Some(pos + 1);
        }
        let low = |i: usize| data.get(pos + i..pos + i + 2).map(|b| usize::from(b[0]) << 8 | usize::from(b[1]));
        if control < 0x80 {
            if control > 2 {
                return None;
            }
            if control == 1 {
                dict = out.data.len();
            }
            let len = low(1)? + 1;
            out.extend(data.get(pos + 3..pos + 3 + len)?)?;
            pos += 3 + len;
            continue;
        }
        let unpacked = (usize::from(control & 0x1f) << 16 | low(1)?) + 1;
        let packed = low(3)? + 1;
        let reset = control >> 5 & 3;
        pos += 5;
        if reset == 3 {
            dict = out.data.len();
        }
        if reset >= 2 {
            // LZMA2 bağlam bitlerini LZMA'dan daha dar tutar.
            lzma = Some(Lzma::new(*data.get(pos)?).filter(|l| l.literal.len() <= 16)?);
            pos += 1;
        } else if reset == 1 {
            lzma.as_mut()?.reset();
        }
        let chunk = data.get(pos..pos + packed)?;
        lzma.as_mut()?.run(chunk, out, dict, unpacked)?;
        pos += packed;
    }
}

pub struct Range<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> Range<'a> {
    pub fn new(data: &'a [u8]) -> Option<Self> {
        let head = data.get(..5)?;
        Some(Range { data, pos: 5, range: u32::MAX, code: u32::from_be_bytes([head[1], head[2], head[3], head[4]]) })
    }

    fn normalise(&mut self) -> Option<()> {
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = self.code << 8 | u32::from(*self.data.get(self.pos)?);
            self.pos += 1;
        }
        Some(())
    }

    pub fn bit(&mut self, p: &mut u16) -> Option<usize> {
        self.normalise()?;
        let bound = (self.range >> 11) * u32::from(*p);
        Some(if self.code < bound {
            self.range = bound;
            *p += (2048 - *p) >> 5;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *p -= *p >> 5;
            1
        })
    }

    fn direct(&mut self, count: u32) -> Option<usize> {
        let mut v = 0;
        for _ in 0..count {
            self.normalise()?;
            self.range >>= 1;
            let one = self.code >= self.range;
            if one {
                self.code -= self.range;
            }
            v = v << 1 | usize::from(one);
        }
        Some(v)
    }

    fn tree(&mut self, probs: &mut [u16], bits: u32) -> Option<usize> {
        let mut m = 1;
        for _ in 0..bits {
            m = m << 1 | self.bit(&mut probs[m])?;
        }
        Some(m - (1 << bits))
    }

    fn reverse(&mut self, probs: &mut [u16], bits: u32) -> Option<usize> {
        let (mut m, mut v) = (1, 0);
        for i in 0..bits {
            let b = self.bit(&mut probs[m])?;
            m = m << 1 | b;
            v |= b << i;
        }
        Some(v)
    }
}

/// Eşit olasılık.
pub const HALF: u16 = 1024;

struct Lengths {
    choice: [u16; 2],
    low: [[u16; 8]; 16],
    mid: [[u16; 8]; 16],
    high: [u16; 256],
}

impl Lengths {
    fn new() -> Self {
        Lengths { choice: [HALF; 2], low: [[HALF; 8]; 16], mid: [[HALF; 8]; 16], high: [HALF; 256] }
    }

    fn decode(&mut self, rc: &mut Range, pos: usize) -> Option<usize> {
        if rc.bit(&mut self.choice[0])? == 0 {
            return Some(2 + rc.tree(&mut self.low[pos], 3)?);
        }
        if rc.bit(&mut self.choice[1])? == 0 {
            return Some(10 + rc.tree(&mut self.mid[pos], 3)?);
        }
        Some(18 + rc.tree(&mut self.high, 8)?)
    }
}

struct Lzma {
    lc: u32,
    lp_mask: usize,
    pb_mask: usize,
    state: usize,
    reps: [usize; 4],
    literal: Vec<[u16; 0x300]>,
    is_match: [[u16; 16]; 12],
    is_rep: [u16; 12],
    is_rep0: [u16; 12],
    is_rep1: [u16; 12],
    is_rep2: [u16; 12],
    is_rep0_long: [[u16; 16]; 12],
    slots: [[u16; 64]; 4],
    /// Her uzaklık dilimi (4-13) için ayrı ters ağaç.
    special: [[u16; 32]; 10],
    align: [u16; 16],
    match_len: Lengths,
    rep_len: Lengths,
}

impl Lzma {
    fn new(props: u8) -> Option<Self> {
        let p = u32::from(props);
        let (lc, lp, pb) = (p % 9, p / 9 % 5, p / 45);
        // Daha büyüğü geçerli ama kullanılmaz; her blokta megabaytlarca tablo ister.
        if pb > 4 || lc + lp > 8 {
            return None;
        }
        Some(Lzma {
            lc,
            lp_mask: (1 << lp) - 1,
            pb_mask: (1 << pb) - 1,
            state: 0,
            reps: [0; 4],
            literal: vec![[HALF; 0x300]; 1 << (lc + lp)],
            is_match: [[HALF; 16]; 12],
            is_rep: [HALF; 12],
            is_rep0: [HALF; 12],
            is_rep1: [HALF; 12],
            is_rep2: [HALF; 12],
            is_rep0_long: [[HALF; 16]; 12],
            slots: [[HALF; 64]; 4],
            special: [[HALF; 32]; 10],
            align: [HALF; 16],
            match_len: Lengths::new(),
            rep_len: Lengths::new(),
        })
    }

    fn reset(&mut self) {
        let props = self.lc + 9 * self.lp_mask.count_ones() + 45 * self.pb_mask.count_ones();
        *self = Lzma::new(props as u8).expect("özellikler daha önce denetlendi");
    }

    fn run(&mut self, chunk: &[u8], out: &mut Output, dict: usize, count: usize) -> Option<()> {
        let mut rc = Range::new(chunk)?;
        let end = out.data.len() + count;
        while out.data.len() < end {
            let position = out.data.len() - dict;
            let ps = position & self.pb_mask;
            let s = self.state;
            if rc.bit(&mut self.is_match[s][ps])? == 0 {
                let byte = self.read_literal(&mut rc, out, position)?;
                out.push(byte)?;
                self.state = match s {
                    0..=3 => 0,
                    4..=9 => s - 3,
                    _ => s - 6,
                };
                continue;
            }
            let after_literal = s < 7;
            let len;
            if rc.bit(&mut self.is_rep[s])? == 0 {
                len = self.match_len.decode(&mut rc, ps)?;
                let distance = self.distance(&mut rc, len)?;
                self.reps = [distance, self.reps[0], self.reps[1], self.reps[2]];
                self.state = if after_literal { 7 } else { 10 };
            } else {
                if rc.bit(&mut self.is_rep0[s])? == 0 {
                    if rc.bit(&mut self.is_rep0_long[s][ps])? == 0 {
                        self.state = if after_literal { 9 } else { 11 };
                        self.copy(out, position, 1)?;
                        continue;
                    }
                } else {
                    let i = if rc.bit(&mut self.is_rep1[s])? == 0 { 1 } else { 2 + rc.bit(&mut self.is_rep2[s])? };
                    self.reps[..=i].rotate_right(1);
                }
                len = self.rep_len.decode(&mut rc, ps)?;
                self.state = if after_literal { 8 } else { 11 };
            }
            if len > end - out.data.len() {
                return None;
            }
            self.copy(out, position, len)?;
        }
        Some(())
    }

    fn copy(&self, out: &mut Output, position: usize, len: usize) -> Option<()> {
        if self.reps[0] >= position {
            return None;
        }
        out.copy(self.reps[0] + 1, len)
    }

    fn read_literal(&mut self, rc: &mut Range, out: &Output, position: usize) -> Option<u8> {
        let previous = if position == 0 { 0 } else { usize::from(*out.data.last()?) };
        let context = (position & self.lp_mask) << self.lc | previous >> (8 - self.lc);
        let probs = &mut self.literal[context];
        let mut symbol = 1;
        if self.state >= 7 {
            if self.reps[0] >= position {
                return None;
            }
            let mut matched = usize::from(out.data[out.data.len() - self.reps[0] - 1]);
            while symbol < 0x100 {
                let expected = matched >> 7 & 1;
                matched <<= 1;
                let bit = rc.bit(&mut probs[(1 + expected) << 8 | symbol])?;
                symbol = symbol << 1 | bit;
                if bit != expected {
                    break;
                }
            }
        }
        while symbol < 0x100 {
            symbol = symbol << 1 | rc.bit(&mut probs[symbol])?;
        }
        Some(symbol as u8)
    }

    fn distance(&mut self, rc: &mut Range, len: usize) -> Option<usize> {
        let slot = rc.tree(&mut self.slots[(len - 2).min(3)], 6)?;
        if slot < 4 {
            return Some(slot);
        }
        let bits = (slot / 2 - 1) as u32;
        let base = (2 | slot & 1) << bits;
        if slot < 14 {
            return Some(base + rc.reverse(&mut self.special[slot - 4], bits)?);
        }
        Some(base + (rc.direct(bits - 4)? << 4) + rc.reverse(&mut self.align, 4)?)
    }
}
