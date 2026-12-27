//! 7z arşivleri. LZMA, LZMA2, Deflate, bzip2 ve düz bloklar ile x86 (BCJ, BCJ2) ve
//! delta süzgeçleri desteklenir; şifreli olanlar ve diğer yöntemler açılmaz.

use std::borrow::Cow;

use super::{bzip2, filter, inflate, xz, Budget, Member, Output};

pub const MAGIC: &[u8] = b"7z\xbc\xaf\x27\x1c";
/// Bozuk başlıktaki sayılar dev bellek istemesin.
const MAX_ITEMS: usize = 200_000;

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let out = self.data.get(self.pos..self.pos.checked_add(len)?)?;
        self.pos += len;
        Some(out)
    }

    /// İlk bayttaki 1'ler, ardından kaç bayt geldiğini söyler.
    fn number(&mut self) -> Option<usize> {
        let first = self.byte()?;
        let extra = first.leading_ones();
        let mut value = 0u64;
        for i in 0..extra {
            value |= u64::from(self.byte()?) << (8 * i);
        }
        if extra < 7 {
            value |= u64::from(first & ((1 << (7 - extra)) - 1)) << (8 * extra);
        }
        usize::try_from(value).ok()
    }

    fn count(&mut self) -> Option<usize> {
        self.number().filter(|&n| n <= MAX_ITEMS)
    }

    fn bits(&mut self, count: usize) -> Option<Vec<bool>> {
        let bytes = self.bytes(count.div_ceil(8))?;
        Some((0..count).map(|i| bytes[i / 8] >> (7 - i % 8) & 1 == 1).collect())
    }

    fn optional_bits(&mut self, count: usize) -> Option<Vec<bool>> {
        if self.byte()? != 0 { Some(vec![true; count]) } else { self.bits(count) }
    }

    fn digests(&mut self, count: usize) -> Option<Vec<bool>> {
        let defined = self.optional_bits(count)?;
        self.bytes(4 * defined.iter().filter(|&&d| d).count())?;
        Some(defined)
    }
}

struct Coder<'a> {
    method: &'a [u8],
    props: &'a [u8],
    /// Girdilerinin klasördeki ilk sırası ve sayısı. Her kodlayıcının tek çıktısı vardır.
    first_input: usize,
    inputs: usize,
    size: usize,
}

/// Birlikte sıkıştırılmış dosyalar ve onları açan kodlayıcı ağı.
#[derive(Default)]
struct Folder<'a> {
    coders: Vec<Coder<'a>>,
    /// (girdi, onu besleyen kodlayıcı)
    pairs: Vec<(usize, usize)>,
    /// Arşivden doğrudan okunan girdiler, akış sırasıyla.
    packed: Vec<usize>,
    /// Sonucu veren kodlayıcı.
    last: usize,
    size: usize,
    has_digest: bool,
    /// İçindeki dosyaların boyutları.
    files: Vec<usize>,
}

#[derive(Default)]
struct Streams<'a> {
    start: usize,
    packed: Vec<usize>,
    folders: Vec<Folder<'a>>,
}

struct Entry {
    name: String,
    mode: u32,
    has_data: bool,
}

pub fn open(data: &[u8], budget: &mut Budget, visit: &mut dyn FnMut(Member, &mut Budget)) {
    if read(data, budget, visit).is_none() {
        budget.incomplete = true;
    }
}

fn le64(data: &[u8], at: usize) -> Option<usize> {
    let b = data.get(at..at + 8)?;
    usize::try_from(b.iter().rev().fold(0u64, |v, &x| v << 8 | u64::from(x))).ok()
}

fn read(data: &[u8], budget: &mut Budget, visit: &mut dyn FnMut(Member, &mut Budget)) -> Option<()> {
    let start = 32usize.checked_add(le64(data, 12)?)?;
    let size = le64(data, 20)?;
    if size == 0 {
        return Some(());
    }
    let mut header = Cow::Borrowed(data.get(start..start.checked_add(size)?)?);
    // Başlığın kendisi de sıkıştırılmış olabilir.
    for _ in 0..4 {
        if header.first() != Some(&0x17) {
            break;
        }
        let mut r = Reader { data: &header, pos: 1 };
        let streams = streams(&mut r)?;
        let (unpacked, complete) = unpack(data, &streams, 0, streams.start, budget)?;
        if !complete {
            return None;
        }
        header = Cow::Owned(unpacked);
    }
    let mut r = Reader { data: &header, pos: 0 };
    if r.byte()? != 1 {
        return None;
    }
    let mut info = Streams::default();
    let mut entries = Vec::new();
    loop {
        match r.byte()? {
            0 => break,
            4 => info = streams(&mut r)?,
            5 => entries = files(&mut r)?,
            _ => return None,
        }
    }
    let mut names = entries.into_iter().filter(|e| e.has_data);
    let mut position = info.start;
    let mut stream = 0;
    let mut whole = true;
    for (i, folder) in info.folders.iter().enumerate() {
        let opened = unpack(data, &info, i, position, budget);
        for _ in 0..folder.packed.len() {
            position = position.checked_add(*info.packed.get(stream)?)?;
            stream += 1;
        }
        let Some((content, complete)) = opened else {
            whole = false;
            names.by_ref().take(folder.files.len()).for_each(drop);
            continue;
        };
        whole &= complete;
        let mut at = 0usize;
        for &size in &folder.files {
            let entry = names.next()?;
            if !budget.entry() {
                return None;
            }
            let end = at.checked_add(size)?;
            let body = content.get(at..end.min(content.len())).unwrap_or_default();
            visit(Member { name: entry.name, mode: entry.mode, data: Cow::Borrowed(body) }, budget);
            at = end;
        }
    }
    whole.then_some(())
}

fn streams<'a>(r: &mut Reader<'a>) -> Option<Streams<'a>> {
    let mut out = Streams { start: 32, ..Default::default() };
    let mut listed = false;
    loop {
        match r.byte()? {
            0 => break,
            6 => {
                out.start = r.number()?.checked_add(32)?;
                let count = r.count()?;
                loop {
                    match r.byte()? {
                        0 => break,
                        9 => out.packed = (0..count).map(|_| r.number()).collect::<Option<_>>()?,
                        10 => drop(r.digests(count)?),
                        _ => return None,
                    }
                }
            }
            7 => out.folders = folders(r)?,
            8 => {
                listed = true;
                substreams(r, &mut out.folders)?;
            }
            _ => return None,
        }
    }
    if !listed {
        out.folders.iter_mut().for_each(|f| f.files = vec![f.size]);
    }
    Some(out)
}

fn folders<'a>(r: &mut Reader<'a>) -> Option<Vec<Folder<'a>>> {
    if r.byte()? != 11 {
        return None;
    }
    let count = r.count()?;
    if r.byte()? != 0 {
        return None;
    }
    let mut out: Vec<Folder> = (0..count).map(|_| folder(r)).collect::<Option<_>>()?;
    if r.byte()? != 12 {
        return None;
    }
    for folder in &mut out {
        for coder in &mut folder.coders {
            coder.size = r.number()?;
        }
        folder.size = folder.coders[folder.last].size;
    }
    loop {
        match r.byte()? {
            0 => return Some(out),
            10 => {
                let defined = r.digests(count)?;
                out.iter_mut().zip(defined).for_each(|(f, d)| f.has_digest = d);
            }
            _ => return None,
        }
    }
}

fn folder<'a>(r: &mut Reader<'a>) -> Option<Folder<'a>> {
    let count = r.number().filter(|n| (1..=32).contains(n))?;
    let mut out = Folder::default();
    let mut total = 0;
    for _ in 0..count {
        let flags = r.byte()?;
        let method = r.bytes(usize::from(flags & 15))?;
        let (inputs, outputs) = if flags & 0x10 != 0 { (r.number()?, r.number()?) } else { (1, 1) };
        if !(1..=4).contains(&inputs) || outputs != 1 {
            return None;
        }
        let props = if flags & 0x20 != 0 {
            let len = r.number()?;
            r.bytes(len)?
        } else {
            &[]
        };
        out.coders.push(Coder { method, props, first_input: total, inputs, size: 0 });
        total += inputs;
    }
    out.pairs = (1..count).map(|_| Some((r.number()?, r.number()?))).collect::<Option<_>>()?;
    out.packed = (0..total).filter(|i| !out.pairs.iter().any(|(input, _)| input == i)).collect();
    if out.packed.len() > 1 {
        for slot in &mut out.packed {
            *slot = r.number()?;
        }
    }
    out.last = (0..count).find(|c| !out.pairs.iter().any(|(_, from)| from == c))?;
    Some(out)
}

fn substreams(r: &mut Reader, folders: &mut [Folder]) -> Option<()> {
    let mut counts = vec![1; folders.len()];
    let mut kind = r.byte()?;
    if kind == 13 {
        for c in &mut counts {
            *c = r.count()?;
        }
        kind = r.byte()?;
    }
    if counts.iter().sum::<usize>() > MAX_ITEMS {
        return None;
    }
    let sized = kind == 9;
    for (folder, &count) in folders.iter_mut().zip(&counts) {
        let mut left = folder.size;
        for i in 0..count {
            let size = if i + 1 == count {
                left
            } else if sized {
                r.number()?
            } else {
                return None;
            };
            left = left.checked_sub(size)?;
            folder.files.push(size);
        }
    }
    if sized {
        kind = r.byte()?;
    }
    loop {
        match kind {
            0 => return Some(()),
            10 => {
                let unknown = folders.iter().filter(|f| !(f.files.len() == 1 && f.has_digest)).map(|f| f.files.len()).sum();
                r.digests(unknown)?;
            }
            _ => return None,
        }
        kind = r.byte()?;
    }
}

fn files(r: &mut Reader) -> Option<Vec<Entry>> {
    let count = r.count()?;
    let mut out: Vec<Entry> = (0..count).map(|_| Entry { name: String::new(), mode: 0, has_data: true }).collect();
    loop {
        let kind = r.byte()?;
        if kind == 0 {
            return Some(out);
        }
        let size = r.number()?;
        let mut part = Reader { data: r.bytes(size)?, pos: 0 };
        match kind {
            14 => part.bits(count)?.into_iter().zip(&mut out).for_each(|(empty, e)| e.has_data = !empty),
            17 => {
                if part.byte()? != 0 {
                    return None;
                }
                for e in &mut out {
                    let mut name = Vec::new();
                    loop {
                        match u16::from_le_bytes([part.byte()?, part.byte()?]) {
                            0 => break,
                            c => name.push(c),
                        }
                    }
                    e.name = String::from_utf16_lossy(&name);
                }
            }
            21 => {
                let defined = part.optional_bits(count)?;
                if part.byte()? != 0 {
                    return None;
                }
                for (e, _) in out.iter_mut().zip(defined).filter(|(_, d)| *d) {
                    let b = part.bytes(4)?;
                    // Üst yarı, işaretliyse Unix dosya izinleridir.
                    if b[1] & 0x80 != 0 {
                        e.mode = u32::from(b[2]) | u32::from(b[3]) << 8;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Bir klasörü açar; desteklenmiyorsa `None`. İkinci değer: tamamı açıldı mı?
fn unpack(data: &[u8], info: &Streams, folder: usize, position: usize, budget: &mut Budget) -> Option<(Vec<u8>, bool)> {
    let first: usize = info.folders.get(..folder)?.iter().map(|f| f.packed.len()).sum();
    let folder = info.folders.get(folder)?;
    let mut packed = Vec::new();
    let mut at = position;
    for i in 0..folder.packed.len() {
        let end = at.checked_add(*info.packed.get(first + i)?)?;
        packed.push(data.get(at..end)?);
        at = end;
    }
    let mut complete = true;
    let mut steps = folder.coders.len();
    let out = decode(folder, folder.last, &packed, budget, &mut complete, &mut steps)?;
    Some((out.into_owned(), complete))
}

/// Kodlayıcının girdilerini, gerekirse önce onları besleyenleri çalıştırarak hazırlar.
fn decode<'a>(folder: &Folder, index: usize, packed: &[&'a [u8]], budget: &mut Budget, complete: &mut bool, steps: &mut usize) -> Option<Cow<'a, [u8]>> {
    // Her kodlayıcı bir kez çalışır; döngülü ağ burada durur.
    *steps = steps.checked_sub(1)?;
    let coder = folder.coders.get(index)?;
    let mut inputs = Vec::new();
    for input in coder.first_input..coder.first_input + coder.inputs {
        inputs.push(match folder.pairs.iter().find(|(i, _)| *i == input) {
            Some((_, from)) => decode(folder, *from, packed, budget, complete, steps)?,
            None => Cow::Borrowed(*packed.get(folder.packed.iter().position(|p| *p == input)?)?),
        });
    }
    let mut out = Output::new(budget.bytes.min(coder.size));
    match (coder.method, inputs.as_mut_slice(), coder.props) {
        // Süzgeçler yerinde çalışır.
        ([3, 3, 1, 3] | [4], [input], _) => {
            filter::x86(input.to_mut());
            return inputs.pop();
        }
        ([3], [input], [distance]) => {
            filter::delta(input.to_mut(), usize::from(*distance) + 1);
            return inputs.pop();
        }
        ([0], [_], _) => return inputs.pop(),
        ([0x21], [input], [_]) => drop(xz::lzma2(input, 0, &mut out)),
        ([3, 1, 1], [input], [props, _, _, _, _]) => drop(xz::lzma(input, *props, coder.size, &mut out)),
        ([4, 1, 8], [input], _) => drop(inflate::inflate(input, &mut out)),
        ([4, 2, 2], [input], _) => drop(bzip2::unpack(input, &mut out)),
        ([3, 3, 1, 0x1b], [main, calls, jumps, choices], _) => drop(filter::bcj2([main, calls, jumps, choices], coder.size, &mut out)),
        _ => return None,
    }
    *complete &= out.data.len() == coder.size;
    budget.bytes -= out.data.len();
    Some(Cow::Owned(out.data))
}
