//! ELF çözümleyici ve yapısal incelemeler. Girdi düşmanca olabilir: her okuma
//! sınır denetimli, her döngü dosyadaki sayılardan bağımsız olarak sınırlıdır.

use crate::scan::Finding;

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const SHT_DYNSYM: u32 = 11;
const MAX_ENTRIES: u64 = 200_000;

struct Reader<'a> {
    data: &'a [u8],
    is64: bool,
    little: bool,
}

impl<'a> Reader<'a> {
    fn bytes(&self, offset: u64, len: u64) -> Option<&'a [u8]> {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        self.data.get(start..end)
    }

    fn uint(&self, offset: u64, len: u64) -> Option<u64> {
        let b = self.bytes(offset, len)?;
        let fold = |acc: u64, b: &u8| acc << 8 | u64::from(*b);
        Some(if self.little { b.iter().rev().fold(0, fold) } else { b.iter().fold(0, fold) })
    }

    fn u16(&self, offset: u64) -> Option<u16> {
        self.uint(offset, 2).map(|v| v as u16)
    }

    fn u32(&self, offset: u64) -> Option<u32> {
        self.uint(offset, 4).map(|v| v as u32)
    }

    /// 32 bit dosyada 4, 64 bit dosyada 8 baytlık alan; konum buna göre seçilir.
    fn word(&self, base: u64, off32: u64, off64: u64) -> Option<u64> {
        let (off, len) = if self.is64 { (off64, 8) } else { (off32, 4) };
        self.uint(base.checked_add(off)?, len)
    }

    fn cstr(&self, offset: u64) -> Option<&'a [u8]> {
        let tail = self.data.get(usize::try_from(offset).ok()?..)?;
        let tail = &tail[..tail.len().min(4096)];
        Some(&tail[..tail.iter().position(|&b| b == 0)?])
    }
}

struct Segment {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

impl Segment {
    fn contains(&self, addr: u64) -> bool {
        addr >= self.vaddr && addr - self.vaddr < self.memsz
    }
}

pub fn is_elf(data: &[u8]) -> bool {
    data.starts_with(b"\x7fELF")
}

/// `complete`: dosyanın tamamı mı okundu? Kısmi okumada sınır dışı alanlar
/// bozukluk sayılmaz.
pub fn analyse(data: &[u8], complete: bool) -> Vec<Finding> {
    match analyse_inner(data, complete) {
        Some(findings) => findings,
        None if complete => vec![Finding::new("ELF.Bozuk", 15, "ELF başlığı bozuk ya da eksik")],
        None => Vec::new(),
    }
}

fn analyse_inner(data: &[u8], complete: bool) -> Option<Vec<Finding>> {
    let r = Reader { data, is64: *data.get(4)? == 2, little: *data.get(5)? != 2 };
    let mut out = Vec::new();

    let kind = r.u16(16)?;
    let entry = r.word(0, 24, 24)?;
    let phoff = r.word(0, 28, 32)?;
    let shoff = r.word(0, 32, 40)?;
    let tail = if r.is64 { 52 } else { 40 };
    let (phentsize, phnum) = (r.u16(tail + 2)?, r.u16(tail + 4)?);
    let (shentsize, shnum) = (r.u16(tail + 6)?, r.u16(tail + 8)?);

    if kind != ET_EXEC && kind != ET_DYN {
        return Some(out);
    }

    let mut segments = Vec::new();
    for i in 0..u64::from(phnum) {
        let p = phoff.checked_add(i * u64::from(phentsize))?;
        segments.push(Segment {
            kind: r.u32(p)?,
            flags: r.u32(p.checked_add(if r.is64 { 4 } else { 24 })?)?,
            offset: r.word(p, 4, 8)?,
            vaddr: r.word(p, 8, 16)?,
            filesz: r.word(p, 16, 32)?,
            memsz: r.word(p, 20, 40)?,
        });
    }
    let loads: Vec<&Segment> = segments.iter().filter(|s| s.kind == PT_LOAD).collect();

    // Paketleme: kod bölümünün rastgele veriye benzemesi ya da UPX izi.
    let upx = data[..data.len().min(4096)].windows(4).any(|w| w == b"UPX!");
    let dense = loads
        .iter()
        .filter(|s| s.flags & PF_X != 0 && s.filesz >= 4096)
        .filter_map(|s| r.bytes(s.offset, s.filesz))
        .any(|code| entropy(code) > 7.4);
    if upx {
        out.push(Finding::new("ELF.Paketli.UPX", 25, "UPX ile sıkıştırılmış, içeriği doğrudan incelenemiyor"));
    } else if dense {
        out.push(Finding::new("ELF.Paketli", 45, "Kod bölümü sıkıştırılmış ya da şifrelenmiş görünüyor"));
    } else {
        if shoff == 0 || shnum == 0 {
            out.push(Finding::new("ELF.BolumTablosuYok", 20, "Bölüm tablosu silinmiş, incelemeyi zorlaştırıyor"));
        }
        if loads.iter().any(|s| s.flags & (PF_W | PF_X) == PF_W | PF_X) {
            out.push(Finding::new("ELF.YazilabilirKod", 25, "Hem yazılabilir hem çalıştırılabilir bellek bölümü var"));
        }
    }

    if entry != 0 && !loads.is_empty() {
        match loads.iter().find(|s| s.contains(entry)) {
            Some(s) if s.flags & PF_X != 0 => {
                let last = loads.iter().all(|o| o.vaddr <= s.vaddr);
                if last && loads.len() >= 3 && !upx {
                    out.push(Finding::new(
                        "ELF.SonradanEklenenKod",
                        40,
                        "Program en sondaki bölümden başlıyor; sonradan kod eklenmiş olabilir",
                    ));
                }
            }
            _ => out.push(Finding::new("ELF.GecersizGiris", 40, "Başlangıç adresi çalıştırılabilir bir bölümde değil")),
        }
    }

    if let Some(interp) = segments.iter().find(|s| s.kind == PT_INTERP).and_then(|s| r.cstr(s.offset)) {
        if in_writable_dir(interp) {
            out.push(Finding::new("ELF.SupheliYukleyici", 60, "Programı geçici klasördeki bir yükleyici başlatıyor"));
        }
    }
    if library_paths(&r, &segments).iter().any(|p| p.split(|&b| b == b':').any(in_writable_dir)) {
        out.push(Finding::new("ELF.SupheliKutuphaneYolu", 40, "Kütüphaneleri herkesin yazabildiği bir klasörden yüklüyor"));
    }

    if kind == ET_DYN && complete {
        out.extend(check_hooks(&r, shoff, shentsize, shnum));
    }
    Some(out)
}

fn in_writable_dir(path: &[u8]) -> bool {
    [&b"/tmp/"[..], b"/var/tmp/", b"/dev/shm/"]
        .iter()
        .any(|d| path.starts_with(d) || path == &d[..d.len() - 1])
}

/// DT_RPATH ve DT_RUNPATH değerleri.
fn library_paths<'a>(r: &Reader<'a>, segments: &[Segment]) -> Vec<&'a [u8]> {
    const DT_STRTAB: u64 = 5;
    let Some(dynamic) = segments.iter().find(|s| s.kind == PT_DYNAMIC) else {
        return Vec::new();
    };
    let width = if r.is64 { 8 } else { 4 };
    let mut strtab = None;
    let mut names = Vec::new();
    for i in 0..(dynamic.filesz / (2 * width)).min(4096) {
        let Some(at) = dynamic.offset.checked_add(i * 2 * width) else { break };
        let (Some(tag), Some(value)) = (r.uint(at, width), at.checked_add(width).and_then(|v| r.uint(v, width))) else {
            break;
        };
        match tag {
            0 => break,
            DT_STRTAB => strtab = Some(value),
            15 | 29 => names.push(value),
            _ => {}
        }
    }
    let Some(base) = strtab.and_then(|addr| {
        let s = segments.iter().find(|s| s.kind == PT_LOAD && s.contains(addr))?;
        s.offset.checked_add(addr - s.vaddr)
    }) else {
        return Vec::new();
    };
    names.iter().filter_map(|n| r.cstr(base.checked_add(*n)?)).collect()
}

/// Kullanıcı alanı rootkitleri dosya listeleyen libc işlevlerini kendi
/// sürümleriyle değiştirir ve gerçeğini dlsym ile bulur.
fn check_hooks(r: &Reader, shoff: u64, shentsize: u16, shnum: u16) -> Option<Finding> {
    let section = |i: u64| shoff.checked_add(i.checked_mul(u64::from(shentsize))?);
    let dynsym = (0..u64::from(shnum)).filter_map(section).find(|&s| {
        s.checked_add(4).and_then(|t| r.u32(t)) == Some(SHT_DYNSYM)
    })?;
    let offset = r.word(dynsym, 16, 24)?;
    let size = r.word(dynsym, 20, 32)?;
    let link = r.u32(dynsym.checked_add(if r.is64 { 40 } else { 24 })?)?;
    let strings = r.word(section(u64::from(link))?, 16, 24)?;

    let entsize = if r.is64 { 24 } else { 16 };
    let (mut listing, mut dlsym, mut other) = (false, false, 0);
    for i in 0..(size / entsize).min(MAX_ENTRIES) {
        let at = offset.checked_add(i * entsize)?;
        let name = r.cstr(strings.checked_add(u64::from(r.u32(at)?))?)?;
        let defined = r.u16(at.checked_add(if r.is64 { 6 } else { 14 })?)? != 0;
        match name {
            b"dlsym" if !defined => dlsym = true,
            b"readdir" | b"readdir64" if defined => listing = true,
            b"accept" | b"pam_authenticate" | b"pcap_loop" | b"execve" | b"unlinkat" | b"fopen" | b"access" | b"write"
                if defined =>
            {
                other += 1
            }
            _ => {}
        }
    }
    (listing && dlsym).then(|| {
        if other >= 2 {
            Finding::new("ELF.IslevKancasi", 70, "Dosya listeleme ve başka sistem işlevlerini ele geçiriyor (rootkit davranışı)")
        } else {
            Finding::new("ELF.DosyaGizleme", 50, "Dosya listeleme işlevini ele geçiriyor (rootkit davranışı)")
        }
    })
}

/// Bayt başına bit cinsinden Shannon entropisi (0-8).
fn entropy(data: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    data.iter().for_each(|&b| counts[b as usize] += 1);
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Load {
        flags: u32,
        vaddr: u64,
    }

    /// Yalnızca başlık ve program tablosu olan küçük bir 64 bit ELF.
    fn build(entry: u64, loads: &[Load]) -> Vec<u8> {
        let mut e = vec![0u8; 64];
        e[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        e[16] = ET_EXEC as u8;
        e[24..32].copy_from_slice(&entry.to_le_bytes());
        e[32..40].copy_from_slice(&64u64.to_le_bytes());
        e[40..48].copy_from_slice(&1u64.to_le_bytes());
        e[54] = 56;
        e[56] = loads.len() as u8;
        e[60] = 1;
        for l in loads {
            let mut p = [0u8; 56];
            p[0] = PT_LOAD as u8;
            p[4..8].copy_from_slice(&l.flags.to_le_bytes());
            p[16..24].copy_from_slice(&l.vaddr.to_le_bytes());
            p[32..40].copy_from_slice(&16u64.to_le_bytes());
            p[40..48].copy_from_slice(&0x100u64.to_le_bytes());
            e.extend(p);
        }
        e
    }

    fn ids(data: &[u8]) -> Vec<String> {
        analyse(data, true).into_iter().map(|f| f.id).collect()
    }

    #[test]
    fn ordinary_layout_is_quiet() {
        let loads = [Load { flags: 4, vaddr: 0x1000 }, Load { flags: 5, vaddr: 0x2000 }, Load { flags: 6, vaddr: 0x3000 }];
        assert!(ids(&build(0x2010, &loads)).is_empty());
    }

    #[test]
    fn suspicious_layouts() {
        let loads = [Load { flags: 5, vaddr: 0x1000 }, Load { flags: 6, vaddr: 0x2000 }, Load { flags: 5, vaddr: 0x3000 }];
        assert_eq!(ids(&build(0x3010, &loads)), ["ELF.SonradanEklenenKod"]);
        assert_eq!(ids(&build(0x2010, &loads)), ["ELF.GecersizGiris"]);
        assert_eq!(ids(&build(0x1010, &[Load { flags: 7, vaddr: 0x1000 }])), ["ELF.YazilabilirKod"]);
    }

    #[test]
    fn damaged_files_never_panic() {
        let own = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let own = &own[..own.len().min(20_000)];
        for len in 0..200 {
            analyse(&own[..len], true);
        }
        for i in 0..64 * 12 {
            for v in [0, 1, 0x7f, 0xff] {
                let mut bad = own.to_vec();
                bad[i] = v;
                analyse(&bad, true);
            }
        }
        let mut bad = own.to_vec();
        bad[24..64].fill(0xff);
        analyse(&bad, true);
    }

    #[test]
    fn entropy_range() {
        assert_eq!(entropy(&[7; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }
}
