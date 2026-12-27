//! Çalıştırılabilir dosyaları daha iyi sıkıştırmak için uygulanan süzgeçlerin tersi.

use super::xz::{Range, HALF};
use super::Output;

/// x86 CALL/JMP komutlarındaki mutlak adresleri göreliye çevirir (BCJ).
pub fn x86(data: &mut [u8]) {
    let mut mask = 0u32;
    let mut previous = usize::MAX;
    let mut i = 0;
    while i + 4 < data.len() {
        if data[i] & 0xfe != 0xe8 {
            i += 1;
            continue;
        }
        // Az önce geçilen işlem kodları, bu baytın bir adresin parçası olabileceğini gösterir.
        let gap = i.wrapping_sub(previous);
        previous = i;
        if gap > 3 {
            mask = 0;
        } else {
            mask = mask << (gap - 1) & 7;
            if mask != 0 {
                let probe = data[i + 4 - [0, 1, 2, 2, 3, 3, 3, 3][mask as usize]];
                if matches!(mask, 3 | 5 | 6 | 7) || probe == 0 || probe == 0xff {
                    mask = mask << 1 & 7 | 1;
                    i += 1;
                    continue;
                }
            }
        }
        let high = data[i + 4];
        if high != 0 && high != 0xff {
            mask = mask << 1 & 7 | 1;
            i += 1;
            continue;
        }
        let mut value = u32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], high]);
        let position = (i + 5) as u32;
        let result = loop {
            let r = value.wrapping_sub(position);
            if mask == 0 {
                break r;
            }
            let shift = [0, 1, 2, 2, 3, 3, 3, 3][mask as usize] * 8;
            let byte = (r >> (24 - shift)) as u8;
            if byte != 0 && byte != 0xff {
                break r;
            }
            value = r ^ ((1u32 << (32 - shift)) - 1);
        };
        let sign = if result >> 24 & 1 == 1 { 0xff00_0000 } else { 0 };
        data[i + 1..i + 5].copy_from_slice(&(result & 0x01ff_ffff | sign).to_le_bytes());
        mask = 0;
        previous = usize::MAX;
        i += 5;
    }
}

/// Her bayt, `distance` geridekiyle farkı olarak yazılmıştır.
pub fn delta(data: &mut [u8], distance: usize) {
    for i in distance..data.len() {
        data[i] = data[i].wrapping_add(data[i - distance]);
    }
}

/// BCJ2: CALL ve JMP adresleri ayrı akışlarda, büyük baytı önce gelen mutlak
/// adresler olarak durur; hangilerinin ayrıldığını dördüncü akış söyler.
pub fn bcj2(inputs: [&[u8]; 4], size: usize, out: &mut Output) -> Option<()> {
    let [main, mut calls, mut jumps, choices] = inputs;
    let mut rc = Range::new(choices)?;
    let mut probs = [HALF; 258];
    let start = out.data.len();
    let mut previous = 0u8;
    for &byte in main {
        out.push(byte)?;
        let before = std::mem::replace(&mut previous, byte);
        if out.data.len() - start >= size {
            break;
        }
        let slot = match byte {
            0xe8 => usize::from(before),
            0xe9 => 256,
            0x80..=0x8f if before == 0x0f => 257,
            _ => continue,
        };
        if rc.bit(&mut probs[slot])? == 0 {
            continue;
        }
        let source = if byte == 0xe8 { &mut calls } else { &mut jumps };
        let (address, rest) = source.split_first_chunk::<4>()?;
        *source = rest;
        let end = (out.data.len() - start + 4) as u32;
        let bytes = u32::from_be_bytes(*address).wrapping_sub(end).to_le_bytes();
        out.extend(&bytes)?;
        previous = bytes[3];
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_calls_become_relative() {
        // Konum 0'daki CALL; mutlak 0x105 adresi göreli 0x100 olur.
        let mut code = [0xe8, 5, 1, 0, 0, 0x90, 0x90, 0x90];
        x86(&mut code);
        assert_eq!(code, [0xe8, 0, 1, 0, 0, 0x90, 0x90, 0x90]);
    }

    #[test]
    fn delta_sums_with_distance() {
        let mut data = [1, 10, 1, 10, 1, 10];
        delta(&mut data, 2);
        assert_eq!(data, [1, 10, 2, 20, 3, 30]);
    }
}
