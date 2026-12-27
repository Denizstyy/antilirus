//! Çoklu desen arama: bütün desenleri dosya üzerinde tek geçişte arayan
//! Aho-Corasick otomatı. Otomat küçük harfe indirgenmiş baytlarla çalışır,
//! her aday asıl desenle ayrıca doğrulanır.

use std::collections::VecDeque;

#[derive(Clone, Debug)]
pub struct Pattern {
    /// `None` herhangi bir baytı karşılar.
    bytes: Vec<Option<u8>>,
    ignore_case: bool,
    /// Otomata eklenen, joker içermeyen en uzun parça.
    anchor: (usize, usize),
}

impl Pattern {
    pub fn new(bytes: Vec<Option<u8>>, ignore_case: bool) -> Result<Self, String> {
        let mut best = (0, 0);
        let mut start = 0;
        for i in 0..=bytes.len() {
            if i == bytes.len() || bytes[i].is_none() {
                if i - start > best.1 - best.0 {
                    best = (start, i);
                }
                start = i + 1;
            }
        }
        if best.1 - best.0 < 3 {
            return Err("desende art arda en az 3 sabit bayt olmalı".into());
        }
        Ok(Pattern { bytes, ignore_case, anchor: best })
    }

    fn matches_at(&self, data: &[u8], start: usize) -> bool {
        let Some(window) = data.get(start..start + self.bytes.len()) else {
            return false;
        };
        window.iter().zip(&self.bytes).all(|(&got, want)| match want {
            None => true,
            Some(want) if self.ignore_case => got.eq_ignore_ascii_case(want),
            Some(want) => got == *want,
        })
    }
}

pub struct Matcher {
    patterns: Vec<Pattern>,
    class_of: [u8; 256],
    classes: usize,
    next: Vec<u32>,
    outputs: Vec<Vec<u32>>,
}

/// Bulunan bir desenin ilk konumu.
pub type Hits = Vec<Option<usize>>;

impl Matcher {
    pub fn new(patterns: Vec<Pattern>) -> Self {
        // Desenlerde geçmeyen bütün baytlar tek sınıfta (0) toplanır.
        let mut class_of = [0u8; 256];
        let mut classes = 1usize;
        for p in &patterns {
            for b in p.bytes[p.anchor.0..p.anchor.1].iter().flatten() {
                let lower = b.to_ascii_lowercase();
                if class_of[lower as usize] == 0 {
                    // Küçük harfe indirgeme sonrası en çok 230 sınıf oluşur.
                    class_of[lower as usize] = classes as u8;
                    class_of[lower.to_ascii_uppercase() as usize] = classes as u8;
                    classes += 1;
                }
            }
        }

        const NONE: u32 = u32::MAX;
        let mut next = vec![NONE; classes];
        let mut outputs: Vec<Vec<u32>> = vec![Vec::new()];
        for (id, p) in patterns.iter().enumerate() {
            let mut state = 0usize;
            for b in p.bytes[p.anchor.0..p.anchor.1].iter().flatten() {
                let slot = state * classes + class_of[*b as usize] as usize;
                if next[slot] == NONE {
                    next[slot] = outputs.len() as u32;
                    outputs.push(Vec::new());
                    next.resize(next.len() + classes, NONE);
                }
                state = next[slot] as usize;
            }
            outputs[state].push(id as u32);
        }

        // Başarısızlık bağları genişlik öncelikli gezinmeyle doğrudan geçişe çevrilir.
        let mut fail = vec![0usize; outputs.len()];
        let mut queue = VecDeque::new();
        for slot in next.iter_mut().take(classes) {
            if *slot == NONE {
                *slot = 0;
            } else {
                queue.push_back(*slot as usize);
            }
        }
        while let Some(state) = queue.pop_front() {
            let inherited = outputs[fail[state]].clone();
            outputs[state].extend(inherited);
            for class in 0..classes {
                let fallback = next[fail[state] * classes + class];
                let slot = state * classes + class;
                if next[slot] == NONE {
                    next[slot] = fallback;
                } else {
                    let child = next[slot] as usize;
                    fail[child] = fallback as usize;
                    queue.push_back(child);
                }
            }
        }
        Matcher { patterns, class_of, classes, next, outputs }
    }

    pub fn scan(&self, data: &[u8]) -> Hits {
        let mut hits = vec![None; self.patterns.len()];
        let mut state = 0usize;
        for (i, &b) in data.iter().enumerate() {
            state = self.next[state * self.classes + self.class_of[b as usize] as usize] as usize;
            for &id in &self.outputs[state] {
                let id = id as usize;
                if hits[id].is_some() {
                    continue;
                }
                let p = &self.patterns[id];
                if let Some(start) = (i + 1).checked_sub(p.anchor.1) {
                    if p.matches_at(data, start) {
                        hits[id] = Some(start);
                    }
                }
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str, ignore_case: bool) -> Pattern {
        Pattern::new(s.bytes().map(Some).collect(), ignore_case).unwrap()
    }

    #[test]
    fn finds_overlapping_and_nested_patterns() {
        let m = Matcher::new(vec![text("abcd", false), text("bcd", false), text("cde", false), text("xyz", false)]);
        assert_eq!(m.scan(b"--abcde"), vec![Some(2), Some(3), Some(4), None]);
    }

    #[test]
    fn case_rules_are_respected() {
        let m = Matcher::new(vec![text("Eval", false), text("Eval", true)]);
        assert_eq!(m.scan(b"..eVAL.."), vec![None, Some(2)]);
        // Yanlış yazımlı ilk aday, sonraki doğru eşleşmeyi gizlememeli.
        assert_eq!(m.scan(b"evalEval"), vec![Some(4), Some(0)]);
    }

    #[test]
    fn wildcards_around_the_anchor() {
        let p = Pattern::new(vec![Some(1), None, Some(2), Some(3), Some(4), None, Some(9)], false).unwrap();
        let m = Matcher::new(vec![p]);
        assert_eq!(m.scan(&[0, 1, 77, 2, 3, 4, 88, 9]), vec![Some(1)]);
        assert_eq!(m.scan(&[0, 1, 77, 2, 3, 4, 88, 8]), vec![None]);
        assert_eq!(m.scan(&[2, 3, 4, 0, 9]), vec![None]);
        assert_eq!(m.scan(&[1, 77, 2, 3, 4]), vec![None]);
    }

    #[test]
    fn agrees_with_naive_search() {
        let words = ["aab", "aba", "abab", "bbb", "babba"];
        let m = Matcher::new(words.iter().map(|w| text(w, false)).collect());
        let mut seed = 7u32;
        for _ in 0..500 {
            let data: String = (0..30)
                .map(|_| {
                    seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                    if seed & 0x10000 == 0 { 'a' } else { 'b' }
                })
                .collect();
            let naive: Hits = words.iter().map(|w| data.find(w)).collect();
            assert_eq!(m.scan(data.as_bytes()), naive);
        }
    }
}
