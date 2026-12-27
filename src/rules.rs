//! Kural dosyasını okur ve desen sonuçlarını kurallara çevirir.

use crate::matcher::{Matcher, Pattern};
use crate::scan::{FileKind, Finding};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Scope {
    Any,
    Elf,
    Script,
}

struct Rule {
    name: String,
    scope: Scope,
    score: u32,
    description: String,
    patterns: std::ops::Range<usize>,
    need: usize,
    at_start: bool,
    max_size: u64,
}

pub struct RuleSet {
    rules: Vec<Rule>,
    matcher: Matcher,
}

pub fn builtin_text() -> String {
    let raw: Vec<u8> = include_bytes!(concat!(env!("OUT_DIR"), "/kurallar.bin")).iter().map(|b| b ^ 0xA7).collect();
    String::from_utf8(raw).expect("gömülü kurallar UTF-8 olmalı")
}

impl RuleSet {
    /// Her öğe bir kural dosyasının (ad, içerik) çiftidir.
    pub fn parse(sources: &[(String, String)]) -> Result<Self, String> {
        let mut rules: Vec<Rule> = Vec::new();
        let mut patterns = Vec::new();
        for (file, text) in sources {
            parse_file(text, &mut rules, &mut patterns).map_err(|(line, e)| format!("{file}:{line}: {e}"))?;
        }
        Ok(RuleSet { rules, matcher: Matcher::new(patterns) })
    }

    pub fn list(&self) -> impl Iterator<Item = (&str, u32, &str)> {
        self.rules.iter().map(|r| (r.name.as_str(), r.score, r.description.as_str()))
    }

    pub fn check(&self, data: &[u8], kind: FileKind, size: u64) -> Vec<Finding> {
        let hits = self.matcher.scan(data);
        self.rules
            .iter()
            .filter(|r| match r.scope {
                Scope::Any => true,
                Scope::Elf => kind == FileKind::Elf,
                Scope::Script => kind == FileKind::Script,
            })
            .filter(|r| size <= r.max_size)
            .filter(|r| !r.at_start || data_starts_with(&hits, r))
            .filter(|r| hits[r.patterns.clone()].iter().flatten().count() >= r.need)
            .map(|r| Finding::new(&r.name, r.score, &r.description))
            .collect()
    }
}

fn data_starts_with(hits: &[Option<usize>], rule: &Rule) -> bool {
    hits[rule.patterns.start] == Some(0)
}

fn parse_file(text: &str, rules: &mut Vec<Rule>, patterns: &mut Vec<Pattern>) -> Result<(), (usize, String)> {
    let mut current: Option<(Rule, Option<usize>)> = None;
    let mut last_line = 0;
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        last_line = n;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let value = value.trim();
        let err = |m: String| (n, m);

        let Some((rule, need)) = current.as_mut() else {
            if key != "kural" || value.is_empty() {
                return Err(err("'kural <Ad>' bekleniyordu".into()));
            }
            if rules.iter().any(|r| r.name == value) {
                return Err(err(format!("'{value}' adlı kural zaten var")));
            }
            let start = patterns.len();
            current = Some((
                Rule {
                    name: value.into(),
                    scope: Scope::Any,
                    score: 0,
                    description: String::new(),
                    patterns: start..start,
                    need: 0,
                    at_start: false,
                    max_size: u64::MAX,
                },
                None,
            ));
            continue;
        };
        match key {
            "kapsam" => {
                rule.scope = match value {
                    "her" => Scope::Any,
                    "elf" => Scope::Elf,
                    "betik" => Scope::Script,
                    _ => return Err(err(format!("bilinmeyen kapsam '{value}'"))),
                }
            }
            "puan" => {
                rule.score = value
                    .parse()
                    .ok()
                    .filter(|p| (1..=100).contains(p))
                    .ok_or_else(|| err("puan 1 ile 100 arasında olmalı".into()))?
            }
            "aciklama" => rule.description = value.into(),
            "metin" | "imetin" => {
                let bytes = parse_text(value).map_err(err)?;
                patterns.push(Pattern::new(bytes, key == "imetin").map_err(err)?);
            }
            "hex" => patterns.push(Pattern::new(parse_hex(value).map_err(err)?, false).map_err(err)?),
            "gerek" if value == "hepsi" => *need = None,
            "gerek" => *need = Some(value.parse().map_err(|_| err("'gerek' sayı ya da 'hepsi' olmalı".into()))?),
            "basta" => rule.at_start = true,
            "enfazla" => rule.max_size = value.parse().map_err(|_| err("'enfazla' sayı olmalı".into()))?,
            "son" => {
                let (mut rule, need) = current.take().expect("kural açık");
                rule.patterns.end = patterns.len();
                let count = rule.patterns.len();
                rule.need = need.unwrap_or(count);
                if rule.score == 0 {
                    return Err(err(format!("'{}' kuralında puan yok", rule.name)));
                }
                if count == 0 || rule.need == 0 || rule.need > count {
                    return Err(err(format!("'{}' kuralında desen sayısı ile 'gerek' uyuşmuyor", rule.name)));
                }
                rules.push(rule);
            }
            _ => return Err(err(format!("bilinmeyen alan '{key}'"))),
        }
    }
    match current {
        Some((rule, _)) => Err((last_line, format!("'{}' kuralı 'son' ile kapanmamış", rule.name))),
        None => Ok(()),
    }
}

fn parse_text(value: &str) -> Result<Vec<Option<u8>>, String> {
    let inner = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .ok_or("metin çift tırnak içinde olmalı")?;
    let mut out = Vec::new();
    let mut bytes = inner.bytes();
    while let Some(b) = bytes.next() {
        if b != b'\\' {
            out.push(Some(b));
            continue;
        }
        out.push(Some(match bytes.next() {
            Some(b'n') => b'\n',
            Some(c @ (b'\\' | b'"')) => c,
            Some(b'x') => {
                let digits = [bytes.next(), bytes.next()];
                match digits.map(|d| d.and_then(|d| (d as char).to_digit(16))) {
                    [Some(hi), Some(lo)] => (hi * 16 + lo) as u8,
                    _ => return Err("\\x sonrasında iki onaltılık basamak olmalı".into()),
                }
            }
            _ => return Err("geçersiz kaçış dizisi".into()),
        }));
    }
    Ok(out)
}

fn parse_hex(value: &str) -> Result<Vec<Option<u8>>, String> {
    value
        .trim_matches('"')
        .split_whitespace()
        .map(|t| match t {
            "??" => Ok(None),
            _ if t.len() == 2 => u8::from_str_radix(t, 16).map(Some).map_err(|_| format!("geçersiz bayt '{t}'")),
            _ => Err(format!("geçersiz bayt '{t}'")),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(text: &str) -> Result<RuleSet, String> {
        RuleSet::parse(&[("t".into(), text.into())])
    }

    #[test]
    fn builtin_rules_parse() {
        assert!(set(&builtin_text()).unwrap().list().count() >= 10);
    }

    #[test]
    fn need_scope_and_size() {
        let s = set("kural A\nkapsam elf\npuan 70\nmetin \"bir1\"\nmetin \"iki2\"\nmetin \"uc_3\"\ngerek 2\nenfazla 50\nson").unwrap();
        let data = b"bir1 bir1 uc_3";
        assert_eq!(s.check(data, FileKind::Elf, 14).len(), 1);
        assert!(s.check(data, FileKind::Script, 14).is_empty());
        assert!(s.check(data, FileKind::Elf, 51).is_empty());
        assert!(s.check(b"bir1 bir1", FileKind::Elf, 9).is_empty());
    }

    #[test]
    fn errors_name_the_line() {
        for (text, expected) in [
            ("kural A\npuan 500\nson", "t:2:"),
            ("kural A\npuan 5\nmetin \"abc\"", "t:3:"),
            ("kural A\npuan 5\nmetin \"abc\"\ngerek 2\nson", "t:5:"),
            ("kural A\npuan 5\nhex \"zz 11 22\"\nson", "t:3:"),
            ("puan 5", "t:1:"),
        ] {
            let error = set(text).err().unwrap();
            assert!(error.starts_with(expected), "{error}");
        }
    }
}
