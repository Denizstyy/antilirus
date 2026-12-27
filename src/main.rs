#![forbid(unsafe_code)]

use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::MetadataExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{mpsc, Mutex};
use std::time::Instant;

use antilirus::guard::{Event as GuardEvent, Guard};
use antilirus::log::{self, Record};
use antilirus::packages::{Check, PackageDb};
use antilirus::quarantine::{is_root, keep_reason, running_from, Store, ARCHIVE_REASON};
use antilirus::rules::{builtin_text, RuleSet};
use antilirus::scan::{parse_hashes, Finding, Report, Scanner, Verdict};
use antilirus::system::{self, SystemReport};
use antilirus::update;
use antilirus::walk::walk;

const HELP: &str = "AntiLiRus - Linux için antivirüs

Kullanım:
  antilirus tara <dosya ya da klasör>... [seçenekler]
  antilirus sistem [seçenekler]
                              Çalışan sistemi denetler: süreçler, ağ, çekirdek,
                              açılış kayıtları, SSH ve sistem programları
  antilirus koru [klasör]...  Yeni ve değişen dosyaları anında tarar; kapatana
                              kadar çalışır (Ctrl+C). sudo ile bütün diskleri
                              izler, zararlı programı başlamadan engeller ve
                              sistemi 15 dakikada bir denetler
  antilirus karantina         Karantinadaki dosyaları listeler
  antilirus karantina ekle [--zorla] <dosya>...
  antilirus karantina geri <numara> [--hedef <yol>]
  antilirus karantina sil <numara>
  sudo antilirus guncelle     Bilinen zararlı listesini indirir
  sudo antilirus anahtar      Güncelleme için abuse.ch anahtarını kaydeder
  antilirus durum             Sürümü ve listenin durumunu gösterir
  antilirus kurallar          Yüklü imza kurallarını listeler
  antilirus yardim            Bu metni gösterir

Seçenekler:
  --ayrintili        Eşiğin altındaki işaretleri ve okunamayan dosyaları da yazar
  --karantina        ZARARLI bulunan dosyaları karantinaya alır (tara ve koru)
  --json             Sonucu JSON olarak yazar
  --haric <yol>      Bu yolu atlar (tekrarlanabilir; yalnızca tara)
  --ozetler <dosya>  Ek zararlı listesi; her satır: <sha256> <ad>
  --kural <dosya>    Ek kural dosyası
  --is <sayı>        Aynı anda taranacak dosya sayısı (yalnızca tara)

--karantina verilmedikçe hiçbir dosya yerinden oynatılmaz. Şüpheli dosyalar ve
sistem dosyaları kendiliğinden karantinaya alınmaz.
Çıkış kodu: 0 temiz, 1 bulgu var, 2 hata ya da eksik tarama.
";

#[derive(Default)]
struct Options {
    paths: Vec<PathBuf>,
    exclude: Vec<PathBuf>,
    hash_files: Vec<PathBuf>,
    rule_files: Vec<PathBuf>,
    jobs: Option<usize>,
    json: bool,
    quarantine: bool,
    /// Olayları ekranın yanında kayıt dosyasına da yaz (servis kullanır).
    log: bool,
    verbose: bool,
}

enum Event {
    Done(PathBuf, Report),
    Failed(PathBuf, String),
}

#[derive(Default)]
struct Summary {
    files: u64,
    bytes: u64,
    partial: Vec<PathBuf>,
    failed: Vec<(PathBuf, String)>,
    detections: Vec<(PathBuf, Report)>,
    notes: Vec<(PathBuf, Report)>,
    /// Şüpheli görünen ama paket kaydıyla birebir uyuşan dosyalar.
    trusted: Vec<(PathBuf, Report)>,
    /// Karantina işleminin dosya başına sonucu.
    actions: Vec<(PathBuf, String)>,
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let command = args.next().map(|a| a.to_string_lossy().into_owned());
    let result = match command.as_deref() {
        Some("tara") => parse_options(args).and_then(|o| scan(&o)),
        Some("sistem") => parse_options(args).and_then(|o| inspect_system(&o)),
        Some("koru") => parse_options(args).and_then(|o| guard(&o)),
        Some("karantina") => quarantine(&args.collect::<Vec<_>>()),
        Some("guncelle") => run_update(),
        Some("anahtar") => save_key(),
        Some("durum") => status(args.any(|a| a == "--json")),
        Some("bildir") => notify_desktop(),
        Some("kurallar") => list_rules(),
        Some("yardim" | "yardım" | "--help" | "-h") => print(HELP).map(|()| 0),
        None => {
            eprint!("{HELP}");
            Ok(2)
        }
        Some(other) => Err(format!("bilinmeyen komut '{}'; 'antilirus yardim' yazabilirsin", clean(other))),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("Hata: {e}");
            ExitCode::from(2)
        }
    }
}

fn print(text: &str) -> Result<(), String> {
    match io::stdout().write_all(text.as_bytes()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(format!("çıktı yazılamadı: {e}")),
        _ => Ok(()),
    }
}

fn parse_options(mut args: impl Iterator<Item = std::ffi::OsString>) -> Result<Options, String> {
    let mut o = Options::default();
    let mut only_paths = false;
    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy().into_owned();
        if only_paths || !text.starts_with('-') {
            o.paths.push(resolve(Path::new(&arg))?);
            continue;
        }
        let mut value = || args.next().ok_or(format!("{text} bir değer ister"));
        match text.as_str() {
            "--" => only_paths = true,
            "--json" => o.json = true,
            "--karantina" => o.quarantine = true,
            "--kayit" => o.log = true,
            "--ayrintili" => o.verbose = true,
            "--haric" => o.exclude.push(resolve(Path::new(&value()?))?),
            "--ozetler" => o.hash_files.push(value()?.into()),
            "--kural" => o.rule_files.push(value()?.into()),
            "--is" => {
                let n = value()?.to_string_lossy().parse().ok().filter(|n| (1..=64).contains(n));
                o.jobs = Some(n.ok_or("--is 1 ile 64 arasında olmalı")?);
            }
            _ => return Err(format!("bilinmeyen seçenek '{}'", clean(&text))),
        }
    }
    Ok(o)
}

fn resolve(path: &Path) -> Result<PathBuf, String> {
    path.canonicalize().map_err(|e| format!("{}: {}", show(path), explain(&e)))
}

fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {}", show(path), explain(&e)))
}

fn load_rules(extra: &[PathBuf]) -> Result<RuleSet, String> {
    let mut sources = vec![("yerleşik kurallar".to_string(), builtin_text())];
    for path in extra {
        sources.push((show(path), read_text(path)?));
    }
    RuleSet::parse(&sources)
}

fn list_rules() -> Result<u8, String> {
    let rules = load_rules(&[])?;
    let text: String = rules.list().map(|(name, score, text)| format!("{score:>4}  {name}: {text}\n")).collect();
    print(&text).map(|()| 0)
}

fn load_scanner(o: &Options) -> Result<Scanner, String> {
    let mut scanner = Scanner { rules: load_rules(&o.rule_files)?, hashes: Default::default(), allowed: Default::default() };
    match std::fs::read_to_string(update::HASH_FILE).map(|t| parse_hashes(&t)) {
        Ok(Ok(list)) => scanner.hashes.extend(list),
        Ok(Err(e)) => eprintln!("Uyarı: {} kullanılamıyor: {e}", update::HASH_FILE),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => eprintln!("Uyarı: {} okunamadı: {}", update::HASH_FILE, explain(&e)),
    }
    // Depo yoksa ya da okunamıyorsa güvenilen dosya da yoktur.
    scanner.allowed = open_store().and_then(|s| s.allowed().map_err(|e| explain(&e))).unwrap_or_default();
    for path in &o.hash_files {
        let list = parse_hashes(&read_text(path)?).map_err(|e| format!("{}: {e}", show(path)))?;
        scanner.hashes.extend(list);
    }
    Ok(scanner)
}

fn scan(o: &Options) -> Result<u8, String> {
    if o.paths.is_empty() {
        return Err("taranacak bir dosya ya da klasör ver, örneğin: antilirus tara ~/İndirilenler".into());
    }
    let scanner = load_scanner(o)?;
    let jobs = o.jobs.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()).min(8));
    let started = Instant::now();
    let mut summary = run(&scanner, o, jobs);
    trust_packages(&mut summary);
    if o.quarantine {
        quarantine_detections(&mut summary)?;
    }
    let text = if o.json { json(&summary) } else { human(&summary, o.verbose, started.elapsed().as_secs_f64()) };
    print(&text)?;
    Ok(match () {
        _ if !summary.detections.is_empty() => 1,
        _ if !summary.failed.is_empty() => 2,
        _ => 0,
    })
}

/// Yalnızca yapısı şüpheli görünen ama paketinden çıktığı hâliyle duran dosyalar
/// (libasan gibi) bulgu sayılmaz. Zararlı kararı bundan etkilenmez.
fn trust_packages(s: &mut Summary) {
    if !s.detections.iter().any(|(_, r)| r.verdict() == Verdict::Suspicious) {
        return;
    }
    let Some(db) = PackageDb::load(Path::new("/")) else { return };
    let (trusted, rest) = std::mem::take(&mut s.detections)
        .into_iter()
        .partition(|(path, r): &(PathBuf, Report)| r.verdict() == Verdict::Suspicious && db.check(path) == Check::Matches);
    s.detections = rest;
    s.trusted = trusted;
}

fn open_store() -> Result<Store, String> {
    Store::default_dir().map(Store::at).map_err(|e| explain(&e))
}

fn quarantine_detections(s: &mut Summary) -> Result<(), String> {
    let store = open_store()?;
    let packages = PackageDb::load(Path::new("/"));
    for (path, report) in s.detections.iter().filter(|(_, r)| r.verdict() == Verdict::Malicious) {
        let reason = if report.inside { Some(ARCHIVE_REASON) } else { keep_reason(path, packages.as_ref()) };
        let action = match reason {
            Some(reason) => format!("yerinde bırakıldı, {reason}"),
            None => move_to_store(&store, path, Some(&report.sha256), &report.findings[0].id).unwrap_or_else(|e| format!("yapılamadı, {e}")),
        };
        s.actions.push((path.clone(), action));
    }
    Ok(())
}

fn move_to_store(store: &Store, path: &Path, sha256: Option<&str>, reason: &str) -> Result<String, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| explain(&e))?;
    let entry = store.add(path, sha256, reason).map_err(|e| explain(&e))?;
    let mut text = format!("alındı, numarası {}", entry.id);
    if meta.nlink() > 1 {
        text += "; aynı dosyanın başka bir adı daha var, o yerinde duruyor";
    }
    let running = running_from(meta.dev(), meta.ino());
    if !running.is_empty() {
        let list: Vec<String> = running.iter().map(u32::to_string).collect();
        text += &format!("; hâlâ çalışıyor, durdurmak için: kill {}", list.join(" "));
    }
    Ok(text)
}

fn quarantine(args: &[std::ffi::OsString]) -> Result<u8, String> {
    let store = open_store()?;
    let words: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] | ["liste"] => {
            let entries = store.list().map_err(|e| explain(&e))?;
            let mut out = String::new();
            for e in &entries {
                out += &format!("{}  {}  ({}, {} bayt, {})\n", e.id, show(&e.path), clean(&e.reason), e.size, date(e.time));
            }
            print(&if entries.is_empty() { "Karantina boş.\n".into() } else { out }).map(|()| 0)
        }
        ["liste", "--json"] => {
            let entries = store.list().map_err(|e| explain(&e))?;
            let items = entries.iter().map(|e| {
                format!(
                    "{{\"no\":{},\"yol\":{},\"neden\":{},\"boyut\":{},\"zaman\":{}}}",
                    quote(&e.id),
                    quote(&e.path.to_string_lossy()),
                    quote(&e.reason),
                    e.size,
                    e.time
                )
            });
            print(&(array(items) + "\n")).map(|()| 0)
        }
        ["ekle", rest @ ..] if !rest.is_empty() && *rest != ["--zorla"] => {
            let force = rest[0] == "--zorla";
            let packages = PackageDb::load(Path::new("/"));
            let mut code = 0;
            for path in args[1 + usize::from(force)..].iter().map(Path::new) {
                let real = path.canonicalize().unwrap_or_else(|_| path.into());
                if let Some(reason) = keep_reason(&real, packages.as_ref()).filter(|_| !force) {
                    eprintln!("{}: alınmadı: {reason}. Yine de almak için --zorla ekle", show(path));
                    code = 2;
                    continue;
                }
                match move_to_store(&store, path, None, "elle eklendi") {
                    Ok(text) => print(&format!("{}: {text}\n", show(path)))?,
                    Err(e) => {
                        eprintln!("{}: karantinaya alınamadı: {e}", show(path));
                        code = 2;
                    }
                }
            }
            Ok(code)
        }
        ["geri", id] | ["geri", id, "--hedef", _] => {
            let path = store.restore(id, args.get(3).map(Path::new)).map_err(|e| explain(&e))?;
            print(&format!("{} geri kondu. Bu içerik bundan sonra güvenilir sayılacak.\n", show(&path))).map(|()| 0)
        }
        ["sil", id] => {
            store.delete(id).map_err(|e| explain(&e))?;
            print("Kalıcı olarak silindi.\n").map(|()| 0)
        }
        _ => Err("kullanım: antilirus karantina [liste | ekle [--zorla] <dosya>... | geri <numara> [--hedef <yol>] | sil <numara>]".into()),
    }
}

fn guard(o: &Options) -> Result<u8, String> {
    if o.log && !is_root() {
        return Err("--kayit yalnızca root ile kullanılır".into());
    }
    if !o.exclude.is_empty() || o.jobs.is_some() || o.json {
        return Err("'koru' komutu --haric, --is ya da --json almaz".into());
    }
    let scanner = load_scanner(o)?;
    let store = open_store()?;
    let notify = |event: GuardEvent| {
        if o.log {
            if let Err(e) = log::append(Path::new(log::LOG_FILE), &record(&event)) {
                eprintln!("Uyarı: olay kaydedilemedi: {}", explain(&e));
            }
        }
        // Çıktı kapansa bile koruma sürmeli.
        let _ = print(&describe(event));
    };
    let guard = Guard { scanner: &scanner, store: &store, quarantine: o.quarantine, paths: o.paths.clone(), notify: &notify };
    guard.run().map(|()| 0).map_err(|e| format!("canlı koruma başlatılamadı: {}", explain(&e)))
}

fn record(event: &GuardEvent) -> Record {
    let base = Record { time: log::now(), ..Default::default() };
    match event {
        GuardEvent::Started { .. } => Record { kind: "basladi".into(), text: "Canlı koruma açıldı".into(), ..base },
        GuardEvent::Detected { path, report, blocked } => Record {
            kind: "bulgu".into(),
            verdict: verdict_id(report.verdict()).into(),
            blocked: *blocked,
            path: path.to_string_lossy().into(),
            text: report.findings.iter().map(|f| f.description.as_str()).collect::<Vec<_>>().join("; "),
            ..base
        },
        GuardEvent::Quarantined(entry) => {
            Record { kind: "karantina".into(), path: entry.path.to_string_lossy().into(), text: format!("Karantinaya alındı, numarası {}", entry.id), ..base }
        }
        GuardEvent::Kept { path, reason } => {
            Record { kind: "uyari".into(), path: path.to_string_lossy().into(), text: format!("Karantinaya alınmadı: {reason}"), ..base }
        }
        GuardEvent::System(item) => Record {
            kind: "sistem".into(),
            verdict: verdict_id(item.verdict()).into(),
            path: format!("{}: {}", item.area, item.subject),
            text: item.findings.iter().map(|f| f.description.as_str()).collect::<Vec<_>>().join("; "),
            ..base
        },
        GuardEvent::Warning(text) => Record { kind: "uyari".into(), text: text.clone(), ..base },
    }
}

fn verdict_id(v: Verdict) -> &'static str {
    match v {
        Verdict::Malicious => "zararli",
        Verdict::Suspicious => "supheli",
        Verdict::Clean => "not",
    }
}

fn need_root(command: &str) -> Result<(), String> {
    if is_root() {
        return Ok(());
    }
    Err(format!("bu komut yönetici yetkisi ister: sudo antilirus {command}"))
}

fn run_update() -> Result<u8, String> {
    need_root("guncelle")?;
    let done = update::update(Path::new(update::KEY_FILE), Path::new(update::HASH_FILE)).map_err(|e| explain(&e))?;
    print(&format!("Liste güncellendi: {} yeni kayıt, toplam {}.\n", done.added, done.total)).map(|()| 0)
}

fn save_key() -> Result<u8, String> {
    need_root("anahtar")?;
    if io::stdin().is_terminal() {
        print("https://auth.abuse.ch adresinden aldığın anahtarı yapıştır: ")?;
        let _ = io::stdout().flush();
    }
    let mut key = String::new();
    io::stdin().read_line(&mut key).map_err(|e| explain(&e))?;
    update::save_key(Path::new(update::KEY_FILE), key.trim()).map_err(|e| explain(&e))?;
    print("Anahtar kaydedildi.\n").map(|()| 0)
}

fn status(json: bool) -> Result<u8, String> {
    let rules = load_rules(&[])?.list().count();
    let hashes = std::fs::read_to_string(update::HASH_FILE).ok().and_then(|t| parse_hashes(&t).ok()).map_or(0, |h| h.len());
    let updated = std::fs::metadata(update::HASH_FILE).map_or(0, |m| m.mtime().max(0) as u64);
    let version = env!("CARGO_PKG_VERSION");
    if json {
        return print(&format!("{{\"surum\":{},\"kural\":{rules},\"ozet\":{hashes},\"guncelleme\":{updated}}}\n", quote(version))).map(|()| 0);
    }
    let updated = if updated == 0 { "hiç güncellenmedi".into() } else { date(updated) };
    print(&format!("AntiLiRus {version}\nYerleşik kural: {rules}\nBilinen zararlı listesi: {hashes} kayıt ({updated})\n")).map(|()| 0)
}

/// Oturum açılınca arka planda çalışır, korumanın bulgularını masaüstünde gösterir.
fn notify_desktop() -> Result<u8, String> {
    if is_root() {
        return Err("'bildir' masaüstü kullanıcısıyla çalışır, root ile değil".into());
    }
    let mut last: Option<(String, u64)> = None;
    log::follow(Path::new(log::LOG_FILE), |r| {
        let title = match (r.kind.as_str(), r.verdict.as_str()) {
            ("bulgu", "zararli") if r.blocked => "Zararlı program engellendi",
            ("bulgu", "zararli") => "Zararlı dosya bulundu",
            ("bulgu", _) => "Şüpheli dosya bulundu",
            ("sistem", "zararli") => "Sistemde zararlı etkinlik bulundu",
            ("sistem", _) => "Sistemde şüpheli bir durum bulundu",
            ("karantina", _) => "Dosya karantinaya alındı",
            _ => return,
        };
        // Kendini sürekli yeniden başlatan bir zararlı ekranı doldurmasın.
        let key = format!("{title}{}", r.path);
        if last.as_ref().is_some_and(|(k, t)| *k == key && r.time < t + 60) {
            return;
        }
        last = Some((key, r.time));
        let body = format!("{}\n{}", clean(&r.path), clean(&r.text)).replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let result = std::process::Command::new("notify-send")
            .args(["--app-name=AntiLiRus", "--icon=antilirus", "--urgency=critical", "--", title, &body])
            .status();
        if let Err(e) = result {
            eprintln!("Bildirim gösterilemedi: {}", explain(&e));
        }
    })
    .map(|()| 0)
    .map_err(|e| format!("olay kaydı izlenemiyor: {}", explain(&e)))
}

fn describe(event: GuardEvent) -> String {
    match event {
        GuardEvent::Started { blocking: true, places } => {
            format!("Canlı koruma açık: {places} disk izleniyor, zararlı programlar başlamadan engellenecek. Kapatmak için Ctrl+C.\n")
        }
        GuardEvent::Started { blocking: false, places } => format!(
            "Canlı koruma açık: {places} klasör izleniyor. Zararlı programı başlamadan engellemek için sudo gerekir. Kapatmak için Ctrl+C.\n"
        ),
        GuardEvent::Detected { path, report, blocked } => {
            let mut out = format!("[{}{}] {}  (puan {})\n", label(report.verdict()), if blocked { ", ENGELLENDİ" } else { "" }, show(path), report.score);
            for f in &report.findings {
                out += &format!("    {:>3}  {}: {}\n", f.score, clean(&f.id), clean(&f.description));
            }
            out
        }
        GuardEvent::System(item) => describe_item(item),
        GuardEvent::Quarantined(entry) => format!("[karantina] {}: alındı, numarası {}\n", show(&entry.path), entry.id),
        GuardEvent::Kept { path, reason } => format!("[karantina] {}: yerinde bırakıldı, {}\n", show(path), clean(&reason)),
        GuardEvent::Warning(text) => format!("[uyarı] {}\n", clean(&text)),
    }
}

/// Unix zamanını `YYYY-AA-GG SS:DD UTC` olarak yazar.
fn date(seconds: u64) -> String {
    let (mut days, rest) = (seconds / 86400, seconds % 86400);
    let leap = |y: u64| (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mut year = 1970;
    while days >= 365 + u64::from(leap(year)) {
        days -= 365 + u64::from(leap(year));
        year += 1;
    }
    let mut month = 1;
    for len in [31, 28 + u64::from(leap(year)), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] {
        if days < len {
            break;
        }
        days -= len;
        month += 1;
    }
    format!("{year}-{month:02}-{:02} {:02}:{:02} UTC", days + 1, rest / 3600, rest % 3600 / 60)
}

fn inspect_system(o: &Options) -> Result<u8, String> {
    if !o.paths.is_empty() || !o.exclude.is_empty() || o.jobs.is_some() || o.quarantine {
        return Err("'sistem' komutu yol, --haric, --is ya da --karantina almaz".into());
    }
    let report = system::inspect(Path::new("/"), &load_scanner(o)?);
    print(&if o.json { system_json(&report) } else { system_human(&report, o.verbose) })?;
    Ok(match () {
        _ if report.items.iter().any(|i| i.verdict() != Verdict::Clean) => 1,
        _ if !report.incomplete.is_empty() => 2,
        _ => 0,
    })
}

fn describe_item(i: &system::Item) -> String {
    let mut out = format!("[{}] {}: {}  (puan {})\n", label(i.verdict()), i.area, clean(&i.subject), i.score());
    for f in &i.findings {
        out += &format!("    {:>3}  {}: {}\n", f.score, clean(&f.id), clean(&f.description));
    }
    out
}

fn system_human(r: &SystemReport, verbose: bool) -> String {
    let mut out = String::new();
    for i in r.items.iter().filter(|i| verbose || i.verdict() != Verdict::Clean) {
        out += &describe_item(i);
    }
    out += "\nYapılan denetimler:\n";
    r.checked.iter().for_each(|c| out += &format!("  - {}\n", clean(c)));
    if !r.inventory.is_empty() {
        if verbose {
            out += "\nTanımadığın bir şey var mı diye bak:\n";
            r.inventory.iter().for_each(|c| out += &format!("  - {}\n", clean(c)));
        } else {
            out += &format!("\nGözden geçirmen için {} kayıt var; görmek için --ayrintili ekle.\n", r.inventory.len());
        }
    }
    let count = |v| r.items.iter().filter(|i| i.verdict() == v).count();
    out += &format!("\nZararlı: {}, şüpheli: {}\n", count(Verdict::Malicious), count(Verdict::Suspicious));
    if !r.incomplete.is_empty() {
        out += if is_root() { "Yapılamayan denetimler:\n" } else { "Denetim eksik kaldı. Tam denetim için sudo ile çalıştır:\n" };
        r.incomplete.iter().for_each(|c| out += &format!("  - {}\n", clean(c)));
    }
    out
}

fn system_json(r: &SystemReport) -> String {
    let items = r.items.iter().map(|i| {
        format!(
            "{{\"alan\":{},\"konu\":{},\"karar\":{},\"puan\":{},\"bulgular\":{}}}",
            quote(i.area),
            quote(&i.subject),
            quote(verdict_id(i.verdict())),
            i.score(),
            findings_json(&i.findings)
        )
    });
    let strings = |v: &[String]| array(v.iter().map(|s| quote(s)));
    format!(
        "{{\"bulgular\":{},\"denetimler\":{},\"kayitlar\":{},\"eksik\":{}}}\n",
        array(items),
        strings(&r.checked),
        strings(&r.inventory),
        strings(&r.incomplete)
    )
}

fn array(items: impl Iterator<Item = String>) -> String {
    format!("[{}]", items.collect::<Vec<_>>().join(","))
}

fn findings_json(findings: &[Finding]) -> String {
    array(findings.iter().map(|f| {
        format!("{{\"ad\":{},\"puan\":{},\"aciklama\":{}}}", quote(&f.id), f.score, quote(&f.description))
    }))
}

fn run(scanner: &Scanner, o: &Options, jobs: usize) -> Summary {
    let (path_tx, path_rx) = mpsc::sync_channel::<PathBuf>(1024);
    let (event_tx, event_rx) = mpsc::channel();
    let path_rx = Mutex::new(path_rx);
    let progress = io::stderr().is_terminal() && !o.json;

    std::thread::scope(|s| {
        for _ in 0..jobs {
            let (rx, tx) = (&path_rx, event_tx.clone());
            s.spawn(move || loop {
                let next = rx.lock().expect("kuyruk kilidi").recv();
                let Ok(path) = next else { break };
                // Özel hazırlanmış bir dosya bir hatayı tetiklese bile tarama sürmeli.
                let event = match catch_unwind(AssertUnwindSafe(|| scanner.scan_file(&path))) {
                    Ok(Ok(report)) => Event::Done(path, report),
                    Ok(Err(e)) => Event::Failed(path, explain(&e)),
                    Err(_) => Event::Failed(path, "inceleme sırasında iç hata".into()),
                };
                if tx.send(event).is_err() {
                    break;
                }
            });
        }
        s.spawn(move || {
            walk(
                &o.paths,
                &o.exclude,
                |path| {
                    let _ = path_tx.send(path);
                },
                |path, e| {
                    let _ = event_tx.send(Event::Failed(path.to_path_buf(), explain(&e)));
                },
            )
        });

        let mut sum = Summary::default();
        for event in event_rx {
            match event {
                Event::Failed(path, why) => sum.failed.push((path, why)),
                Event::Done(path, report) => {
                    sum.files += 1;
                    sum.bytes += report.size;
                    if report.partial {
                        sum.partial.push(path.clone());
                    }
                    if report.verdict() != Verdict::Clean {
                        sum.detections.push((path, report));
                    } else if !report.findings.is_empty() {
                        sum.notes.push((path, report));
                    }
                }
            }
            if progress && sum.files % 200 == 0 {
                eprint!("\r{} dosya tarandı, {} bulgu", sum.files, sum.detections.len());
            }
        }
        if progress {
            eprint!("\r\x1b[K");
        }
        sum.detections.sort_by(|a, b| b.1.score.cmp(&a.1.score).then_with(|| a.0.cmp(&b.0)));
        sum.notes.sort_by(|a, b| a.0.cmp(&b.0));
        sum.failed.sort();
        sum.partial.sort();
        sum
    })
}

fn label(v: Verdict) -> &'static str {
    match v {
        Verdict::Malicious => "ZARARLI",
        Verdict::Suspicious => "ŞÜPHELİ",
        Verdict::Clean => "not",
    }
}

fn human(s: &Summary, verbose: bool, seconds: f64) -> String {
    let mut out = String::new();
    let mut entry = |path: &Path, r: &Report| {
        out += &format!("[{}] {}  (puan {})\n", label(r.verdict()), show(path), r.score);
        for f in &r.findings {
            out += &format!("    {:>3}  {}: {}\n", f.score, clean(&f.id), clean(&f.description));
        }
        if r.verdict() != Verdict::Clean {
            out += &format!("         sha256 {}\n", r.sha256);
        }
    };
    s.detections.iter().for_each(|(p, r)| entry(p, r));
    if verbose {
        s.notes.iter().for_each(|(p, r)| entry(p, r));
        for (path, _) in &s.trusted {
            out += &format!("[paket doğrulandı] {}\n", show(path));
        }
        for (path, why) in &s.failed {
            out += &format!("[okunamadı] {}: {why}\n", show(path));
        }
        for path in &s.partial {
            out += &format!("[kısmen incelendi] {}\n", show(path));
        }
    }
    for (path, action) in &s.actions {
        out += &format!("[karantina] {}: {action}\n", show(path));
    }
    let malicious = s.detections.iter().filter(|(_, r)| r.verdict() == Verdict::Malicious).count();
    out += &format!(
        "\n{} dosya tarandı ({:.1} MB, {seconds:.1} saniye). Zararlı: {malicious}, şüpheli: {}\n",
        s.files,
        s.bytes as f64 / 1e6,
        s.detections.len() - malicious
    );
    if !s.trusted.is_empty() {
        out += &format!("{} dosya şüpheli görünüyordu ama paketinden çıktığı hâliyle duruyor, bulgu sayılmadı.\n", s.trusted.len());
    }
    if !s.failed.is_empty() {
        out += &format!("{} yol okunamadı; tarama eksik. Tam tarama için sudo ile çalıştır.\n", s.failed.len());
    }
    if !s.partial.is_empty() {
        out += &format!("{} dosyanın yalnızca bir bölümü incelendi (çok büyük, parolalı, bozuk ya da açılamayan arşiv). Listesi için: --ayrintili\n", s.partial.len());
    }
    out
}

fn json(s: &Summary) -> String {
    let detections = s.detections.iter().map(|(path, r)| {
        format!(
            "{{\"yol\":{},\"karar\":{},\"puan\":{},\"sha256\":{},\"boyut\":{},\"bulgular\":{}}}",
            quote(&path.to_string_lossy()),
            quote(verdict_id(r.verdict())),
            r.score,
            quote(&r.sha256),
            r.size,
            findings_json(&r.findings)
        )
    });
    let failed = s.failed.iter().map(|(p, why)| format!("{{\"yol\":{},\"neden\":{}}}", quote(&p.to_string_lossy()), quote(why)));
    let partial = s.partial.iter().map(|p| quote(&p.to_string_lossy()));
    format!(
        "{{\"taranan\":{},\"bayt\":{},\"tespitler\":{},\"okunamayan\":{},\"kismi\":{},\"karantina\":{}}}\n",
        s.files,
        s.bytes,
        array(detections),
        array(failed),
        array(partial),
        array(s.actions.iter().map(|(p, a)| format!("{{\"yol\":{},\"sonuc\":{}}}", quote(&p.to_string_lossy()), quote(a))))
    )
}

fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out += "\\\"",
            '\\' => out += "\\\\",
            c if (c as u32) < 0x20 => out += &format!("\\u{:04x}", c as u32),
            c => out.push(c),
        }
    }
    out + "\""
}

fn show(path: &Path) -> String {
    clean(&path.to_string_lossy())
}

/// Dosya adları terminale komut (kaçış dizisi) gönderemesin.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') { '\u{fffd}' } else { c })
        .collect()
}

fn explain(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::PermissionDenied => "izin yok".into(),
        io::ErrorKind::NotFound => "bulunamadı".into(),
        _ => e.to_string(),
    }
}
