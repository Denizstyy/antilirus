//! Süreçler, ağ bağlantıları ve gizlenmiş süreçler.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::{at, is_temporary, parallel, read_lossy, SystemReport};
use crate::packages::{Check, PackageDb};
use crate::scan::{Finding, Scanner, Verdict};

/// Kripto madenci havuzlarının yaygın portları.
const MINING_PORTS: [u16; 8] = [3333, 4444, 5555, 7777, 9999, 14433, 14444, 45700];
const KERNEL_NAMES: [&str; 11] = [
    "kworker", "kthreadd", "ksoftirqd", "migration/", "rcu_", "kswapd", "khugepaged", "jbd2/", "kdevtmpfs", "ksmd", "kauditd",
];

struct Process {
    pid: u32,
    name: String,
    /// `None`: çekirdek iş parçacığı.
    exe: Option<String>,
    argv0: String,
    sockets: HashSet<u64>,
    /// Standart girdi ve çıktısı aynı anda sokete bağlıysa o soketler.
    stdio: Vec<u64>,
    findings: Vec<Finding>,
}

struct Socket {
    proto: &'static str,
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
    state: u8,
    inode: u64,
}

const ESTABLISHED: u8 = 1;
const LISTEN: u8 = 10;

pub fn check(root: &Path, scanner: &Scanner, packages: Option<&PackageDb>, report: &mut SystemReport) {
    let proc = root.join("proc");
    let mounts = read_lossy(&proc.join("self/mountinfo")).unwrap_or_default();
    let appimages = appimage_mounts(&mounts);
    let before = list_pids(&proc);
    let mut unreadable = 0;
    let mut processes = Vec::new();
    for &pid in &before {
        match read_process(&proc, pid, &appimages) {
            Ok(Some(p)) => processes.push(p),
            Ok(None) => {}
            Err(()) => unreadable += 1,
        }
    }

    check_network(&proc, &mut processes, unreadable == 0, report);
    scan_executables(&proc, scanner, packages, &appimages, &mut processes);
    report.checked.push(format!("{} çalışan süreç incelendi", processes.len()));
    if unreadable > 0 {
        report.incomplete.push(format!("{unreadable} süreç izin olmadığı için incelenemedi"));
    }
    for p in processes {
        let subject = match &p.exe {
            Some(exe) => format!("{} (süreç {}): {exe}", p.name, p.pid),
            None => format!("{} (süreç {})", p.name, p.pid),
        };
        report.add("süreç", subject, p.findings);
    }

    check_hidden(&proc, &before, &mounts, report);
}

fn list_pids(proc: &Path) -> HashSet<u32> {
    fs::read_dir(proc).into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()
}

/// AppImage programları kendilerini /tmp/.mount_* altına FUSE ile bağlar.
fn appimage_mounts(mountinfo: &str) -> Vec<String> {
    mountinfo
        .lines()
        .filter_map(|l| {
            let (left, right) = l.split_once(" - ")?;
            let point = left.split(' ').nth(4)?;
            (point.starts_with("/tmp/.mount_") && right.starts_with("fuse")).then(|| format!("{point}/"))
        })
        .collect()
}

/// `Ok(None)`: süreç bu arada kapandı. `Err`: okuma izni yok.
fn read_process(proc: &Path, pid: u32, appimages: &[String]) -> Result<Option<Process>, ()> {
    let dir = proc.join(pid.to_string());
    let Some(name) = read_lossy(&dir.join("comm")).map(|c| c.trim_end().to_string()) else {
        return Ok(None);
    };
    let exe = match fs::read_link(dir.join("exe")) {
        Ok(p) => Some(p.to_string_lossy().into_owned()),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return Err(()),
        Err(_) => None,
    };
    let cmdline = read_lossy(&dir.join("cmdline")).unwrap_or_default();
    let argv0 = cmdline.split('\0').next().unwrap_or("").to_string();
    let mut p = Process { pid, name, exe, argv0, sockets: HashSet::new(), stdio: Vec::new(), findings: Vec::new() };
    let Some(exe) = p.exe.clone() else {
        return Ok(Some(p));
    };
    let in_temp = |path: &str| is_temporary(path) && !appimages.iter().any(|m| path.starts_with(m));

    let title = p.argv0.trim_start_matches('[');
    if (p.argv0.starts_with('[') && KERNEL_NAMES.iter().any(|k| title.starts_with(k))) || p.name.starts_with("kworker/") {
        p.findings.push(Finding::new("Surec.CekirdekTaklidi", 60, "Kendini çekirdek süreci gibi gösteriyor"));
    }
    if exe.starts_with("/memfd:") && !exe.contains("runc") {
        p.findings.push(Finding::new("Surec.Bellekten", 60, "Diskte dosyası olmadan doğrudan bellekten çalışıyor"));
    }
    if in_temp(&exe) {
        p.findings.push(Finding::new("Surec.GeciciKlasor", 30, "Geçici klasörden çalışıyor"));
        if exe.ends_with(" (deleted)") {
            p.findings.push(Finding::new("Surec.SilinmisDosya", 40, "Çalıştıktan sonra kendi dosyasını silmiş"));
        }
    }

    let environ = fs::read(dir.join("environ")).unwrap_or_default();
    for value in environ.split(|&b| b == 0).filter_map(|v| v.strip_prefix(b"LD_PRELOAD=")) {
        if String::from_utf8_lossy(value).split([':', ' ']).any(in_temp) {
            p.findings.push(Finding::new("Surec.LdPreload", 60, "Geçici klasördeki bir kütüphane sürece zorla yüklenmiş"));
        }
    }
    let maps = read_lossy(&dir.join("maps")).unwrap_or_default();
    let injected = maps.lines().any(|l| {
        let mut fields = l.split_ascii_whitespace();
        let executable = fields.nth(1).is_some_and(|perm| perm.contains('x'));
        executable && l.find('/').is_some_and(|i| in_temp(&l[i..]) && !l[i..].starts_with(&exe))
    });
    if injected {
        p.findings.push(Finding::new("Surec.GeciciKutuphane", 40, "Geçici klasörden yüklenmiş kod çalıştırıyor"));
    }

    for fd in fs::read_dir(dir.join("fd")).into_iter().flatten().flatten() {
        let Ok(target) = fs::read_link(fd.path()) else { continue };
        let inode = target.to_string_lossy().strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')?.parse().ok());
        if let Some(inode) = inode {
            p.sockets.insert(inode);
            if matches!(fd.file_name().to_str(), Some("0" | "1")) {
                p.stdio.push(inode);
            }
        }
    }
    Ok(Some(p))
}

fn read_sockets(proc: &Path) -> Vec<Socket> {
    let mut out = Vec::new();
    for proto in ["tcp", "tcp6", "udp", "udp6"] {
        let text = read_lossy(&proc.join("net").join(proto)).unwrap_or_default();
        out.extend(text.lines().skip(1).filter_map(|l| parse_socket(proto, l)));
    }
    out
}

fn parse_socket(proto: &'static str, line: &str) -> Option<Socket> {
    let f: Vec<&str> = line.split_ascii_whitespace().collect();
    Some(Socket {
        proto,
        local: parse_address(f.get(1)?)?,
        remote: parse_address(f.get(2)?)?,
        state: u8::from_str_radix(f.get(3)?, 16).ok()?,
        inode: f.get(9)?.parse().ok()?,
    })
}

/// Çekirdek adresleri 32 bitlik sözcükler hâlinde, makinenin bayt sırasıyla yazar.
fn parse_address(text: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |i: usize| u32::from_str_radix(addr.get(i * 8..i * 8 + 8)?, 16).ok().map(u32::to_ne_bytes);
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
            }
            Ipv6Addr::from(b).to_canonical()
        }
        _ => return None,
    };
    Some((ip, port))
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !(ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified()),
        IpAddr::V6(ip) => !(ip.is_loopback() || ip.is_unspecified() || matches!(ip.segments()[0], 0xfc00..=0xfdff | 0xfe80..=0xfebf)),
    }
}

fn check_network(proc: &Path, processes: &mut [Process], complete: bool, report: &mut SystemReport) {
    let sockets = read_sockets(proc);
    // Bir soket, onu miras alan birden çok sürece ait olabilir; hepsi incelenir.
    let mut owners: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, p) in processes.iter().enumerate() {
        p.sockets.iter().for_each(|&s| owners.entry(s).or_default().push(i));
    }
    let mut listening = Vec::new();
    let mut orphans = Vec::new();
    for s in &sockets {
        let tcp = s.proto.starts_with("tcp");
        let holders = owners.get(&s.inode).map_or(&[][..], Vec::as_slice);
        if tcp && s.state == LISTEN {
            if !s.local.0.is_loopback() {
                let who = holders.first().map_or("bilinmeyen süreç".into(), |&i| format!("{} (süreç {})", processes[i].name, processes[i].pid));
                listening.push(format!("Dışarıya açık port {}: {who}", s.local.1));
            }
            if holders.is_empty() && s.inode != 0 {
                orphans.push(s);
            }
        }
        for &i in holders {
            check_socket(&mut processes[i], s);
        }
    }

    // Ham paket soketi bütün ağ trafiğini görebilir; DHCP istemcileri de kullanır.
    let packet = read_lossy(&proc.join("net/packet")).unwrap_or_default();
    for inode in packet.lines().skip(1).filter_map(|l| l.split_ascii_whitespace().last()?.parse::<u64>().ok()) {
        for &i in owners.get(&inode).into_iter().flatten() {
            processes[i].findings.push(Finding::new("Ag.PaketDinleme", 20, "Bütün ağ trafiğini dinleyebilen bir soket açmış"));
        }
    }

    if complete && !orphans.is_empty() {
        // Sahibi bu arada kapanmış olabilir; hâlâ duranlar yazılır.
        let still: HashSet<u64> = read_sockets(proc).iter().filter(|s| s.state == LISTEN).map(|s| s.inode).collect();
        for s in orphans.iter().filter(|s| still.contains(&s.inode)) {
            let text = "Bağlantı bekleyen portun sahibi görünmüyor; NFS gibi çekirdek servisi ya da gizlenmiş süreç olabilir";
            report.add("ağ", format!("port {}", s.local.1), vec![Finding::new("Ag.SahipsizPort", 40, text)]);
        }
    }
    listening.sort();
    listening.dedup();
    report.checked.push(format!("{} ağ soketi incelendi", sockets.len()));
    report.inventory.extend(listening);
}

fn check_socket(p: &mut Process, s: &Socket) {
    if !s.proto.starts_with("tcp") {
        return;
    }
    let exe = p.exe.as_deref().unwrap_or("").trim_end_matches(" (deleted)");
    let shell = matches!(exe.rsplit('/').next(), Some("sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" | "busybox"));
    if s.state == LISTEN && is_temporary(exe) {
        p.findings.push(Finding::new("Ag.GeciciDinleyici", 40, "Geçici klasörden çalışıp dışarıdan bağlantı bekliyor"));
    }
    if s.state != ESTABLISHED {
        return;
    }
    if shell && p.stdio.contains(&s.inode) {
        let text = format!("Komut satırı ağ üzerinden {}:{} adresine bağlı (ters kabuk)", s.remote.0, s.remote.1);
        p.findings.push(Finding::new("Surec.TersKabuk", 100, &text));
    }
    if is_public(s.remote.0) && MINING_PORTS.contains(&s.remote.1) {
        let text = format!("{}:{} adresine, madenci havuzlarının kullandığı bir porttan bağlı", s.remote.0, s.remote.1);
        p.findings.push(Finding::new("Ag.MadenciPortu", 30, &text));
    }
}

fn scan_executables(proc: &Path, scanner: &Scanner, packages: Option<&PackageDb>, appimages: &[String], processes: &mut [Process]) {
    // Aynı programın birçok süreci olabilir; her dosya bir kez taranır.
    let mut groups: HashMap<(u64, u64), Vec<usize>> = HashMap::new();
    for (i, p) in processes.iter().enumerate().filter(|(_, p)| p.exe.is_some()) {
        if let Ok(m) = fs::metadata(proc.join(p.pid.to_string()).join("exe")) {
            groups.entry((m.dev(), m.ino())).or_default().push(i);
        }
    }
    let groups: Vec<Vec<usize>> = groups.into_values().collect();
    let results = {
        let processes = &*processes;
        parallel(&groups, |members| {
            let p = &processes[members[0]];
            let shown = Path::new(p.exe.as_deref()?.trim_end_matches(" (deleted)"));
            // Silinmiş program diskte yoktur ama /proc üzerinden hâlâ okunabilir.
            let file = File::open(proc.join(p.pid.to_string()).join("exe")).ok()?;
            let r = scanner.scan_open(file, shown).ok()?;
            let trusted = r.verdict() == Verdict::Suspicious
                && (packages.is_some_and(|db| db.check(shown) == Check::Matches) || appimages.iter().any(|m| shown.starts_with(m)));
            (r.verdict() != Verdict::Clean && !trusted).then_some(r.findings)
        })
    };
    for (members, findings) in groups.iter().zip(results) {
        for &i in members {
            processes[i].findings.extend(findings.iter().flatten().cloned());
        }
    }
}

/// Rootkitler süreci /proc listesinden çıkarır ama doğrudan sorulduğunda süreç
/// çoğu zaman yanıt verir. Bütün olası numaralar tek tek sorulur.
fn check_hidden(proc: &Path, before: &HashSet<u32>, mounts: &str, report: &mut SystemReport) {
    let max: u32 = read_lossy(&at(proc, "sys/kernel/pid_max")).and_then(|t| t.trim().parse().ok()).unwrap_or(32768).min(1 << 22);
    let ranges: Vec<u32> = (0..=max / 4096).collect();
    let candidates: Vec<u32> = parallel(&ranges, |r| {
        (r * 4096..(r + 1) * 4096).filter(|pid| *pid > 0 && !before.contains(pid) && is_process(proc, *pid)).collect::<Vec<_>>()
    })
    .concat();
    // İlk listeden sonra başlayan süreçler ikinci listede görünür.
    let after = list_pids(proc);
    for pid in candidates.into_iter().filter(|p| !after.contains(p) && is_process(proc, *p)) {
        let name = read_lossy(&proc.join(format!("{pid}/comm"))).unwrap_or_default();
        report.add(
            "süreç",
            format!("{} (süreç {pid})", name.trim_end()),
            vec![Finding::new("Rootkit.GizliSurec", 100, "Süreç çalışıyor ama süreç listesinden gizlenmiş")],
        );
    }
    for point in mounts.lines().filter_map(|l| l.split(' ').nth(4)) {
        let covers = point.strip_prefix("/proc/").and_then(|p| p.split('/').next()).is_some_and(|p| p.parse::<u32>().is_ok());
        if covers {
            report.add(
                "süreç",
                point,
                vec![Finding::new("Rootkit.UstuneBaglama", 100, "Sürecin bilgisi, üzerine başka bir klasör bağlanarak gizlenmiş")],
            );
        }
    }
    report.checked.push(format!("{max} süreç numarası gizli süreç için tek tek denendi"));
}

/// İş parçacıkları da /proc/N ile açılır ama listede görünmez; Tgid ile elenir.
fn is_process(proc: &Path, pid: u32) -> bool {
    let dir = proc.join(pid.to_string());
    if fs::symlink_metadata(&dir).is_err() {
        return false;
    }
    let status = read_lossy(&dir.join("status")).unwrap_or_default();
    status.lines().find_map(|l| l.strip_prefix("Tgid:")).and_then(|v| v.trim().parse().ok()) == Some(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_endian = "little")]
    fn kernel_addresses() {
        assert_eq!(parse_address("0100007F:1F90"), Some(("127.0.0.1".parse().unwrap(), 8080)));
        assert_eq!(parse_address("00000000000000000000000001000000:0016"), Some(("::1".parse().unwrap(), 22)));
        assert_eq!(parse_address("0000000000000000FFFF0000057100CB:01BB"), Some(("203.0.113.5".parse().unwrap(), 443)));
        assert_eq!(parse_address("bozuk"), None);
        assert_eq!(parse_address("ğğğğ:1"), None);
    }

    #[test]
    fn appimage_requires_fuse() {
        let line = |fs: &str| format!("36 35 0:52 / /tmp/.mount_x ro - {fs} x ro");
        assert_eq!(appimage_mounts(&line("fuse.x")), ["/tmp/.mount_x/"]);
        assert!(appimage_mounts(&line("tmpfs")).is_empty());
    }
}
