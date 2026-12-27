//! Standart kütüphanede bulunmayan üç çekirdek arayüzü: fanotify, inotify, poll.
//! Programdaki tek `unsafe` bölüm budur.
#![allow(unsafe_code)]

use std::ffi::{c_char, c_int, c_uint, c_ulong, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub const FAN_CLOSE_WRITE: u64 = 0x8;
pub const FAN_OPEN_PERM: u64 = 0x1_0000;
pub const FAN_OPEN_EXEC_PERM: u64 = 0x4_0000;
pub const FAN_Q_OVERFLOW: u64 = 0x4000;
pub const FAN_ALLOW: u32 = 1;
pub const FAN_DENY: u32 = 2;

pub const IN_CLOSE_WRITE: u32 = 0x8;
pub const IN_MOVED_TO: u32 = 0x80;
pub const IN_CREATE: u32 = 0x100;
pub const IN_IGNORED: u32 = 0x8000;
pub const IN_Q_OVERFLOW: u32 = 0x4000;
pub const IN_ISDIR: u32 = 0x4000_0000;

const AT_FDCWD: c_int = -100;
const CLOEXEC: c_int = 0o2000000;
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
const O_LARGEFILE: c_uint = 0o400000;
#[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
const O_LARGEFILE: c_uint = 0o100000;

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

extern "C" {
    fn fanotify_init(flags: c_uint, event_flags: c_uint) -> c_int;
    fn fanotify_mark(fd: c_int, flags: c_uint, mask: u64, dirfd: c_int, path: *const c_char) -> c_int;
    fn inotify_init1(flags: c_int) -> c_int;
    fn inotify_add_watch(fd: c_int, path: *const c_char, mask: u32) -> c_int;
    fn poll(fds: *mut PollFd, count: c_ulong, timeout: c_int) -> c_int;
}

fn owned(fd: c_int) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd az önce çekirdekten alındı ve başka sahibi yok.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

/// `blocking`: çalıştırma öncesi izin soran grup; değilse yalnızca haber alır.
pub fn fanotify(blocking: bool) -> io::Result<File> {
    const FAN_CLOEXEC: c_uint = 0x1;
    const FAN_CLASS_CONTENT: c_uint = 0x4;
    const FAN_UNLIMITED: c_uint = 0x10 | 0x20;
    let class = if blocking { FAN_CLASS_CONTENT } else { 0 };
    // SAFETY: yalnızca sayısal bağımsız değişkenler.
    owned(unsafe { fanotify_init(FAN_CLOEXEC | FAN_UNLIMITED | class, O_LARGEFILE | CLOEXEC as c_uint) })
}

/// Yolun bulunduğu dosya sisteminin tamamını izler.
pub fn mark_filesystem(group: &File, mask: u64, path: &Path) -> io::Result<()> {
    const FAN_MARK_ADD_FILESYSTEM: c_uint = 0x1 | 0x100;
    let path = c_path(path)?;
    // SAFETY: path çağrı boyunca geçerli, sıfırla biten bir metin.
    match unsafe { fanotify_mark(group.as_raw_fd(), FAN_MARK_ADD_FILESYSTEM, mask, AT_FDCWD, path.as_ptr()) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Tek dosyanın her açılışında izin sorar (`on`) ya da bundan vazgeçer.
/// `follow`: yol `/proc/self/fd/N` gibi izlenmesi gereken bir bağ.
pub fn mark_open(group: &File, path: &Path, on: bool, follow: bool) -> io::Result<()> {
    const DONT_FOLLOW: c_uint = 0x4;
    let flags = if on { 0x1 } else { 0x2 } | if follow { 0 } else { DONT_FOLLOW };
    let path = c_path(path)?;
    // SAFETY: path çağrı boyunca geçerli, sıfırla biten bir metin.
    match unsafe { fanotify_mark(group.as_raw_fd(), flags, FAN_OPEN_PERM, AT_FDCWD, path.as_ptr()) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

#[derive(Debug)]
pub struct FanEvent {
    pub mask: u64,
    pub pid: u32,
    /// Taşma olayında dosya yoktur.
    pub file: Option<File>,
}

/// Okunan tamponu olaylara ayırır. Tampon doğrudan çekirdekten gelmelidir:
/// içindeki dosya numaralarının sahipliği alınır.
pub fn read_fan_events(mut group: &File) -> io::Result<Vec<FanEvent>> {
    use std::io::Read;
    const HEADER: usize = 24;
    let mut buf = vec![0u8; 16 * 1024];
    let n = group.read(&mut buf)?;
    let mut out = Vec::new();
    let mut rest = &buf[..n];
    while rest.len() >= HEADER {
        let int = |at: usize| i32::from_ne_bytes([rest[at], rest[at + 1], rest[at + 2], rest[at + 3]]);
        let len = int(0) as usize;
        let mut mask = [0; 8];
        mask.copy_from_slice(&rest[8..16]);
        let fd = int(16);
        // SAFETY: çekirdek her olay için bize ait yeni bir dosya numarası açar.
        let file = (fd >= 0).then(|| File::from(unsafe { OwnedFd::from_raw_fd(fd) }));
        out.push(FanEvent { mask: u64::from_ne_bytes(mask), pid: int(20) as u32, file });
        if len < HEADER || len > rest.len() {
            break;
        }
        rest = &rest[len..];
    }
    Ok(out)
}

pub fn respond(mut group: &File, file: &File, answer: u32) -> io::Result<()> {
    use std::io::Write;
    let mut message = [0u8; 8];
    message[..4].copy_from_slice(&file.as_raw_fd().to_ne_bytes());
    message[4..].copy_from_slice(&answer.to_ne_bytes());
    group.write_all(&message)
}

pub fn inotify() -> io::Result<File> {
    // SAFETY: yalnızca sayısal bağımsız değişken.
    owned(unsafe { inotify_init1(CLOEXEC) })
}

pub fn watch_dir(group: &File, path: &Path) -> io::Result<i32> {
    const ONLYDIR_NOFOLLOW: u32 = 0x0100_0000 | 0x0200_0000;
    let path = c_path(path)?;
    let mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | ONLYDIR_NOFOLLOW;
    // SAFETY: path çağrı boyunca geçerli, sıfırla biten bir metin.
    match unsafe { inotify_add_watch(group.as_raw_fd(), path.as_ptr(), mask) } {
        wd if wd >= 0 => Ok(wd),
        _ => Err(io::Error::last_os_error()),
    }
}

pub struct Ready {
    pub events: bool,
    pub mounts: bool,
}

/// Olay gelmesini ya da bağlı disklerin değişmesini bekler. `mountinfo`
/// açık tutulan /proc/self/mountinfo dosyasıdır.
pub fn wait_events(group: &File, mountinfo: &File) -> io::Result<Ready> {
    const POLLIN: i16 = 1;
    const POLLPRI: i16 = 2;
    const POLLERR: i16 = 8;
    let mut fds = [
        PollFd { fd: group.as_raw_fd(), events: POLLIN, revents: 0 },
        PollFd { fd: mountinfo.as_raw_fd(), events: POLLPRI, revents: 0 },
    ];
    // SAFETY: iki öğelik geçerli bir dizi veriliyor.
    if unsafe { poll(fds.as_mut_ptr(), 2, -1) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(Ready { events: fds[0].revents & POLLIN != 0, mounts: fds[1].revents & (POLLPRI | POLLERR) != 0 })
}
