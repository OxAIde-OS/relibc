//! Opt-in I/O trace (old-tracker#20): SP3_IOTRACE=<prefix> makes every process append lines to
//! `<prefix>.<pid>` (put the prefix on /scheme/shm). One line per open/stat/readdir/exec/mmap-of-file/close:
//!   `<abs monotonic ms> <duration us> <op> <path or fd> [extra]`
//! close lines carry the bytes read through that fd. Lines are buffered in RAM and flushed at ~0.5 s, when the
//! buffer is large, at exit, before exec and before fork. Disabled: one relaxed atomic load per call.
//! Never blocks: a busy trace lock (another thread, or re-entry from the allocator) just drops the event.
//! Never allocates while the allocator is running: the allocator's system calls (mmap/mremap/munmap of the heap,
//! made with the heap lock held) are traced too, and recording them allocates (String/Vec), which would wait for
//! the heap lock the same thread already holds (Servo #5 startup hang). `AllocGuard` (taken by the allocator
//! around those calls) makes `on()` and every recording path drop the event instead.

use alloc::{string::String, vec::Vec};
use core::{
    fmt::Write,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering},
};

/// Number of threads currently inside the allocator's system calls (see `AllocGuard`).
static IN_ALLOC: AtomicU32 = AtomicU32::new(0);

/// Held by the allocator around the system calls it makes with the heap lock taken.
pub struct AllocGuard(());
impl AllocGuard {
    #[inline]
    pub fn new() -> Self {
        IN_ALLOC.fetch_add(1, Ordering::SeqCst);
        AllocGuard(())
    }
}
impl Drop for AllocGuard {
    #[inline]
    fn drop(&mut self) {
        IN_ALLOC.fetch_sub(1, Ordering::SeqCst);
    }
}

static MODE: AtomicU8 = AtomicU8::new(0); // 0 undecided, 1 off, 2 on
/// Set once relibc is initialised (TLS, relocations): before that the dynamic loader must not touch `environ`
/// (an exported static, reached through the GOT, which is still unrelocated: page fault at 0 on every exec).
static READY: AtomicBool = AtomicBool::new(false);

pub fn arm() {
    READY.store(true, Ordering::Release);
}
static LOCK: AtomicBool = AtomicBool::new(false);
static mut ST: Option<State> = None;

const PREFIX_MAX: usize = 192;

struct State {
    /// Copy of the SP3_IOTRACE value (a fixed buffer: initialising the trace must not allocate).
    prefix: [u8; PREFIX_MAX],
    prefix_len: usize,
    buf: String,
    last_flush_ms: u64,
    hdr_pid: i32,
    fds: Vec<Option<(String, u64)>>,
}

pub fn now_us() -> u64 {
    let mut ts = syscall::TimeSpec::default();
    let _ = syscall::clock_gettime(syscall::CLOCK_MONOTONIC, &mut ts);
    ts.tv_sec as u64 * 1_000_000 + ts.tv_nsec as u64 / 1000
}

#[inline]
pub fn on() -> bool {
    if !READY.load(Ordering::Acquire) || IN_ALLOC.load(Ordering::Relaxed) != 0 {
        return false;
    }
    match MODE.load(Ordering::Relaxed) {
        2 => true,
        1 => false,
        _ => init(),
    }
}

#[cold]
fn init() -> bool {
    unsafe {
        if crate::platform::environ.is_null() {
            return false; // too early (dynamic loader): decide later
        }
        // Scan environ by hand: relibc's getenv may touch TLS, and the dynamic loader (this code) calls open/read
        // before TLS exists (FSBASE 0: every exec crashed in the first iotrace build).
        const KEY: &[u8] = b"SP3_IOTRACE=";
        let mut found: Option<&[u8]> = None;
        let mut e = crate::platform::environ;
        while !(*e).is_null() {
            let mut n = 0;
            while *(*e).add(n) != 0 {
                n += 1;
            }
            let b = core::slice::from_raw_parts(*e as *const u8, n);
            if b.len() > KEY.len() && &b[..KEY.len()] == KEY {
                found = Some(&b[KEY.len()..]);
                break;
            }
            e = e.add(1);
        }
        let Some(found) = found else {
            MODE.store(1, Ordering::Relaxed);
            return false;
        };
        if core::str::from_utf8(found).is_err() || found.len() > PREFIX_MAX {
            MODE.store(1, Ordering::Relaxed);
            return false;
        }
        let mut prefix = [0u8; PREFIX_MAX];
        prefix[..found.len()].copy_from_slice(found);
        let prefix_len = found.len();
        if LOCK.swap(true, Ordering::Acquire) {
            return false;
        }
        ST = Some(State { prefix, prefix_len, buf: String::new(), last_flush_ms: 0, hdr_pid: -1, fds: Vec::new() });
        LOCK.store(false, Ordering::Release);
        MODE.store(2, Ordering::Release);
    }
    true
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    if IN_ALLOC.load(Ordering::SeqCst) != 0 {
        return None;
    }
    if LOCK.swap(true, Ordering::Acquire) {
        return None;
    }
    #[allow(static_mut_refs)]
    let r = unsafe { ST.as_mut().map(f) };
    LOCK.store(false, Ordering::Release);
    r
}

fn flush_state(st: &mut State, force_hdr: bool) {
    if st.buf.is_empty() {
        return;
    }
    let pid = {
        use crate::platform::{Pal, Sys};
        Sys::getpid() as i32
    };
    let mut out = String::new();
    if st.hdr_pid != pid || force_hdr {
        let name = unsafe {
            let p = crate::platform::program_invocation_name;
            if p.is_null() { "?" } else { core::ffi::CStr::from_ptr(p).to_str().unwrap_or("?") }
        };
        let ppid = {
            use crate::platform::{Pal, Sys};
            Sys::getppid() as i32
        };
        let _ = writeln!(out, "# pid {pid} ppid {ppid} {name}");
        st.hdr_pid = pid;
    }
    out.push_str(&st.buf);
    st.buf.clear();
    let path = alloc::format!("{}.{}", core::str::from_utf8(&st.prefix[..st.prefix_len]).unwrap_or("iotrace"), pid);
    if let Ok(fd) = redox_rt::sys::open(
        path.as_str(),
        { use crate::header::fcntl::*; (O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC) as usize | 0o644 },
    ) {
        let _ = redox_rt::sys::posix_write(fd, out.as_bytes());
        let _ = redox_rt::sys::close(fd);
    }
    st.last_flush_ms = now_us() / 1000;
}

fn line(st: &mut State, start_us: u64, op: &str, what: &str, extra: &str) {
    let end = now_us();
    let _ = writeln!(st.buf, "{} {} {} {} {}", start_us / 1000, end.saturating_sub(start_us), op, what, extra);
    if st.buf.len() > 16 * 1024 || end / 1000 > st.last_flush_ms + 500 {
        flush_state(st, false);
    }
}

pub fn flush() {
    if on() {
        with(|st| flush_state(st, false));
    }
}

pub fn path_op(op: &str, start_us: u64, path: &[u8], res: &str) {
    with(|st| line(st, start_us, op, core::str::from_utf8(path).unwrap_or("?"), res));
}

pub fn opened(start_us: u64, path: &[u8], flags: i32, res: Result<i32, i32>) {
    with(|st| {
        let p = core::str::from_utf8(path).unwrap_or("?");
        match res {
            Ok(fd) => {
                let fd_u = fd as usize;
                if st.fds.len() <= fd_u {
                    st.fds.resize(fd_u + 1, None);
                }
                st.fds[fd_u] = Some((String::from(p), 0));
                let mut e = String::new();
                let _ = write!(e, "fd {fd} flags {flags:#x}");
                line(st, start_us, "open", p, &e);
            }
            Err(e) => {
                let mut x = String::new();
                let _ = write!(x, "err {e}");
                line(st, start_us, "open", p, &x);
            }
        }
    });
}

pub fn read_bytes(fd: i32, n: usize) {
    with(|st| {
        if let Some(Some(e)) = st.fds.get_mut(fd as usize) {
            e.1 += n as u64;
        }
    });
}

pub fn fd_op(op: &str, start_us: u64, fd: i32, extra: &str) {
    with(|st| {
        let p = match st.fds.get(fd as usize) {
            Some(Some((p, _))) => p.clone(),
            _ => alloc::format!("fd{fd}"),
        };
        line(st, start_us, op, &p, extra);
    });
}

pub fn closed(start_us: u64, fd: i32) {
    with(|st| {
        let (p, bytes) = match st.fds.get_mut(fd as usize).and_then(|e| e.take()) {
            Some(e) => e,
            None => (alloc::format!("fd{fd}"), 0),
        };
        let mut e = String::new();
        let _ = write!(e, "read {bytes}");
        line(st, start_us, "close", &p, &e);
    });
}

/// Called right before the process image is replaced or the process ends.
pub fn flush_final() {
    if on() {
        with(|st| flush_state(st, false));
    }
}
