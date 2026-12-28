//! Exact readiness validation for epoll/poll on Redox (old-tracker#17).
//!
//! Redox event queues are edge-style: a scheme posts EVENT_READ per write and the event stays queued
//! even if ANOTHER reader (thread or process) drained the data before the waiter looked. epoll_wait()
//! and poll() then report readiness for an empty socket. Consumers written for level-triggered Linux
//! semantics (libwayland's multi-reader `prepare_read`/`read_events`, calloop, polling, mio) then block
//! or spin on a spurious wake-up.
//!
//! For file descriptors of schemes whose `fevent` reports exact readiness (the unix-domain socket
//! schemes of udsd) an event is therefore confirmed against the scheme's CURRENT state before it is
//! returned: register the fd on a private scratch queue (the kernel asks the scheme for its current
//! flags on registration and triggers if ready), read non-blockingly, unregister. Other schemes are
//! returned unchanged.

use core::cell::Cell;
use redox_protocols::protocol::O_CLOEXEC;
use syscall::{Event, EventFlags, O_NONBLOCK, O_RDWR};

use crate::{
    header::time::{CLOCK_MONOTONIC, timespec},
    out::Out,
    platform::{Pal, Sys, types::pid_t},
};

#[thread_local]
static SCRATCH_QUEUE: Cell<Option<(usize, pid_t)>> = Cell::new(None);

/// Monotonic time in nanoseconds.
pub(crate) fn now_ns() -> u64 {
    let mut ts = timespec::default();
    let _ = <Sys as Pal>::clock_gettime(CLOCK_MONOTONIC, Out::from_mut(&mut ts));
    (ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64
}

/// Monotonic time in milliseconds.
pub(crate) fn now_ms() -> u64 {
    let mut ts = timespec::default();
    let _ = <Sys as Pal>::clock_gettime(CLOCK_MONOTONIC, Out::from_mut(&mut ts));
    (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
}

fn has_exact_fevent(fd: usize) -> bool {
    let mut buf = [0u8; 48];
    match syscall::fpath(fd, &mut buf) {
        Ok(n) => {
            let p = &buf[..n.min(buf.len())];
            const NEEDLES: [&[u8]; 2] = [b"uds_stream", b"uds_dgram"];
            NEEDLES
                .iter()
                .any(|needle| p.windows(needle.len()).any(|w| w == *needle))
        }
        Err(_) => false,
    }
}

fn scratch_queue() -> Option<usize> {
    let pid = <Sys as Pal>::getpid();
    match SCRATCH_QUEUE.get() {
        Some((fd, owner)) if owner == pid => Some(fd),
        stale => {
            if let Some((inherited, _)) = stale {
                let _ = redox_rt::sys::close(inherited);
            }
            let fd = redox_rt::sys::open_into_upper(
                "/scheme/event",
                O_RDWR | O_CLOEXEC | O_NONBLOCK,
            )
            .ok()?;
            SCRATCH_QUEUE.set(Some((fd, pid)));
            Some(fd)
        }
    }
}

/// Is `fd` CURRENTLY ready for any of the READ/WRITE bits in `flags`? Unknown => true (never drops
/// an event for a scheme that does not provide exact readiness).
pub(crate) fn currently_ready(fd: usize, flags: EventFlags) -> bool {
    if flags.intersects(EventFlags::EVENT_HUP | EventFlags::EVENT_ERR) {
        return true;
    }
    // A unix socket is always write-ready (udsd reports EVENT_WRITE whenever connected). Validating a WRITE
    // event through the scratch queue would also re-trigger the caller's own queue (the kernel triggers every
    // queue registered for the file when a registration is written) and so generate the next event to
    // validate: a self-sustaining storm. Only READ events can be stale.
    if flags.contains(EventFlags::EVENT_WRITE) {
        return true;
    }
    let want = flags & EventFlags::EVENT_READ;
    if want.is_empty() || !has_exact_fevent(fd) {
        return true;
    }
    let Some(q) = scratch_queue() else {
        return true;
    };

    let mut ev = [Event::default(); 4];
    let bytes = |e: &mut [Event]| unsafe {
        core::slice::from_raw_parts_mut(
            e.as_mut_ptr().cast::<u8>(),
            e.len() * core::mem::size_of::<Event>(),
        )
    };
    // Drop leftovers from an earlier registration of this scratch queue.
    while matches!(syscall::read(q, bytes(&mut ev)), Ok(n) if n > 0) {}

    let reg = Event {
        id: fd,
        flags: want,
        data: 0,
    };
    let reg_bytes = unsafe {
        core::slice::from_raw_parts(
            (&reg as *const Event).cast::<u8>(),
            core::mem::size_of::<Event>(),
        )
    };
    if syscall::write(q, reg_bytes).is_err() {
        return true;
    }
    let ready = match syscall::read(q, bytes(&mut ev)) {
        Ok(n) => n >= core::mem::size_of::<Event>(),
        Err(_) => false,
    };
    let unreg = Event {
        id: fd,
        flags: EventFlags::empty(),
        data: 0,
    };
    let unreg_bytes = unsafe {
        core::slice::from_raw_parts(
            (&unreg as *const Event).cast::<u8>(),
            core::mem::size_of::<Event>(),
        )
    };
    let _ = syscall::write(q, unreg_bytes);
    while matches!(syscall::read(q, bytes(&mut ev)), Ok(n) if n > 0) {}
    ready
}
