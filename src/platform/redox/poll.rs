use crate::{
    error::{Errno, Result},
    header::{bits_sigset_t::sigset_t, errno, poll},
    platform::{Sys, types::c_int},
};
use alloc::vec::Vec;
use core::{cell::Cell, mem::size_of};
use redox_protocols::protocol::O_CLOEXEC;
use syscall::{Event, EventFlags, O_NONBLOCK};

/// SP3_POLLTRACE=1: one summary line per 2 s (diagnostic, OxAIde-OS/relibc#10).
mod trace {
    use core::fmt::Write;
    use core::sync::atomic::{AtomicU64, AtomicU8, Ordering::Relaxed};
    static MODE: AtomicU8 = AtomicU8::new(0); // 0 undecided, 1 off, 2 on
    pub static CALLS: AtomicU64 = AtomicU64::new(0);
    pub static ZERO_TO: AtomicU64 = AtomicU64::new(0);
    pub static RET0: AtomicU64 = AtomicU64::new(0);
    pub static RETN: AtomicU64 = AtomicU64::new(0);
    pub static STALE: AtomicU64 = AtomicU64::new(0);
    static LAST_NS: AtomicU64 = AtomicU64::new(0);

    pub fn on() -> bool {
        match MODE.load(Relaxed) {
            1 => false,
            2 => true,
            _ => {
                let mut on = false;
                unsafe {
                    if !crate::platform::environ.is_null() {
                        let mut e = crate::platform::environ;
                        while !(*e).is_null() {
                            let mut n = 0;
                            while *(*e).add(n) != 0 {
                                n += 1;
                            }
                            let b = core::slice::from_raw_parts(*e as *const u8, n);
                            if b.starts_with(b"SP3_POLLTRACE=") {
                                on = true;
                                break;
                            }
                            e = e.add(1);
                        }
                    }
                }
                MODE.store(if on { 2 } else { 1 }, Relaxed);
                on
            }
        }
    }

    pub fn maybe_print(fds: &[crate::header::poll::pollfd], timeout: i32) {
        let now = super::super::readiness::now_ns();
        let last = LAST_NS.load(Relaxed);
        if now.saturating_sub(last) < 2_000_000_000 {
            return;
        }
        if LAST_NS.compare_exchange(last, now, Relaxed, Relaxed).is_err() {
            return;
        }
        let mut buf = [0u8; 400];
        let mut w = Buf { b: &mut buf, n: 0 };
        let _ = write!(
            w,
            "SP3 polltrace pid {} calls {} timeout0 {} ret0 {} retN {} stale {} last timeout {} fds",
            <crate::platform::Sys as crate::platform::Pal>::getpid(),
            CALLS.swap(0, Relaxed),
            ZERO_TO.swap(0, Relaxed),
            RET0.swap(0, Relaxed),
            RETN.swap(0, Relaxed),
            STALE.swap(0, Relaxed),
            timeout
        );
        for p in fds.iter().take(6) {
            let _ = write!(w, " [{}:ev{:x}:rev{:x}]", p.fd, p.events, p.revents);
        }
        let _ = w.write_str("\n");
        let n = w.n;
        let _ = syscall::write(2, &buf[..n]);
    }

    struct Buf<'a> {
        b: &'a mut [u8],
        n: usize,
    }
    impl Write for Buf<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let k = s.len().min(self.b.len() - self.n);
            self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
            self.n += k;
            Ok(())
        }
    }
}

// TODO: close on thread exit?
// The cached queue is tagged with the pid that opened it. A forked child
// inherits the thread-local *and* the fd, so parent and child would share
// one kernel event queue and each could consume the other's readiness
// events, leaving one blocked forever (seen with sshd: the privsep child
// never woke for data on its connection while the monitor polled).
#[thread_local]
static CACHED_EVENT_FD: Cell<Option<(usize, crate::platform::types::pid_t)>> = Cell::new(None);

impl Sys {
    /// Wrapper to use epoll for poll
    /// poll() that drops stale readiness (see readiness.rs) and waits again for the remaining time.
    pub(crate) fn redox_poll(
        fds: &mut [poll::pollfd],
        timeout: c_int,
        sigmask: Option<&sigset_t>,
    ) -> Result<c_int> {
        let started = super::readiness::now_ns();
        let tr = trace::on();
        if tr {
            use core::sync::atomic::Ordering::Relaxed;
            trace::CALLS.fetch_add(1, Relaxed);
            if timeout == 0 {
                trace::ZERO_TO.fetch_add(1, Relaxed);
            }
        }
        loop {
            // Remaining time rounded UP to whole ms from a ns clock: 0 only once the deadline really passed
            // (a ms-floored clock ticking over made the first pass non-blocking, OxAIde-OS/relibc#8).
            let remaining = if timeout < 0 {
                timeout
            } else {
                let total = timeout as u64 * 1_000_000;
                let elapsed = super::readiness::now_ns().saturating_sub(started);
                if elapsed >= total {
                    0
                } else {
                    ((total - elapsed + 999_999) / 1_000_000) as c_int
                }
            };
            let n = Self::redox_poll_once(fds, remaining, sigmask)?;
            if n == 0 {
                if tr {
                    trace::RET0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    trace::maybe_print(fds, timeout);
                }
                return Ok(0);
            }
            let mut valid = 0;
            for pfd in fds.iter_mut() {
                if pfd.revents == 0 || pfd.fd < 0 {
                    continue;
                }
                let mut flags = EventFlags::empty();
                if pfd.revents & poll::POLLIN > 0 {
                    flags |= EventFlags::EVENT_READ;
                }
                if pfd.revents & poll::POLLOUT > 0 {
                    flags |= EventFlags::EVENT_WRITE;
                }
                let always = pfd.revents & (poll::POLLERR | poll::POLLHUP | poll::POLLNVAL) != 0;
                if !always && !super::readiness::currently_ready(pfd.fd as usize, flags) {
                    if tr {
                        trace::STALE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    }
                    pfd.revents = 0;
                } else {
                    valid += 1;
                }
            }
            if valid > 0 || remaining == 0 {
                if tr {
                    if valid > 0 {
                        trace::RETN.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    } else {
                        trace::RET0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    }
                    trace::maybe_print(fds, timeout);
                }
                return Ok(valid);
            }
            if tr {
                trace::maybe_print(fds, timeout);
            }
            // only stale events were reported: poll again for the remaining time
        }
    }

    fn redox_poll_once(
        fds: &mut [poll::pollfd],
        timeout: c_int,
        sigmask: Option<&sigset_t>,
    ) -> Result<c_int> {
        let event_map = [
            (poll::POLLIN, EventFlags::EVENT_READ),
            (poll::POLLOUT, EventFlags::EVENT_WRITE),
            (poll::POLLERR, EventFlags::EVENT_ERR),
            (poll::POLLHUP, EventFlags::EVENT_HUP),
            // TODO: EventFlags::EVENT_NVAL
            (poll::POLLNVAL, EventFlags::from_bits_retain(16)),
            // TODO: 5 remaining poll flags...
        ];

        let pid = <Sys as crate::platform::Pal>::getpid();
        let ep_fd = match CACHED_EVENT_FD.get() {
            Some((fd, owner)) if owner == pid => fd,
            stale => {
                if let Some((inherited, _)) = stale {
                    // Drop this process's reference to the parent's queue.
                    let _ = redox_rt::sys::close(inherited);
                }
                let ep =
                    redox_rt::sys::open_into_upper("/scheme/event", syscall::O_RDWR | O_CLOEXEC)?;
                CACHED_EVENT_FD.set(Some((ep, pid)));
                ep
            }
        };

        let mut valid_count = 0;
        for pfd in fds.iter_mut() {
            pfd.revents = 0;
            if pfd.fd >= 0 {
                valid_count += 1;
            }
        }

        let total_capacity = (valid_count + 1) * 2;

        let mut stack_buf = [Event::default(); 64];
        let mut heap_buf = Vec::new();

        let buf_slice = if total_capacity <= 64 {
            &mut stack_buf[..total_capacity]
        } else {
            heap_buf.resize(total_capacity, Event::default());
            &mut heap_buf[..]
        };

        let mut input_idx = 0;
        for (original_idx, pfd) in fds.iter().enumerate() {
            if pfd.fd < 0 {
                continue;
            }

            let mut flags = EventFlags::empty();
            for (p, ep) in &event_map[..2] {
                if pfd.events & p > 0 {
                    flags |= *ep;
                }
            }

            buf_slice[input_idx] = Event {
                id: pfd.fd as usize,
                flags,
                data: original_idx,
            };
            input_idx += 1;
        }

        if timeout >= 0 {
            buf_slice[input_idx] = Event {
                id: syscall::EVENT_TIMEOUT_ID,
                flags: EventFlags::EVENT_READ,
                data: timeout as usize,
            };
            input_idx += 1;
        }

        let read_flags = if timeout == 0 { O_NONBLOCK as u64 } else { 0 };
        let write_len = input_idx * size_of::<Event>();

        let metadata = [0, write_len as u64, read_flags];
        let payload_ptr = buf_slice.as_mut_ptr().cast::<u8>();
        let payload_len = core::mem::size_of_val(buf_slice);

        let callback = || {
            redox_rt::sys::sys_call_rw(
                ep_fd,
                unsafe { core::slice::from_raw_parts_mut(payload_ptr, payload_len) },
                syscall::CallFlags::empty(),
                &metadata,
            )
        };

        let bytes_read = match if let Some(sigmask) = sigmask {
            let allowset = !*sigmask;
            redox_rt::signal::callback_or_signal_async(allowset, callback)
        } else {
            callback()
        } {
            Ok(b) => b,
            Err(err) => {
                if err.errno == errno::EBADF {
                    CACHED_EVENT_FD.set(None);
                }
                return Err(Errno(err.errno));
            }
        };

        let event_read = bytes_read / size_of::<Event>();
        let event_buf = &buf_slice[input_idx..input_idx + event_read];
        let mut count = 0;

        for event in event_buf {
            if event.id == syscall::EVENT_TIMEOUT_ID {
                continue;
            }

            let original_idx = event.data;
            if let Some(pfd) = fds.get_mut(original_idx) {
                for (p, ep) in &event_map {
                    if event.flags.contains(*ep) {
                        pfd.revents |= *p;
                    }
                }

                if pfd.revents > 0 {
                    count += 1;
                }
            }
        }

        Ok(count as c_int)
    }
}
