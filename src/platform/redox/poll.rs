use crate::{
    cxa,
    error::{Errno, Result},
    header::{bits_sigset_t::sigset_t, errno, poll},
    platform::{Sys, types::c_int},
};
use alloc::vec::Vec;
use core::{cell::Cell, ffi::c_void, mem::size_of, ptr};
use redox_protocols::protocol::O_CLOEXEC;
use syscall::{Event, EventFlags, O_NONBLOCK};

// The cached queue is tagged with the pid that opened it. A forked child inherits the thread-local
// *and* the fd; upstream's atfork child handler closes it, and the tag is a second guard so parent
// and child never share one kernel event queue (seen with sshd: the privsep child never woke for
// data on its connection while the monitor polled).
#[thread_local]
static CACHED_EVENT_FD: Cell<Option<(usize, crate::platform::types::pid_t)>> = Cell::new(None);

extern "C" fn destruct_poll_event2(_: *mut c_void) {
    if let Some((fd, _)) = CACHED_EVENT_FD.take()
        && let Err(e) = redox_rt::sys::close(fd)
    {
        log::warn!("destruct_poll_event({}) did not succeed: {e:?}", fd);
    }
}

extern "C" fn destruct_poll_event() {
    if let Some((fd, _)) = CACHED_EVENT_FD.take()
        && let Err(e) = redox_rt::sys::close(fd)
    {
        log::warn!("destruct_poll_event({}) did not succeed: {e:?}", fd);
    }
}

impl Sys {
    /// Wrapper to use epoll for poll
    /// poll() that drops stale readiness (see readiness.rs) and waits again for the remaining time.
    pub(crate) fn redox_poll(
        fds: &mut [poll::pollfd],
        timeout: c_int,
        sigmask: Option<&sigset_t>,
    ) -> Result<c_int> {
        let started = super::readiness::now_ns();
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
                    pfd.revents = 0;
                } else {
                    valid += 1;
                }
            }
            if valid > 0 || remaining == 0 {
                return Ok(valid);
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
            (poll::POLLNVAL, EventFlags::EVENT_NVAL),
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
                cxa::__cxa_thread_atexit_impl(
                    destruct_poll_event2,
                    ptr::null_mut(),
                    ptr::null_mut(),
                );
                crate::header::pthread::pthread_atfork(None, None, Some(destruct_poll_event));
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

            let fd = pfd.fd as usize;
            if let Some(existing) = buf_slice[..input_idx].iter_mut().find(|e| e.id == fd) {
                // unlike epoll, poll allows two entries using the same fd
                existing.flags |= flags;
                existing.data = fds.len();
            } else {
                buf_slice[input_idx] = Event {
                    id: fd,
                    flags,
                    data: original_idx,
                };
                input_idx += 1;
            }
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
        let always_mask = poll::POLLERR | poll::POLLHUP | poll::POLLNVAL;
        let mut count = 0;

        let mut apply = |pfd: &mut poll::pollfd, flags: EventFlags| {
            let was_empty = pfd.revents == 0;
            let allowed = pfd.events | always_mask;
            for (p, ep) in &event_map {
                if (allowed & p) != 0 && flags.contains(*ep) {
                    pfd.revents |= *p;
                }
            }
            if was_empty && pfd.revents != 0 {
                count += 1;
            }
        };

        for event in event_buf {
            if event.id == syscall::EVENT_TIMEOUT_ID {
                continue;
            }

            let original_idx = event.data;
            if let Some(pfd) = fds.get_mut(original_idx) {
                apply(pfd, event.flags);
            } else {
                for pfd in fds.iter_mut() {
                    if pfd.fd >= 0 && pfd.fd as usize == event.id {
                        apply(pfd, event.flags);
                    }
                }
            }
        }

        Ok(count as c_int)
    }
}
