//! DRM ioctls on a GPU render node served by a Redox GPU daemon
//! (`/scheme/gpu.*`, e.g. i915d's `/scheme/gpu.i915/renderD128`).
//!
//! Wire format (v1, shared with the daemon): a scheme call with
//! `metadata[0]` = the Linux ioctl command; the payload is the ioctl struct
//! followed by the arrays it points to. Pointer fields carry offsets into the
//! payload (0 = NULL), the arrays' own pointer fields likewise (nested). The
//! daemon writes results into the same payload; they are copied back to the
//! caller's struct and arrays, with the caller's pointers restored. The
//! layouts are in gpu_layouts.rs, the same file as the daemon's.

use alloc::vec::Vec;
use core::slice;

use crate::{
    error::{Errno, Result},
    header::errno::{EINVAL, ENOTTY},
    platform::types::{c_int, c_ulong, c_void},
};

#[allow(dead_code)]
mod layouts {
    include!("gpu_layouts.rs");
}
use layouts::{Count, MAX_ARRAY, MAX_CHAIN, Ptr};

/// Layout tables of drivers other than i915 and the generic DRM core/syncobj table that every driver falls
/// back to (daemon side: the drm-render crate). The i915 table stays in `layouts`.
mod other {
    use super::layouts::{Count, Layout, Ptr};
    const fn p(at: usize, count: Count, elem: usize, nested: &'static [Ptr]) -> Ptr {
        Ptr { at, count, elem, nested }
    }
    const fn l(nr: u8, size: usize, ptrs: &'static [Ptr]) -> Layout {
        Layout { nr, size, ptrs }
    }
    pub mod generic {
        use super::*;
        include!("gpu_layouts_generic.rs");
    }
    pub mod nouveau {
        use super::*;
        include!("gpu_layouts_nouveau.rs");
    }
}

/// The driver of a render node: `name` of `/scheme/gpu.<name>/renderD<N>`.
fn driver_name(fd: c_int, buf: &mut [u8; 64]) -> &[u8] {
    let n = syscall::fpath(fd as usize, buf).map(|n| n.min(64)).unwrap_or(0);
    let p = &buf[..n];
    let rest = p.strip_prefix(b"/scheme/gpu.").or_else(|| p.strip_prefix(b"gpu.")).unwrap_or(&[]);
    let end = rest.iter().position(|&c| c == b'/').unwrap_or(rest.len());
    &rest[..end]
}

/// DRM_NOUVEAU_NVIF (DRM_COMMAND_BASE + 7): variable-size, no pointers inside; sent opaque and read-write at the
/// size the command carries. The table is keyed by (nr, size), so this one is a case of its own.
const NOUVEAU_NVIF: u8 = 0x47;
static NVIF_LAYOUT: layouts::Layout = layouts::Layout { nr: NOUVEAU_NVIF, size: 0, ptrs: &[] };

/// The layout of ioctl `nr`/`size` on a render node of `driver`: the driver's own table first, then the generic
/// one. An unknown driver gets only the generic table.
fn lookup(driver: &[u8], nr: u8, size: usize) -> Option<&'static layouts::Layout> {
    if driver == b"nouveau" && nr == NOUVEAU_NVIF {
        return Some(&NVIF_LAYOUT);
    }
    let own = match driver {
        b"i915" => layouts::layout(nr, size),
        b"nouveau" => other::nouveau::LAYOUTS.iter().find(|l| l.nr == nr && l.size == size),
        _ => None,
    };
    own.or_else(|| other::generic::LAYOUTS.iter().find(|l| l.nr == nr && l.size == size))
}

/// Whether `fd` is a render node served by a Redox GPU daemon.
pub fn is_render_node(fd: c_int) -> bool {
    let mut buf = [0u8; 64];
    match syscall::fpath(fd as usize, &mut buf) {
        Ok(n) => {
            let p = &buf[..n.min(buf.len())];
            p.starts_with(b"/scheme/gpu.") || p.starts_with(b"gpu.")
        }
        Err(_) => false,
    }
}

/// For a render node `/scheme/gpu.*/renderD<N>`: N, the DRM minor. Redox
/// stat has no st_rdev; fstat reports these as character devices with
/// makedev(226, N) so libdrm and Mesa find and classify them as on Linux.
pub fn render_minor(fd: usize) -> Option<u32> {
    let mut buf = [0u8; 64];
    let n = syscall::fpath(fd, &mut buf).ok()?.min(buf.len());
    let p = &buf[..n];
    if !(p.starts_with(b"/scheme/gpu.") || p.starts_with(b"gpu.")) {
        return None;
    }
    let i = p.windows(7).rposition(|w| w == b"renderD")? + 7;
    core::str::from_utf8(&p[i..]).ok()?.parse().ok()
}

/// The DRM character-device major number on Linux.
pub const DRM_MAJOR: u64 = 226;

fn rd(p: &[u8], at: usize, n: usize) -> u64 {
    let mut b = [0u8; 8];
    b[..n].copy_from_slice(&p[at..at + n]);
    u64::from_le_bytes(b)
}

fn wr64(p: &mut [u8], at: usize, v: u64) {
    p[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// One array copied in: the caller's address, its place in the payload, and
/// the payload field that points at it.
struct Copied {
    user: *mut u8,
    off: usize,
    len: usize,
    field: usize,
}

/// Append `len` bytes from `user` to the payload and point `field` at them.
fn append(payload: &mut Vec<u8>, field: usize, user: *mut u8, len: usize, copied: &mut Vec<Copied>) -> Result<usize> {
    if len > MAX_ARRAY || payload.len() + len > MAX_ARRAY {
        return Err(Errno(EINVAL));
    }
    let off = (payload.len() + 7) & !7;
    payload.resize(off, 0);
    payload.extend_from_slice(unsafe { slice::from_raw_parts(user, len) });
    wr64(payload, field, off as u64);
    copied.push(Copied { user, off, len, field });
    Ok(off)
}

/// Copy the arrays of the struct (or element) at `base` in the payload,
/// rewriting its pointer fields to payload offsets.
fn pack(payload: &mut Vec<u8>, base: usize, ptrs: &[Ptr], copied: &mut Vec<Copied>) -> Result<()> {
    for p in ptrs {
        let field = base + p.at;
        let user = rd(payload, field, 8) as *mut u8;
        if user.is_null() {
            continue;
        }
        let count = match p.count {
            Count::Fixed(n) => n,
            Count::U32At(at) => rd(payload, base + at, 4) as usize,
            Count::U64At(at) => rd(payload, base + at, 8) as usize,
            Count::Chain(exts) => {
                // i915_user_extension: next_extension at 0, name at 8.
                let (mut field, mut user) = (field, user);
                for n in 0.. {
                    if n == MAX_CHAIN {
                        return Err(Errno(EINVAL));
                    }
                    let name = unsafe { (user.add(8) as *const u32).read_unaligned() };
                    let ext = exts.iter().find(|e| e.name == name).ok_or(Errno(EINVAL))?;
                    let off = append(payload, field, user, ext.size, copied)?;
                    pack(payload, off, ext.nested, copied)?;
                    let next = rd(payload, off, 8) as *mut u8;
                    if next.is_null() {
                        break;
                    }
                    (field, user) = (off, next);
                }
                continue;
            }
        };
        // A zero count leaves the field alone: it may be an immediate.
        if count == 0 {
            continue;
        }
        let len = count.checked_mul(p.elem).ok_or(Errno(EINVAL))?;
        let off = append(payload, field, user, len, copied)?;
        for i in 0..count {
            pack(payload, off + i * p.elem, p.nested, copied)?;
        }
    }
    Ok(())
}

/// Copy `src` to `dst` only where it differs: input-only arrays may be in
/// read-only memory.
unsafe fn write_changed(dst: *mut u8, src: &[u8]) {
    let cur = unsafe { slice::from_raw_parts(dst as *const u8, src.len()) };
    if cur != src {
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
    }
}

/// Handle <-> fd ioctls: PRIME_HANDLE_TO_FD / PRIME_FD_TO_HANDLE (struct
/// drm_prime_handle, 12 bytes) and SYNCOBJ_HANDLE_TO_FD / FD_TO_HANDLE
/// (struct drm_syncobj_handle, 16 bytes); flags at 4, fd at 8 in both.
/// Export dups the render fd with buf = cmd + struct: the daemon returns the
/// buffer or fence as a new fd of its scheme, which can be passed to other
/// processes. Import is a call on [render fd, that fd].
unsafe fn fd_ioctl(fd: c_int, request: c_ulong, out: *mut c_void, size: usize, export: bool) -> Result<c_int> {
    let data = unsafe { slice::from_raw_parts_mut(out as *mut u8, size) };
    if export {
        let mut buf = Vec::with_capacity(8 + size);
        buf.extend_from_slice(&(request as u64).to_ne_bytes());
        buf.extend_from_slice(data);
        let new_fd = redox_rt::sys::dup(fd as usize, &buf)?;
        let flags = u32::from_ne_bytes(data[4..8].try_into().unwrap());
        // DRM_CLOEXEC is O_CLOEXEC (prime) / the same bit for syncobjs.
        if flags & crate::header::fcntl::O_CLOEXEC as u32 != 0 {
            let _ = redox_rt::sys::fcntl(new_fd, redox_protocols::protocol::F_SETFD, crate::header::fcntl::FD_CLOEXEC as usize);
        }
        data[8..12].copy_from_slice(&(new_fd as i32).to_ne_bytes());
    } else {
        let other = i32::from_ne_bytes(data[8..12].try_into().unwrap());
        if other < 0 {
            return Err(Errno(crate::header::errno::EBADF));
        }
        let mut payload = data.to_vec();
        redox_rt::sys::sys_call_rw(&[fd as usize, other as usize][..], &mut payload, syscall::CallFlags::empty(), &[request as u64])?;
        unsafe { write_changed(out as *mut u8, &payload) };
    }
    Ok(0)
}

pub unsafe fn ioctl(fd: c_int, request: c_ulong, out: *mut c_void) -> Result<c_int> {
    let nr = (request & 0xff) as u8;
    let size = ((request >> 16) & 0x3fff) as usize;
    match (nr, size) {
        (0x2d, 12) | (0xc1, 16) if !out.is_null() => return unsafe { fd_ioctl(fd, request, out, size, true) },
        (0x2e, 12) | (0xc2, 16) if !out.is_null() => return unsafe { fd_ioctl(fd, request, out, size, false) },
        _ => {}
    }
    let mut name = [0u8; 64];
    let Some(layout) = lookup(driver_name(fd, &mut name), nr, size) else {
        return Err(Errno(ENOTTY));
    };
    if out.is_null() {
        return Err(Errno(EINVAL));
    }
    let mut payload = Vec::with_capacity(size + 256);
    payload.extend_from_slice(unsafe { slice::from_raw_parts(out as *const u8, size) });
    let mut copied = Vec::new();
    pack(&mut payload, 0, layout.ptrs, &mut copied)?;
    redox_rt::sys::sys_call_rw(fd as usize, &mut payload, syscall::CallFlags::empty(), &[request as u64])?;
    // Put the caller's pointers back, then copy results out.
    for c in &copied {
        wr64(&mut payload, c.field, c.user as u64);
    }
    for c in &copied {
        unsafe { write_changed(c.user, &payload[c.off..c.off + c.len]) };
    }
    unsafe { write_changed(out as *mut u8, &payload[..size]) };
    Ok(0)
}
