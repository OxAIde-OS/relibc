use core::{
    alloc::{GlobalAlloc, Layout},
    cell::SyncUnsafeCell,
    cmp,
    mem::align_of,
    ptr::{copy_nonoverlapping, write_bytes},
};

mod sys;
use super::types::{c_void, max_align_t, size_t};
use crate::{ALLOCATOR, sync::Mutex};
use dlmalloc::DlmallocCApi;

pub type Dlmalloc = DlmallocCApi<sys::System>;

#[expect(clippy::declare_interior_mutable_const)]
pub const NEWALLOCATOR: Allocator = Allocator::new();

pub struct Allocator(SyncUnsafeCell<Mutex<Dlmalloc>>);

impl Allocator {
    #[expect(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self(SyncUnsafeCell::new(Mutex::new(Dlmalloc::new(
            sys::System::new(),
        ))))
    }

    pub fn get(&self) -> *const Mutex<Dlmalloc> {
        self.0.get()
    }
}

unsafe impl GlobalAlloc for Allocator {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= align_of::<max_align_t>() {
            unsafe { (*self.get()).lock().malloc(layout.size()) }
        } else {
            unsafe { (*self.get()).lock().memalign(layout.align(), layout.size()) }
        }
    }

    #[inline]
    #[expect(
        unused_variables,
        reason = "Layout part of GlobalAlloc trait but Dlmalloc free() doesn't require it"
    )]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { (*self.get()).lock().free(ptr) }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { self.alloc(layout) };
        if !ptr.is_null() && unsafe { (*self.get()).lock().calloc_must_clear(ptr) } {
            unsafe { write_bytes(ptr, 0, layout.size()) };
        }
        ptr
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if layout.align() <= align_of::<max_align_t>() {
            unsafe { (*self.get()).lock().realloc(ptr, new_size) }
        } else {
            let new =
                unsafe { self.alloc(Layout::from_size_align_unchecked(new_size, layout.align())) };
            let old_size = layout.size();

            if !new.is_null() {
                let size = cmp::min(old_size, new_size);
                unsafe { copy_nonoverlapping(ptr, new, size) };
            }

            unsafe { (*self.get()).lock().free(ptr) };

            new
        }
    }
}

// ---- heap checking mode (debug test branch): redzones, poison on free, quarantine ----
const HDR: usize = 32;
const TAIL: usize = 16;
const LIVE: usize = 0x4C49_5645_4C49_5645;
const FREED: usize = 0x4652_4545_4652_4545;
const QUARANTINE_BYTES: usize = 96 << 20;
const QUARANTINE_SLOTS: usize = 1 << 16;

struct Quarantine {
    ring: [usize; QUARANTINE_SLOTS], // user pointers
    head: usize,
    tail: usize,
    bytes: usize,
}
static QUAR: Mutex<Quarantine> = Mutex::new(Quarantine {
    ring: [0; QUARANTINE_SLOTS],
    head: 0,
    tail: 0,
    bytes: 0,
});

fn report(msg: &str, p: usize, extra: usize) -> ! {
    let mut buf = [0u8; 160];
    let mut n = 0;
    let mut put = |bytes: &[u8], buf: &mut [u8; 160], n: &mut usize| {
        for &b in bytes {
            if *n < buf.len() {
                buf[*n] = b;
                *n += 1;
            }
        }
    };
    let hex = |mut v: usize, out: &mut [u8; 18]| {
        out[0] = b'0';
        out[1] = b'x';
        for i in 0..16 {
            let d = ((v >> 60) & 0xF) as u8;
            out[2 + i] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
            v <<= 4;
        }
    };
    let mut h = [0u8; 18];
    put(b"HEAPCHECK: ", &mut buf, &mut n);
    put(msg.as_bytes(), &mut buf, &mut n);
    put(b" ptr=", &mut buf, &mut n);
    hex(p, &mut h);
    put(&h, &mut buf, &mut n);
    put(b" info=", &mut buf, &mut n);
    hex(extra, &mut h);
    put(&h, &mut buf, &mut n);
    put(b"\n", &mut buf, &mut n);
    let _ = <crate::platform::Sys as crate::platform::Pal>::write(2, &buf[..n]);
    unsafe { core::intrinsics::abort() }
}

unsafe fn raw_alloc_align(size: usize, align: usize) -> *mut c_void {
    let align = cmp::max(align, 16);
    let h = cmp::max(HDR, align);
    let total = match h.checked_add(size).and_then(|v| v.checked_add(TAIL)) {
        Some(t) => t,
        None => return core::ptr::null_mut(),
    };
    let base: *mut u8 = unsafe { (*ALLOCATOR.get()).lock().memalign(align, total) };
    if base.is_null() {
        return core::ptr::null_mut();
    }
    let user = unsafe { base.add(h) };
    unsafe {
        let hd = user.sub(HDR) as *mut usize;
        hd.write(base as usize);
        hd.add(1).write(size);
        hd.add(2).write(LIVE);
        hd.add(3).write(h);
        write_bytes(user.add(size), 0xFC, TAIL);
        write_bytes(user, 0xAB, size);
    }
    user.cast()
}

unsafe fn check_block(user: *mut u8, what: &str) -> (usize, usize, usize) {
    let hd = unsafe { user.sub(HDR) } as *mut usize;
    let (base, size, magic, h) =
        unsafe { (hd.read(), hd.add(1).read(), hd.add(2).read(), hd.add(3).read()) };
    if magic == FREED {
        report("double free / use after free", user as usize, size);
    }
    if magic != LIVE {
        report("invalid pointer or header overwritten", user as usize, magic);
    }
    if base.wrapping_add(h) != user as usize {
        report("header corrupt (base)", user as usize, base);
    }
    let tail = unsafe { user.add(size) };
    for i in 0..TAIL {
        if unsafe { *tail.add(i) } != 0xFC {
            report(what, user as usize, size.wrapping_shl(8) | i);
        }
    }
    (base, size, h)
}

unsafe fn real_free(user: *mut u8) {
    // verify the poison is intact (detects writes after free), then release
    let hd = unsafe { user.sub(HDR) } as *mut usize;
    let (base, size) = unsafe { (hd.read(), hd.add(1).read()) };
    for i in 0..size {
        if unsafe { *user.add(i) } != 0xDD {
            report("write after free", user as usize, i);
        }
    }
    for i in 0..TAIL {
        if unsafe { *user.add(size + i) } != 0xFC {
            report("overflow after free", user as usize, i);
        }
    }
    unsafe { (*ALLOCATOR.get()).lock().free(base as *mut u8) }
}

pub unsafe fn alloc(size: size_t) -> *mut c_void {
    unsafe { raw_alloc_align(size, 16) }
}

pub unsafe fn alloc_align(size: size_t, alignment: size_t) -> *mut c_void {
    unsafe { raw_alloc_align(size, alignment) }
}

pub unsafe fn realloc(ptr: *mut c_void, size: size_t) -> *mut c_void {
    if ptr.is_null() {
        return unsafe { alloc(size) };
    }
    let (_, old, _) = unsafe { check_block(ptr.cast(), "heap overflow (realloc)") };
    let new = unsafe { alloc(size) };
    if !new.is_null() {
        unsafe { copy_nonoverlapping(ptr.cast::<u8>(), new.cast::<u8>(), cmp::min(old, size)) };
        unsafe { free(ptr) };
    }
    new
}

pub unsafe fn free(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    let user = ptr.cast::<u8>();
    let (_, size, _) = unsafe { check_block(user, "heap overflow (free)") };
    unsafe {
        write_bytes(user, 0xDD, size);
        (user.sub(HDR) as *mut usize).add(2).write(FREED);
    }
    let mut q = QUAR.lock();
    let slot = q.head % QUARANTINE_SLOTS;
    q.ring[slot] = user as usize;
    q.head += 1;
    q.bytes += size;
    while q.bytes > QUARANTINE_BYTES || q.head - q.tail >= QUARANTINE_SLOTS {
        let t = q.tail % QUARANTINE_SLOTS;
        let old = q.ring[t] as *mut u8;
        q.tail += 1;
        let osz = unsafe { (old.sub(HDR) as *mut usize).add(1).read() };
        q.bytes -= osz;
        unsafe { real_free(old) };
    }
}

pub unsafe fn alloc_usable_size(ptr: *mut c_void) -> size_t {
    if ptr.is_null() {
        return 0;
    }
    unsafe { check_block(ptr.cast(), "heap overflow (usable_size)").1 }
}

/// Take the heap lock for a `fork` (see platform::redox fork). Pair with `unlock_after_fork` in both parent and child.
pub unsafe fn lock_for_fork() {
    unsafe { QUAR.manual_lock() };
    unsafe { (*ALLOCATOR.get()).manual_lock() };
}

pub unsafe fn unlock_after_fork() {
    unsafe { (*ALLOCATOR.get()).manual_unlock() };
    unsafe { QUAR.manual_unlock() };
}
