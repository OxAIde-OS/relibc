use crate::platform::types::{c_int, c_void};
use alloc::vec::Vec;
use core::cell::RefCell;
use spin::Mutex;

#[derive(Clone, Copy)]
struct CxaAtExitFunc {
    func: extern "C" fn(*mut c_void),
    arg: usize,
    dso: usize,
}

#[derive(Clone, Copy)]
struct CxaThreadAtExitFunc {
    func: extern "C" fn(*mut c_void),
    obj: *mut c_void,
    dso: *mut c_void,
}

static CXA_ATEXIT_FUNCS: Mutex<Vec<Option<CxaAtExitFunc>>> = Mutex::new(Vec::new());
#[thread_local]
static DTORS: RefCell<Vec<CxaThreadAtExitFunc>> = RefCell::new(Vec::new());

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __cxa_atexit(
    func: Option<extern "C" fn(*mut c_void)>,
    arg: *mut c_void,
    dso: *mut c_void,
) -> c_int {
    let Some(func) = func else {
        return 0;
    };

    let entry = CxaAtExitFunc {
        func,
        arg: arg as usize,
        dso: dso as usize,
    };

    let mut funcs = CXA_ATEXIT_FUNCS.lock();

    for slot in funcs.iter_mut() {
        if slot.is_none() {
            *slot = Some(entry);
            return 0;
        }
    }

    // No empty slots
    funcs.push(Some(entry));
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __cxa_finalize(dso: *mut c_void) {
    let mut funcs = CXA_ATEXIT_FUNCS.lock();

    let dso_usize = dso as usize;

    for slot in funcs.iter_mut().rev() {
        if let Some(entry) = slot.as_ref()
            && (dso.is_null() || entry.dso == dso_usize)
            && let Some(entry_to_run) = slot.take()
        {
            (entry_to_run.func)(entry_to_run.arg as *mut c_void);
        }
    }

    // clean up remaining list
    if dso.is_null() {
        funcs.clear();
    } else {
        funcs.retain(Option::is_some);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __cxa_thread_atexit_impl(
    func: extern "C" fn(*mut c_void),
    obj: *mut c_void,
    dso: *mut c_void,
) {
    let entry = CxaThreadAtExitFunc { func, obj, dso };
    // Never allocate while DTORS is borrowed: the allocator may itself
    // register a thread-local destructor and re-enter here, which panicked
    // with "RefCell already borrowed" (uutils rm/mkdir at boot). Grow into a
    // spare vector with no borrow held, then swap it in.
    let mut spare: Vec<CxaThreadAtExitFunc> = Vec::new();
    loop {
        let mut dtors = DTORS.borrow_mut();
        if dtors.len() < dtors.capacity() {
            dtors.push(entry);
            drop(dtors);
            return;
        }
        if spare.capacity() > dtors.len() {
            // Fits without allocating: move the entries over and swap.
            spare.extend(dtors.drain(..));
            spare.push(entry);
            core::mem::swap(&mut *dtors, &mut spare);
            drop(dtors);
            // `spare` now holds the old, empty buffer; freed unborrowed.
            return;
        }
        let want = dtors.len().saturating_mul(2).max(4);
        drop(dtors);
        spare = Vec::with_capacity(want);
    }
}

// called internally
pub unsafe fn __cxa_thread_finalize() {
    // Release the borrow before each call: a destructor may register another
    // one (Rust std's TLS teardown does), which would panic with "RefCell
    // already borrowed" if the list stayed borrowed.
    loop {
        let entry = DTORS.borrow_mut().pop();
        let Some(entry) = entry else { break };
        (entry.func)(entry.obj);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _ITM_deregisterTMCloneTable(_ptr: *mut c_void) {
    // No-op
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _ITM_registerTMCloneTable(_ptr: *mut c_void, _len: usize) {
    // No-op
}
