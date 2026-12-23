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

/// Run and remove the atexit handlers that live in (or were registered by) a DSO that is being
/// unloaded. Without this the handlers stay registered and `exit()` later jumps into unmapped
/// memory (servoshell: crash into the liborbital range from relibc_start_v1, #5).
pub unsafe fn __cxa_finalize_in_range(in_range: impl Fn(usize) -> bool) {
    let mut todo = Vec::new();
    {
        let mut funcs = CXA_ATEXIT_FUNCS.lock();
        for slot in funcs.iter_mut().rev() {
            if let Some(entry) = slot.as_ref()
                && (in_range(entry.func as usize) || in_range(entry.dso))
                && let Some(entry_to_run) = slot.take()
            {
                todo.push(entry_to_run);
            }
        }
        funcs.retain(Option::is_some);
    }
    // run without holding the lock: a handler may call atexit() itself
    for entry in todo {
        (entry.func)(entry.arg as *mut c_void);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __cxa_thread_atexit_impl(
    func: extern "C" fn(*mut c_void),
    obj: *mut c_void,
    dso: *mut c_void,
) {
    let entry = CxaThreadAtExitFunc { func, obj, dso };
    DTORS.borrow_mut().push(entry);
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
