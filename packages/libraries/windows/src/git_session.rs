//! Minimal Windows primitives for the foreground Git session broker.
use super::{CloseHandle, FreeLibrary, GetCurrentProcess, GetProcAddress};
use core::ffi::c_void;
use core::ptr::NonNull;

unsafe extern "system" {
    fn VirtualAlloc(address: *mut c_void, size: usize, typ: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(address: *mut c_void, size: usize, typ: u32) -> i32;
    fn VirtualLock(address: *mut c_void, size: usize) -> i32;
    fn VirtualUnlock(address: *mut c_void, size: usize) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn LoadLibraryExA(name: *const i8, file: *mut c_void, flags: u32) -> *mut c_void;
}

/// Separate committed pages. A failed lock never exposes a usable buffer.
pub struct LockedPages<const N: usize>(NonNull<[u8; N]>);
impl<const N: usize> LockedPages<N> {
    pub fn new() -> Option<Self> {
        if N == 0 {
            return None;
        }
        // SAFETY: VirtualAlloc returns unique, zeroed committed storage of the requested length.
        let p = NonNull::new(
            // SAFETY: The mapping is newly allocated, exclusively owned, and at least N bytes long.
            unsafe { VirtualAlloc(core::ptr::null_mut(), N, 0x3000, 4) }.cast::<[u8; N]>(),
        )?;
        // SAFETY: The pointer and byte length identify the same unfreed allocation.
        if unsafe { VirtualLock(p.as_ptr().cast(), N) } == 0 {
            // SAFETY: Locking failed before any borrow escaped; release this complete reservation.
            unsafe { VirtualFree(p.as_ptr().cast(), 0, 0x8000) };
            return None;
        }
        Some(Self(p))
    }
    pub fn bytes(&self) -> &[u8; N] {
        // SAFETY: The shared borrow cannot outlive this exclusively owned allocation.
        unsafe { self.0.as_ref() }
    }
    pub fn bytes_mut(&mut self) -> &mut [u8; N] {
        // SAFETY: The mutable borrow of self excludes every other reference to the mapping.
        unsafe { self.0.as_mut() }
    }
}
impl<const N: usize> Drop for LockedPages<N> {
    fn drop(&mut self) {
        // SAFETY: this object owns the entire mapping and holds its lock until after erasure.
        // SAFETY: The entire mapping is uniquely owned and remains locked until erasure completes.
        unsafe {
            let p = self.0.as_ptr().cast::<u8>();
            for i in 0..N {
                p.add(i).write_volatile(0);
            }
            VirtualUnlock(p.cast(), N);
            VirtualFree(p.cast(), 0, 0x8000);
        }
    }
}

struct Module(*mut c_void);
impl Drop for Module {
    fn drop(&mut self) {
        // SAFETY: The module wrapper owns one successful LoadLibraryExA reference.
        unsafe { FreeLibrary(self.0) };
    }
}
impl Module {
    fn system(name: &core::ffi::CStr) -> Option<Self> {
        // SAFETY: The NUL-terminated library name remains valid for this system-directory-only load.
        let m = unsafe { LoadLibraryExA(name.as_ptr(), core::ptr::null_mut(), 0x800) };
        (!m.is_null()).then(|| Self(m))
    }
}
struct Handle(*mut c_void);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: This RAII value owns one valid handle returned by Windows.
        unsafe { CloseHandle(self.0) };
    }
}
type OpenToken = unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32;
type GetInfo = unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
type EqualSid = unsafe extern "system" fn(*const c_void, *const c_void) -> i32;

/// Compares the retained child's Windows user SID, authentication LUID and terminal session.
pub fn same_logon_child(pid: u32) -> bool {
    fn check(pid: u32) -> Option<bool> {
        let m = Module::system(c"advapi32.dll")?;
        macro_rules! api {
            ($name:expr,$t:ty) => {{
                // SAFETY: The loaded system module and NUL-terminated export name are live.
                let p = unsafe { GetProcAddress(m.0, $name.as_ptr()) };
                if p.is_null() {
                    return None;
                }
                // SAFETY: Each call site supplies the exact Windows ABI of the named export; the module stays loaded.
                unsafe { core::mem::transmute::<*mut c_void, $t>(p) }
            }};
        }
        let open = api!(c"OpenProcessToken", OpenToken);
        let info = api!(c"GetTokenInformation", GetInfo);
        let equal = api!(c"EqualSid", EqualSid);
        // SAFETY: The numeric PID is supplied to a query-only, non-inheritable handle request.
        let p = unsafe { OpenProcess(0x1000, 0, pid) };
        if p.is_null() {
            return None;
        }
        let child = Handle(p);
        let token = |process| {
            let mut h = core::ptr::null_mut();
            // SAFETY: The process handle is valid and h is writable for one token handle.
            (unsafe { open(process, 8, &mut h) } != 0).then(|| Handle(h))
        };
        // SAFETY: GetCurrentProcess returns a pseudo-handle valid in this process.
        let own = token(unsafe { GetCurrentProcess() })?;
        let peer = token(child.0)?;
        let read = |h: &Handle, class: u32, buf: &mut [u64; 32], min: u32| {
            let mut size = 0;
            // SAFETY: The aligned output buffer has 256 writable bytes; size is writable for one DWORD.
            unsafe {
                info(h.0, class, buf.as_mut_ptr().cast(), 256, &mut size) != 0
                    && size >= min
                    && size <= 256
            }
        };
        let mut a = [0u64; 32];
        let mut b = [0u64; 32];
        if !read(&own, 10, &mut a, 16) || !read(&peer, 10, &mut b, 16) || a[1] != b[1] {
            return Some(false);
        }
        if !read(&own, 12, &mut a, 4) || !read(&peer, 12, &mut b, 4) || a[0] as u32 != b[0] as u32 {
            return Some(false);
        }
        if !read(&own, 1, &mut a, 16) || !read(&peer, 1, &mut b, 16) {
            return Some(false);
        }
        // SAFETY: TOKEN_USER starts with SID_AND_ATTRIBUTES; both kernel-filled buffers remain live.
        Some(
            // SAFETY: Both TOKEN_USER SID pointers point into their live, successfully filled aligned buffers.
            unsafe {
                equal(
                    a[0] as usize as *const c_void,
                    b[0] as usize as *const c_void,
                )
            } != 0,
        )
    }
    check(pid) == Some(true)
}

/// Submit a fixed, secret-free notice to the current interactive session.
/// Success means accepted by Windows. Rendering must be observed separately.
pub fn submit_git_key_notice(post_quantum: bool) -> bool {
    type Send = unsafe extern "system" fn(
        *mut c_void,
        u32,
        *const u16,
        u32,
        *const u16,
        u32,
        u32,
        u32,
        *mut u32,
        i32,
    ) -> i32;
    let Some(m) = Module::system(c"wtsapi32.dll") else {
        return false;
    };
    // SAFETY: The WTS module stays loaded and the export name is NUL-terminated.
    let p = unsafe { GetProcAddress(m.0, c"WTSSendMessageW".as_ptr()) };
    if p.is_null() {
        return false;
    }
    // SAFETY: The fixed export has the WTSSendMessageW ABI and the module remains loaded.
    let send = unsafe { core::mem::transmute::<*mut c_void, Send>(p) };
    let title = b"MRML Git signing".map(u16::from);
    let text = if post_quantum {
        b"ML-DSA-65 signing key used".as_slice()
    } else {
        b"Ed25519 signing key used".as_slice()
    };
    let mut wide = [0u16; 40];
    for (dst, src) in wide.iter_mut().zip(text) {
        *dst = u16::from(*src)
    }
    let mut response = 0;
    // SAFETY: Lengths are in bytes; input buffers and the response DWORD live through the call.
    unsafe {
        send(
            core::ptr::null_mut(),
            u32::MAX,
            title.as_ptr(),
            (title.len() * 2) as u32,
            wide.as_ptr(),
            (text.len() * 2) as u32,
            0x40,
            5,
            &mut response,
            0,
        ) != 0
    }
}
