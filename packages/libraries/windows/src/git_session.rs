//! Minimal Windows primitives for the foreground Git session broker.
use super::{CloseHandle, FreeLibrary, GetCurrentProcess, GetProcAddress};
use core::ffi::c_void;
use core::ptr::NonNull;

unsafe extern "system" {
    fn SetFileInformationByHandle(
        file: *mut c_void,
        class: u32,
        info: *const c_void,
        size: u32,
    ) -> i32;
    fn GetProcessTimes(
        process: *mut c_void,
        creation: *mut u64,
        exit: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
    fn GetNamedPipeServerProcessId(pipe: *mut c_void, pid: *mut u32) -> i32;
    fn QueryFullProcessImageNameW(
        process: *mut c_void,
        flags: u32,
        path: *mut u16,
        len: *mut u32,
    ) -> i32;
    fn VirtualAlloc(address: *mut c_void, size: usize, typ: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(address: *mut c_void, size: usize, typ: u32) -> i32;
    fn VirtualLock(address: *mut c_void, size: usize) -> i32;
    fn VirtualUnlock(address: *mut c_void, size: usize) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn LoadLibraryExA(name: *const i8, file: *mut c_void, flags: u32) -> *mut c_void;
}

/// Separate committed pages. A failed lock never exposes a usable buffer.
pub struct LockedPages<const N: usize>(NonNull<[u8; N]>);
// SAFETY: The mapping is process-wide, uniquely owned, and has no thread-affine operations.
unsafe impl<const N: usize> Send for LockedPages<N> {}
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

/// Publish the exact open reservation without reopening its name.
pub fn publish_git_reservation(handle: usize, destination: &[u16]) -> bool {
    #[repr(C)]
    struct RenameInfo {
        replace: u32,
        root: usize,
        bytes: u32,
        name: [u16; 1024],
    }
    if destination.is_empty() || destination.len() > 1024 || destination.contains(&0) {
        return false;
    }
    let mut info = RenameInfo {
        replace: 1,
        root: 0,
        bytes: (destination.len() * 2) as u32,
        name: [0; 1024],
    };
    info.name[..destination.len()].copy_from_slice(destination);
    // SAFETY: The kernel validates the handle. This aligned FILE_RENAME_INFO and
    // its bounded UTF-16 name remain live throughout the synchronous call.
    unsafe {
        SetFileInformationByHandle(
            handle as _,
            3,
            (&raw const info).cast(),
            core::mem::size_of_val(&info) as u32,
        ) != 0
    }
}

/// Mark only the open reservation for deletion when its handle closes.
pub fn discard_git_reservation(handle: usize) -> bool {
    let delete: u8 = 1;
    // SAFETY: FILE_DISPOSITION_INFO contains one BOOLEAN. The kernel validates the handle.
    unsafe { SetFileInformationByHandle(handle as _, 4, (&raw const delete).cast(), 1) != 0 }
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
        b"ML-DSA-65 signing key accessed".as_slice()
    } else {
        b"Ed25519 signing key accessed".as_slice()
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

/// Resolve the connected local pipe server against a retained process and the current logon.
pub fn approved_git_pipe_image(
    pipe: usize,
    pid: u32,
    path: &mut [u16],
    pinned_at: u64,
) -> Option<usize> {
    if pid == 0 {
        return None;
    }
    // SAFETY: OpenProcess validates the supplied PID and returns an owned query-only handle.
    let raw = unsafe { OpenProcess(0x1000, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let process = Handle(raw);
    let (mut created, mut ended, mut kernel, mut user) = (0, 0, 0, 0);
    // SAFETY: Each output owns eight aligned writable bytes, matching one FILETIME.
    if unsafe { GetProcessTimes(process.0, &mut created, &mut ended, &mut kernel, &mut user) } == 0
        || created <= pinned_at
        || ended != 0
    {
        return None;
    }
    let mut actual = 0;
    // SAFETY: The kernel validates the opaque handle and actual is writable for one DWORD.
    if unsafe { GetNamedPipeServerProcessId(pipe as *mut c_void, &mut actual) } == 0
        || actual != pid
        || !same_logon_child(pid)
    {
        return None;
    }
    let mut len = u32::try_from(path.len()).ok()?;
    // SAFETY: The process handle stays retained and the buffer contains len writable UTF-16 units.
    if unsafe { QueryFullProcessImageNameW(process.0, 0, path.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    Some(len as usize)
}

// Only the broker can request these fixed-size fixture seed envelopes. No client
// command accepts an envelope, a password, or a request to retrieve seed bytes.
#[repr(C)]
struct Blob {
    size: u32,
    data: *mut u8,
}
#[repr(C)]
struct Credential {
    flags: u32,
    kind: u32,
    target: *mut u16,
    comment: *mut u16,
    last_written: [u32; 2],
    size: u32,
    data: *mut u8,
    persist: u32,
    attributes: u32,
    attribute_array: *mut c_void,
    alias: *mut u16,
    user: *mut u16,
}
type Protect = unsafe extern "system" fn(
    *const Blob,
    *const u16,
    *const Blob,
    *mut c_void,
    *mut c_void,
    u32,
    *mut Blob,
) -> i32;
type Unprotect = unsafe extern "system" fn(
    *const Blob,
    *mut *mut u16,
    *const Blob,
    *mut c_void,
    *mut c_void,
    u32,
    *mut Blob,
) -> i32;
type Store = unsafe extern "system" fn(*const Credential, u32) -> i32;
type Load = unsafe extern "system" fn(*const u16, u32, u32, *mut *mut Credential) -> i32;
type Release = unsafe extern "system" fn(*mut c_void);
type Delete = unsafe extern "system" fn(*const u16, u32, u32) -> i32;
unsafe extern "system" {
    fn LocalFree(p: *mut c_void) -> *mut c_void;
}

macro_rules! fixture_api {
    ($module:expr, $name:expr, $ty:ty) => {{
        // SAFETY: The module is retained throughout the operation and the name is NUL terminated.
        let p = unsafe { GetProcAddress($module.0, $name.as_ptr()) };
        if p.is_null() {
            return None;
        }
        // SAFETY: Each call names the exact declared ABI of the Windows system export.
        unsafe { core::mem::transmute::<*mut c_void, $ty>(p) }
    }};
}
fn target_name(id: &str) -> Option<[u16; 96]> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let mut name = [0; 96];
    for (out, byte) in name
        .iter_mut()
        .zip(b"MRML/Git/Disposable/v1/".iter().copied().chain(id.bytes()))
    {
        *out = byte as u16;
    }
    Some(name)
}
fn blob(bytes: &[u8]) -> Blob {
    Blob {
        size: bytes.len() as u32,
        data: bytes.as_ptr().cast_mut(),
    }
}

/// Store only DPAPI ciphertext in a fresh, session-persistent disposable credential.
pub fn seal_git_fixture(id: &str, seeds: &LockedPages<64>, factor: &LockedPages<32>) -> Option<()> {
    let mut name = target_name(id)?;
    let crypto = Module::system(c"crypt32.dll")?;
    let adv = Module::system(c"advapi32.dll")?;
    let protect = fixture_api!(crypto, c"CryptProtectData", Protect);
    let write = fixture_api!(adv, c"CredWriteW", Store);
    let mut out = Blob {
        size: 0,
        data: core::ptr::null_mut(),
    };
    // SAFETY: All input buffers remain live and output points to a writable DATA_BLOB.
    if unsafe {
        protect(
            &blob(seeds.bytes()),
            core::ptr::null(),
            &blob(factor.bytes()),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            1,
            &mut out,
        )
    } == 0
    {
        return None;
    }
    let null = core::ptr::null_mut();
    let cred = Credential {
        flags: 0,
        kind: 1,
        target: name.as_mut_ptr(),
        comment: null,
        last_written: [0; 2],
        size: out.size,
        data: out.data,
        persist: 1,
        attributes: 0,
        attribute_array: core::ptr::null_mut(),
        alias: null,
        user: null,
    };
    // SAFETY: CredWrite copies a live generic credential structure and the ciphertext before returning.
    let ok = unsafe { write(&cred, 0) } != 0;
    // SAFETY: CryptProtectData allocated this output with LocalAlloc.
    unsafe { LocalFree(out.data.cast()) };
    ok.then_some(())
}

/// Unseal one existing disposable identity into caller-owned locked pages.
pub fn unlock_git_fixture(
    id: &str,
    factor: &LockedPages<32>,
    seeds: &mut LockedPages<64>,
) -> Option<()> {
    let name = target_name(id)?;
    let crypto = Module::system(c"crypt32.dll")?;
    let adv = Module::system(c"advapi32.dll")?;
    let load = fixture_api!(adv, c"CredReadW", Load);
    let free = fixture_api!(adv, c"CredFree", Release);
    let open = fixture_api!(crypto, c"CryptUnprotectData", Unprotect);
    let mut cred = core::ptr::null_mut();
    // SAFETY: The target is terminated and cred receives one credential allocation on success.
    if unsafe { load(name.as_ptr(), 1, 0, &mut cred) } == 0 {
        return None;
    }
    let mut out = Blob {
        size: 0,
        data: core::ptr::null_mut(),
    };
    // SAFETY: CredRead owns this validated input until CredFree and DPAPI owns its output.
    let ok = unsafe {
        let c = &*cred;
        let bounded = c.size > 0 && c.size <= 2560 && !c.data.is_null();
        let opened = bounded
            && open(
                &Blob {
                    size: c.size,
                    data: c.data,
                },
                core::ptr::null_mut(),
                &blob(factor.bytes()),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                1,
                &mut out,
            ) != 0;
        free(cred.cast());
        opened
    };
    if !ok {
        return None;
    }
    // SAFETY: DPAPI returns out.size initialized bytes in one owned allocation. Erase before freeing.
    unsafe {
        if out.size == 64 {
            core::ptr::copy_nonoverlapping(out.data, seeds.bytes_mut().as_mut_ptr(), 64);
        }
        for i in 0..out.size as usize {
            out.data.add(i).write_volatile(0);
        }
        LocalFree(out.data.cast());
    }
    (out.size == 64).then_some(())
}
pub fn forget_git_fixture(id: &str) -> Option<()> {
    let name = target_name(id)?;
    let adv = Module::system(c"advapi32.dll")?;
    let delete = fixture_api!(adv, c"CredDeleteW", Delete);
    // SAFETY: Only an exact validated, fixture-prefixed generic credential name can reach this call.
    (unsafe { delete(name.as_ptr(), 1, 0) } != 0).then_some(())
}

/// Require a pipe before consuming a binary owner factor.
pub fn is_git_owner_pipe(handle: usize) -> bool {
    // SAFETY: GetFileType validates the opaque Windows handle and writes no caller memory.
    unsafe { super::GetFileType(handle as *mut c_void) == 3 }
}
