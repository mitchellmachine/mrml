use std::{
    ffi::c_void,
    fs::File,
    mem::{size_of, zeroed},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
};
pub(crate) const SYNCHRONIZE: u32 = 0x0010_0000;
pub(crate) const GENERIC_READ: u32 = 0x8000_0000;
pub(crate) const GENERIC_WRITE: u32 = 0x4000_0000;
pub(crate) const HANDLE_LIST: usize = 0x20002;
pub(crate) const EXTENDED_NO_WINDOW: u32 = 0x0808_0000;
pub(crate) type H = *mut c_void;
#[repr(C)]
struct Startup {
    cb: u32,
    reserved: H,
    desktop: H,
    title: H,
    dims: [u32; 7],
    flags: u32,
    show: u16,
    reserved_len: u16,
    reserved_bytes: H,
    stdio: [H; 3],
}
#[repr(C)]
struct Extended {
    base: Startup,
    attrs: H,
}
#[repr(C)]
struct Process {
    pub(crate) process: H,
    thread: H,
    pub(crate) pid: u32,
    tid: u32,
}
#[link(name = "kernel32")]
unsafe extern "system" {
    pub(crate) fn GetCurrentProcess() -> H;
    fn DuplicateHandle(
        src: H,
        h: H,
        dst: H,
        out: *mut H,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn CreatePipe(read: *mut H, write: *mut H, sa: H, size: u32) -> i32;
    fn InitializeProcThreadAttributeList(list: H, count: u32, flags: u32, size: *mut usize) -> i32;
    fn UpdateProcThreadAttribute(
        list: H,
        flags: u32,
        attr: usize,
        value: H,
        size: usize,
        prev: H,
        ret: H,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: H);
    fn CreateProcessW(
        app: *const u16,
        cmd: *mut u16,
        pa: H,
        ta: H,
        inherit: i32,
        flags: u32,
        env: H,
        cwd: *const u16,
        si: *mut Startup,
        p: *mut Process,
    ) -> i32;
    fn TerminateProcess(h: H, code: u32) -> i32;
    fn GetExitCodeProcess(h: H, code: *mut u32) -> i32;
    fn WaitForSingleObject(h: H, ms: u32) -> u32;
    pub(crate) fn CloseHandle(h: H) -> i32;
    fn PeekNamedPipe(h: H, b: H, n: u32, read: H, available: *mut u32, left: H) -> i32;
}
#[link(name = "ole32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CoCreateGuid(guid: *mut [u8; 16]) -> i32;
}
pub(crate) fn ok(v: i32) {
    assert_ne!(v, 0, "{}", std::io::Error::last_os_error());
}
pub(crate) fn pipe() -> (File, File) {
    // SAFETY: Successful CreatePipe initializes two independently owned handles.
    unsafe {
        let (mut r, mut w) = (null_mut(), null_mut());
        ok(CreatePipe(&mut r, &mut w, null_mut(), 0));
        (File::from_raw_handle(r), File::from_raw_handle(w))
    }
}
pub(crate) fn inherit(h: H, access: u32) -> OwnedHandle {
    // SAFETY: The source handle remains live throughout duplication.
    unsafe {
        let p = GetCurrentProcess();
        let mut out = null_mut();
        ok(DuplicateHandle(p, h, p, &mut out, access, 1, 0));
        OwnedHandle::from_raw_handle(out)
    }
}
pub(crate) fn nonce() -> u128 {
    let mut bytes = [0; 16];
    // SAFETY: The output is writable storage for one 16-byte GUID.
    assert_eq!(unsafe { CoCreateGuid(&mut bytes) }, 0);
    u128::from_ne_bytes(bytes)
}
pub(crate) fn available(h: H) -> std::io::Result<u32> {
    let mut n = 0;
    // SAFETY: The pipe remains open; only the available-byte count is requested.
    unsafe {
        if PeekNamedPipe(h, null_mut(), 0, null_mut(), &mut n, null_mut()) == 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(n)
}

pub(crate) fn launch(
    app: &[u16],
    mut cmd: Vec<u16>,
    handles: &[H],
    stdio: Option<[H; 3]>,
) -> Child {
    // SAFETY: Process is a C output record containing integer and pointer fields.
    let mut process: Process = unsafe { zeroed() };
    // SAFETY: Startup data and the explicit handle list remain live throughout process creation.
    unsafe {
        let mut len = 0;
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut len);
        assert!(len > 0);
        let mut storage = vec![0usize; len.div_ceil(size_of::<usize>())];
        let attrs = storage.as_mut_ptr().cast();
        ok(InitializeProcThreadAttributeList(attrs, 1, 0, &mut len));
        ok(UpdateProcThreadAttribute(
            attrs,
            0,
            HANDLE_LIST,
            handles.as_ptr() as H,
            size_of_val(handles),
            null_mut(),
            null_mut(),
        ));
        let mut si: Extended = zeroed();
        si.base.cb = size_of::<Extended>() as u32;
        si.attrs = attrs;
        if let Some(slots) = stdio {
            si.base.flags = 0x100; // STARTF_USESTDHANDLES
            si.base.stdio = slots;
        }
        let created = CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            null_mut(),
            null_mut(),
            1,
            EXTENDED_NO_WINDOW,
            null_mut(),
            null(),
            &mut si.base,
            &mut process,
        );
        let error = std::io::Error::last_os_error();
        DeleteProcThreadAttributeList(attrs);
        assert_ne!(created, 0, "{error}");
        CloseHandle(process.thread);
        Child {
            handle: OwnedHandle::from_raw_handle(process.process),
            pid: process.pid,
        }
    }
}

pub(crate) struct Child {
    handle: OwnedHandle,
    pub(crate) pid: u32,
}

impl Child {
    pub(crate) fn reap(self) -> std::io::Result<u32> {
        let h = self.handle.as_raw_handle();
        // SAFETY: Both waits and any termination use exclusively the process handle
        // returned by this fixture's CreateProcessW. No PID lookup is involved.
        unsafe {
            if WaitForSingleObject(h, 5000) != 0 {
                TerminateProcess(h, 125);
                if WaitForSingleObject(h, 5000) != 0 {
                    return Err(std::io::Error::other(
                        "fixture child retirement unconfirmed",
                    ));
                }
                return Err(std::io::Error::other("fixture required fallback cleanup"));
            }
            let mut code = 0;
            if GetExitCodeProcess(h, &mut code) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(code)
        }
    }
}
