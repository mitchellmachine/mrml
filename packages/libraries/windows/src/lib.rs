#![no_std]

#[cfg(windows)]
mod ipv6;
#[cfg(windows)]
pub use ipv6::resolve_ip_endpoints;

mod enclave_image;
#[cfg(windows)]
mod git_session;
#[cfg(windows)]
pub use git_session::{LockedPages, is_git_owner_pipe, seal_git_fixture, unlock_git_fixture, forget_git_fixture, approved_git_pipe_image, same_logon_child, publish_git_reservation, discard_git_reservation, submit_git_key_notice};
pub use enclave_image::{VbsEnclaveImageError, VbsEnclaveRoutineRva, vbs_enclave_export_rva};

#[cfg(windows)]
use core::alloc::{GlobalAlloc, Layout};
#[cfg(windows)]
use core::ffi::{CStr, c_void};
#[cfg(windows)]
use core::ptr::NonNull;
#[cfg(windows)]
use core::sync::atomic::{AtomicPtr, AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub struct LocalTime {
    pub year: u16,
    pub month: u16,
    pub weekday: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub milliseconds: u16,
}

pub const ENCLAVE_TYPE_VBS: u32 = 0x10;
pub const VBS_ENCLAVE_ALIGNMENT: usize = 2 * 1024 * 1024;
pub const VBS_ENCLAVE_BYTES: usize = 256 * 1024 * 1024;
pub const VBS_AUTHORITY_CONTEXT_BYTES: usize = 48;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VbsEnclaveError {
    ApiUnavailable,
    Unsupported,
    CreateFailed(u32),
    InvalidState,
    InvalidPath,
    LoadFailed(u32),
    InitializeFailed(u32),
    ExportNotFound(u32),
    ExportOutsideEnclave,
    CallFailed(u32),
}

#[repr(C)]
#[cfg(windows)]
struct EnclaveCreateInfoVbs {
    flags: u32,
    owner_id: [u8; 32],
}

#[cfg(windows)]
type DeleteEnclaveFn = unsafe extern "system" fn(*mut c_void) -> i32;
#[cfg(windows)]
type LoadEnclaveImageWFn = unsafe extern "system" fn(*mut c_void, *const u16) -> i32;
#[cfg(windows)]
type InitializeEnclaveFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, *const c_void, u32, *mut u32) -> i32;
#[cfg(windows)]
type CallEnclaveFn =
    unsafe extern "system" fn(*const c_void, *mut c_void, i32, *mut *mut c_void) -> i32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VbsEnclaveState {
    Reserved,
    ImageLoaded,
    Initialized,
}

#[cfg(windows)]
pub struct VbsEnclaveReservation {
    base: NonNull<u8>,
    size: usize,
    delete: DeleteEnclaveFn,
    load_image: LoadEnclaveImageWFn,
    initialize_enclave: InitializeEnclaveFn,
    call_enclave: CallEnclaveFn,
    state: VbsEnclaveState,
    _library: DynamicLibrary,
}

#[cfg(windows)]
impl VbsEnclaveReservation {
    pub fn reserve(owner_id: [u8; 32]) -> Result<Self, VbsEnclaveError> {
        type CreateEnclaveFn = unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            usize,
            usize,
            u32,
            *const c_void,
            u32,
            *mut u32,
        ) -> *mut c_void;

        match vbs_enclave_support() {
            VbsEnclaveSupport::ApiUnavailable => return Err(VbsEnclaveError::ApiUnavailable),
            VbsEnclaveSupport::Unsupported => return Err(VbsEnclaveError::Unsupported),
            VbsEnclaveSupport::Supported => {}
        }
        let library = DynamicLibrary::open(c"api-ms-win-core-enclave-l1-1-0.dll")
            .or_else(|| DynamicLibrary::open(c"kernel32.dll"))
            .ok_or(VbsEnclaveError::ApiUnavailable)?;
        let create = library
            .symbol(c"CreateEnclave")
            .ok_or(VbsEnclaveError::ApiUnavailable)?;
        let delete = library
            .symbol(c"DeleteEnclave")
            .ok_or(VbsEnclaveError::ApiUnavailable)?;
        let load_image = library
            .symbol(c"LoadEnclaveImageW")
            .ok_or(VbsEnclaveError::ApiUnavailable)?;
        let initialize_enclave = library
            .symbol(c"InitializeEnclave")
            .ok_or(VbsEnclaveError::ApiUnavailable)?;
        let call_enclave = library
            .symbol(c"CallEnclave")
            .ok_or(VbsEnclaveError::ApiUnavailable)?;
        // SAFETY: both symbols are resolved by their documented Kernel32 names
        // and retained for the lifetime of the reservation by `_library`.
        let create: CreateEnclaveFn = unsafe { core::mem::transmute(create) };
        let delete: DeleteEnclaveFn = unsafe { core::mem::transmute(delete) };
        let load_image: LoadEnclaveImageWFn = unsafe { core::mem::transmute(load_image) };
        let initialize_enclave: InitializeEnclaveFn =
            unsafe { core::mem::transmute(initialize_enclave) };
        let call_enclave: CallEnclaveFn = unsafe { core::mem::transmute(call_enclave) };
        let information = EnclaveCreateInfoVbs { flags: 0, owner_id };
        // -1 is the documented pseudo-handle for the current process.
        let process = usize::MAX as *mut c_void;
        let base = unsafe {
            create(
                process,
                core::ptr::null_mut(),
                VBS_ENCLAVE_BYTES,
                0,
                ENCLAVE_TYPE_VBS,
                core::ptr::from_ref(&information).cast(),
                core::mem::size_of::<EnclaveCreateInfoVbs>() as u32,
                core::ptr::null_mut(),
            )
        };
        let base = NonNull::new(base.cast())
            .ok_or_else(|| VbsEnclaveError::CreateFailed(unsafe { GetLastError() }))?;
        Ok(Self {
            base,
            size: VBS_ENCLAVE_BYTES,
            delete,
            load_image,
            initialize_enclave,
            call_enclave,
            state: VbsEnclaveState::Reserved,
            _library: library,
        })
    }

    pub const fn base(&self) -> NonNull<u8> {
        self.base
    }

    pub const fn size(&self) -> usize {
        self.size
    }

    pub const fn is_empty(&self) -> bool {
        false
    }

    pub const fn state(&self) -> VbsEnclaveState {
        self.state
    }

    pub fn load_image_wide(&mut self, path: &[u16]) -> Result<(), VbsEnclaveError> {
        if self.state != VbsEnclaveState::Reserved {
            return Err(VbsEnclaveError::InvalidState);
        }
        if path.len() < 2 || path.last() != Some(&0) || path[..path.len() - 1].contains(&0) {
            return Err(VbsEnclaveError::InvalidPath);
        }
        // SAFETY: `base` is live and `path` is one validated NUL-terminated
        // UTF-16 string that remains allocated for the duration of this call.
        if unsafe { (self.load_image)(self.base.as_ptr().cast(), path.as_ptr()) } == 0 {
            return Err(VbsEnclaveError::LoadFailed(unsafe { GetLastError() }));
        }
        self.state = VbsEnclaveState::ImageLoaded;
        Ok(())
    }

    pub fn initialize(&mut self, requested_threads: u32) -> Result<u32, VbsEnclaveError> {
        #[repr(C)]
        struct EnclaveInitInfoVbs {
            length: u32,
            thread_count: u32,
        }

        if self.state != VbsEnclaveState::ImageLoaded || requested_threads == 0 {
            return Err(VbsEnclaveError::InvalidState);
        }
        let mut information = EnclaveInitInfoVbs {
            length: core::mem::size_of::<EnclaveInitInfoVbs>() as u32,
            thread_count: requested_threads,
        };
        // SAFETY: the reservation is live and contains an image accepted by
        // Windows; the information object matches the documented 8-byte ABI.
        if unsafe {
            (self.initialize_enclave)(
                usize::MAX as *mut c_void,
                self.base.as_ptr().cast(),
                core::ptr::from_mut(&mut information).cast(),
                core::mem::size_of::<EnclaveInitInfoVbs>() as u32,
                core::ptr::null_mut(),
            )
        } == 0
        {
            return Err(VbsEnclaveError::InitializeFailed(unsafe { GetLastError() }));
        }
        self.state = VbsEnclaveState::Initialized;
        Ok(information.thread_count)
    }

    /// Calls one executable export RVA obtained from `vbs_enclave_export_rva`.
    /// Windows additionally applies the enclave image's call-target policy.
    pub fn call_authority(
        &self,
        routine: VbsEnclaveRoutineRva,
        export_name: &CStr,
        context: &mut [u8; VBS_AUTHORITY_CONTEXT_BYTES],
    ) -> Result<usize, VbsEnclaveError> {
        if self.state != VbsEnclaveState::Initialized
            || routine.get() == 0
            || routine.get() as usize >= self.size
            || !routine.matches_name(export_name.to_bytes())
        {
            return Err(VbsEnclaveError::InvalidState);
        }
        // Windows' documented VBS call path resolves callable exports through
        // GetProcAddress on the enclave base. The primary module need not be
        // loaded at the reservation base, so its image RVA cannot be added to
        // that address. The caller must nevertheless supply the independently
        // parsed executable non-forwarded RVA for the same exact export name.
        let routine_address =
            unsafe { GetProcAddress(self.base.as_ptr().cast(), export_name.as_ptr()) };
        if routine_address.is_null() {
            return Err(VbsEnclaveError::ExportNotFound(unsafe { GetLastError() }));
        }
        let base = self.base.as_ptr() as usize;
        let address = routine_address as usize;
        if !address_is_inside_reservation(base, self.size, address) {
            return Err(VbsEnclaveError::ExportOutsideEnclave);
        }
        let mut result = core::ptr::null_mut();
        // SAFETY: the reservation is initialized, the RVA was produced by the
        // bounded PE export validator, the computed address stays within the
        // reservation, and `context` remains exclusively borrowed until this
        // synchronous, wait-for-thread call returns.
        if unsafe {
            (self.call_enclave)(
                routine_address.cast_const(),
                context.as_mut_ptr().cast(),
                1,
                &mut result,
            )
        } == 0
        {
            return Err(VbsEnclaveError::CallFailed(unsafe { GetLastError() }));
        }
        Ok(result as usize)
    }
}

fn address_is_inside_reservation(base: usize, size: usize, address: usize) -> bool {
    size != 0
        && address
            .checked_sub(base)
            .is_some_and(|offset| offset < size)
}

#[cfg(windows)]
impl Drop for VbsEnclaveReservation {
    fn drop(&mut self) {
        // SAFETY: `base` is the live enclave returned by CreateEnclave, and
        // this owning type invokes DeleteEnclave exactly once during drop.
        let _ = unsafe { (self.delete)(self.base.as_ptr().cast()) };
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VbsEnclaveSupport {
    /// The enclave query ABI is absent (including all non-Windows builds).
    ApiUnavailable,
    /// Windows implements the ABI, but VBS enclaves are not enabled/supported.
    Unsupported,
    /// Windows reports VBS enclave support. This is capability discovery only,
    /// not launch evidence or attestation.
    Supported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VbsEnclaveApis(u8);

impl VbsEnclaveApis {
    pub const CREATE: Self = Self(1 << 0);
    pub const LOAD_DATA: Self = Self(1 << 1);
    pub const INITIALIZE: Self = Self(1 << 2);
    pub const CALL: Self = Self(1 << 3);
    pub const DELETE: Self = Self(1 << 4);
    pub const LOAD_IMAGE: Self = Self(1 << 5);
    pub const REQUIRED: Self = Self(
        Self::CREATE.0 | Self::LOAD_IMAGE.0 | Self::INITIALIZE.0 | Self::CALL.0 | Self::DELETE.0,
    );

    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    pub const fn is_complete(self) -> bool {
        self.contains(Self::REQUIRED)
    }
}

#[cfg(windows)]
pub fn vbs_enclave_apis() -> VbsEnclaveApis {
    let Some(library) = DynamicLibrary::open(c"api-ms-win-core-enclave-l1-1-0.dll")
        .or_else(|| DynamicLibrary::open(c"kernel32.dll"))
    else {
        return VbsEnclaveApis(0);
    };
    let mut bits = 0;
    for (name, flag) in [
        (c"CreateEnclave", VbsEnclaveApis::CREATE),
        (c"LoadEnclaveData", VbsEnclaveApis::LOAD_DATA),
        (c"InitializeEnclave", VbsEnclaveApis::INITIALIZE),
        (c"CallEnclave", VbsEnclaveApis::CALL),
        (c"DeleteEnclave", VbsEnclaveApis::DELETE),
        (c"LoadEnclaveImageW", VbsEnclaveApis::LOAD_IMAGE),
    ] {
        if library.symbol(name).is_some() {
            bits |= flag.0;
        }
    }
    VbsEnclaveApis(bits)
}

#[cfg(not(windows))]
pub const fn vbs_enclave_apis() -> VbsEnclaveApis {
    VbsEnclaveApis(0)
}

#[cfg(windows)]
pub fn vbs_enclave_support() -> VbsEnclaveSupport {
    type IsEnclaveTypeSupported = unsafe extern "system" fn(u32) -> i32;

    let Some(library) = DynamicLibrary::open(c"kernel32.dll") else {
        return VbsEnclaveSupport::ApiUnavailable;
    };
    let Some(symbol) = library.symbol(c"IsEnclaveTypeSupported") else {
        return VbsEnclaveSupport::ApiUnavailable;
    };
    // SAFETY: the symbol is resolved from Kernel32 by its documented name and
    // invoked with the documented Win32 ABI and DWORD argument.
    let query: IsEnclaveTypeSupported = unsafe { core::mem::transmute(symbol) };
    if unsafe { query(ENCLAVE_TYPE_VBS) } == 0 {
        VbsEnclaveSupport::Unsupported
    } else {
        VbsEnclaveSupport::Supported
    }
}

#[cfg(not(windows))]
pub const fn vbs_enclave_support() -> VbsEnclaveSupport {
    VbsEnclaveSupport::ApiUnavailable
}

#[repr(C)]
#[cfg(windows)]
struct FileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
#[cfg(windows)]
struct FindDataW {
    attributes: u32,
    creation_time: FileTime,
    access_time: FileTime,
    write_time: FileTime,
    size_high: u32,
    size_low: u32,
    reserved0: u32,
    reserved1: u32,
    file_name: [u16; 260],
    alternate_file_name: [u16; 14],
    file_type: u32,
    creator_type: u32,
    finder_flags: u16,
}

#[repr(C)]
#[cfg(windows)]
struct ByHandleFileInformation {
    attributes: u32,
    creation_time: FileTime,
    access_time: FileTime,
    write_time: FileTime,
    volume_serial_number: u32,
    size_high: u32,
    size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

#[repr(C)]
#[cfg(windows)]
struct SecurityAttributes {
    length: u32,
    security_descriptor: *mut c_void,
    inherit_handle: i32,
}

#[repr(C)]
#[cfg(windows)]
struct StartupInfoW {
    size: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_count_chars: u32,
    y_count_chars: u32,
    fill_attribute: u32,
    flags: u32,
    show_window: u16,
    reserved_bytes: u16,
    reserved_pointer: *mut u8,
    stdin: *mut c_void,
    stdout: *mut c_void,
    stderr: *mut c_void,
}

#[repr(C)]
#[cfg(windows)]
struct ProcessInformation {
    process: *mut c_void,
    thread: *mut c_void,
    process_id: u32,
    thread_id: u32,
}

#[repr(C)]
#[cfg(windows)]
struct SockAddr {
    family: u16,
    port: [u8; 2],
    address: [u8; 4],
    zero: [u8; 8],
}

#[repr(C)]
#[cfg(windows)]
struct WsaData {
    version: u16,
    high_version: u16,
    description: [u8; 257],
    system_status: [u8; 129],
    max_sockets: u16,
    max_udp_datagram: u16,
    vendor_info: *mut i8,
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLocalTime(time: *mut LocalTime);
    fn GetCommandLineW() -> *const u16;
    fn GetSystemTimeAsFileTime(time: *mut FileTime);
    fn GetProcessHeap() -> *mut c_void;
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentProcess() -> *mut c_void;
    fn CreatePipe(
        read: *mut *mut c_void,
        write: *mut *mut c_void,
        attributes: *const SecurityAttributes,
        size: u32,
    ) -> i32;
    fn SetHandleInformation(handle: *mut c_void, mask: u32, flags: u32) -> i32;
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const SecurityAttributes,
        thread_attributes: *const SecurityAttributes,
        inherit_handles: i32,
        creation_flags: u32,
        environment: *const c_void,
        current_directory: *const u16,
        startup: *mut StartupInfoW,
        process: *mut ProcessInformation,
    ) -> i32;
    fn PeekNamedPipe(
        handle: *mut c_void,
        buffer: *mut c_void,
        size: u32,
        read: *mut u32,
        available: *mut u32,
        left: *mut u32,
    ) -> i32;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn GetExitCodeProcess(process: *mut c_void, code: *mut u32) -> i32;
    fn TerminateProcess(process: *mut c_void, exit_code: u32) -> i32;
    fn HeapAlloc(heap: *mut c_void, flags: u32, bytes: usize) -> *mut c_void;
    fn HeapFree(heap: *mut c_void, flags: u32, memory: *mut c_void) -> i32;
    fn QueryPerformanceCounter(value: *mut i64) -> i32;
    fn QueryPerformanceFrequency(value: *mut i64) -> i32;
    fn Sleep(milliseconds: u32);
    fn LoadLibraryA(name: *const i8) -> *mut c_void;
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetSystemDirectoryW(buffer: *mut u16, capacity: u32) -> u32;
    fn GetProcAddress(module: *mut c_void, name: *const i8) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
    fn GetStdHandle(kind: u32) -> *mut c_void;
    fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
    fn GetEnvironmentVariableA(name: *const i8, value: *mut i8, capacity: u32) -> u32;
    fn GetEnvironmentVariableW(name: *const u16, value: *mut u16, capacity: u32) -> u32;
    fn GetFileAttributesW(name: *const u16) -> u32;
    fn GetFullPathNameW(
        name: *const u16,
        capacity: u32,
        output: *mut u16,
        file_part: *mut *mut u16,
    ) -> u32;
    fn CreateDirectoryW(name: *const u16, security: *const c_void) -> i32;
    fn DeleteFileW(name: *const u16) -> i32;
    fn RemoveDirectoryW(name: *const u16) -> i32;
    fn MoveFileExW(existing: *const u16, replacement: *const u16, flags: u32) -> i32;
    fn FindFirstFileW(pattern: *const u16, data: *mut FindDataW) -> *mut c_void;
    fn FindNextFileW(find: *mut c_void, data: *mut FindDataW) -> i32;
    fn FindClose(find: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn SetLastError(error: u32);
    fn CreateFileMappingW(
        file: *mut c_void,
        attributes: *const c_void,
        protection: u32,
        maximum_size_high: u32,
        maximum_size_low: u32,
        name: *const u16,
    ) -> *mut c_void;
    fn MapViewOfFile(
        mapping: *mut c_void,
        access: u32,
        offset_high: u32,
        offset_low: u32,
        bytes: usize,
    ) -> *mut c_void;
    fn UnmapViewOfFile(address: *const c_void) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn FlushFileBuffers(handle: *mut c_void) -> i32;
    fn GetFileType(handle: *mut c_void) -> u32;
    fn GetDriveTypeW(root_path: *const u16) -> u32;
    fn GetFileInformationByHandle(
        handle: *mut c_void,
        information: *mut ByHandleFileInformation,
    ) -> i32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        creation: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;
    fn ReadFile(
        file: *mut c_void,
        buffer: *mut c_void,
        bytes: u32,
        read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        file: *mut c_void,
        buffer: *const c_void,
        bytes: u32,
        written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn WriteConsoleW(
        console: *mut c_void,
        buffer: *const c_void,
        characters: u32,
        written: *mut u32,
        reserved: *const c_void,
    ) -> i32;
    fn SetFilePointerEx(file: *mut c_void, distance: i64, position: *mut i64, method: u32) -> i32;
    fn GetFileSizeEx(file: *mut c_void, size: *mut i64) -> i32;
    fn CreateThread(
        attributes: *const c_void,
        stack_size: usize,
        start: unsafe extern "system" fn(*mut c_void) -> u32,
        parameter: *mut c_void,
        creation_flags: u32,
        thread_id: *mut u32,
    ) -> *mut c_void;
    fn GetActiveProcessorCount(group_number: u16) -> u32;
    fn SwitchToThread() -> i32;
    fn ExitProcess(exit_code: u32) -> !;
}

#[repr(C)]
#[cfg(windows)]
struct AddrInfo {
    flags: i32,
    family: i32,
    socket_type: i32,
    protocol: i32,
    address_length: usize,
    canonical_name: *mut i8,
    address: *mut SockAddr,
    next: *mut AddrInfo,
}

#[cfg(windows)]
pub fn fill_random(output: &mut [u8]) -> bool {
    if output.is_empty() {
        return true;
    }
    if fill_system_random(output) {
        return true;
    }
    output.fill(0);
    false
}

#[cfg(windows)]
fn fill_system_random(output: &mut [u8]) -> bool {
    type BCryptGenRandom = unsafe extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32;
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let Some(library) = DynamicLibrary::open_system(c"bcrypt.dll") else {
        return false;
    };
    let Some(symbol) = library.symbol(c"BCryptGenRandom") else {
        return false;
    };
    // SAFETY: this is the documented ABI of the system bcrypt export.
    let generate: BCryptGenRandom = unsafe { core::mem::transmute(symbol) };
    for chunk in output.chunks_mut(u32::MAX as usize) {
        // SAFETY: chunk is writable for its exact length and no CNG handle
        // is required when requesting the system-preferred RNG.
        let status = unsafe {
            generate(
                core::ptr::null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return false;
        }
    }
    true
}

#[cfg(windows)]
#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAGetLastError() -> i32;
    fn ioctlsocket(socket: usize, command: i32, value: *mut u32) -> i32;
    fn WSAPoll(sockets: *mut ipv6::PollSocket, count: u32, millis: i32) -> i32;
    fn getsockopt(socket: usize, level: i32, name: i32, value: *mut c_void, length: *mut i32) -> i32;
    fn WSAStartup(version: u16, data: *mut WsaData) -> i32;
    fn socket(domain: i32, kind: i32, protocol: i32) -> usize;
    fn bind(socket: usize, address: *const SockAddr, length: i32) -> i32;
    fn listen(socket: usize, backlog: i32) -> i32;
    fn accept(socket: usize, address: *mut SockAddr, length: *mut i32) -> usize;
    fn connect(socket: usize, address: *const SockAddr, length: i32) -> i32;
    fn getsockname(socket: usize, address: *mut SockAddr, length: *mut i32) -> i32;
    fn getpeername(socket: usize, address: *mut SockAddr, length: *mut i32) -> i32;
    fn setsockopt(socket: usize, level: i32, name: i32, value: *const i8, length: i32) -> i32;
    fn recv(socket: usize, buffer: *mut i8, length: i32, flags: i32) -> i32;
    fn send(socket: usize, buffer: *const i8, length: i32, flags: i32) -> i32;
    fn recvfrom(
        socket: usize,
        buffer: *mut i8,
        length: i32,
        flags: i32,
        address: *mut SockAddr,
        address_length: *mut i32,
    ) -> i32;
    fn sendto(
        socket: usize,
        buffer: *const i8,
        length: i32,
        flags: i32,
        address: *const SockAddr,
        address_length: i32,
    ) -> i32;
    fn closesocket(socket: usize) -> i32;
    fn getaddrinfo(
        node: *const i8,
        service: *const i8,
        hints: *const AddrInfo,
        result: *mut *mut AddrInfo,
    ) -> i32;
    fn freeaddrinfo(result: *mut AddrInfo);
}

#[cfg(windows)]
pub fn resolve_ipv4(host: &[u8]) -> Option<[u8; 4]> {
    if host.last().copied() != Some(0) || !initialize_winsock() {
        return None;
    }
    let hints = AddrInfo {
        flags: 0,
        family: 2,
        socket_type: 1,
        protocol: 6,
        address_length: 0,
        canonical_name: core::ptr::null_mut(),
        address: core::ptr::null_mut(),
        next: core::ptr::null_mut(),
    };
    let mut result = core::ptr::null_mut();
    if unsafe { getaddrinfo(host.as_ptr().cast(), core::ptr::null(), &hints, &mut result) } != 0
        || result.is_null()
    {
        return None;
    }
    let address = unsafe { (*result).address.as_ref() }.map(|value| value.address);
    unsafe { freeaddrinfo(result) };
    address
}

#[cfg(windows)]
pub fn command_line_wide() -> &'static [u16] {
    let pointer = unsafe { GetCommandLineW() };
    let mut length = 0usize;
    while unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    unsafe { core::slice::from_raw_parts(pointer, length) }
}

#[cfg(windows)]
pub fn wide_path_is_file(name: &[u16]) -> bool {
    const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    if name.last().copied() != Some(0) {
        return false;
    }
    let attributes = unsafe { GetFileAttributesW(name.as_ptr()) };
    attributes != INVALID_FILE_ATTRIBUTES && attributes & FILE_ATTRIBUTE_DIRECTORY == 0
}

#[cfg(windows)]
pub fn wide_path_is_directory(name: &[u16]) -> bool {
    const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    if name.last().copied() != Some(0) {
        return false;
    }
    let attributes = unsafe { GetFileAttributesW(name.as_ptr()) };
    attributes != INVALID_FILE_ATTRIBUTES && attributes & FILE_ATTRIBUTE_DIRECTORY != 0
}

#[cfg(windows)]
pub fn full_path_wide(name: &[u16], output: &mut [u16]) -> Option<usize> {
    if name.last().copied() != Some(0) {
        return None;
    }
    let length = unsafe {
        GetFullPathNameW(
            name.as_ptr(),
            output.len().min(u32::MAX as usize) as u32,
            output.as_mut_ptr(),
            core::ptr::null_mut(),
        )
    } as usize;
    (length > 0 && length < output.len()).then_some(length)
}

#[cfg(windows)]
pub fn create_new_directory_wide(name: &[u16]) -> bool {
    name.last().copied()==Some(0) && unsafe {CreateDirectoryW(name.as_ptr(),core::ptr::null())} != 0
}

#[cfg(windows)]
pub fn create_directory_wide(name: &[u16]) -> bool {
    const ERROR_ALREADY_EXISTS: u32 = 183;
    if name.last().copied() != Some(0) {
        return false;
    }
    create_new_directory_wide(name)
        || (unsafe { GetLastError() } == ERROR_ALREADY_EXISTS && wide_path_is_directory(name))
}

#[cfg(windows)]
pub fn delete_file_wide(name: &[u16]) -> bool {
    name.last().copied() == Some(0) && unsafe { DeleteFileW(name.as_ptr()) } != 0
}

#[cfg(windows)]
pub fn remove_directory_wide(name: &[u16]) -> bool {
    name.last().copied() == Some(0) && unsafe { RemoveDirectoryW(name.as_ptr()) } != 0
}

#[cfg(windows)]
pub fn rename_file_wide(existing: &[u16], replacement: &[u16]) -> bool {
    const MOVEFILE_REPLACE_EXISTING: u32 = 1;
    existing.last().copied() == Some(0)
        && replacement.last().copied() == Some(0)
        && unsafe {
            MoveFileExW(
                existing.as_ptr(),
                replacement.as_ptr(),
                MOVEFILE_REPLACE_EXISTING,
            )
        } != 0
}

#[cfg(windows)]
pub struct NativeDirectory {
    find: *mut c_void,
    data: FindDataW,
    first: bool,
}

#[cfg(windows)]
impl NativeDirectory {
    pub fn open(pattern: &[u16]) -> Option<Self> {
        const INVALID_HANDLE_VALUE: *mut c_void = usize::MAX as *mut c_void;
        if pattern.last().copied() != Some(0) {
            return None;
        }
        let mut data = unsafe { core::mem::zeroed::<FindDataW>() };
        let find = unsafe { FindFirstFileW(pattern.as_ptr(), &mut data) };
        (find != INVALID_HANDLE_VALUE).then_some(Self {
            find,
            data,
            first: true,
        })
    }

    pub fn next(&mut self, name: &mut [u16; 260]) -> Option<(usize, bool, bool)> {
        if self.advance(false).ok()? {
            self.copy_entry(name)
        } else {
            None
        }
    }

    /// Reads one entry, reserving `Ok(None)` for verified end-of-directory.
    pub fn next_checked(&mut self, name: &mut [u16; 260]) -> Result<Option<(usize, bool, bool)>, u32> {
        const ERROR_INVALID_DATA: u32 = 13;
        if self.advance(true)? {
            self.copy_entry(name).map(Some).ok_or(ERROR_INVALID_DATA)
        } else {
            Ok(None)
        }
    }

    fn advance(&mut self, check_error: bool) -> Result<bool, u32> {
        const ERROR_NO_MORE_FILES: u32 = 18;
        if self.first {
            self.first = false;
            return Ok(true);
        }
        // SAFETY: the search handle and its writable result record are live.
        // Checked callers inspect the thread's error immediately after a failure.
        unsafe {
            if FindNextFileW(self.find, &mut self.data) != 0 {
                return Ok(true);
            }
            if check_error {
                let error = GetLastError();
                if error != ERROR_NO_MORE_FILES {
                    return Err(error);
                }
            }
        }
        Ok(false)
    }

    fn copy_entry(&self, name: &mut [u16; 260]) -> Option<(usize, bool, bool)> {
        let len = self.data.file_name.iter().position(|unit| *unit == 0)?;
        name[..len].copy_from_slice(&self.data.file_name[..len]);
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        Some((
            len,
            self.data.attributes & FILE_ATTRIBUTE_DIRECTORY != 0,
            self.data.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
        ))
    }
}

#[cfg(windows)]
impl Drop for NativeDirectory {
    fn drop(&mut self) {
        let _ = unsafe { FindClose(self.find) };
    }
}

#[cfg(windows)]
pub fn processor_count() -> usize {
    unsafe { GetActiveProcessorCount(u16::MAX) }.max(1) as usize
}

#[cfg(windows)]
pub fn process_id() -> u32 {
    unsafe { GetCurrentProcessId() }
}

#[cfg(windows)]
pub fn unix_time_seconds() -> Option<u64> {
    let mut time = FileTime { low: 0, high: 0 };
    unsafe { GetSystemTimeAsFileTime(&mut time) };
    let ticks = ((time.high as u64) << 32) | time.low as u64;
    ticks.checked_div(10_000_000)?.checked_sub(11_644_473_600)
}

#[repr(C)]
#[cfg(windows)]
struct CertificateContext {
    encoding: u32,
    encoded: *const u8,
    encoded_len: u32,
    info: *const c_void,
    store: *mut c_void,
}

#[cfg(windows)]
pub fn visit_root_certificates(mut visitor: impl FnMut(&[u8]) -> bool) -> bool {
    type Open =
        unsafe extern "system" fn(*const i8, u32, *mut c_void, u32, *const c_void) -> *mut c_void;
    type Next = unsafe extern "system" fn(
        *mut c_void,
        *const CertificateContext,
    ) -> *const CertificateContext;
    type Close = unsafe extern "system" fn(*mut c_void, u32) -> i32;
    let library = unsafe { LoadLibraryA(c"crypt32.dll".as_ptr()) };
    if library.is_null() {
        return false;
    }
    let open: *mut c_void = unsafe { GetProcAddress(library, c"CertOpenStore".as_ptr()) };
    let next: *mut c_void =
        unsafe { GetProcAddress(library, c"CertEnumCertificatesInStore".as_ptr()) };
    let close: *mut c_void = unsafe { GetProcAddress(library, c"CertCloseStore".as_ptr()) };
    if open.is_null() || next.is_null() || close.is_null() {
        unsafe { FreeLibrary(library) };
        return false;
    }
    let open: Open = unsafe { core::mem::transmute(open) };
    let next: Next = unsafe { core::mem::transmute(next) };
    let close: Close = unsafe { core::mem::transmute(close) };
    const CERT_STORE_PROV_SYSTEM_A: *const i8 = 9usize as *const i8;
    const CERT_SYSTEM_STORE_CURRENT_USER: u32 = 0x0001_0000;
    const CERT_SYSTEM_STORE_LOCAL_MACHINE: u32 = 0x0002_0000;
    const CERT_STORE_READONLY_FLAG: u32 = 0x0000_8000;
    let mut opened = false;
    let mut continuing = true;
    for location in [
        CERT_SYSTEM_STORE_CURRENT_USER,
        CERT_SYSTEM_STORE_LOCAL_MACHINE,
    ] {
        let store = unsafe {
            open(
                CERT_STORE_PROV_SYSTEM_A,
                0,
                core::ptr::null_mut(),
                location | CERT_STORE_READONLY_FLAG,
                c"ROOT".as_ptr().cast(),
            )
        };
        if store.is_null() {
            continue;
        }
        opened = true;
        let mut context = core::ptr::null();
        while continuing {
            context = unsafe { next(store, context) };
            if context.is_null() {
                break;
            }
            let certificate = unsafe {
                core::slice::from_raw_parts((*context).encoded, (*context).encoded_len as usize)
            };
            continuing = visitor(certificate);
        }
        // FORCE releases the current enumeration context when the visitor stops early.
        let _ = unsafe { close(store, 1) };
        if !continuing {
            break;
        }
    }
    unsafe { FreeLibrary(library) };
    opened
}

#[cfg(windows)]
fn initialize_winsock() -> bool {
    static STATE: AtomicU8 = AtomicU8::new(0);
    loop {
        match STATE.load(Ordering::Acquire) {
            2 => return true,
            3 => return false,
            0 if STATE
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok() =>
            {
                let mut data = unsafe { core::mem::zeroed::<WsaData>() };
                let okay = unsafe { WSAStartup(0x0202, &mut data) } == 0;
                STATE.store(if okay { 2 } else { 3 }, Ordering::Release);
                return okay;
            }
            _ => core::hint::spin_loop(),
        }
    }
}

#[cfg(windows)]
fn socket_address(ip: [u8; 4], port: u16) -> SockAddr {
    SockAddr {
        family: 2,
        port: port.to_be_bytes(),
        address: ip,
        zero: [0; 8],
    }
}

#[cfg(windows)]
pub struct NativeTcpListener(usize);

#[cfg(windows)]
unsafe impl Send for NativeTcpListener {}

#[cfg(windows)]
impl NativeTcpListener {
    pub fn bind(ip: [u8; 4], port: u16) -> Option<Self> {
        if !initialize_winsock() {
            return None;
        }
        let handle = unsafe { socket(2, 1, 6) };
        if handle == usize::MAX {
            return None;
        }
        let address = socket_address(ip, port);
        if unsafe { bind(handle, &address, core::mem::size_of::<SockAddr>() as i32) } != 0
            || unsafe { listen(handle, 128) } != 0
        {
            let _ = unsafe { closesocket(handle) };
            return None;
        }
        Some(Self(handle))
    }

    pub fn local_port(&self) -> Option<u16> {
        let mut address = socket_address([0; 4], 0);
        let mut length = core::mem::size_of::<SockAddr>() as i32;
        (unsafe { getsockname(self.0, &mut address, &mut length) } == 0)
            .then(|| u16::from_be_bytes(address.port))
    }

    pub fn accept(&self) -> Option<NativeTcpStream> {
        let handle = unsafe { accept(self.0, core::ptr::null_mut(), core::ptr::null_mut()) };
        (handle != usize::MAX).then_some(NativeTcpStream(handle))
    }
}

#[cfg(windows)]
impl Drop for NativeTcpListener {
    fn drop(&mut self) {
        let _ = unsafe { closesocket(self.0) };
    }
}

#[cfg(windows)]
pub struct NativeUdpSocket(usize);

#[cfg(windows)]
unsafe impl Send for NativeUdpSocket {}

#[cfg(windows)]
impl NativeUdpSocket {
    pub fn bind(ip: [u8; 4], port: u16) -> Option<Self> {
        if !initialize_winsock() {
            return None;
        }
        let handle = unsafe { socket(2, 2, 17) };
        if handle == usize::MAX {
            return None;
        }
        let address = socket_address(ip, port);
        if unsafe { bind(handle, &address, core::mem::size_of::<SockAddr>() as i32) } != 0 {
            let _ = unsafe { closesocket(handle) };
            return None;
        }
        Some(Self(handle))
    }

    pub fn local_port(&self) -> Option<u16> {
        let mut address = socket_address([0; 4], 0);
        let mut length = core::mem::size_of::<SockAddr>() as i32;
        (unsafe { getsockname(self.0, &mut address, &mut length) } == 0)
            .then(|| u16::from_be_bytes(address.port))
    }

    pub fn receive_from(&self, buffer: &mut [u8]) -> Option<(usize, [u8; 4], u16)> {
        let mut address = socket_address([0; 4], 0);
        let mut length = core::mem::size_of::<SockAddr>() as i32;
        let amount = unsafe {
            recvfrom(
                self.0,
                buffer.as_mut_ptr().cast(),
                buffer.len().min(i32::MAX as usize) as i32,
                0,
                &mut address,
                &mut length,
            )
        };
        (amount >= 0 && length as usize >= core::mem::size_of::<SockAddr>()).then(|| {
            (
                amount as usize,
                address.address,
                u16::from_be_bytes(address.port),
            )
        })
    }

    pub fn send_to(&self, buffer: &[u8], ip: [u8; 4], port: u16) -> Option<usize> {
        let address = socket_address(ip, port);
        let amount = unsafe {
            sendto(
                self.0,
                buffer.as_ptr().cast(),
                buffer.len().min(i32::MAX as usize) as i32,
                0,
                &address,
                core::mem::size_of::<SockAddr>() as i32,
            )
        };
        (amount >= 0).then_some(amount as usize)
    }

    pub fn set_timeout_millis(&self, read_timeout: bool, milliseconds: u64) -> bool {
        let value = milliseconds.min(u32::MAX as u64) as u32;
        let option = if read_timeout { 0x1006 } else { 0x1005 };
        (unsafe {
            setsockopt(
                self.0,
                0xffff,
                option,
                (&value as *const u32).cast(),
                core::mem::size_of::<u32>() as i32,
            )
        }) == 0
    }

}

#[cfg(windows)]
impl Drop for NativeUdpSocket {
    fn drop(&mut self) {
        let _ = unsafe { closesocket(self.0) };
    }
}

#[cfg(windows)]
pub struct NativeTcpStream(usize);

#[cfg(windows)]
unsafe impl Send for NativeTcpStream {}

#[cfg(windows)]
impl NativeTcpStream {
    pub fn connect(ip: [u8; 4], port: u16) -> Option<Self> {
        if !initialize_winsock() {
            return None;
        }
        let handle = unsafe { socket(2, 1, 6) };
        if handle == usize::MAX {
            return None;
        }
        let address = socket_address(ip, port);
        if unsafe { connect(handle, &address, core::mem::size_of::<SockAddr>() as i32) } != 0 {
            let _ = unsafe { closesocket(handle) };
            None
        } else {
            Some(Self(handle))
        }
    }

    pub fn read(&mut self, buffer: &mut [u8]) -> Option<usize> {
        self.read_classified(buffer).ok()
    }

    /// Performs one synchronous receive. For a nonempty buffer, zero means EOF.
    pub fn read_classified(&mut self, buffer: &mut [u8]) -> Result<usize, TcpReceiveError> {
        // SAFETY: self owns the socket and the exclusive slice covers the capped
        // length for this synchronous call. Capture the calling thread's Winsock
        // error immediately on failure, before any other platform operation.
        unsafe {
            let count = recv(self.0, buffer.as_mut_ptr().cast(), buffer.len().min(i32::MAX as usize) as i32, 0);
            if count < 0 {
                Err(TcpReceiveError::from_code(WSAGetLastError()))
            } else {
                Ok(count as usize)
            }
        }
    }
    pub fn write(&mut self, buffer: &[u8]) -> Option<usize> {
        let amount = unsafe {
            send(
                self.0,
                buffer.as_ptr().cast(),
                buffer.len().min(i32::MAX as usize) as i32,
                0,
            )
        };
        (amount >= 0).then_some(amount as usize)
    }

    pub fn peer_address(&self) -> Option<([u8; 4], u16)> {
        let mut address = socket_address([0; 4], 0);
        let mut length = core::mem::size_of::<SockAddr>() as i32;
        (unsafe { getpeername(self.0, &mut address, &mut length) } == 0
            && length as usize >= core::mem::size_of::<SockAddr>()
            && address.family == 2)
            .then(|| (address.address, u16::from_be_bytes(address.port)))
    }

    pub fn set_timeout_millis(&self, read_timeout: bool, milliseconds: u64) -> bool {
        let value = milliseconds.min(u32::MAX as u64) as u32;
        let option = if read_timeout { 0x1006 } else { 0x1005 };
        (unsafe {
            setsockopt(
                self.0,
                0xffff,
                option,
                (&value as *const u32).cast(),
                core::mem::size_of::<u32>() as i32,
            )
        }) == 0
    }

    pub fn set_no_delay(&self, enabled: bool) -> bool {
        let value = i32::from(enabled);
        (unsafe {
            setsockopt(
                self.0,
                6,
                1,
                (&value as *const i32).cast(),
                core::mem::size_of::<i32>() as i32,
            )
        }) == 0
    }
}

#[cfg(windows)]
impl Drop for NativeTcpStream {
    fn drop(&mut self) {
        let _ = unsafe { closesocket(self.0) };
    }
}

#[cfg(windows)]
pub fn spawn_detached_process(command_line: &mut [u16], current_directory: Option<&[u16]>) -> bool {
    if command_line.last().copied() != Some(0)
        || current_directory.is_some_and(|path| path.last().copied() != Some(0))
    {
        return false;
    }
    let mut startup = unsafe { core::mem::zeroed::<StartupInfoW>() };
    startup.size = core::mem::size_of::<StartupInfoW>() as u32;
    let mut information = unsafe { core::mem::zeroed::<ProcessInformation>() };
    let created = unsafe {
        CreateProcessW(
            core::ptr::null(),
            command_line.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            0,
            0,
            core::ptr::null(),
            current_directory.map_or(core::ptr::null(), |path| path.as_ptr()),
            &mut startup,
            &mut information,
        )
    };
    if created == 0 {
        return false;
    }
    let _ = unsafe { CloseHandle(information.thread) };
    let _ = unsafe { CloseHandle(information.process) };
    true
}

#[cfg(windows)]
pub struct NativeChild {
    process: *mut c_void,
    stdout: *mut c_void,
    stderr: *mut c_void,
    status: Option<i32>,
}

#[cfg(windows)]
unsafe impl Send for NativeChild {}

#[cfg(windows)]
impl NativeChild {
    pub fn spawn_silent(
        command_line: &mut [u16],
        current_directory: Option<&[u16]>,
    ) -> Option<Self> {
        if command_line.last().copied() != Some(0)
            || current_directory.is_some_and(|path| path.last().copied() != Some(0))
        {
            return None;
        }
        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const OPEN_EXISTING: u32 = 3;
        let null_name = [b'N' as u16, b'U' as u16, b'L' as u16, 0];
        let attributes = SecurityAttributes {
            length: core::mem::size_of::<SecurityAttributes>() as u32,
            security_descriptor: core::ptr::null_mut(),
            inherit_handle: 1,
        };
        let open_null = || unsafe {
            CreateFileW(
                null_name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                3,
                (&attributes as *const SecurityAttributes).cast(),
                OPEN_EXISTING,
                0x80,
                core::ptr::null_mut(),
            )
        };
        let stdin = open_null();
        let stdout = open_null();
        let stderr = open_null();
        if [stdin, stdout, stderr]
            .iter()
            .any(|handle| *handle as isize == -1)
        {
            for handle in [stdin, stdout, stderr] {
                if handle as isize != -1 {
                    let _ = unsafe { CloseHandle(handle) };
                }
            }
            return None;
        }
        let mut startup = unsafe { core::mem::zeroed::<StartupInfoW>() };
        startup.size = core::mem::size_of::<StartupInfoW>() as u32;
        startup.flags = 0x100;
        startup.stdin = stdin;
        startup.stdout = stdout;
        startup.stderr = stderr;
        let mut information = unsafe { core::mem::zeroed::<ProcessInformation>() };
        let created = unsafe {
            CreateProcessW(
                core::ptr::null(),
                command_line.as_mut_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                1,
                0,
                core::ptr::null(),
                current_directory.map_or(core::ptr::null(), |path| path.as_ptr()),
                &mut startup,
                &mut information,
            )
        };
        for handle in [stdin, stdout, stderr] {
            let _ = unsafe { CloseHandle(handle) };
        }
        if created == 0 {
            return None;
        }
        let _ = unsafe { CloseHandle(information.thread) };
        Some(Self {
            process: information.process,
            stdout: core::ptr::null_mut(),
            stderr: core::ptr::null_mut(),
            status: None,
        })
    }

    pub fn spawn_captured(
        command_line: &mut [u16],
        current_directory: Option<&[u16]>,
    ) -> Option<Self> {
        if command_line.last().copied() != Some(0)
            || current_directory.is_some_and(|path| path.last().copied() != Some(0))
        {
            return None;
        }
        let attributes = SecurityAttributes {
            length: core::mem::size_of::<SecurityAttributes>() as u32,
            security_descriptor: core::ptr::null_mut(),
            inherit_handle: 1,
        };
        let mut stdout_read = core::ptr::null_mut();
        let mut stdout_write = core::ptr::null_mut();
        let mut stderr_read = core::ptr::null_mut();
        let mut stderr_write = core::ptr::null_mut();
        if unsafe { CreatePipe(&mut stdout_read, &mut stdout_write, &attributes, 0) } == 0
            || unsafe { CreatePipe(&mut stderr_read, &mut stderr_write, &attributes, 0) } == 0
        {
            for handle in [stdout_read, stdout_write, stderr_read, stderr_write] {
                if !handle.is_null() {
                    let _ = unsafe { CloseHandle(handle) };
                }
            }
            return None;
        }
        const HANDLE_FLAG_INHERIT: u32 = 1;
        let _ = unsafe { SetHandleInformation(stdout_read, HANDLE_FLAG_INHERIT, 0) };
        let _ = unsafe { SetHandleInformation(stderr_read, HANDLE_FLAG_INHERIT, 0) };
        let mut startup = unsafe { core::mem::zeroed::<StartupInfoW>() };
        startup.size = core::mem::size_of::<StartupInfoW>() as u32;
        startup.flags = 0x100;
        startup.stdin = unsafe { GetStdHandle(u32::MAX - 9) };
        startup.stdout = stdout_write;
        startup.stderr = stderr_write;
        let mut information = unsafe { core::mem::zeroed::<ProcessInformation>() };
        let created = unsafe {
            CreateProcessW(
                core::ptr::null(),
                command_line.as_mut_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                1,
                0,
                core::ptr::null(),
                current_directory.map_or(core::ptr::null(), |path| path.as_ptr()),
                &mut startup,
                &mut information,
            )
        };
        let _ = unsafe { CloseHandle(stdout_write) };
        let _ = unsafe { CloseHandle(stderr_write) };
        if created == 0 {
            let _ = unsafe { CloseHandle(stdout_read) };
            let _ = unsafe { CloseHandle(stderr_read) };
            return None;
        }
        let _ = unsafe { CloseHandle(information.thread) };
        Some(Self {
            process: information.process,
            stdout: stdout_read,
            stderr: stderr_read,
            status: None,
        })
    }

    fn read_pipe(handle: *mut c_void, buffer: &mut [u8]) -> usize {
        let mut available = 0u32;
        if unsafe {
            PeekNamedPipe(
                handle,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                &mut available,
                core::ptr::null_mut(),
            )
        } == 0
            || available == 0
        {
            return 0;
        }
        let mut read = 0u32;
        let count = buffer.len().min(available as usize).min(u32::MAX as usize) as u32;
        if unsafe {
            ReadFile(
                handle,
                buffer.as_mut_ptr().cast(),
                count,
                &mut read,
                core::ptr::null_mut(),
            )
        } == 0
        {
            0
        } else {
            read as usize
        }
    }

    pub fn read_stdout(&mut self, buffer: &mut [u8]) -> usize {
        Self::read_pipe(self.stdout, buffer)
    }
    pub fn read_stderr(&mut self, buffer: &mut [u8]) -> usize {
        Self::read_pipe(self.stderr, buffer)
    }

    pub fn try_wait(&mut self) -> Option<i32> {
        if self.status.is_none() && unsafe { WaitForSingleObject(self.process, 0) } == 0 {
            let mut code = 0;
            if unsafe { GetExitCodeProcess(self.process, &mut code) } != 0 {
                self.status = Some(code as i32);
            }
        }
        self.status
    }

    pub fn kill(&mut self) -> bool {
        self.status.is_some() || unsafe { TerminateProcess(self.process, 1) } != 0
    }

    pub fn wait(&mut self) -> Option<i32> {
        if self.status.is_none() {
            if unsafe { WaitForSingleObject(self.process, u32::MAX) } != 0 {
                return None;
            }
            let mut code = 0;
            if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
                return None;
            }
            self.status = Some(code as i32);
        }
        self.status
    }
}

#[cfg(windows)]
impl Drop for NativeChild {
    fn drop(&mut self) {
        if self.status.is_none() {
            let _ = unsafe { WaitForSingleObject(self.process, u32::MAX) };
        }
        for handle in [self.process, self.stdout, self.stderr] {
            if !handle.is_null() {
                let _ = unsafe { CloseHandle(handle) };
            }
        }
    }
}

#[cfg(windows)]
pub struct NativePipedChild {
    process: *mut c_void,
    stdin: *mut c_void,
    stdout: *mut c_void,
    status: Option<i32>,
}

#[cfg(windows)]
unsafe impl Send for NativePipedChild {}

#[cfg(windows)]
impl NativePipedChild {
    pub fn spawn(command_line: &mut [u16], current_directory: Option<&[u16]>) -> Option<Self> {
        if command_line.last().copied() != Some(0)
            || current_directory.is_some_and(|path| path.last().copied() != Some(0))
        {
            return None;
        }
        let attributes = SecurityAttributes {
            length: core::mem::size_of::<SecurityAttributes>() as u32,
            security_descriptor: core::ptr::null_mut(),
            inherit_handle: 1,
        };
        let mut stdin_read = core::ptr::null_mut();
        let mut stdin_write = core::ptr::null_mut();
        let mut stdout_read = core::ptr::null_mut();
        let mut stdout_write = core::ptr::null_mut();
        if unsafe { CreatePipe(&mut stdin_read, &mut stdin_write, &attributes, 0) } == 0
            || unsafe { CreatePipe(&mut stdout_read, &mut stdout_write, &attributes, 0) } == 0
        {
            for handle in [stdin_read, stdin_write, stdout_read, stdout_write] {
                if !handle.is_null() {
                    let _ = unsafe { CloseHandle(handle) };
                }
            }
            return None;
        }
        const HANDLE_FLAG_INHERIT: u32 = 1;
        let _ = unsafe { SetHandleInformation(stdin_write, HANDLE_FLAG_INHERIT, 0) };
        let _ = unsafe { SetHandleInformation(stdout_read, HANDLE_FLAG_INHERIT, 0) };
        let mut startup = unsafe { core::mem::zeroed::<StartupInfoW>() };
        startup.size = core::mem::size_of::<StartupInfoW>() as u32;
        startup.flags = 0x100;
        startup.stdin = stdin_read;
        startup.stdout = stdout_write;
        startup.stderr = unsafe { GetStdHandle(u32::MAX - 11) };
        let mut information = unsafe { core::mem::zeroed::<ProcessInformation>() };
        let created = unsafe {
            CreateProcessW(
                core::ptr::null(),
                command_line.as_mut_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                1,
                0,
                core::ptr::null(),
                current_directory.map_or(core::ptr::null(), |path| path.as_ptr()),
                &mut startup,
                &mut information,
            )
        };
        let _ = unsafe { CloseHandle(stdin_read) };
        let _ = unsafe { CloseHandle(stdout_write) };
        if created == 0 {
            let _ = unsafe { CloseHandle(stdin_write) };
            let _ = unsafe { CloseHandle(stdout_read) };
            return None;
        }
        let _ = unsafe { CloseHandle(information.thread) };
        Some(Self {
            process: information.process,
            stdin: stdin_write,
            stdout: stdout_read,
            status: None,
        })
    }

    pub fn write_stdin(&mut self, mut bytes: &[u8]) -> bool {
        while !bytes.is_empty() {
            let mut written = 0;
            let amount = bytes.len().min(u32::MAX as usize) as u32;
            if unsafe {
                WriteFile(
                    self.stdin,
                    bytes.as_ptr().cast(),
                    amount,
                    &mut written,
                    core::ptr::null_mut(),
                )
            } == 0
                || written == 0
            {
                return false;
            }
            bytes = &bytes[written as usize..];
        }
        true
    }

    pub fn read_stdout(&mut self, buffer: &mut [u8]) -> Option<usize> {
        let mut read = 0;
        let amount = buffer.len().min(u32::MAX as usize) as u32;
        (unsafe {
            ReadFile(
                self.stdout,
                buffer.as_mut_ptr().cast(),
                amount,
                &mut read,
                core::ptr::null_mut(),
            )
        } != 0)
            .then_some(read as usize)
    }

    pub fn kill(&mut self) -> bool {
        self.status.is_some() || unsafe { TerminateProcess(self.process, 1) } != 0
    }

    pub fn wait(&mut self) -> Option<i32> {
        if self.status.is_none() {
            if unsafe { WaitForSingleObject(self.process, u32::MAX) } != 0 {
                return None;
            }
            let mut code = 0;
            if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 {
                return None;
            }
            self.status = Some(code as i32);
        }
        self.status
    }
}

#[cfg(windows)]
impl Drop for NativePipedChild {
    fn drop(&mut self) {
        if self.status.is_none() {
            let _ = self.kill();
            let _ = self.wait();
        }
        for handle in [self.process, self.stdin, self.stdout] {
            if !handle.is_null() {
                let _ = unsafe { CloseHandle(handle) };
            }
        }
    }
}

#[cfg(windows)]
pub fn yield_now() {
    let _ = unsafe { SwitchToThread() };
}

#[cfg(windows)]
pub fn wait_on_u32(address: *const u32, expected: u32) {
    type Wait = unsafe extern "system" fn(*const c_void, *const c_void, usize, u32) -> i32;
    static FUNCTION: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
    if let Some(wait) = resolve_kernelbase::<Wait>(&FUNCTION, b"WaitOnAddress\0") {
        let _ = unsafe {
            wait(
                address.cast(),
                (&expected as *const u32).cast(),
                core::mem::size_of::<u32>(),
                u32::MAX,
            )
        };
    } else {
        unsafe { Sleep(1) };
    }
}

#[cfg(windows)]
pub fn wake_one_u32(address: *const u32) {
    type Wake = unsafe extern "system" fn(*const c_void);
    static FUNCTION: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
    if let Some(wake) = resolve_kernelbase::<Wake>(&FUNCTION, b"WakeByAddressSingle\0") {
        unsafe { wake(address.cast()) };
    }
}

#[cfg(windows)]
pub fn wake_all_u32(address: *const u32) {
    type Wake = unsafe extern "system" fn(*const c_void);
    static FUNCTION: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
    if let Some(wake) = resolve_kernelbase::<Wake>(&FUNCTION, b"WakeByAddressAll\0") {
        unsafe { wake(address.cast()) };
    }
}

#[cfg(windows)]
fn resolve_kernelbase<T: Copy>(cache: &AtomicPtr<c_void>, symbol: &'static [u8]) -> Option<T> {
    let cached = cache.load(Ordering::Acquire);
    if !cached.is_null() {
        return Some(unsafe { core::mem::transmute_copy(&cached) });
    }
    let module = unsafe { LoadLibraryA(c"kernelbase.dll".as_ptr()) };
    if module.is_null() {
        return None;
    }
    let pointer = unsafe { GetProcAddress(module, symbol.as_ptr().cast()) };
    if pointer.is_null() {
        return None;
    }
    cache.store(pointer, Ordering::Release);
    Some(unsafe { core::mem::transmute_copy(&pointer) })
}

#[cfg(windows)]
/// Starts a native thread and relinquishes its handle immediately.
///
/// # Safety
///
/// `context` must remain valid for every access made by `start`, and `start`
/// must obey the Windows thread-entry ABI for the lifetime of the new thread.
pub unsafe fn spawn_detached_thread(
    context: *mut c_void,
    start: unsafe extern "system" fn(*mut c_void) -> u32,
) -> bool {
    let handle = unsafe {
        CreateThread(
            core::ptr::null(),
            0,
            start,
            context,
            0,
            core::ptr::null_mut(),
        )
    };
    if handle.is_null() {
        false
    } else {
        let _ = unsafe { CloseHandle(handle) };
        true
    }
}

#[cfg(windows)]
pub struct NativeThread(Option<*mut c_void>);

#[cfg(windows)]
unsafe impl Send for NativeThread {}

#[cfg(windows)]
enum NativeJoinState {
    Confirmed,
    RetirementUnresolved,
    RetiredDisposalUnconfirmed,
}

#[cfg(windows)]
impl NativeJoinState {
    fn confirmed(&self) -> bool {
        matches!(self, Self::Confirmed)
    }
}

/// The original native thread remains owned on an incomplete join observation.
/// Custody of this Rust value does not certify that its OS handle is valid.
#[cfg(windows)]
#[must_use = "pending native thread custody must be retained"]
pub struct PendingNativeJoin {
    _native: NativeThread,
}

#[cfg(windows)]
#[must_use = "inspect the native join observation"]
pub enum NativeJoinObservation {
    Confirmed,
    RetirementUnresolved(PendingNativeJoin),
    RetiredDisposalUnconfirmed(PendingNativeJoin),
}

#[cfg(windows)]
impl NativeThread {
    pub fn join(mut self) -> bool {
        self.join_inner().confirmed()
    }

    /// Makes one join attempt. Pending values retain only the original Rust owner.
    pub fn join_observed(mut self) -> NativeJoinObservation {
        match self.join_inner() {
            NativeJoinState::Confirmed => NativeJoinObservation::Confirmed,
            NativeJoinState::RetirementUnresolved => {
                NativeJoinObservation::RetirementUnresolved(PendingNativeJoin { _native: self })
            }
            NativeJoinState::RetiredDisposalUnconfirmed => {
                NativeJoinObservation::RetiredDisposalUnconfirmed(PendingNativeJoin { _native: self })
            }
        }
    }

    fn join_inner(&mut self) -> NativeJoinState {
        let Some(handle) = self.0 else {
            return NativeJoinState::Confirmed;
        };
        if unsafe { WaitForSingleObject(handle, u32::MAX) } != 0 {
            return NativeJoinState::RetirementUnresolved;
        }
        if unsafe { CloseHandle(handle) } == 0 {
            return NativeJoinState::RetiredDisposalUnconfirmed;
        }
        self.0 = None;
        NativeJoinState::Confirmed
    }
}

#[cfg(windows)]
impl Drop for NativeThread {
    fn drop(&mut self) {
        // An unconfirmed worker may still be using resources borrowed by its
        // closure. Fail-stop here instead of allowing those resources to drop.
        while !self.join_inner().confirmed() {
            yield_now();
        }
    }
}

#[cfg(windows)]
pub unsafe fn spawn_joinable_thread(
    context: *mut c_void,
    start: unsafe extern "system" fn(*mut c_void) -> u32,
) -> Option<NativeThread> {
    let handle = unsafe {
        CreateThread(
            core::ptr::null(),
            0,
            start,
            context,
            0,
            core::ptr::null_mut(),
        )
    };
    (!handle.is_null()).then_some(NativeThread(Some(handle)))
}

#[derive(Debug)]
#[cfg(windows)]
pub struct NativeFile(*mut c_void, core::cell::Cell<bool>);

#[cfg(windows)]
mod file_security;

/// Flushes an opened directory. Returns false if the filesystem rejects it.
#[cfg(windows)]
pub fn sync_directory_wide(path: &[u16]) -> bool {
    file_security::sync_directory(path)
}

#[cfg(windows)]
unsafe impl Send for NativeFile {}

#[cfg(windows)]
impl NativeFile {
    fn disk_information(handle: *mut c_void) -> Option<ByHandleFileInformation> {
        const FILE_TYPE_DISK: u32 = 1;
        let mut information = core::mem::MaybeUninit::<ByHandleFileInformation>::uninit();
        if (unsafe { GetFileType(handle) }) != FILE_TYPE_DISK
            || (unsafe { GetFileInformationByHandle(handle, information.as_mut_ptr()) }) == 0
        {
            return None;
        }
        // SAFETY: a successful call fills the complete information record.
        Some(unsafe { information.assume_init() })
    }

    fn handle_disk_attributes(handle: *mut c_void) -> Option<u32> {
        Self::disk_information(handle).map(|info| info.attributes)
    }

    /// Compares two open plain directories on the supported local filesystem.
    pub fn same_open_directory(&self, other: &Self) -> bool {
        let (Some(left), Some(right)) = (
            Self::disk_information(self.0),
            Self::disk_information(other.0),
        ) else {
            return false;
        };
        left.attributes & 0x410 == 0x10
            && right.attributes & 0x410 == 0x10
            && (left.file_index_high != 0 || left.file_index_low != 0)
            && left.volume_serial_number == right.volume_serial_number
            && left.file_index_high == right.file_index_high
            && left.file_index_low == right.file_index_low
    }

    pub fn regular_file_identity(&self) -> Option<(u64, u64, u64)> {
        let info = Self::disk_information(self.0)?;
        let index = (u64::from(info.file_index_high) << 32) | u64::from(info.file_index_low);
        (info.attributes & 0x410 == 0 && index != 0 && info.volume_serial_number != 0)
            .then_some((u64::from(info.volume_serial_number), index, u64::from(info.number_of_links)))
    }

    pub fn has_single_link(&self) -> bool {
        Self::disk_information(self.0).is_some_and(|info| info.number_of_links == 1)
    }

    fn handle_is_regular_file(handle: *mut c_void) -> bool {
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        Self::handle_disk_attributes(handle).is_some_and(|attributes| {
            attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
        })
    }

    /// Acquires a blocking exclusive lock over the file, including future growth.
    /// Synchronous handles never leave a request pending on the stack.
    pub fn lock_exclusive(&self) -> bool {
        if self.1.get() {
            return true;
        }
        let locked = file_security::lock_exclusive(self);
        self.1.set(locked);
        locked
    }

    /// Opens only security-metadata access and rejects final reparse points.
    pub fn open_owner_mode(path: &[u16]) -> Option<Self> {
        file_security::open_owner_mode(path)
    }

    /// Applies Windows SID ownership and a protected DACL to this handle.
    pub fn set_owner_mode(
        &self,
        owner: &core::ffi::CStr,
        group: &core::ffi::CStr,
        mode: u32,
    ) -> bool {
        Self::handle_is_regular_file(self.0)
            && file_security::set_owner_mode(self, owner, group, mode).is_some()
    }

    pub fn open_read(path: &[u16]) -> Option<Self> {
        const GENERIC_READ: u32 = 0x8000_0000;
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_WRITE: u32 = 2;
        const FILE_SHARE_DELETE: u32 = 4;
        const OPEN_EXISTING: u32 = 3;
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        };
        (handle as isize != -1).then(|| Self(handle, core::cell::Cell::new(false)))
    }

    pub fn create_write(path: &[u16]) -> Option<Self> {
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_WRITE: u32 = 2;
        const FILE_SHARE_DELETE: u32 = 4;
        const CREATE_ALWAYS: u32 = 2;
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                core::ptr::null(),
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        };
        (handle as isize != -1).then(|| Self(handle, core::cell::Cell::new(false)))
    }

    pub fn create_new_write(path: &[u16]) -> Option<Self> {
        Self::create_new_access(path, 0x4000_0000)
    }

    pub fn create_new_read_write(path: &[u16]) -> Option<Self> {
        Self::create_new_access(path, 0xc000_0000)
    }

    fn create_new_access(path: &[u16], access: u32) -> Option<Self> {
        const FILE_SHARE_READ: u32 = 1;
        const CREATE_NEW: u32 = 1;
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                access,
                FILE_SHARE_READ,
                core::ptr::null(),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        if handle as isize == -1 {
            return None;
        }
        if !Self::handle_is_regular_file(handle) {
            let _ = unsafe { CloseHandle(handle) };
            return None;
        }
        Some(Self(handle, core::cell::Cell::new(false)))
    }

    pub fn open_regular_read(path: &[u16]) -> Option<Self> {
        Self::open_pinned(path, false)
    }

    pub fn open_regular_identity(path: &[u16]) -> Option<Self> {
        Self::try_open_pinned_access(path, false, 0, 3).ok().flatten()
    }

    pub fn open_pinned_directory(path: &[u16]) -> Option<Self> {
        Self::open_pinned(path, true)
    }

    fn open_pinned(path: &[u16], directory: bool) -> Option<Self> {
        Self::try_open_pinned(path, directory).ok().flatten()
    }

    pub fn try_open_pinned(path: &[u16], directory: bool) -> Result<Option<Self>, ()> {
        Self::try_open_pinned_access(path, directory, 0x8000_0000, if directory { 3 } else { 1 })
    }

    fn try_open_pinned_access(
        path: &[u16], directory: bool, access: u32, share: u32,
    ) -> Result<Option<Self>, ()> {
        const OPEN_EXISTING: u32 = 3;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        if path.last().copied() != Some(0) { return Err(()); }
        let handle = unsafe {
            let handle = CreateFileW(
                path.as_ptr(),
                access,
                share,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | if directory { 0x0200_0000 } else { 0 },
                core::ptr::null_mut(),
            );
            if handle as isize == -1 {
                return if GetLastError() == 2 { Ok(None) } else { Err(()) };
            }
            handle
        };
        let valid = if directory {
            Self::handle_disk_attributes(handle).is_some_and(|attr| attr & 0x410 == 0x10)
        } else {
            Self::handle_is_regular_file(handle)
        };
        if !valid {
            let _ = unsafe { CloseHandle(handle) };
            return Err(());
        }
        Ok(Some(Self(handle, core::cell::Cell::new(false))))
    }

    pub fn create_secret(path: &[u16]) -> Option<Self> {
        type OpenProcessToken =
            unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32;
        type GetTokenInformation =
            unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
        type InitializeSecurityDescriptor = unsafe extern "system" fn(*mut c_void, u32) -> i32;
        type InitializeAcl = unsafe extern "system" fn(*mut c_void, u32, u32) -> i32;
        type AddAccessAllowedAce =
            unsafe extern "system" fn(*mut c_void, u32, u32, *mut c_void) -> i32;
        type SetSecurityDescriptorDacl =
            unsafe extern "system" fn(*mut c_void, i32, *mut c_void, i32) -> i32;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const CREATE_NEW: u32 = 1;
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let library = DynamicLibrary::open_system(c"advapi32.dll")?;
        macro_rules! resolve {
            ($name:expr, $kind:ty) => {{ unsafe { core::mem::transmute::<*mut c_void, $kind>(library.symbol($name)?) } }};
        }
        let open_token = resolve!(c"OpenProcessToken", OpenProcessToken);
        let get_token = resolve!(c"GetTokenInformation", GetTokenInformation);
        let initialize_descriptor = resolve!(
            c"InitializeSecurityDescriptor",
            InitializeSecurityDescriptor
        );
        let initialize_acl = resolve!(c"InitializeAcl", InitializeAcl);
        let add_ace = resolve!(c"AddAccessAllowedAce", AddAccessAllowedAce);
        let set_dacl = resolve!(c"SetSecurityDescriptorDacl", SetSecurityDescriptorDacl);
        let mut token = core::ptr::null_mut();
        if unsafe { open_token(GetCurrentProcess(), 0x0008, &mut token) } == 0 {
            return None;
        }
        let mut token_user = [0u8; 128];
        let mut needed = 0;
        let token_ok = unsafe {
            get_token(
                token,
                1,
                token_user.as_mut_ptr().cast(),
                token_user.len() as u32,
                &mut needed,
            )
        } != 0;
        let _ = unsafe { CloseHandle(token) };
        if !token_ok || needed as usize > token_user.len() {
            return None;
        }
        let sid = unsafe { token_user.as_ptr().cast::<*mut c_void>().read_unaligned() };
        if sid.is_null() {
            return None;
        }
        // Absolute SECURITY_DESCRIPTOR: 4-byte header followed by four native
        // pointers (40 bytes on the supported Windows x86-64 target).
        let mut descriptor = [0usize; 5];
        let mut acl = [0u32; 32];
        if unsafe { initialize_descriptor(descriptor.as_mut_ptr().cast(), 1) } == 0
            || unsafe { initialize_acl(acl.as_mut_ptr().cast(), 128, 2) } == 0
            || unsafe { add_ace(acl.as_mut_ptr().cast(), 2, 0x001f_01ff, sid) } == 0
            || unsafe {
                set_dacl(
                    descriptor.as_mut_ptr().cast(),
                    1,
                    acl.as_mut_ptr().cast(),
                    0,
                )
            } == 0
        {
            return None;
        }
        let attributes = SecurityAttributes {
            length: core::mem::size_of::<SecurityAttributes>() as u32,
            security_descriptor: descriptor.as_mut_ptr().cast(),
            inherit_handle: 0,
        };
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_WRITE,
                0,
                core::ptr::from_ref(&attributes).cast(),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        if handle as isize == -1 {
            return None;
        }
        if unsafe { GetFileType(handle) } != 1 {
            let _ = unsafe { CloseHandle(handle) };
            return None;
        }
        Some(Self(handle, core::cell::Cell::new(false)))
    }

    pub fn sync(&self) -> bool {
        (unsafe { FlushFileBuffers(self.0) }) != 0
    }

    pub fn open_write(path: &[u16]) -> Option<Self> {
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const FILE_SHARE_READ: u32 = 1;
        const OPEN_EXISTING: u32 = 3;
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        };
        (handle as isize != -1).then(|| Self(handle, core::cell::Cell::new(false)))
    }

    pub fn read(&self, buffer: &mut [u8]) -> Option<usize> {
        let amount = buffer.len().min(u32::MAX as usize) as u32;
        let mut read = 0;
        (unsafe {
            ReadFile(
                self.0,
                buffer.as_mut_ptr().cast(),
                amount,
                &mut read,
                core::ptr::null_mut(),
            )
        } != 0)
            .then_some(read as usize)
    }

    pub fn write(&self, buffer: &[u8]) -> Option<usize> {
        let amount = buffer.len().min(u32::MAX as usize) as u32;
        let mut written = 0;
        (unsafe {
            WriteFile(
                self.0,
                buffer.as_ptr().cast(),
                amount,
                &mut written,
                core::ptr::null_mut(),
            )
        } != 0)
            .then_some(written as usize)
    }

    pub fn seek_absolute(&self, position: u64) -> bool {
        position <= i64::MAX as u64
            && unsafe { SetFilePointerEx(self.0, position as i64, core::ptr::null_mut(), 0) } != 0
    }

    pub fn len(&self) -> Option<u64> {
        let mut size = 0i64;
        (unsafe { GetFileSizeEx(self.0, &mut size) } != 0 && size >= 0).then_some(size as u64)
    }

    pub fn is_empty(&self) -> Option<bool> {
        self.len().map(|length| length == 0)
    }

    pub fn raw_handle(&self) -> *mut c_void {
        self.0
    }
}

#[cfg(windows)]
impl Drop for NativeFile {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

#[cfg(windows)]
pub fn stdout_is_terminal() -> bool {
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    let mut mode = 0;
    !handle.is_null() && unsafe { GetConsoleMode(handle, &mut mode) } != 0
}

#[cfg(windows)]
fn write_standard_handle(kind: u32, mut bytes: &[u8]) -> bool {
    let handle = unsafe { GetStdHandle(kind) };
    if handle.is_null() || handle == usize::MAX as *mut c_void {
        return false;
    }
    while !bytes.is_empty() {
        let mut written = 0u32;
        let count = bytes.len().min(u32::MAX as usize) as u32;
        if unsafe {
            WriteFile(
                handle,
                bytes.as_ptr().cast(),
                count,
                &mut written,
                core::ptr::null_mut(),
            )
        } == 0
            || written == 0
        {
            return false;
        }
        bytes = &bytes[written as usize..];
    }
    true
}

#[cfg(windows)]
fn write_console_units(handle: *mut c_void, mut units: &[u16]) -> bool {
    while !units.is_empty() {
        let mut written = 0u32;
        let count = units.len().min(u32::MAX as usize) as u32;
        if unsafe {
            WriteConsoleW(
                handle,
                units.as_ptr().cast(),
                count,
                &mut written,
                core::ptr::null(),
            )
        } == 0
            || written == 0
        {
            return false;
        }
        units = &units[written as usize..];
    }
    true
}

#[cfg(windows)]
fn write_standard_text(kind: u32, text: &str) -> bool {
    let handle = unsafe { GetStdHandle(kind) };
    if handle.is_null() || handle == usize::MAX as *mut c_void {
        return false;
    }
    let mut mode = 0;
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return write_standard_handle(kind, text.as_bytes());
    }

    let mut buffer = [0u16; 1024];
    let mut length = 0;
    for character in text.chars() {
        let mut encoded = [0u16; 2];
        let encoded = character.encode_utf16(&mut encoded);
        if length + encoded.len() > buffer.len() {
            if !write_console_units(handle, &buffer[..length]) {
                return false;
            }
            length = 0;
        }
        buffer[length..length + encoded.len()].copy_from_slice(encoded);
        length += encoded.len();
    }
    length == 0 || write_console_units(handle, &buffer[..length])
}

#[cfg(windows)]
pub fn write_stdout(bytes: &[u8]) -> bool {
    write_standard_handle(u32::MAX - 10, bytes)
}

#[cfg(windows)]
pub fn write_stdout_text(text: &str) -> bool {
    write_standard_text(u32::MAX - 10, text)
}

#[cfg(windows)]
pub fn write_stderr(bytes: &[u8]) -> bool {
    write_standard_handle(u32::MAX - 11, bytes)
}

#[cfg(windows)]
pub fn write_stderr_text(text: &str) -> bool {
    write_standard_text(u32::MAX - 11, text)
}

#[cfg(windows)]
pub fn read_stdin(buffer: &mut [u8]) -> Option<usize> {
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle as isize == -1 {
        return None;
    }
    let amount = buffer.len().min(u32::MAX as usize) as u32;
    let mut read = 0;
    const ERROR_BROKEN_PIPE: u32 = 109;
    // SAFETY: the slice covers the requested length and the synchronous call
    // initializes the read count. Inspect this thread's error immediately.
    unsafe {
        if ReadFile(
            handle,
            buffer.as_mut_ptr().cast(),
            amount,
            &mut read,
            core::ptr::null_mut(),
        ) != 0 {
            Some(read as usize)
        } else if GetLastError() == ERROR_BROKEN_PIPE {
            Some(0)
        } else {
            None
        }
    }
}

#[cfg(windows)]
pub fn environment_variable_is_set(name: &CStr) -> bool {
    const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
    unsafe { SetLastError(0) };
    let length = unsafe { GetEnvironmentVariableA(name.as_ptr(), core::ptr::null_mut(), 0) };
    length != 0 || unsafe { GetLastError() } != ERROR_ENVVAR_NOT_FOUND
}

#[cfg(windows)]
pub fn environment_variable_equals(name: &CStr, expected: &[u8]) -> bool {
    let mut value = [0i8; 64];
    let length =
        unsafe { GetEnvironmentVariableA(name.as_ptr(), value.as_mut_ptr(), value.len() as u32) }
            as usize;
    length == expected.len()
        && length < value.len()
        && value[..length]
            .iter()
            .zip(expected)
            .all(|(&actual, &expected)| actual as u8 == expected)
}

#[cfg(windows)]
pub fn environment_variable_wide(name: &[u16], value: &mut [u16]) -> Result<usize, usize> {
    const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
    if name.last().copied() != Some(0) {
        return Err(0);
    }
    unsafe { SetLastError(0) };
    let length = unsafe {
        GetEnvironmentVariableW(
            name.as_ptr(),
            value.as_mut_ptr(),
            value.len().min(u32::MAX as usize) as u32,
        )
    } as usize;
    if length == 0 {
        if unsafe { GetLastError() } == ERROR_ENVVAR_NOT_FOUND {
            Err(0)
        } else {
            Ok(0)
        }
    } else if length >= value.len() {
        Err(length)
    } else {
        Ok(length)
    }
}

#[cfg(windows)]
pub fn exit_process(exit_code: i32) -> ! {
    unsafe { ExitProcess(exit_code as u32) }
}

#[cfg(windows)]
/// Maps `len` read-only bytes from a valid native file handle.
///
/// # Safety
///
/// `file` must be a live Windows file handle that remains valid for this call.
/// The returned mapping must be released exactly once with `unmap_file`.
pub unsafe fn map_file_read_only(file: *mut c_void, len: usize) -> Option<NonNull<u8>> {
    const PAGE_READONLY: u32 = 2;
    const FILE_MAP_READ: u32 = 4;
    let mapping = unsafe {
        CreateFileMappingW(
            file,
            core::ptr::null(),
            PAGE_READONLY,
            0,
            0,
            core::ptr::null(),
        )
    };
    if mapping.is_null() {
        return None;
    }
    let view = unsafe { MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, len) };
    let _ = unsafe { CloseHandle(mapping) };
    NonNull::new(view.cast())
}

#[cfg(windows)]
/// Releases a mapping previously returned by `map_file_read_only`.
///
/// # Safety
///
/// `address` must identify a live mapping returned by `map_file_read_only`, and
/// no code may access that mapping after this function succeeds.
pub unsafe fn unmap_file(address: NonNull<u8>, _: usize) -> bool {
    unsafe { UnmapViewOfFile(address.as_ptr().cast()) != 0 }
}

#[derive(Debug)]
#[cfg(windows)]
pub struct DynamicLibrary(*mut c_void);

#[cfg(windows)]
unsafe impl Send for DynamicLibrary {}
#[cfg(windows)]
unsafe impl Sync for DynamicLibrary {}

#[cfg(windows)]
impl DynamicLibrary {
    pub fn open(name: &core::ffi::CStr) -> Option<Self> {
        let handle = unsafe { LoadLibraryA(name.as_ptr()) };
        (!handle.is_null()).then_some(Self(handle))
    }

    // The only callers pass fixed system DLL names. Do not accept a path.
    fn open_system(name: &core::ffi::CStr) -> Option<Self> {
        const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
        if name.to_bytes().is_empty()
            || !name
                .to_bytes()
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'.')
        {
            return None;
        }
        let suffix = name.to_bytes_with_nul();
        let mut path = [0u16; 512];
        // SAFETY: path is writable for the supplied capacity in UTF-16 units.
        let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
        if length == 0 || length >= path.len() || suffix.len() >= path.len() - length {
            return None;
        }
        let mut offset = length;
        if path[length - 1] != u16::from(b'\\') {
            path[length] = u16::from(b'\\');
            offset += 1;
        }
        for (unit, byte) in path[offset..].iter_mut().zip(suffix.iter().copied()) {
            *unit = u16::from(byte);
        }
        // SAFETY: the path is absolute, NUL terminated, and derived from the
        // OS system directory. Dependencies have system directory search only.
        let handle = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                core::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if handle.is_null() {
            return None;
        }
        Some(Self(handle))
    }

    pub fn symbol(&self, name: &core::ffi::CStr) -> Option<*mut c_void> {
        let symbol = unsafe { GetProcAddress(self.0, name.as_ptr()) };
        (!symbol.is_null()).then_some(symbol)
    }

    /// Invoke the stable CUDA driver bootstrap ABI when this is `nvcuda.dll`.
    pub fn initialize_cuda_driver(&self) -> bool {
        type Initialize = unsafe extern "system" fn(u32) -> i32;
        let Some(symbol) = self.symbol(c"cuInit") else {
            return false;
        };
        let initialize: Initialize = unsafe { core::mem::transmute(symbol) };
        unsafe { initialize(0) == 0 }
    }

    /// Query the stable NVENC bootstrap ABI when this is `nvEncodeAPI64.dll`.
    pub fn nvenc_max_supported_version(&self) -> Option<u32> {
        type Query = unsafe extern "system" fn(*mut u32) -> i32;
        let symbol = self.symbol(c"NvEncodeAPIGetMaxSupportedVersion")?;
        let query: Query = unsafe { core::mem::transmute(symbol) };
        let mut version = 0;
        (unsafe { query(&mut version) } == 0).then_some(version)
    }
}

#[cfg(windows)]
impl Drop for DynamicLibrary {
    fn drop(&mut self) {
        let _ = unsafe { FreeLibrary(self.0) };
    }
}

pub struct SystemAllocator;

#[cfg(windows)]
unsafe impl GlobalAlloc for SystemAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let prefix = core::mem::size_of::<*mut u8>();
        let Some(bytes) = layout
            .size()
            .max(1)
            .checked_add(layout.align() - 1)
            .and_then(|bytes| bytes.checked_add(prefix))
        else {
            return core::ptr::null_mut();
        };
        let heap = unsafe { GetProcessHeap() };
        let allocation = unsafe { HeapAlloc(heap, 0, bytes) }.cast::<u8>();
        if allocation.is_null() {
            return allocation;
        }
        let start = unsafe { allocation.add(prefix) } as usize;
        let aligned = (start + layout.align() - 1) & !(layout.align() - 1);
        let pointer = aligned as *mut u8;
        unsafe {
            pointer
                .sub(prefix)
                .cast::<*mut u8>()
                .write_unaligned(allocation)
        };
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _: Layout) {
        if !pointer.is_null() {
            let heap = unsafe { GetProcessHeap() };
            let prefix = core::mem::size_of::<*mut u8>();
            let allocation = unsafe { pointer.sub(prefix).cast::<*mut u8>().read_unaligned() };
            let _ = unsafe { HeapFree(heap, 0, allocation.cast()) };
        }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let Ok(new_layout) = Layout::from_size_align(size, layout.align()) else {
            return core::ptr::null_mut();
        };
        let replacement = unsafe { self.alloc(new_layout) };
        if replacement.is_null() {
            return replacement;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(pointer, replacement, layout.size().min(size));
            self.dealloc(pointer, layout);
        }
        replacement
    }
}

#[cfg(windows)]
pub fn sleep_millis(milliseconds: u64) {
    let milliseconds = milliseconds.min(u32::MAX as u64) as u32;
    unsafe { Sleep(milliseconds) };
}

#[cfg(windows)]
pub fn monotonic_nanos() -> u64 {
    let mut counter = 0i64;
    let mut frequency = 0i64;
    if unsafe { QueryPerformanceCounter(&mut counter) } == 0
        || unsafe { QueryPerformanceFrequency(&mut frequency) } == 0
        || frequency <= 0
    {
        return 0;
    }
    ((counter as u128 * 1_000_000_000) / frequency as u128) as u64
}

#[cfg(windows)]
pub fn unix_time_millis() -> u64 {
    const WINDOWS_TO_UNIX_100NS: u64 = 116_444_736_000_000_000;
    let mut value = FileTime { low: 0, high: 0 };
    unsafe { GetSystemTimeAsFileTime(&mut value) };
    let ticks = (value.high as u64) << 32 | value.low as u64;
    ticks.saturating_sub(WINDOWS_TO_UNIX_100NS) / 10_000
}

#[cfg(windows)]
pub fn local_time() -> LocalTime {
    let mut value = LocalTime::default();
    // SAFETY: value points to writable storage matching the SYSTEMTIME ABI.
    unsafe { GetLocalTime(&mut value) };
    value
}

#[cfg(not(windows))]
pub fn sleep_millis(_: u64) {}

#[cfg(not(windows))]
pub fn monotonic_nanos() -> u64 {
    0
}

#[cfg(not(windows))]
pub fn unix_time_millis() -> u64 {
    0
}

#[cfg(not(windows))]
pub fn local_time() -> LocalTime {
    LocalTime::default()
}

#[cfg(all(test, windows))]
mod tests {
    use core::alloc::{GlobalAlloc, Layout};

    #[test]
    fn enclave_export_address_must_be_strictly_inside_bounded_reservation() {
        assert!(super::address_is_inside_reservation(0x1000, 0x2000, 0x1000));
        assert!(super::address_is_inside_reservation(0x1000, 0x2000, 0x2fff));
        assert!(!super::address_is_inside_reservation(
            0x1000, 0x2000, 0x3000
        ));
        assert!(!super::address_is_inside_reservation(
            0x1000, 0x2000, 0x0fff
        ));
        assert!(!super::address_is_inside_reservation(usize::MAX - 7, 16, 4));
        assert!(!super::address_is_inside_reservation(0x1000, 0, 0x1000));
    }

    #[test]
    fn windows_exposes_vbs_enclave_capability_query() {
        assert_ne!(
            super::vbs_enclave_support(),
            super::VbsEnclaveSupport::ApiUnavailable
        );
    }

    #[test]
    fn enclave_lifecycle_abi_is_resolved_as_one_requirement() {
        let apis = super::vbs_enclave_apis();
        assert_eq!(
            apis.is_complete(),
            apis.contains(super::VbsEnclaveApis::REQUIRED)
        );
        assert!(apis.contains(super::VbsEnclaveApis::CREATE));
    }

    #[test]
    fn vbs_create_info_matches_documented_abi() {
        assert_eq!(core::mem::size_of::<super::EnclaveCreateInfoVbs>(), 36);
        assert_eq!(core::mem::align_of::<super::EnclaveCreateInfoVbs>(), 4);
    }

    #[test]
    fn supported_vbs_can_reserve_and_delete_non_debug_enclave() {
        if super::vbs_enclave_support() == super::VbsEnclaveSupport::Supported {
            let reservation = super::VbsEnclaveReservation::reserve([0x42; 32]).unwrap();
            assert_eq!(reservation.size(), super::VBS_ENCLAVE_BYTES);
            let _ = reservation.base();
            assert_eq!(reservation.state(), super::VbsEnclaveState::Reserved);
        }
    }

    #[test]
    fn enclave_loader_rejects_ambiguous_paths_and_early_initialization() {
        if super::vbs_enclave_support() == super::VbsEnclaveSupport::Supported {
            let mut reservation = super::VbsEnclaveReservation::reserve([0x43; 32]).unwrap();
            assert_eq!(
                reservation.load_image_wide(&[b'x' as u16]),
                Err(super::VbsEnclaveError::InvalidPath)
            );
            assert_eq!(
                reservation.load_image_wide(&[b'x' as u16, 0, b'y' as u16, 0]),
                Err(super::VbsEnclaveError::InvalidPath)
            );
            assert_eq!(
                reservation.initialize(1),
                Err(super::VbsEnclaveError::InvalidState)
            );
            assert_eq!(reservation.state(), super::VbsEnclaveState::Reserved);
        }
    }

    #[test]
    fn native_local_time_has_valid_calendar_fields() {
        let time = super::local_time();
        assert!(time.year >= 2020);
        assert!((1..=12).contains(&time.month));
        assert!((1..=31).contains(&time.day));
        assert!(time.hour < 24 && time.minute < 60 && time.second < 60);
    }

    #[test]
    fn reads_process_environment_without_allocation() {
        assert!(super::environment_variable_is_set(c"PATH"));
        let _ = super::stdout_is_terminal();
    }

    #[test]
    fn monotonic_clock_advances_across_native_sleep() {
        assert!(super::unix_time_millis() > 1_000_000_000_000);
        let before = super::monotonic_nanos();
        super::sleep_millis(2);
        assert!(super::monotonic_nanos() > before);
    }

    #[test]
    fn native_allocator_round_trips_memory() {
        let layout = Layout::from_size_align(64, 8).unwrap();
        let pointer = unsafe { GlobalAlloc::alloc(&super::SystemAllocator, layout) };
        assert!(!pointer.is_null());
        unsafe {
            pointer.write(0x5a);
            assert_eq!(pointer.read(), 0x5a);
            GlobalAlloc::dealloc(&super::SystemAllocator, pointer, layout);
        }
    }

    #[test]
    fn creates_owner_only_secret_file() {
        let mut path = [0u16; 64];
        let name = b"mrml-windows-secret-test.bin";
        for (output, input) in path.iter_mut().zip(name) {
            *output = *input as u16;
        }
        let path = &path[..name.len() + 1];
        let _ = super::delete_file_wide(path);
        let file = super::NativeFile::create_secret(path).unwrap_or_else(|| {
            panic!("secret creation failed with {}", unsafe {
                super::GetLastError()
            })
        });
        assert!(file.sync());
        drop(file);
        assert!(super::delete_file_wide(path));
    }

    #[test]
    fn native_allocator_honors_alignment_and_preserves_reallocation() {
        for alignment in [32, 64, 256, 4096] {
            let layout = Layout::from_size_align(73, alignment).unwrap();
            let pointer = unsafe { GlobalAlloc::alloc(&super::SystemAllocator, layout) };
            assert!(!pointer.is_null());
            assert_eq!(pointer as usize % alignment, 0);
            unsafe { core::ptr::write_bytes(pointer, 0x5a, layout.size()) };
            let replacement =
                unsafe { GlobalAlloc::realloc(&super::SystemAllocator, pointer, layout, 211) };
            assert!(!replacement.is_null());
            assert_eq!(replacement as usize % alignment, 0);
            assert!(
                unsafe { core::slice::from_raw_parts(replacement, 73) }
                    .iter()
                    .all(|byte| *byte == 0x5a)
            );
            let replacement_layout = Layout::from_size_align(211, alignment).unwrap();
            unsafe {
                GlobalAlloc::dealloc(&super::SystemAllocator, replacement, replacement_layout)
            };
        }

        let zero = Layout::from_size_align(0, 4096).unwrap();
        let pointer = unsafe { GlobalAlloc::alloc(&super::SystemAllocator, zero) };
        assert!(!pointer.is_null());
        assert_eq!(pointer as usize % 4096, 0);
        unsafe { GlobalAlloc::dealloc(&super::SystemAllocator, pointer, zero) };
    }

    #[test]
    fn loads_native_library_symbols() {
        let library = super::DynamicLibrary::open(c"kernel32.dll").unwrap();
        assert!(library.symbol(c"GetCurrentProcessId").is_some());
        assert!(library.symbol(c"definitely_missing_symbol").is_none());
    }

    #[test]
    fn maps_native_file_handle_read_only() {
        let mut path = [0u16; 64];
        let name = b"mrml-windows-map-test.bin";
        for (output, input) in path.iter_mut().zip(name) {
            *output = *input as u16;
        }
        let path = &path[..name.len() + 1];
        let file = super::NativeFile::create_write(path).unwrap();
        assert_eq!(file.write(b"native mapping"), Some(14));
        drop(file);
        let file = super::NativeFile::open_read(path).unwrap();
        let mapping = unsafe { super::map_file_read_only(file.raw_handle(), 14) }.unwrap();
        assert_eq!(
            unsafe { core::slice::from_raw_parts(mapping.as_ptr(), 14) },
            b"native mapping"
        );
        assert!(unsafe { super::unmap_file(mapping, 14) });
        drop(file);
        assert!(super::delete_file_wide(path));
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpReceiveError {
    WouldBlock,
    ConnectionReset,
    TimedOut,
    Other(i32),
}

#[cfg(windows)]
impl TcpReceiveError {
    fn from_code(code: i32) -> Self {
        match code {
            10035 => Self::WouldBlock,
            10054 => Self::ConnectionReset,
            10060 => Self::TimedOut,
            other => Self::Other(other),
        }
    }
}

#[cfg(all(test, windows))]
mod receive_tests {
    use super::*;

    #[test]
    fn classify_winsock_receive_errors() {
        assert_eq!(TcpReceiveError::from_code(10035), TcpReceiveError::WouldBlock);
        assert_eq!(TcpReceiveError::from_code(10054), TcpReceiveError::ConnectionReset);
        assert_eq!(TcpReceiveError::from_code(10060), TcpReceiveError::TimedOut);
        assert_eq!(TcpReceiveError::from_code(10053), TcpReceiveError::Other(10053));
    }

    #[test]
    #[ignore = "explicit one-shot loopback diagnostic"]
    fn idle_receive_then_independent_orderly_eof() {
        extern crate std;
        let listener = NativeTcpListener::bind([127, 0, 0, 1], 0).unwrap();
        let connect = || NativeTcpStream::connect([127, 0, 0, 1], listener.local_port().unwrap()).unwrap();
        let mut idle = connect();
        let peer = listener.accept().unwrap();
        assert!(idle.set_timeout_millis(true, 50));
        let start = std::time::Instant::now();
        let observed = idle.read_classified(&mut [0]);
        std::println!("idle peer held open, budget 50ms, elapsed {:?}, recv {:?}", start.elapsed(), observed);
        drop(idle);
        drop(peer);
        assert_eq!(observed, Err(TcpReceiveError::TimedOut));
        let mut reader = connect();
        let mut writer = listener.accept().unwrap();
        assert!(reader.set_timeout_millis(true, 1000));
        assert_eq!(writer.write(b"x"), Some(1));
        drop(writer);
        let mut byte = [0];
        assert_eq!(reader.read_classified(&mut byte), Ok(1));
        assert_eq!(&byte, b"x");
        assert_eq!(reader.read_classified(&mut byte), Ok(0));
    }
}

/// Classify a drive letter without opening a path on that drive.
#[cfg(windows)]
pub fn is_local_fixed_drive(letter: u8) -> bool {
    if !letter.is_ascii_alphabetic() {
        return false;
    }
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: root is a live NUL-terminated drive root for this call.
    (unsafe { GetDriveTypeW(root.as_ptr()) }) == 3
}

#[cfg(windows)]
mod route_change;
#[cfg(windows)]
pub use route_change::RouteChangeMonitor;
