//! Isolated Windows desktop for the external client and its single WHP child.
//! Never switch the user's input desktop or alter a reader's configuration.
use super::*;
#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateDesktopW(
        name: *const u16,
        device: *const u16,
        mode: Raw,
        flags: u32,
        access: u32,
        attrs: Raw,
    ) -> Raw;
    fn CloseDesktop(desktop: Raw) -> i32;
    fn GetThreadDesktop(thread: u32) -> Raw;
    fn GetUserObjectInformationW(
        object: Raw,
        index: i32,
        info: Raw,
        length: u32,
        needed: &mut u32,
    ) -> i32;
}
#[repr(C)]
#[derive(Default)]
struct Startup {
    size: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    columns: u32,
    rows: u32,
    fill: u32,
    flags: u32,
    show: u16,
    reserved_len: u16,
    bytes: *mut u8,
    input: Raw,
    output: Raw,
    error: Raw,
}
#[repr(C)]
#[derive(Default)]
struct Process {
    process: Raw,
    thread: Raw,
    pid: u32,
    tid: u32,
}
#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn GetCurrentProcess() -> Raw;
    fn GetStdHandle(id: u32) -> Raw;
    fn DuplicateHandle(
        source: Raw,
        handle: Raw,
        target: Raw,
        out: &mut Raw,
        access: u32,
        inherit: i32,
        flags: u32,
    ) -> i32;
    fn InitializeProcThreadAttributeList(
        list: Raw,
        count: u32,
        flags: u32,
        bytes: &mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        list: Raw,
        flags: u32,
        attr: usize,
        value: Raw,
        bytes: usize,
        previous: Raw,
        returned: Raw,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: Raw);
    fn CreateProcessW(
        app: *const u16,
        cmd: *mut u16,
        process_attrs: Raw,
        thread_attrs: Raw,
        inherit: i32,
        flags: u32,
        env: Raw,
        dir: *const u16,
        startup: &Startup,
        process: &mut Process,
    ) -> i32;
    fn GetExitCodeProcess(process: Raw, code: &mut u32) -> i32;
    fn WaitForSingleObject(process: Raw, ms: u32) -> u32;
    fn TerminateProcess(process: Raw, code: u32) -> i32;
    fn CloseHandle(handle: Raw) -> i32;
    fn CreateJobObjectW(attrs: Raw, name: *const u16) -> Raw;
    fn SetInformationJobObject(job: Raw, class: u32, limits: &JobLimits, size: u32) -> i32;
    fn AssignProcessToJobObject(job: Raw, process: Raw) -> i32;
    fn ResumeThread(thread: Raw) -> u32;
}
pub(super) struct Desktop {
    current: Raw,
    pub(super) name: Vec<u16>,
}
impl Desktop {
    pub(super) fn new() -> Result<Self> {
        let mut nonce = [0u8; 12];
        crate::checked(mrml_runtime::fill_random(&mut nonce))?;
        let n = nonce.iter().map(|v| format!("{v:02x}")).collect::<String>();
        let name: Vec<_> = format!("MRML-reader-{n}\0").encode_utf16().collect();
        // SAFETY: fresh, unshown desktop in this window station with no SWITCHDESKTOP right.
        unsafe {
            let current = CreateDesktopW(
                name.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                0,
                0xc7,
                ptr::null_mut(),
            );
            if current.is_null() {
                return Err(format!(
                    "create fixture desktop: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self { current, name })
        }
    }
    pub(super) fn current_private_name() -> Result<Vec<u16>> {
        let mut name = [0u16; 80];
        let mut bytes = 0;
        // SAFETY: inspect only this worker's startup desktop, within a fixed UTF-16 buffer.
        if unsafe {
            GetUserObjectInformationW(
                GetThreadDesktop(GetCurrentThreadId()),
                2,
                name.as_mut_ptr().cast(),
                160,
                &mut bytes,
            )
        } == 0
            || bytes < 2
            || bytes > 160
            || bytes % 2 != 0
        {
            return Err("unavailable private worker desktop".into());
        }
        let name = &name[..bytes as usize / 2 - 1];
        let s = String::from_utf16(name).map_err(|_| "invalid desktop name")?;
        if !s
            .strip_prefix("MRML-reader-")
            .is_some_and(|id| id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("reader worker requires its private fixture desktop".into());
        }
        Ok(name.iter().copied().chain([0]).collect())
    }
}
impl Drop for Desktop {
    fn drop(&mut self) {
        // SAFETY: the client and guest processes have released the private desktop.
        unsafe {
            CloseDesktop(self.current);
        }
    }
}
// Windows SDK JOBOBJECT_EXTENDED_LIMIT_INFORMATION for the x86-64 host target.
#[repr(C)]
#[derive(Default)]
struct JobLimits {
    cpu_time: [i64; 2],
    flags: u32,
    working_set: [usize; 2],
    active_limit: u32,
    affinity: usize,
    priority: u32,
    scheduling: u32,
    io_counters: [u64; 6],
    memory: [usize; 4],
}
struct Job(Raw);
impl Job {
    fn new() -> Result<Self> {
        let limits = JobLimits {
            flags: 0x2000,
            ..Default::default()
        }; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        // SAFETY: own a new unnamed job, with a correctly sized SDK structure.
        unsafe {
            let handle = CreateJobObjectW(ptr::null_mut(), ptr::null());
            if handle.is_null() {
                return Err("private fixture job unavailable".into());
            }
            let job = Self(handle);
            if SetInformationJobObject(handle, 9, &limits, mem::size_of::<JobLimits>() as u32) == 0
            {
                return Err("private fixture lifetime limit failed".into());
            }
            Ok(job)
        }
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: this is the last non-inherited job handle. Windows reaps any fixture descendants.
        unsafe {
            CloseHandle(self.0);
        }
    }
}
pub(super) struct Fixture {
    _job: Option<Job>,
    process: Raw,
    pub(super) pid: u32,
    pub(super) hwnd: Raw,
}
impl Fixture {
    pub(super) fn launch(
        desktop: &[u16],
        image: &str,
        key: &str,
        worker: bool,
        screen: bool,
    ) -> Result<Self> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut app: Vec<_> = exe.as_os_str().encode_wide().collect();
        app.push(0);
        let mut cmd = Vec::<u16>::new();
        for (index, path) in [
            exe,
            std::fs::canonicalize(image).map_err(|e| e.to_string())?,
            std::fs::canonicalize(key).map_err(|e| e.to_string())?,
        ]
        .into_iter()
        .enumerate()
        {
            if worker && index == 1 {
                cmd.extend("--reader-client-worker ".encode_utf16());
            }
            let arg: Vec<_> = path.as_os_str().encode_wide().collect();
            if arg.contains(&34) || arg.contains(&0) || arg.last() == Some(&92) {
                return Err("invalid fixture file name".into());
            }
            cmd.push(34);
            cmd.extend(arg);
            cmd.extend([34, 32]);
        }
        if !worker {
            cmd.extend("--reader --cells 80".encode_utf16());
        }
        if screen {
            cmd.extend(" --screen".encode_utf16());
        }
        cmd.push(0);
        let mut name = desktop.to_vec();
        let mut start = StartEx {
            base: Startup {
                size: mem::size_of::<Startup>() as u32,
                desktop: name.as_mut_ptr(),
                ..Default::default()
            },
            attributes: ptr::null_mut(),
        };
        let job = worker.then(Job::new).transpose()?;
        let output = worker.then(Output::new).transpose()?;
        if let Some(out) = &output {
            start.base.size = mem::size_of::<StartEx>() as u32;
            start.base.flags = 0x100;
            start.base.output = *out.handle;
            start.base.error = *out.handle;
            start.attributes = out.list.as_ptr().cast_mut().cast();
        }
        let mut process = Process::default();
        // SAFETY: start this executable with quoted file paths on the private desktop.
        // Only the client inherits a whitelisted output handle. The guest inherits none.
        unsafe {
            if CreateProcessW(
                app.as_ptr(),
                cmd.as_mut_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                i32::from(worker),
                if worker { 0x08080004 } else { 0x08000000 },
                ptr::null_mut(),
                ptr::null(),
                &start.base,
                &mut process,
            ) == 0
            {
                return Err(format!(
                    "start WHP fixture: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if let Some(job) = &job {
                if AssignProcessToJobObject(job.0, process.process) == 0
                    || ResumeThread(process.thread) == u32::MAX
                {
                    TerminateProcess(process.process, 1);
                    CloseHandle(process.thread);
                    CloseHandle(process.process);
                    return Err("private client could not join its fixture job".into());
                }
            }
            CloseHandle(process.thread);
        }
        Ok(Self {
            _job: job,
            process: process.process,
            pid: process.pid,
            hwnd: ptr::null_mut(),
        })
    }
    pub(super) fn wait(&self) -> Result<()> {
        let mut code = 1;
        // SAFETY: wait for this owned SDK worker and read its exit status.
        if unsafe {
            WaitForSingleObject(self.process, 90000) == 0
                && GetExitCodeProcess(self.process, &mut code) != 0
                && code == 0
        } {
            Ok(())
        } else {
            Err(format!("private reader client failed (exit {code})"))
        }
    }
    pub(super) fn check_running(&self) -> Result<()> {
        let mut code = 0;
        // SAFETY: read the exit status only of our unreleased child process.
        if unsafe { GetExitCodeProcess(self.process, &mut code) } == 0 || code != 259 {
            return Err(format!("WHP fixture exit {code:#x}"));
        }
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // SAFETY: close only the PID-verified child window. Reap or terminate that child alone.
        unsafe {
            if !self.hwnd.is_null() {
                PostMessageW(self.hwnd, 0x10, 0, 0);
            }
            if WaitForSingleObject(self.process, 1500) != 0 {
                TerminateProcess(self.process, 1);
                WaitForSingleObject(self.process, 1500);
            }
            CloseHandle(self.process);
        }
    }
}

#[repr(C)]
struct StartEx {
    base: Startup,
    attributes: Raw,
}
struct Output {
    handle: Box<Raw>,
    list: Vec<usize>,
    initialized: bool,
}
impl Output {
    fn new() -> Result<Self> {
        let mut out = Self {
            handle: Box::new(ptr::null_mut()),
            list: Vec::new(),
            initialized: false,
        };
        // SAFETY: duplicate only our output handle, explicitly whitelist it in the
        // worker's handle list. Guest launch never inherits any handles.
        unsafe {
            let process = GetCurrentProcess();
            if DuplicateHandle(
                process,
                GetStdHandle(-11i32 as u32),
                process,
                &mut *out.handle,
                0,
                1,
                2,
            ) == 0
            {
                return Err("fixture output handle unavailable".into());
            }
            let mut bytes = 0;
            InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut bytes);
            if bytes == 0 || bytes > 65536 {
                return Err("unexpected Windows attribute-list size".into());
            }
            out.list.resize(bytes.div_ceil(mem::size_of::<usize>()), 0);
            let list = out.list.as_mut_ptr().cast();
            if InitializeProcThreadAttributeList(list, 1, 0, &mut bytes) == 0 {
                return Err("fixture attribute list unavailable".into());
            }
            out.initialized = true;
            if UpdateProcThreadAttribute(
                list,
                0,
                0x20002,
                ptr::from_mut(&mut *out.handle).cast(),
                mem::size_of::<Raw>(),
                ptr::null_mut(),
                ptr::null_mut(),
            ) == 0
            {
                return Err("fixture output allowlist failed".into());
            }
        }
        Ok(out)
    }
}
impl Drop for Output {
    fn drop(&mut self) {
        // SAFETY: delete the initialized list and close only our duplicate output handle.
        unsafe {
            if self.initialized {
                DeleteProcThreadAttributeList(self.list.as_mut_ptr().cast());
            }
            if !self.handle.is_null() {
                CloseHandle(*self.handle);
            }
        }
    }
}
