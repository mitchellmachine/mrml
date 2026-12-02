//! Opt-in, separate-process Windows SDK client for the disposable WHP fixture.
//! Input is posted only to the verified child HWND. No global keyboard hooks,
//! reader settings, desktop-wide tree traversal, or guest routes are used.
use crate::Result;
use std::{
    ffi::c_void,
    mem,
    os::windows::ffi::OsStrExt,
    ptr,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

type Raw = *mut c_void;
type Hr = i32;
use crate::ui::platform::{CoCreateInstance, Guid};
const UNKNOWN: Guid = Guid(0, 0, 0, [192, 0, 0, 0, 0, 0, 0, 70]);
const CLIENT: Guid = Guid(
    0xe22ad333,
    0xb25f,
    0x460c,
    [0x83, 0xd0, 5, 0x81, 0x10, 0x73, 0x95, 0xc9],
);
const UIA5: Guid = Guid(
    0x25f700c8,
    0xd816,
    0x4057,
    [0xa9, 0xdc, 0x3c, 0xbd, 0xee, 0x77, 0xe2, 0x56],
);
const TEXT: Guid = Guid(
    0x32eba289,
    0x3583,
    0x42c9,
    [0x9c, 0x59, 0x3b, 0x6d, 0x9a, 0x1e, 0x9b, 0x6a],
);
const VALUE: Guid = Guid(
    0xa94cd8b1,
    0x0844,
    0x4cd6,
    [0x9d, 0x2d, 0x64, 5, 0x37, 0xab, 0x39, 0xe9],
);
const SELECT: Guid = Guid(
    0xa8efa66a,
    0x0fda,
    0x421a,
    [0x91, 0x94, 0x38, 0x02, 0x1f, 0x35, 0x78, 0xea],
);

const PROPERTY: Guid = Guid(
    0x40cd37d4,
    0xc756,
    0x4b0c,
    [0x8c, 0x6f, 0xbd, 0xdf, 0xee, 0xb1, 0x3b, 0x50],
);
const FOCUS: Guid = Guid(
    0xc270f6b5,
    0x5c69,
    0x4290,
    [0x97, 0x45, 0x7a, 0x7f, 0x97, 0x16, 0x94, 0x68],
);
const STRUCTURE: Guid = Guid(
    0xe81d1b4e,
    0x11c5,
    0x42f8,
    [0x97, 0x54, 0xe7, 3, 0x6c, 0x79, 0xf0, 0x54],
);
const NOTICE: Guid = Guid(
    0xc7cb2637,
    0xe6c2,
    0x4d0c,
    [0x85, 0xde, 0x49, 0x48, 0xc0, 0x21, 0x75, 0xc7],
);
#[link(name = "ole32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CoInitializeEx(reserved: Raw, flags: u32) -> Hr;
    fn CoUninitialize();

}
#[link(name = "oleaut32", kind = "raw-dylib")]
unsafe extern "system" {
    fn SysFreeString(s: *mut u16);
    fn SysStringLen(s: *const u16) -> u32;
}
#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn FindWindowExW(parent: Raw, after: Raw, class: *const u16, name: *const u16) -> Raw;
    fn GetWindowThreadProcessId(w: Raw, pid: *mut u32) -> u32;
    fn PostMessageW(w: Raw, m: u32, key: usize, l: isize) -> i32;
    fn SetForegroundWindow(w: Raw) -> i32;

}
fn ok(hr: Hr, op: &str) -> Result<()> {
    if hr < 0 {
        Err(format!("{op}: HRESULT {hr:#x}"))
    } else {
        Ok(())
    }
}
macro_rules! method {
    ($obj:expr,$slot:expr,($($arg:ty),*)->$ret:ty)=>{{
        let obj=$obj;
        // SAFETY: each call site uses the named Windows SDK COM interface's slot and exact ABI.
        unsafe {let table=*(obj as *const *const *const c_void);
            mem::transmute::<*const c_void,extern "system" fn(Raw,$($arg),*)->$ret>(*table.add($slot))}
    }}
}
struct Com(Raw);
impl Drop for Com {
    fn drop(&mut self) {
        method!(self.0,2,()->u32)(self.0);
    }
}
fn object(f: impl FnOnce(&mut Raw) -> Hr) -> Result<Option<Com>> {
    let mut out = ptr::null_mut();
    ok(f(&mut out), "UIA object")?;
    Ok((!out.is_null()).then(|| Com(out)))
}
fn text(s: *const u16) -> Result<String> {
    if s.is_null() {
        return Ok(String::new());
    }
    // SAFETY: the SDK supplies a live BSTR; cap its size before touching its payload.
    unsafe {
        let n = SysStringLen(s) as usize;
        if n > 512 {
            return Err("reader string exceeds bound".into());
        }
        String::from_utf16(std::slice::from_raw_parts(s, n))
            .map_err(|_| "invalid UIA UTF-16".into())
    }
}
fn string(obj: Raw, slot: usize) -> Result<String> {
    let mut s = ptr::null_mut();
    ok(
        method!(obj,slot,(&mut *mut u16)->Hr)(obj, &mut s),
        "UIA text",
    )?;
    let result = text(s);
    // SAFETY: a successful string getter transfers ownership of its BSTR.
    unsafe {
        SysFreeString(s);
    }
    result
}
fn integer(obj: Raw, slot: usize) -> Result<i32> {
    let mut value = 0;
    ok(
        method!(obj,slot,(&mut i32)->Hr)(obj, &mut value),
        "UIA integer",
    )?;
    Ok(value)
}
fn pattern(obj: Raw, id: i32, iid: &Guid) -> Result<Com> {
    object(|out| method!(obj,14,(i32,&Guid,&mut Raw)->Hr)(obj, id, iid, out))?
        .ok_or("pattern unavailable".into())
}
fn document(walker: &Com, terminal: &Com) -> Result<String> {
    let descendants = children(walker, terminal)?;

    for child in descendants {
        if !matches!(integer(child.0, 21)?, 50004 | 50030) {
            continue;
        }
        let text_pattern = pattern(child.0, 10014, &TEXT)?;
        let range = object(|out| method!(text_pattern.0,7,(&mut Raw)->Hr)(text_pattern.0, out))?
            .ok_or("no text range")?;
        let mut bstr = ptr::null_mut();
        ok(
            method!(range.0,12,(i32,&mut *mut u16)->Hr)(range.0, 512, &mut bstr),
            "read public text range",
        )?;
        let result = text(bstr);
        // SAFETY: UIA TextRange.GetText transfers ownership of this BSTR.
        unsafe {
            SysFreeString(bstr);
        }
        return result.map(|s| {
            s.replace("\r\n", "\n")
                .trim_end_matches(['\r', '\n'])
                .to_owned()
        });
    }
    Err("missing public text control".into())
}
fn children(walker: &Com, root: &Com) -> Result<Vec<Com>> {
    let next =
        |slot, obj| object(|out| method!(walker.0,slot,(Raw,&mut Raw)->Hr)(walker.0, obj, out));
    let mut child = next(4, root.0)?;
    let mut nodes = Vec::new();
    while let Some(c) = child {
        // The native reader can also expose its title bar and optional scanout child.
        if nodes.len() == mrml_desktop::semantics::MAX_NODES + 2 {
            return Err("excess reader nodes".into());
        }
        child = next(6, c.0)?;
        nodes.push(c);
    }
    Ok(nodes)
}
#[derive(Default)]
struct Log {
    focus: Vec<String>,
    structure: usize,
    notice: Vec<String>,
    values: Vec<String>,
    overflow: bool,
}
#[repr(C)]
struct Handler {
    table: usize,
    iid: &'static Guid,
    pid: u32,
    log: Arc<Mutex<Log>>,
}
#[repr(C)]
struct Table<F> {
    query: extern "system" fn(&Handler, &Guid, &mut Raw) -> Hr,
    add: extern "system" fn(&Handler) -> u32,
    release: extern "system" fn(&Handler) -> u32,
    callback: F,
}
impl<F> Table<F> {
    const fn new(callback: F) -> Self {
        Self {
            query,
            add,
            release,
            callback,
        }
    }
}
extern "system" fn query(h: &Handler, id: &Guid, out: &mut Raw) -> Hr {
    if id == h.iid || *id == UNKNOWN {
        add(h);
        *out = ptr::from_ref(h).cast_mut().cast();
        0
    } else {
        *out = ptr::null_mut();
        0x80004002u32 as i32
    }
}
extern "system" fn add(h: &Handler) -> u32 {
    // SAFETY: every handler is allocated in an Arc retained through unsubscription.
    unsafe {
        Arc::increment_strong_count(ptr::from_ref(h));
        let reference = mem::ManuallyDrop::new(Arc::from_raw(ptr::from_ref(h)));
        Arc::strong_count(&reference).min(u32::MAX as usize) as u32
    }
}
extern "system" fn release(h: &Handler) -> u32 {
    // SAFETY: balance the corresponding externally held interface reference.
    unsafe {
        let reference = Arc::from_raw(ptr::from_ref(h));
        (Arc::strong_count(&reference) - 1).min(u32::MAX as usize) as u32
    }
}
extern "system" fn focus(h: &Handler, sender: Raw) -> Hr {
    if !sender.is_null() && integer(sender, 20) == Ok(h.pid as i32) {
        if let Ok(id) = string(sender, 29) {
            if let Ok(mut l) = h.log.lock() {
                if l.focus.len() < 64 {
                    l.focus.push(id)
                } else {
                    l.overflow = true
                }
            }
        }
    }
    0
}
extern "system" fn structure(h: &Handler, _: Raw, _: i32, _: Raw) -> Hr {
    if let Ok(mut l) = h.log.lock() {
        l.structure = l.structure.saturating_add(1)
    }
    0
}
extern "system" fn notice(
    h: &Handler,
    _: Raw,
    _: i32,
    _: i32,
    message: *const u16,
    _: *const u16,
) -> Hr {
    if let Ok(mut l) = h.log.lock() {
        if let Ok(message) = text(message) {
            if l.notice.len() < 16 {
                l.notice.push(message)
            } else {
                l.overflow = true
            }
        } else {
            l.overflow = true
        }
    }
    0
}
#[repr(C, align(8))]
struct Variant {
    kind: u16,
    reserved: [u16; 3],
    data: [usize; 2],
}
extern "system" fn changed(h: &Handler, _: Raw, id: i32, v: Variant) -> Hr {
    if let Ok(mut l) = h.log.lock() {
        if v.kind == 0 || v.kind == 1 || v.kind == 13 {
            return 0;
        }
        if id != 30045 || v.kind != 8 || l.values.len() >= 32 {
            l.overflow = true
        } else if let Ok(value) = text(v.data[0] as *const u16) {
            l.values.push(value.replace("\r\n", "\n"))
        } else {
            l.overflow = true
        }
    }
    0
}
static P_TABLE: Table<extern "system" fn(&Handler, Raw, i32, Variant) -> Hr> = Table::new(changed);

static F_TABLE: Table<extern "system" fn(&Handler, Raw) -> Hr> = Table::new(focus);
static S_TABLE: Table<extern "system" fn(&Handler, Raw, i32, Raw) -> Hr> = Table::new(structure);
static N_TABLE: Table<extern "system" fn(&Handler, Raw, i32, i32, *const u16, *const u16) -> Hr> =
    Table::new(notice);
struct Subscriptions<'a>(&'a Com);
impl Drop for Subscriptions<'_> {
    fn drop(&mut self) {
        method!(self.0.0,41,()->Hr)(self.0.0);
    }
}
#[path = "reader_fixture.rs"]
mod fixture;
use fixture::{Desktop, Fixture};
struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: balances the current test client's MTA initialization.
        unsafe {
            CoUninitialize();
        }
    }
}
fn until<T>(label: &str, mut f: impl FnMut() -> Result<Option<T>>) -> Result<T> {
    let end = Instant::now() + Duration::from_secs(12);
    loop {
        if let Some(v) = f()? {
            return Ok(v);
        }
        if Instant::now() > end {
            return Err(format!("timed out waiting for {label}"));
        }
        thread::sleep(Duration::from_millis(40));
    }
}
fn post(hwnd: Raw, keys: &[u8]) -> Result<()> {
    for &k in keys {
        // SAFETY: send only to the PID-checked fixture HWND, never to the foreground input stream.
        if unsafe { PostMessageW(hwnd, 0x100, k as usize, 1) } == 0 {
            return Err("fixture key post failed".into());
        }
    }
    Ok(())
}
/// Find the guest's STATIC root or its direct, separately titled scanout child.
fn fixture_window(guest: &Fixture, parent: Option<Raw>) -> Result<Option<Raw>> {
    guest.check_running()?;
    let title = if parent.is_some() {
        "MRML virtual screen"
    } else {
        "MRML workspace"
    };
    let title: Vec<u16> = title.encode_utf16().chain([0]).collect();
    let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
    let mut after = ptr::null_mut();
    let root = parent.unwrap_or(ptr::null_mut());
    // SAFETY: this SDK worker is attached to the private desktop. Both strings live
    // through enumeration. HWNDs are opaque borrowed identifiers. Verify the guest
    // PID and, for a child, its direct parent and the parent's live owning thread.
    unsafe {
        let mut pid = 0;
        let thread = if parent.is_some() {
            let thread = GetWindowThreadProcessId(root, &mut pid);
            if thread == 0 || pid != guest.pid {
                return Err("retired reader window".into());
            }
            Some(thread)
        } else {
            None
        };
        loop {
            after = FindWindowExW(root, after, class.as_ptr(), title.as_ptr());
            if after.is_null() {
                return Ok(None);
            }
            let owner = GetWindowThreadProcessId(after, &mut pid);
            if owner != 0 && pid == guest.pid && thread.is_none_or(|expected| owner == expected) {
                return Ok(Some(after));
            }
        }
    }
}
pub fn run(image: String, root_key: String, screen: bool) -> Result<()> {
    let desktop = Desktop::new()?;
    Fixture::launch(&desktop.name, &image, &root_key, true, screen)?.wait()
}
pub fn worker(image: String, root_key: String, screen: bool) -> Result<()> {
    let desktop = Desktop::current_private_name()?;
    // SAFETY: this thread uses UIA only on the private test desktop.
    let api = unsafe {
        ok(CoInitializeEx(ptr::null_mut(), 0), "client apartment")?;
        let apartment = Apartment;
        let api = object(|out| CoCreateInstance(&CLIENT, ptr::null_mut(), 1, &UIA5, out))?
            .ok_or("missing UIA client")?;
        (apartment, api)
    };
    let (_apartment, api) = api;
    let mut guest = Fixture::launch(&desktop, &image, &root_key, false, screen)?;
    let hwnd = until("WHP reader window", || fixture_window(&guest, None))?;
    guest.hwnd = hwnd;
    // SAFETY: activate only the PID-verified guest on this worker's unshown test desktop.
    unsafe {
        SetForegroundWindow(hwnd);
    }
    let root = object(|out| method!(api.0,6,(Raw,&mut Raw)->Hr)(api.0, hwnd, out))?
        .ok_or("no UIA root")?;
    let walker =
        object(|out| method!(api.0,14,(&mut Raw)->Hr)(api.0, out))?.ok_or("no UIA walker")?;
    let log = Arc::new(Mutex::new(Log::default()));
    let handler = |iid, table| {
        Arc::new(Handler {
            table,
            iid,
            pid: guest.pid,
            log: log.clone(),
        })
    };
    let f = handler(&FOCUS, ptr::from_ref(&F_TABLE) as usize);
    let s = handler(&STRUCTURE, ptr::from_ref(&S_TABLE) as usize);
    let n = handler(&NOTICE, ptr::from_ref(&N_TABLE) as usize);

    let p = handler(&PROPERTY, ptr::from_ref(&P_TABLE) as usize);
    let _events = Subscriptions(&api);
    let raw = |h: &Arc<Handler>| Arc::as_ptr(h).cast_mut().cast();
    ok(
        method!(api.0,39,(Raw,Raw)->Hr)(api.0, ptr::null_mut(), raw(&f)),
        "subscribe focus",
    )?;
    for (slot, h) in [(37, &s), (68, &n)] {
        ok(
            method!(api.0,slot,(Raw,i32,Raw,Raw)->Hr)(api.0, root.0, 7, ptr::null_mut(), raw(h)),
            "subscribe subtree",
        )?;
    }

    let property = 30045;
    ok(
        method!(api.0,34,(Raw,i32,Raw,Raw,&i32,i32)->Hr)(
            api.0,
            root.0,
            7,
            ptr::null_mut(),
            raw(&p),
            &property,
            1,
        ),
        "subscribe public value",
    )?;
    let find = |id: &str| -> Result<Option<Com>> {
        for e in children(&walker, &root)? {
            if string(e.0, 29)? == id {
                return Ok(Some(e));
            }
        }
        Ok(None)
    };
    let focused = |id: &str| {
        until(id, || {
            if let Some(e) = find(id)? {
                if integer(e.0, 26)? != 0 {
                    return Ok(Some(e));
                }
            }
            Ok(None)
        })
    };
    let tab = until("workspace tab", || find("1.0"))?;
    if integer(pattern(tab.0, 10010, &SELECT)?.0, 6)? != 1 {
        return Err("selected workspace missing".into());
    }
    let second = find("2.0")?.ok_or("second workspace missing")?;
    let selection = pattern(second.0, 10010, &SELECT)?;
    if method!(selection.0,3,()->Hr)(selection.0) >= 0 || integer(selection.0, 6)? != 0 {
        return Err("semantic client changed the guest workspace".into());
    }
    focused("4.0")?;
    // The seat fixture samples only the known public tile before any text is entered.
    // UIA itself receives no pixels or additional control patterns.
    let check_tile = |label, expected| -> Result<()> {
        until(label, || {
            let Some(child) = fixture_window(&guest, Some(hwnd))? else {
                return Ok(None);
            };
            Ok((crate::ui::platform::Screen::tile_sample(child)? == expected).then_some(()))
        })
    };
    if screen {
        check_tile("initial virtual screen tile", [207, 193, 174])?;
    }
    // One complete Tab traversal, then Enter on the launcher.
    for id in ["5.0", "9.0", "1.0", "2.0", "3.0", "4.0"] {
        post(hwnd, &[9])?;
        focused(id)?;
    }
    post(hwnd, &[13])?;
    let terminal = focused("7.1")?;
    if string(terminal.0, 23)? != "CLISHELL" || integer(terminal.0, 21)? != 50030 {
        return Err("wrong terminal semantics".into());
    }
    let history = pattern(terminal.0, 10002, &VALUE)?;
    if integer(history.0, 5)? != 1 {
        return Err("terminal value writable".into());
    }
    let attempt: Vec<_> = "fixture\0".encode_utf16().collect();
    if method!(history.0,3,(*const u16)->Hr)(history.0, attempt.as_ptr()) >= 0
        || !string(history.0, 4)?.is_empty()
    {
        return Err("semantic client modified public terminal history".into());
    }
    if screen {
        check_tile("opened terminal virtual screen tile", [48, 36, 25])?;
    }
    // Move focus away to fence the preceding key edits through the real guest.
    // Return by ordinary Tab navigation and finish the corrected command.
    post(hwnd, b"STATUZ\x08\t")?;
    focused("8.1")?;
    if !string(history.0, 4)?.is_empty()
        || !document(&walker, &terminal)?.is_empty()
        || !log.lock().unwrap().notice.is_empty()
    {
        return Err("unsubmitted edit reached public text or notifications".into());
    }
    for id in ["9.0", "1.0", "2.0", "3.0", "4.0", "5.0", "7.1"] {
        post(hwnd, &[9])?;
        focused(id)?;
    }
    post(hwnd, b"S\r")?;
    until("readable Shell ready", || {
        Ok((string(history.0, 4)? == "Shell ready").then_some(()))
    })?;
    until("public notification", || {
        Ok((log.lock().unwrap().notice == ["Shell ready"]).then_some(()))
    })?;
    if string(terminal.0, 31)? != "Public output cursor, row 1, column 11" {
        return Err("public cursor missing".into());
    }
    post(hwnd, b"ECHO CEDAR")?;
    if string(history.0, 4)? != "Shell ready" {
        return Err("unsubmitted input changed public history".into());
    }
    post(hwnd, &[13])?;
    until("redacted history", || {
        Ok((string(history.0, 4)? == "Shell ready\nPrivate output").then_some(()))
    })?;
    until("redacted notification", || {
        Ok((log.lock().unwrap().notice == ["Shell ready", "Private output"]).then_some(()))
    })?;
    if document(&walker, &terminal)? != "Shell ready\nPrivate output" {
        return Err("wrong native TextPattern history".into());
    }
    if string(terminal.0, 31)? != "No public output cursor" {
        return Err("private cursor exposed".into());
    }
    post(hwnd, &[34, 116])?;
    focused("8.1")?;
    if find("7.1")?.is_none() {
        return Err("Braille route activated Close".into());
    }
    post(hwnd, &[13])?;
    focused("4.0")?;
    post(hwnd, &[13])?;
    focused("7.2")?;
    let stale_id = string(terminal.0, 29);
    let stale_name = string(terminal.0, 23);
    let stale_value = string(history.0, 4);
    let unavailable =
        |result: &Result<String>| matches!(result,Err(hr) if hr.ends_with("0x80040201"));
    if find("7.1")?.is_some()
        || !unavailable(&stale_id)
        || !unavailable(&stale_name)
        || stale_value.as_ref().is_ok_and(|value| !value.is_empty())
        || pattern(terminal.0, 10002, &VALUE).is_ok()
    {
        return Err("retired terminal still supplies a property or pattern".into());
    }
    until("focus and structure events", || {
        let l = log.lock().unwrap();
        let seen = |s: &str| l.focus.iter().any(|id| id == s);
        Ok((seen("7.1") && seen("8.1") && seen("7.2") && l.structure > 0).then_some(()))
    })
    .map_err(|error| {
        let l = log.lock().unwrap();
        format!(
            "{error}; received {} focus, {} structure, {} notification and {} value events",
            l.focus.len(),
            l.structure,
            l.notice.len(),
            l.values.len()
        )
    })?;
    until("public value change events", || {
        let l = log.lock().unwrap();
        Ok((l.values.iter().any(|v| v == "Shell ready")
            && l.values.iter().any(|v| v == "Shell ready\nPrivate output"))
        .then_some(()))
    })?;
    let l = log.lock().unwrap();
    if l.values.iter().any(|v| {
        !matches!(
            v.as_str(),
            "" | "Shell ready" | "Shell ready\nPrivate output"
        )
    }) {
        return Err("unexpected app-originated value change".into());
    }
    if l.overflow || l.notice != ["Shell ready", "Private output"] {
        return Err(format!(
            "unexpected UIA events; overflow {}, focus {}, notices {}, values {}",
            l.overflow,
            l.focus.len(),
            l.notice.len(),
            l.values.len()
        ));
    }
    println!(
        "PASS WHP UIA client: virtual screen readback {screen}, corrected edit across a focus change, ordered keyboard focus, selected workspace, read-only history, public and private-marker notifications, Braille focus without activation, retired element unavailable and no readable retained value; {} structure, {} global focus events",
        l.structure,
        l.focus.len()
    );
    Ok(())
}
