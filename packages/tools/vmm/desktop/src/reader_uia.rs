//! Windows SDK IRawElementProviderSimple, IValueProvider and ISelectionItemProvider.
//! HWNDs supply navigation and geometry. Every COM interface shares one identity.
use super::{Control, Node};
use std::{
    ffi::c_void,
    ptr,
    sync::{Arc, RwLock},
};

pub(super) type Handle = *mut c_void;
type Hr = i32;
const UNAVAILABLE: Hr = 0x80040201u32 as i32;
const DENIED: Hr = 0x80070005u32 as i32;
#[repr(C)]
#[derive(PartialEq, Eq)]
struct Guid(u32, u16, u16, [u8; 8]);
const UNKNOWN: Guid = Guid(0, 0, 0, [192, 0, 0, 0, 0, 0, 0, 70]);
const SIMPLE: Guid = Guid(
    0xd6dd68d1,
    0x86fd,
    0x4332,
    [0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c],
);
const VALUE: Guid = Guid(
    0xc7935180,
    0x6fb3,
    0x4201,
    [0xb1, 0x74, 0x7d, 0xf7, 0x3a, 0xdb, 0xf6, 0x4a],
);
const SELECTION: Guid = Guid(
    0x2acad808,
    0xb2d4,
    0x452d,
    [0xa4, 7, 0x91, 0xff, 0x1a, 0xd1, 0x67, 0xb2],
);

#[repr(C)]
struct Interface {
    table: *const c_void,
    owner: *const Provider,
}
impl Interface {
    fn owner(&self) -> &Provider {
        // SAFETY: a COM reference or the window's Arc pins the containing allocation.
        unsafe { &*self.owner }
    }
    fn expose(&self) -> Handle {
        add_ref(self);
        ptr::from_ref(self).cast_mut().cast()
    }
}
#[repr(C)]
struct UnknownTable {
    query: extern "system" fn(&Interface, &Guid, &mut Handle) -> Hr,
    retain: extern "system" fn(&Interface) -> u32,
    release: extern "system" fn(&Interface) -> u32,
}
const IUNKNOWN: UnknownTable = UnknownTable {
    query,
    retain: add_ref,
    release,
};
#[repr(C)]
struct SimpleTable {
    unknown: UnknownTable,
    options: extern "system" fn(&Interface, &mut i32) -> Hr,
    pattern: extern "system" fn(&Interface, i32, &mut Handle) -> Hr,
    property: extern "system" fn(&Interface, i32, &mut Variant) -> Hr,
    host: extern "system" fn(&Interface, &mut Handle) -> Hr,
}
#[repr(C)]
struct ValueTable {
    unknown: UnknownTable,
    set: extern "system" fn(&Interface, *const u16) -> Hr,
    get: extern "system" fn(&Interface, &mut *mut u16) -> Hr,
    readonly: extern "system" fn(&Interface, &mut i32) -> Hr,
}
#[repr(C)]
struct SelectionTable {
    unknown: UnknownTable,
    select: extern "system" fn(&Interface) -> Hr,
    add: extern "system" fn(&Interface) -> Hr,
    remove: extern "system" fn(&Interface) -> Hr,
    selected: extern "system" fn(&Interface, &mut i32) -> Hr,
    container: extern "system" fn(&Interface, &mut Handle) -> Hr,
}
static SIMPLE_TABLE: SimpleTable = SimpleTable {
    unknown: IUNKNOWN,
    options,
    pattern,
    property,
    host,
};
static VALUE_TABLE: ValueTable = ValueTable {
    unknown: IUNKNOWN,
    set: deny_value,
    get: value,
    readonly,
};
static SELECT_TABLE: SelectionTable = SelectionTable {
    unknown: IUNKNOWN,
    select: deny,
    add: deny,
    remove: deny,
    selected,
    container,
};

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Variant {
    kind: u16,
    reserved: [u16; 3],
    data: [usize; 2],
}
impl Variant {
    fn empty() -> Self {
        Self {
            kind: 0,
            reserved: [0; 3],
            data: [0; 2],
        }
    }
    fn put(&mut self, kind: u16, data: usize) {
        self.kind = kind;
        self.data[0] = data;
    }
    fn boolean(&mut self, yes: bool) {
        self.put(11, if yes { 65535 } else { 0 });
    }
    fn string(&mut self, text: &str) -> Hr {
        let value = bstr(text);
        if value.is_null() {
            return 0x8007000eu32 as i32;
        }
        self.put(8, value as usize);
        0
    }
}
#[repr(C)]
#[derive(Default)]
struct GuiThreadInfo {
    size: u32,
    flags: u32,
    active: Handle,
    focus: Handle,
    capture: Handle,
    menu: Handle,
    moving: Handle,
    caret: Handle,
    rect: [i32; 4],
}
#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetGUIThreadInfo(id: u32, info: &mut GuiThreadInfo) -> i32;
    fn GetWindowThreadProcessId(hwnd: Handle, pid: *mut u32) -> u32;
}
fn has_focus(hwnd: usize) -> bool {
    let mut info = GuiThreadInfo {
        size: std::mem::size_of::<GuiThreadInfo>() as u32,
        ..Default::default()
    };
    // SAFETY: query only the window's UI thread; no other process or keyboard contents are read.
    unsafe {
        let thread = GetWindowThreadProcessId(hwnd as Handle, ptr::null_mut());
        thread != 0 && GetGUIThreadInfo(thread, &mut info) != 0 && info.focus as usize == hwnd
    }
}
#[link(name = "oleaut32", kind = "raw-dylib")]
unsafe extern "system" {
    fn SysAllocStringLen(source: *const u16, len: u32) -> *mut u16;
    fn SysFreeString(value: *mut u16);
}
#[link(name = "uiautomationcore", kind = "raw-dylib")]
unsafe extern "system" {
    fn UiaHostProviderFromHwnd(hwnd: Handle, out: &mut Handle) -> Hr;
    fn UiaReturnRawElementProvider(hwnd: Handle, w: usize, l: isize, provider: Handle) -> isize;
    fn UiaDisconnectProvider(provider: Handle) -> Hr;
    fn UiaRaiseAutomationEvent(provider: Handle, id: i32) -> Hr;
    fn UiaRaiseStructureChangedEvent(provider: Handle, kind: i32, id: *const i32, len: i32) -> Hr;
    fn UiaRaiseNotificationEvent(
        provider: Handle,
        kind: i32,
        policy: i32,
        text: *const u16,
        activity: *const u16,
    ) -> Hr;
    fn UiaRaiseAutomationPropertyChangedEvent(
        provider: Handle,
        id: i32,
        old: Variant,
        new: Variant,
    ) -> Hr;
}
fn bstr(text: &str) -> *mut u16 {
    let utf: Vec<_> = text.encode_utf16().collect();
    // SAFETY: bounded UTF-16 storage is copied into a length-prefixed COM string.
    unsafe { SysAllocStringLen(utf.as_ptr(), utf.len() as u32) }
}
pub(super) struct Provider {
    simple: Interface,
    value: Interface,
    selection: Interface,
    hwnd: usize,
    parent: usize,
    node: RwLock<Option<Node>>,
}
impl Provider {
    pub(super) fn new(hwnd: Handle, parent: Handle, node: Node) -> Arc<Self> {
        Arc::new_cyclic(|weak| {
            let iface = |table| Interface {
                table,
                owner: weak.as_ptr(),
            };
            Self {
                simple: iface(ptr::from_ref(&SIMPLE_TABLE).cast()),
                value: iface(ptr::from_ref(&VALUE_TABLE).cast()),
                selection: iface(ptr::from_ref(&SELECT_TABLE).cast()),
                hwnd: hwnd as usize,
                parent: parent as usize,
                node: RwLock::new(Some(node)),
            }
        })
    }
    fn raw(&self) -> Handle {
        ptr::from_ref(&self.simple).cast_mut().cast()
    }
    fn read(&self, f: impl FnOnce(&Node) -> Hr) -> Hr {
        self.node
            .read()
            .ok()
            .and_then(|v| v.as_ref().map(f))
            .unwrap_or(UNAVAILABLE)
    }
    pub(super) fn publish(&self, node: Node) {
        let previous = self
            .node
            .write()
            .ok()
            .and_then(|mut slot| slot.replace(node.clone()));
        if let Some(old) = previous {
            if old.value != node.value {
                let mut a = Variant::empty();
                let mut b = Variant::empty();
                if a.string(&old.value) == 0 && b.string(&node.value) == 0 {
                    // SAFETY: both variants own valid BSTRs borrowed during this synchronous call.
                    unsafe {
                        UiaRaiseAutomationPropertyChangedEvent(self.raw(), 30045, a, b);
                    }
                }
                // SAFETY: free both independently allocated strings, including null on allocation failure.
                unsafe {
                    SysFreeString(a.data[0] as *mut u16);
                    SysFreeString(b.data[0] as *mut u16);
                }
            }
            if old.selected != node.selected {
                let mut a = Variant::empty();
                a.boolean(old.selected);
                let mut b = Variant::empty();
                b.boolean(node.selected);
                // SAFETY: UIA borrows the provider and inline BOOL variants.
                unsafe {
                    UiaRaiseAutomationPropertyChangedEvent(self.raw(), 30079, a, b);
                }
            }
        }
    }
    pub(super) fn object(&self, w: usize, l: isize) -> isize {
        if self.read(|_| 0) < 0 {
            return 0;
        }
        // SAFETY: the subclass received WM_GETOBJECT for this live HWND.
        unsafe { UiaReturnRawElementProvider(self.hwnd as Handle, w, l, self.raw()) }
    }
    pub(super) fn retire(&self) {
        if let Ok(mut n) = self.node.write() {
            *n = None;
        }
        // SAFETY: invalidate cached client references before destroying the associated HWND.
        let hr = unsafe { UiaDisconnectProvider(self.raw()) };
        if hr < 0 {
            eprintln!("UIA disconnect HRESULT {hr:#x}");
        }
    }
    pub(super) fn forget_hwnd(&self) {
        // SAFETY: release UIA's HWND association during final native window destruction.
        unsafe {
            UiaReturnRawElementProvider(self.hwnd as Handle, 0, 0, ptr::null_mut());
        }
    }
    pub(super) fn structure(&self) {
        // SAFETY: ChildrenInvalidated takes a null runtime ID and zero length.
        unsafe {
            UiaRaiseStructureChangedEvent(self.raw(), 2, ptr::null(), 0);
        }
    }
    pub(super) fn focus(&self) {
        // SAFETY: the matching live child is now the native keyboard focus.
        unsafe {
            UiaRaiseAutomationEvent(self.raw(), 20005);
        }
    }
    pub(super) fn announce(&self, text: &str) -> super::Result<()> {
        let message = bstr(text);
        let activity = bstr("MRML public output");
        // SAFETY: UIA borrows the bounded public BSTRs synchronously, and both are freed here.
        let result = unsafe {
            let hr = if message.is_null() || activity.is_null() {
                -1
            } else {
                UiaRaiseNotificationEvent(self.raw(), 4, 2, message, activity)
            };
            SysFreeString(message);
            SysFreeString(activity);
            hr
        };
        if result < 0 {
            Err(format!("UIA notification failed ({result:#x})"))
        } else {
            Ok(())
        }
    }
}
extern "system" fn add_ref(i: &Interface) -> u32 {
    // SAFETY: COM caller already owns a live reference to this Arc allocation.
    unsafe {
        Arc::increment_strong_count(i.owner);
    }
    2
}
extern "system" fn release(i: &Interface) -> u32 {
    // SAFETY: balance one reference transferred to a COM caller; no subsequent access.
    unsafe {
        Arc::decrement_strong_count(i.owner);
    }
    1
}
extern "system" fn query(i: &Interface, id: &Guid, out: &mut Handle) -> Hr {
    let p = i.owner();
    *out = if *id == UNKNOWN || *id == SIMPLE {
        p.simple.expose()
    } else if *id == VALUE && p.read(|n| i32::from(n.control == Some(Control::Terminal))) == 1 {
        p.value.expose()
    } else if *id == SELECTION
        && p.read(|n| i32::from(matches!(n.control, Some(Control::Workspace(_))))) == 1
    {
        p.selection.expose()
    } else {
        ptr::null_mut()
    };
    if out.is_null() {
        0x80004002u32 as i32
    } else {
        0
    }
}
extern "system" fn options(_: &Interface, out: &mut i32) -> Hr {
    *out = 2;
    0
}
extern "system" fn pattern(i: &Interface, id: i32, out: &mut Handle) -> Hr {
    *out = ptr::null_mut();
    i.owner().read(|n| {
        *out = match (id, n.control) {
            (10002, Some(Control::Terminal)) => i.owner().value.expose(),
            (10010, Some(Control::Workspace(_))) => i.owner().selection.expose(),
            _ => ptr::null_mut(),
        };
        0
    })
}
extern "system" fn property(i: &Interface, id: i32, v: &mut Variant) -> Hr {
    *v = Variant::empty();
    i.owner().read(|n| {
        match id {
            30003 => v.put(
                3,
                match n.control {
                    None => 50032,
                    Some(Control::Workspace(_)) => 50019,
                    Some(
                        Control::OpenTerminal | Control::TaskManagerButton | Control::CloseTerminal,
                    ) => 50000,
                    Some(Control::Terminal) => 50030,
                    _ => 50033,
                },
            ),
            30005 => return v.string(n.name),
            30011 => return v.string(&n.id),
            30013 => return v.string(&n.detail),
            30026 => {
                return v.string(if n.control == Some(Control::Terminal) {
                    ""
                } else {
                    &n.value
                });
            }
            30008 => v.boolean(n.focused && has_focus(i.owner().hwnd)),
            30009 => v.boolean(n.control.is_some()),
            30016 | 30017 => v.boolean(true),
            _ => {}
        };
        0
    })
}
extern "system" fn host(i: &Interface, out: &mut Handle) -> Hr {
    *out = ptr::null_mut();
    let p = i.owner();
    if p.read(|_| 0) < 0 {
        return UNAVAILABLE;
    }
    // SAFETY: HWND host provider supplies geometry, focus and HWND tree navigation.
    unsafe { UiaHostProviderFromHwnd(p.hwnd as Handle, out) }
}
extern "system" fn deny(_: &Interface) -> Hr {
    DENIED
}
extern "system" fn deny_value(_: &Interface, _: *const u16) -> Hr {
    DENIED
}
extern "system" fn readonly(i: &Interface, out: &mut i32) -> Hr {
    *out = 1;
    i.owner().read(|_| 0)
}
extern "system" fn value(i: &Interface, out: &mut *mut u16) -> Hr {
    *out = ptr::null_mut();
    i.owner().read(|n| {
        *out = bstr(&n.value);
        if out.is_null() {
            0x8007000eu32 as i32
        } else {
            0
        }
    })
}
extern "system" fn selected(i: &Interface, out: &mut i32) -> Hr {
    *out = 0;
    i.owner().read(|n| {
        *out = i32::from(n.selected);
        0
    })
}
extern "system" fn container(i: &Interface, out: &mut Handle) -> Hr {
    *out = ptr::null_mut();
    let p = i.owner();
    if p.read(|_| 0) < 0 {
        return UNAVAILABLE;
    }
    // SAFETY: the parent HWND is scoped to the lifetime of the tab provider.
    unsafe { UiaHostProviderFromHwnd(p.parent as Handle, out) }
}
