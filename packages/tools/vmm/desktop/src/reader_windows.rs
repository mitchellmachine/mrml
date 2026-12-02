//! One native HWND per visible guest node. No HWND forwards control messages
//! into the guest. The existing seat processes keyboard events on the UI thread.
use super::*;
use std::{cell::Cell, ptr, rc::Rc, sync::Arc};
#[path = "reader_uia.rs"]
mod uia;
use uia::{Handle, Provider};

type Subclass = extern "system" fn(Handle, u32, usize, isize, usize, usize) -> isize;
#[link(name = "comctl32", kind = "raw-dylib")]
unsafe extern "system" {
    fn SetWindowSubclass(hwnd: Handle, callback: Subclass, id: usize, data: usize) -> i32;
    fn DefSubclassProc(hwnd: Handle, msg: u32, w: usize, l: isize) -> isize;
}
#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateWindowExW(
        ex: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Handle,
        menu: Handle,
        module: Handle,
        param: Handle,
    ) -> Handle;
    fn DestroyWindow(hwnd: Handle) -> i32;
    fn IsWindow(hwnd: Handle) -> i32;
    fn ShowWindow(hwnd: Handle, how: i32) -> i32;
    fn GetActiveWindow() -> Handle;
    fn SetActiveWindow(hwnd: Handle) -> Handle;
    fn SetFocus(hwnd: Handle) -> Handle;
    fn GetFocus() -> Handle;
    fn SetWindowPos(hwnd: Handle, after: Handle, x: i32, y: i32, w: i32, h: i32, flags: u32)
    -> i32;
    fn SetWindowTextW(hwnd: Handle, text: *const u16) -> i32;
}
#[link(name = "ole32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CoInitializeEx(reserved: Handle, mode: u32) -> i32;
    fn CoUninitialize();
}
struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: balance the successful STA initialization on its owning thread.
        unsafe { CoUninitialize() }
    }
}
struct Binding {
    provider: Arc<Provider>,
    child_focus: Rc<Cell<Handle>>,
}
extern "system" fn subclass(
    hwnd: Handle,
    msg: u32,
    w: usize,
    l: isize,
    _: usize,
    data: usize,
) -> isize {
    // SAFETY: the boxed binding stays at a fixed address through synchronous destruction.
    let binding = unsafe { &*(data as *const Binding) };
    if msg == 0x3d && l as i32 == -25 {
        return binding.provider.object(w, l);
    }
    if msg == 0x82 {
        binding.provider.forget_hwnd();
    }
    if msg == 7 && hwnd != binding.child_focus.get() && !binding.child_focus.get().is_null() {
        // SAFETY: root remembers only a live child, cleared before any child is retired.
        unsafe {
            SetFocus(binding.child_focus.get());
        }
        return 0;
    }
    // SAFETY: pass the original parameters to the remaining native subclass chain.
    unsafe { DefSubclassProc(hwnd, msg, w, l) }
}
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
struct Element {
    hwnd: Handle,
    history: Handle,
    binding: Box<Binding>,
    node: Node,
}
impl Element {
    fn create(
        parent: Handle,
        node: Node,
        child_focus: Rc<Cell<Handle>>,
        width: i32,
    ) -> Result<Self> {
        let root = parent.is_null();
        let title = wide(node.name);
        let class = wide("STATIC");
        let none = ptr::null_mut();
        // SAFETY: NUL-terminated class and caption are copied by Win32 on the UI thread.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                if root { 0x00cf0000 } else { 0x50010000 },
                if root { i32::MIN } else { 12 },
                if root { i32::MIN } else { 8 },
                width,
                if root { 480 } else { 36 },
                parent,
                none,
                none,
                none,
            )
        };
        if hwnd.is_null() {
            return Err("reader HWND creation failed".into());
        }
        let binding = Box::new(Binding {
            provider: Provider::new(hwnd, parent, node.clone()),
            child_focus,
        });
        let mut e = Self {
            hwnd,
            history: ptr::null_mut(),
            binding,
            node,
        };
        if e.node.control == Some(Control::Terminal) {
            // SAFETY: these child HWNDs are owned and destroyed by the terminal HWND.
            // The standard read-only edit supplies native TextPattern ranges for review.
            unsafe {
                let label = CreateWindowExW(
                    0,
                    class.as_ptr(),
                    wide("Public output history").as_ptr(),
                    0x50000000,
                    0,
                    21,
                    475,
                    17,
                    hwnd,
                    none,
                    none,
                    none,
                );
                e.history = CreateWindowExW(
                    0,
                    wide("EDIT").as_ptr(),
                    wide(&e.node.value.replace('\n', "\r\n")).as_ptr(),
                    0x50000844,
                    0,
                    39,
                    475,
                    50,
                    hwnd,
                    none,
                    none,
                    none,
                );
                if label.is_null() || e.history.is_null() {
                    return Err("public text control unavailable".into());
                }
            }
        }
        // SAFETY: binding is pinned by the box for the HWND lifetime, including WM_NCDESTROY.
        if unsafe { SetWindowSubclass(hwnd, subclass, 1, ptr::from_ref(&*e.binding) as usize) } == 0
        {
            return Err("reader subclass initialization failed".into());
        }
        Ok(e)
    }
    fn publish(&mut self, node: Node) {
        if node == self.node {
            return;
        }
        let label = wide(&format!(
            "{}{}  {}",
            node.name,
            if node.selected { " (selected)" } else { "" },
            if self.history.is_null() {
                &node.value
            } else {
                ""
            }
        ));
        self.binding.provider.publish(node.clone());
        // SAFETY: copy the display label from closed public data; never echo keyboard input.
        unsafe {
            SetWindowTextW(self.hwnd, label.as_ptr());
            if !self.history.is_null() && node.value != self.node.value {
                SetWindowTextW(
                    self.history,
                    wide(&node.value.replace('\n', "\r\n")).as_ptr(),
                );
            }
        }
        self.node = node;
    }
}
impl Drop for Element {
    fn drop(&mut self) {
        self.binding.provider.retire();
        // SAFETY: drop on the owning STA before freeing the subclass data.
        unsafe {
            if IsWindow(self.hwnd) != 0 {
                DestroyWindow(self.hwnd);
            }
        }
    }
}
pub struct Window {
    children: Vec<Element>,
    root: Element,
    _apartment: Apartment,
}
impl Window {
    pub fn new(options: &crate::Options) -> Result<Self> {
        // SAFETY: initialize only the local message-pump thread, balanced by Apartment.
        if unsafe { CoInitializeEx(ptr::null_mut(), 2) } < 0 {
            return Err("reader apartment unavailable".into());
        }
        let apartment = Apartment;
        let root = Element::create(
            ptr::null_mut(),
            Node::root(),
            Rc::new(Cell::new(ptr::null_mut())),
            if options.screen { 960 } else { 540 },
        )?;
        // SAFETY: show our top-level reader window as the interactive seat.
        unsafe {
            ShowWindow(root.hwnd, 5);
            SetActiveWindow(root.hwnd);
        }
        Ok(Self {
            children: Vec::new(),
            root,
            _apartment: apartment,
        })
    }
    pub fn update(&mut self, view: Snapshot, events: &[Announcement]) -> Result<()> {
        self.root.binding.child_focus.set(ptr::null_mut());
        let nodes: Vec<_> = view
            .nodes()
            .map(|control| Node::from_view(view, control))
            .collect();
        let changed = self
            .children
            .iter()
            .map(|e| &e.node.id)
            .ne(nodes.iter().map(|n| &n.id));
        let mut retained = std::mem::take(&mut self.children);
        let mut after = ptr::null_mut();
        let mut top = 10;
        for node in nodes {
            let e = if let Some(at) = retained.iter().position(|e| e.node.id == node.id) {
                let mut e = retained.remove(at);
                e.publish(node);
                e
            } else {
                Element::create(
                    self.root.hwnd,
                    node,
                    self.root.binding.child_focus.clone(),
                    540,
                )?
            };
            let height = if e.history.is_null() { 40 } else { 90 };
            if changed {
                // SAFETY: arrange siblings only on a structural change, without activation.
                unsafe {
                    SetWindowPos(e.hwnd, after, 12, top, 500, height, 0x0010);
                }
            }
            top += height + 4;
            after = e.hwnd;
            if e.node.focused {
                self.root.binding.child_focus.set(e.hwnd);
            }
            self.children.push(e);
        }

        drop(retained);
        if changed {
            self.root.binding.provider.structure();
        }
        let focus = self
            .children
            .iter()
            .find(|e| e.node.focused)
            .ok_or("no reader focus")?;
        // SAFETY: change focus only within the already-active window of our own input queue.
        unsafe {
            if GetActiveWindow() == self.root.hwnd && GetFocus() != focus.hwnd {
                SetFocus(focus.hwnd);
            }
        }
        for event in events {
            if let Announcement::Line(line) = event {
                if let Some(terminal) = self
                    .children
                    .iter()
                    .find(|e| e.node.control == Some(Control::Terminal))
                {
                    terminal.binding.provider.announce(line.text())?;
                }
            }
        }
        Ok(())
    }
    pub(crate) fn screen_parent(&self) -> Handle {
        self.root.hwnd
    }
    pub fn input(&mut self) -> Result<Input> {
        crate::ui::platform::pump(self.root.hwnd, || Ok(()))
    }
}
impl Drop for Window {
    fn drop(&mut self) {
        self.root.binding.child_focus.set(ptr::null_mut());
    }
}
