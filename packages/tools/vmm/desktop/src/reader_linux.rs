//! GTK supplies the ATK to AT-SPI bridge on the caller's accessibility bus.
//! Load GTK only for --reader so the normal SDL/console entry points stay independent.
use super::*;
use std::{
    cell::Cell,
    ffi::{CString, c_char, c_void},
    mem, ptr,
};
type Widget = *mut c_void;
type Text = *const c_char;
#[link(name = "dl")]
unsafe extern "C" {
    fn dlopen(path: Text, mode: i32) -> Widget;
    fn dlsym(lib: Widget, symbol: Text) -> Widget;
}
macro_rules! gtk_api {
    ($($name:ident($($ty:ty),*) -> $ret:ty),* $(,)?)=> {
        struct Gtk { $( $name: unsafe extern "C" fn($($ty),*) -> $ret, )* }
        impl Gtk {
            fn load()->Result<Self>{
                // SAFETY: use the system GTK 3 SONAME and the published ABI for each symbol.
                // GTK registers global types, so keep its one module reference for process lifetime.
                unsafe {
                    let lib=dlopen(c"libgtk-3.so.0".as_ptr(),2);
                    if lib.is_null(){return Err("GTK 3 reader library unavailable".into())}
                    Ok(Self { $($name:{
                        let name=concat!(stringify!($name),"\0");
                        let address=dlsym(lib,name.as_ptr().cast());
                        if address.is_null(){return Err(format!("GTK reader requires {}",stringify!($name)))}
                        mem::transmute::<Widget,unsafe extern "C" fn($($ty),*) -> $ret>(address)
                    },)* })
                }
            }
        }
    }
}
gtk_api! {
    gtk_init_check(*mut i32,*mut *mut *mut c_char)->i32,
    gtk_window_new(i32)->Widget, gtk_window_set_title(Widget,Text)->(),
    gtk_window_get_focus(Widget)->Widget,
    gtk_window_set_default_size(Widget,i32,i32)->(), gtk_box_new(i32,i32)->Widget,
    gtk_container_add(Widget,Widget)->(),gtk_container_set_border_width(Widget,u32)->(),
    gtk_box_pack_start(Widget,Widget,i32,i32,u32)->(),gtk_box_reorder_child(Widget,Widget,i32)->(),
    gtk_button_new_with_label(Text)->Widget,gtk_radio_button_new_with_label_from_widget(Widget,Text)->Widget,
    gtk_toggle_button_set_active(Widget,i32)->(),gtk_toggle_button_get_active(Widget)->i32,
    gtk_label_new(Text)->Widget,gtk_text_view_new()->Widget,gtk_text_view_set_editable(Widget,i32)->(),
    gtk_text_view_get_buffer(Widget)->Widget,gtk_text_buffer_set_text(Widget,Text,i32)->(),
    gtk_widget_get_accessible(Widget)->Widget,atk_object_set_name(Widget,Text)->(),
    atk_role_for_name(Text)->i32,atk_object_set_role(Widget,i32)->(),
    atk_object_set_description(Widget,Text)->(),atk_object_set_accessible_id(Widget,Text)->(),
    gtk_widget_set_can_focus(Widget,i32)->(),gtk_widget_grab_focus(Widget)->(),
    gtk_widget_show_all(Widget)->(),gtk_widget_destroy(Widget)->(),gtk_main_iteration_do(i32)->i32,
    gtk_window_present_with_time(Widget,u32)->(),
    gdk_event_get_keyval(Widget,*mut u32)->i32,gdk_event_get_state(Widget,*mut u32)->i32,
    g_signal_connect_data(Widget,Text,*const c_void,Widget,Widget,u32)->usize,
}
struct State {
    gtk: Gtk,
    input: Cell<Option<Input>>,
}
extern "C" fn key(_: Widget, event: Widget, data: *const State) -> i32 {
    let (mut symbol, mut mods) = (0, 0);
    // SAFETY: GTK invokes this handler with a live GdkEventKey and boxed state on the UI thread.
    let state = unsafe {
        let state = &*data;
        (state.gtk.gdk_event_get_keyval)(event, &mut symbol);
        (state.gtk.gdk_event_get_state)(event, &mut mods);
        state
    };
    if mods & (4 | 8) != 0 {
        return 0;
    }
    let modifier = if mods & ((1 << 26) | (1 << 6)) != 0 {
        8
    } else if mods & 1 != 0 {
        2
    } else {
        0
    };
    let scan = match symbol {
        65..=90 => symbol - 65 + 4,
        97..=122 => symbol - 97 + 4,
        49..=57 => symbol - 49 + 30,
        48 => 39,
        0xff0d => 40,
        0xff1b => 41,
        0xff08 => 42,
        0xff09 | 0xfe20 => 43,
        32 => 44,
        0xff55 => 75,
        0xff56 => 78,
        0xffc2 => 62,
        0xffc3 => 63,
        _ => return 0,
    };
    if let Some(input) = crate::ui::key(scan as i32, modifier) {
        state.input.set(Some(input));
        1
    } else {
        0
    }
}
extern "C" fn close(_: Widget, _: Widget, data: *const State) -> i32 {
    // SAFETY: the owning window outlives the callback and is destroyed by Drop.
    unsafe {
        (&*data).input.set(Some(Input::Quit));
    }
    1
}
fn string(s: &str) -> CString {
    CString::new(s).expect("closed public vocabulary contains no NUL")
}
struct Element {
    widget: Widget,
    node: Node,
}
pub struct Window {
    state: Box<State>,
    root: Widget,
    layout: Widget,
    children: Vec<Element>,
    present_on_map: bool,
}
impl Window {
    pub fn new(options: &crate::Options) -> Result<Self> {
        let state = Box::new(State {
            gtk: Gtk::load()?,
            input: Cell::new(None),
        });
        let gtk = &state.gtk;
        // SAFETY: acquire GTK on the main thread. The root owns the layout and child widgets.
        unsafe {
            if (gtk.gtk_init_check)(ptr::null_mut(), ptr::null_mut()) == 0 {
                return Err("GTK display unavailable".into());
            }
            let root = (gtk.gtk_window_new)(0);
            let layout = (gtk.gtk_box_new)(1, 6);
            (gtk.gtk_window_set_title)(root, c"MRML workspace".as_ptr());
            (gtk.gtk_window_set_default_size)(root, 460, 400);
            (gtk.gtk_container_set_border_width)(root, 12);
            (gtk.gtk_container_add)(root, layout);
            (gtk.atk_object_set_accessible_id)(
                (gtk.gtk_widget_get_accessible)(root),
                c"workspace".as_ptr(),
            );
            let data = ptr::from_ref(&*state).cast_mut().cast();
            (gtk.g_signal_connect_data)(
                root,
                c"key-press-event".as_ptr(),
                key as *const c_void,
                data,
                ptr::null_mut(),
                0,
            );
            (gtk.g_signal_connect_data)(
                root,
                c"delete-event".as_ptr(),
                close as *const c_void,
                data,
                ptr::null_mut(),
                0,
            );
            Ok(Self {
                state,
                root,
                layout,
                children: Vec::new(),
                present_on_map: options.check,
            })
        }
    }
    fn create(&self, n: &Node, group: Widget) -> Widget {
        let g = &self.state.gtk;
        let name = string(n.name);
        // SAFETY: constructors copy the label; parent container owns each floating widget.
        unsafe {
            let w = match n.control {
                Some(Control::Workspace(_)) => {
                    (g.gtk_radio_button_new_with_label_from_widget)(group, name.as_ptr())
                }
                Some(
                    Control::OpenTerminal | Control::CloseTerminal | Control::TaskManagerButton,
                ) => (g.gtk_button_new_with_label)(name.as_ptr()),
                Some(Control::Terminal) => {
                    let w = (g.gtk_text_view_new)();
                    (g.gtk_text_view_set_editable)(w, 0);
                    w
                }
                _ => (g.gtk_label_new)(string(&format!("{}  {}", n.name, n.value)).as_ptr()),
            };
            (g.gtk_widget_set_can_focus)(w, 1);
            let a = (g.gtk_widget_get_accessible)(w);
            if matches!(n.control, Some(Control::TaskManager | Control::Diagnostics)) {
                (g.atk_object_set_role)(a, (g.atk_role_for_name)(c"panel".as_ptr()));
            } else if n.control == Some(Control::Terminal) {
                (g.atk_object_set_role)(a, (g.atk_role_for_name)(c"terminal".as_ptr()));
            }
            (g.atk_object_set_name)(a, name.as_ptr());
            (g.atk_object_set_accessible_id)(a, string(&n.id).as_ptr());
            (g.gtk_box_pack_start)(self.layout, w, 0, 0, 0);
            w
        }
    }
    pub fn update(&mut self, view: Snapshot, _: &[Announcement]) -> Result<()> {
        let mut old = std::mem::take(&mut self.children);
        let mut group = ptr::null_mut();
        let mut focus = ptr::null_mut();
        let mut focus_changed = false;
        for (index, control) in view.nodes().enumerate() {
            let node = Node::from_view(view, control);
            let prev = old
                .iter()
                .position(|e| e.node.id == node.id)
                .map(|i| old.remove(i));
            let widget = prev
                .as_ref()
                .map_or_else(|| self.create(&node, group), |e| e.widget);
            let g = &self.state.gtk;
            // SAFETY: widget types follow the closed control enum; ATK copies public attributes.
            unsafe {
                if matches!(control, Control::Workspace(_)) {
                    group = widget;
                    (g.gtk_toggle_button_set_active)(widget, i32::from(node.selected));
                }
                if prev
                    .as_ref()
                    .is_none_or(|p| p.node.value != node.value || p.node.detail != node.detail)
                {
                    let a = (g.gtk_widget_get_accessible)(widget);
                    let desc = if control == Control::Terminal {
                        &node.detail
                    } else {
                        &node.value
                    };
                    (g.atk_object_set_description)(a, string(desc).as_ptr());
                    if control == Control::Terminal {
                        (g.gtk_text_buffer_set_text)(
                            (g.gtk_text_view_get_buffer)(widget),
                            string(&node.value).as_ptr(),
                            -1,
                        );
                    }
                }
                (g.gtk_box_reorder_child)(self.layout, widget, index as i32);
            }
            if node.focused {
                focus = widget;
                focus_changed = prev.as_ref().is_none_or(|e| !e.node.focused);
            }
            self.children.push(Element { widget, node });
        }
        let g = &self.state.gtk;
        // SAFETY: retire removed widgets before publishing new focus; GTK emits native ATK events.
        unsafe {
            for e in old {
                (g.gtk_widget_destroy)(e.widget);
            }
            (g.gtk_widget_show_all)(self.root);
            if std::mem::take(&mut self.present_on_map) {
                // Present only this mapped GtkWindow on the GTK owner thread.
                // The private fixture display dispatches its normal focus event.
                (g.gtk_window_present_with_time)(self.root, 0); // GDK_CURRENT_TIME
            }
            if focus_changed {
                (g.gtk_widget_grab_focus)(focus);
            }
        }
        Ok(())
    }
    fn dispatch_once(&self, blocking: bool) {
        // SAFETY: GTK owns this thread's context. The callbacks retain their boxed
        // state for the window lifetime and have no guest action endpoint.
        unsafe {
            (self.state.gtk.gtk_main_iteration_do)(i32::from(blocking));
        }
    }
    /// Give a separate accessibility client time to handle events and issue text
    /// queries between fixture steps. Client assertions belong to that client.
    pub fn dispatch_review(&mut self) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(650);
        while std::time::Instant::now() < deadline {
            self.dispatch_once(false);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    pub fn input(&mut self) -> Result<Input> {
        loop {
            if let Some(input) = self.state.input.take() {
                return Ok(input);
            }
            self.dispatch_once(true);
            // Native radio actions may inspect controls but cannot select a guest workspace.
            for e in &self.children {
                if e.node.focused {
                    // SAFETY: keep the guest seat focus within this GTK window even if an
                    // inspection client calls GrabFocus on another native child.
                    unsafe {
                        if (self.state.gtk.gtk_window_get_focus)(self.root) != e.widget {
                            (self.state.gtk.gtk_widget_grab_focus)(e.widget);
                        }
                    }
                }
                if matches!(e.node.control, Some(Control::Workspace(_))) && e.node.selected {
                    // SAFETY: only a live radio widget is queried or restored.
                    unsafe {
                        if (self.state.gtk.gtk_toggle_button_get_active)(e.widget) == 0 {
                            (self.state.gtk.gtk_toggle_button_set_active)(e.widget, 1);
                        }
                    }
                }
            }
        }
    }
}
impl Drop for Window {
    fn drop(&mut self) {
        // SAFETY: destroy all descendants and signal connections before dropping their callback state.
        unsafe {
            (self.state.gtk.gtk_widget_destroy)(self.root);
        }
    }
}
