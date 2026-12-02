//! Windows virtual screen and local SAPI voice. The window has no access
//! to guest RAM. StretchDIBits consumes only a validated 120 by 70 BGRX copy.
use super::*;
use std::ffi::c_void;
type Handle = *mut c_void;
#[repr(C)]
#[derive(Default)]
struct Msg {
    hwnd: Handle,
    message: u32,
    w: usize,
    l: isize,
    time: u32,
    point: [i32; 2],
    private: u32,
}
#[repr(C)]
struct BitmapInfo {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bits: u16,
    compression: u32,
    bytes: u32,
    rest: [i32; 4],
    color: u32,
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
        w: i32,
        h: i32,
        parent: Handle,
        menu: Handle,
        module: Handle,
        param: Handle,
    ) -> Handle;
    fn GetDC(window: Handle) -> Handle;
    fn ReleaseDC(window: Handle, dc: Handle) -> i32;
    fn DestroyWindow(window: Handle) -> i32;
    fn IsWindow(window: Handle) -> i32;
    fn GetClientRect(window: Handle, rect: *mut [i32; 4]) -> i32;
    fn GetMessageW(msg: *mut Msg, window: Handle, min: u32, max: u32) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostMessageW(window: Handle, message: u32, w: usize, l: isize) -> i32;
    fn GetKeyState(code: i32) -> i16;
}
#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetPixel(dc: Handle, x: i32, y: i32) -> u32;
    fn StretchDIBits(
        dc: Handle,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        sx: i32,
        sy: i32,
        sw: i32,
        sh: i32,
        pixels: *const u8,
        info: *const BitmapInfo,
        usage: u32,
        op: u32,
    ) -> i32;
}
pub struct Screen {
    window: Handle,
    input_root: Handle,
    pixels: Vec<u8>,
}
impl Screen {
    pub fn new(parent: Option<Handle>) -> Result<Self> {
        let (name, style, x, y, width, height) = match parent {
            Some(_) => (
                "MRML virtual screen",
                0x50000004,
                524,
                10,
                WIDTH as i32,
                HEIGHT as i32,
            ),
            None => (
                "MRML desktop",
                0x10cf0000,
                i32::MIN,
                i32::MIN,
                WIDTH as i32 * 2 + 16,
                HEIGHT as i32 * 2 + 39,
            ),
        };
        let title: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
        let null = std::ptr::null_mut();
        // SAFETY: both UTF-16 strings stay valid through synchronous creation.
        let window = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                style,
                x,
                y,
                width,
                height,
                parent.unwrap_or(null),
                null,
                null,
                null,
            )
        };
        if window.is_null() {
            return Err("Win32 virtual screen unavailable".into());
        }
        Ok(Self {
            window,
            input_root: parent.unwrap_or(window),
            pixels: vec![0; FRAME_BYTES],
        })
    }
    fn draw(&self) -> Result<()> {
        let info = BitmapInfo {
            size: 40,
            width: WIDTH as i32,
            height: -(HEIGHT as i32),
            planes: 1,
            bits: 32,
            compression: 0,
            bytes: FRAME_BYTES as u32,
            rest: [0; 4],
            color: 0,
        };
        let mut rect = [0; 4];
        // SAFETY: window and DC are local live handles. DIB is top-down,
        // fixed-size, and points at a complete initialized framebuffer.
        unsafe {
            if GetClientRect(self.window, &mut rect) == 0 {
                return Err("window geometry unavailable".into());
            }
            let dc = GetDC(self.window);
            if dc.is_null() {
                return Err("window drawing context unavailable".into());
            }
            let written = StretchDIBits(
                dc,
                0,
                0,
                rect[2],
                rect[3],
                0,
                0,
                WIDTH as i32,
                HEIGHT as i32,
                self.pixels.as_ptr(),
                &info,
                0,
                0xcc0020,
            );
            ReleaseDC(self.window, dc);
            if written <= 0 && rect[2] > 0 && rect[3] > 0 {
                return Err("Win32 presentation failed".into());
            }
        }
        Ok(())
    }
    pub fn present(&mut self, frame: &[u8]) -> Result<()> {
        if frame.len() != FRAME_BYTES {
            return Err("wrong framebuffer size".into());
        }
        self.pixels.copy_from_slice(frame);
        self.draw()
    }
    pub fn check_enter(&self) -> Result<()> {
        // SAFETY: enqueue one synthetic key only on the owned window.
        if unsafe { PostMessageW(self.window, 0x100, 13, 1) } != 0 {
            Ok(())
        } else {
            Err("local Win32 key queue unavailable".into())
        }
    }
    pub fn sample(&self) -> Result<[u8; 3]> {
        Self::tile_sample(self.window)
    }
    pub(crate) fn tile_sample(window: Handle) -> Result<[u8; 3]> {
        let mut rect = [0; 4];
        // SAFETY: sample one point of our window or the PID-checked private fixture child.
        // Use its client DC only for this call and release it before inspecting the result.
        unsafe {
            if GetClientRect(window, &mut rect) == 0 || rect[2] <= 0 || rect[3] <= 0 {
                return Err("Win32 sample geometry invalid".into());
            }
            let dc = GetDC(window);
            if dc.is_null() {
                return Err("Win32 sample unavailable".into());
            }
            let rgb = GetPixel(
                dc,
                (33 * i64::from(rect[2]) / (2 * WIDTH as i64)) as i32,
                (141 * i64::from(rect[3]) / (2 * HEIGHT as i64)) as i32,
            );
            ReleaseDC(window, dc);
            if rgb == u32::MAX {
                return Err("Win32 pixel unavailable".into());
            }
            let [r, g, b, _] = rgb.to_le_bytes();
            Ok([b, g, r])
        }
    }
    pub fn input(&mut self) -> Result<Input> {
        pump(self.input_root, || self.draw())
    }
}
pub(crate) fn pump(window: Handle, mut repaint: impl FnMut() -> Result<()>) -> Result<Input> {
    loop {
        let mut msg = Msg::default();
        // SAFETY: messages and window belong to this thread. Dispatch
        // performs default painting before the retained image is redrawn.
        unsafe {
            if IsWindow(window) == 0 {
                return Ok(Input::Quit);
            }
            match GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) {
                -1 => return Err("window input failed".into()),
                0 => return Ok(Input::Quit),
                _ => {}
            }
            if msg.message == 0x100 {
                let modifier = if GetKeyState(0x5b) < 0 || GetKeyState(0x5c) < 0 {
                    8
                } else if GetKeyState(16) < 0 {
                    2
                } else {
                    0
                };
                if GetKeyState(17) < 0 || GetKeyState(18) < 0 {
                    continue;
                }
                let scan = match msg.w {
                    65..=90 => msg.w as i32 - 65 + 4,
                    49..=57 => msg.w as i32 - 49 + 30,
                    48 => 39,
                    13 => 40,
                    27 => 41,
                    8 => 42,
                    9 => 43,
                    32 => 44,
                    33 => 75,
                    34 => 78,
                    116 => 62,
                    117 => 63,
                    _ => 0,
                };
                if let Some(input) = super::key(scan, modifier) {
                    return Ok(input);
                }
            }
            DispatchMessageW(&msg);
            if msg.message == 15 && IsWindow(window) != 0 {
                repaint()?;
            }
        }
    }
}
impl Drop for Screen {
    fn drop(&mut self) {
        // SAFETY: owned window on its creating thread.
        unsafe {
            if IsWindow(self.window) != 0 {
                DestroyWindow(self.window);
            }
        }
    }
}
#[repr(C)]
#[derive(PartialEq, Eq)]
pub(crate) struct Guid(pub u32, pub u16, pub u16, pub [u8; 8]);
#[link(name = "ole32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CoInitializeEx(reserved: Handle, mode: u32) -> i32;
    pub(crate) fn CoCreateInstance(
        class: *const Guid,
        outer: Handle,
        context: u32,
        iid: *const Guid,
        out: *mut Handle,
    ) -> i32;
    fn CoUninitialize();
}
pub fn speak(text: &str) -> Result<()> {
    let voice = Guid(
        0x96749377,
        0x3391,
        0x11d2,
        [0x9e, 0xe3, 0x00, 0xc0, 0x4f, 0x79, 0x73, 0x96],
    );
    let iid = Guid(
        0x6c44df74,
        0x72b9,
        0x4992,
        [0xa1, 0xec, 0xef, 0x99, 0x6e, 0x04, 0x22, 0xd4],
    );
    let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
    // SAFETY: request the documented ISpVoice interface. Slots 2 and 20
    // are IUnknown::Release and ISpVoice::Speak. SPF_IS_NOT_XML keeps the
    // public announcement literal. Synchronous Speak bounds its lifetime.
    unsafe {
        let null = std::ptr::null_mut();
        if CoInitializeEx(null, 2) < 0 {
            return Err("speech apartment unavailable".into());
        }
        let mut obj = null;
        let result = CoCreateInstance(&voice, null, 1, &iid, &mut obj);
        let ok = if result >= 0 && !obj.is_null() {
            let table = *(obj as *const *const *const c_void);
            let say: unsafe extern "system" fn(Handle, *const u16, u32, *mut u32) -> i32 =
                std::mem::transmute(*table.add(20));
            let release: unsafe extern "system" fn(Handle) -> u32 =
                std::mem::transmute(*table.add(2));
            let spoken = say(obj, text.as_ptr(), 16, std::ptr::null_mut());
            release(obj);
            spoken >= 0
        } else {
            false
        };
        CoUninitialize();
        if ok {
            Ok(())
        } else {
            Err("local SAPI speech failed".into())
        }
    }
}
