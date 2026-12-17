//! Local development presentation adapters. Only decoded, fixed-size BGRX
//! frames and closed-vocabulary reader announcements reach these APIs.
use super::Result;
#[cfg(target_os = "linux")]
use super::checked;
use mrml_desktop::workspace::{self, WIDTH};
const STRIP_HEIGHT: usize = 22;
const HEIGHT: usize = workspace::HEIGHT + STRIP_HEIGHT;
const FRAME_BYTES: usize = WIDTH * HEIGHT * 4;

pub enum Input {
    Key(u8, u8),
    Next,
    Previous,
    Route,
    History,
    Quit,
}
#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::ffi::c_void;
    #[link(name = "SDL2")]
    unsafe extern "C" {
        fn SDL_Init(flags: u32) -> i32;
        fn SDL_Quit();
        fn SDL_CreateWindow(
            title: *const i8,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            flags: u32,
        ) -> *mut c_void;
        fn SDL_DestroyWindow(window: *mut c_void);
        fn SDL_CreateRenderer(window: *mut c_void, index: i32, flags: u32) -> *mut c_void;
        fn SDL_DestroyRenderer(renderer: *mut c_void);
        fn SDL_CreateTexture(
            renderer: *mut c_void,
            format: u32,
            access: i32,
            w: i32,
            h: i32,
        ) -> *mut c_void;
        fn SDL_DestroyTexture(texture: *mut c_void);
        fn SDL_UpdateTexture(
            texture: *mut c_void,
            rect: *const c_void,
            pixels: *const u8,
            pitch: i32,
        ) -> i32;
        fn SDL_RenderCopy(
            renderer: *mut c_void,
            texture: *mut c_void,
            src: *const c_void,
            dst: *const c_void,
        ) -> i32;
        fn SDL_RenderReadPixels(
            renderer: *mut c_void,
            rect: *const [i32; 4],
            format: u32,
            pixels: *mut u8,
            pitch: i32,
        ) -> i32;
        fn SDL_GetRendererOutputSize(
            renderer: *mut c_void,
            width: *mut i32,
            height: *mut i32,
        ) -> i32;
        fn SDL_RenderPresent(renderer: *mut c_void);
        fn SDL_WaitEvent(event: *mut Event) -> i32;
        fn SDL_PushEvent(event: *mut Event) -> i32;
    }
    #[repr(C, align(8))]
    struct Event([u8; 56]);
    pub struct Screen {
        window: *mut c_void,
        renderer: *mut c_void,
        texture: *mut c_void,
    }
    impl Screen {
        pub fn new() -> Result<Self> {
            // SAFETY: one SDL owner on the main thread. Each acquired object
            // belongs to Screen and is released in reverse order by Drop.
            unsafe {
                if SDL_Init(0x20) != 0 {
                    return Err("SDL video unavailable".into());
                }
                let mut s = Self {
                    window: std::ptr::null_mut(),
                    renderer: std::ptr::null_mut(),
                    texture: std::ptr::null_mut(),
                };
                s.window = SDL_CreateWindow(
                    c"MRML desktop".as_ptr(),
                    0x2fff0000,
                    0x2fff0000,
                    WIDTH as i32 * 2,
                    HEIGHT as i32 * 2,
                    4,
                );
                if s.window.is_null() {
                    return Err("SDL window unavailable".into());
                }
                s.renderer = SDL_CreateRenderer(s.window, -1, 1);
                if s.renderer.is_null() {
                    return Err("SDL software presentation unavailable".into());
                }
                s.texture =
                    SDL_CreateTexture(s.renderer, 0x16161804, 1, WIDTH as i32, HEIGHT as i32);
                if s.texture.is_null() {
                    return Err("SDL texture unavailable".into());
                }
                Ok(s)
            }
        }
        pub fn present(&mut self, frame: &[u8]) -> Result<()> {
            if frame.len() != FRAME_BYTES {
                return Err("wrong framebuffer size".into());
            }
            // SAFETY: fixed texture geometry, exact backing and pitch. SDL
            // copies the supplied pixels before this borrow ends.
            unsafe {
                if SDL_UpdateTexture(
                    self.texture,
                    std::ptr::null(),
                    frame.as_ptr(),
                    (WIDTH * 4) as i32,
                ) != 0
                    || SDL_RenderCopy(
                        self.renderer,
                        self.texture,
                        std::ptr::null(),
                        std::ptr::null(),
                    ) != 0
                {
                    return Err("SDL presentation failed".into());
                }
                SDL_RenderPresent(self.renderer);
            }
            Ok(())
        }
        pub fn check_enter(&self) -> Result<()> {
            let mut e = Event([0; 56]);
            e.0[..4].copy_from_slice(&0x300u32.to_ne_bytes());
            e.0[12] = 1;
            e.0[16..20].copy_from_slice(&40i32.to_ne_bytes());
            // SAFETY: push one initialized SDL key event to this process only.
            if unsafe { SDL_PushEvent(&mut e) } == 1 {
                Ok(())
            } else {
                Err("local SDL key queue unavailable".into())
            }
        }
        pub fn sample(&self) -> Result<[u8; 3]> {
            let mut pixel = [0; 4];
            let (mut w, mut h) = (0, 0);
            // SAFETY: read one pixel from the owned software renderer into
            // four bytes. Re-copy the retained texture before readback since
            // SDL permits discarding its backbuffer after Present.
            unsafe {
                if SDL_GetRendererOutputSize(self.renderer, &mut w, &mut h) != 0 || w <= 0 || h <= 0
                {
                    return Err("SDL output size unavailable".into());
                }
                let rect = [
                    sample_axis(CHECK_TILE_X, WIDTH, w),
                    sample_axis(CHECK_TILE_Y, HEIGHT, h),
                    1,
                    1,
                ];
                if SDL_RenderCopy(
                    self.renderer,
                    self.texture,
                    std::ptr::null(),
                    std::ptr::null(),
                ) != 0
                    || SDL_RenderReadPixels(self.renderer, &rect, 0x16161804, pixel.as_mut_ptr(), 4)
                        != 0
                {
                    return Err("SDL sample failed".into());
                }
                SDL_RenderPresent(self.renderer);
            }
            Ok([pixel[0], pixel[1], pixel[2]])
        }
        pub fn input(&mut self) -> Result<Input> {
            loop {
                let mut event = Event([0; 56]);
                // SAFETY: SDL_Event is a native 56-byte, pointer-aligned union
                // on the supported 64-bit host. Inspect only a matching variant.
                if unsafe { SDL_WaitEvent(&mut event) } == 0 {
                    return Err("SDL event source failed".into());
                }
                let e = event.0;
                match u32::from_ne_bytes(e[..4].try_into().unwrap()) {
                    0x100 => return Ok(Input::Quit),
                    0x300 if e[13] == 0 => {
                        let code = i32::from_ne_bytes(e[16..20].try_into().unwrap());
                        let mods = u16::from_ne_bytes([e[24], e[25]]);
                        if mods & (0x00c0 | 0x0300) != 0 {
                            continue;
                        }
                        let modifier = if mods & 0x0c00 != 0 {
                            8
                        } else if mods & 3 != 0 {
                            2
                        } else {
                            0
                        };
                        if let Some(input) = super::key(code, modifier) {
                            return Ok(input);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    impl Drop for Screen {
        fn drop(&mut self) {
            // SAFETY: each nonnull SDL handle belongs exclusively to self.
            unsafe {
                if !self.texture.is_null() {
                    SDL_DestroyTexture(self.texture);
                }
                if !self.renderer.is_null() {
                    SDL_DestroyRenderer(self.renderer);
                }
                if !self.window.is_null() {
                    SDL_DestroyWindow(self.window);
                }
                SDL_Quit();
            }
        }
    }
    pub fn speak(text: &str) -> Result<()> {
        // A fixed local voice engine reads a closed-vocabulary message as
        // one argument. It never receives shell or terminal input.
        let mut child = checked(
            std::process::Command::new("espeak-ng")
                .args(["--", text])
                .stderr(std::process::Stdio::piped())
                .spawn(),
        )?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(12);
        loop {
            if let Some(status) = checked(child.try_wait())? {
                // Some pcaudiolib failures print an error but leave eSpeak's
                // process status successful. Treat any sink diagnostic as
                // unverified playback; never present it as completed speech.
                use std::io::Read;
                let mut diagnostic = Vec::new();
                if let Some(stderr) = child.stderr.take() {
                    checked(stderr.take(1024).read_to_end(&mut diagnostic))?;
                }
                return if status.success() && diagnostic.is_empty() {
                    Ok(())
                } else {
                    Err("eSpeak NG playback failed".into())
                };
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Linux audio sink did not finish playback within 12 seconds".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}
#[cfg(windows)]
#[path = "windows.rs"]
pub(crate) mod platform;
pub use platform::speak;

/// The bottom strip is the VMM's disposable refreshable display. Guest
/// pixels occupy a disjoint prefix and cannot draw into the Braille cells.
pub struct Screen {
    native: platform::Screen,
    pixels: Vec<u8>,
}
impl Screen {
    pub fn new(reader: Option<&crate::reader::Window>) -> Result<Self> {
        #[cfg(windows)]
        let native = platform::Screen::new(reader.map(crate::reader::Window::screen_parent))?;
        #[cfg(target_os = "linux")]
        let native = {
            if reader.is_some() {
                return Err("combined screen and reader mode currently requires Windows".into());
            }
            platform::Screen::new()?
        };
        Ok(Self {
            native,
            pixels: vec![0; FRAME_BYTES],
        })
    }
    pub fn present(&mut self, frame: &[u8], cells: &[u8]) -> Result<()> {
        if frame.len() != workspace::FRAME_BYTES {
            return Err("invalid guest frame".into());
        }
        self.pixels[..workspace::FRAME_BYTES].copy_from_slice(frame);
        self.cells(cells)
    }
    pub fn cells(&mut self, cells: &[u8]) -> Result<()> {
        render_cells(cells, &mut self.pixels[workspace::FRAME_BYTES..])?;
        self.native.present(&self.pixels)
    }
    pub fn sample(&self) -> Result<[u8; 3]> {
        self.native.sample()
    }
    /// Save only the caller-selected public check fixture, with exclusive
    /// creation. The window DC and the rest of the host desktop are never captured.
    pub fn save_check_image(&self, path: &std::path::Path) -> Result<()> {
        use std::io::Write;
        let mut header = [0u8; 54];
        header[..2].copy_from_slice(b"BM");
        header[2..6].copy_from_slice(&((54 + FRAME_BYTES) as u32).to_le_bytes());
        header[10..14].copy_from_slice(&54u32.to_le_bytes());
        header[14..18].copy_from_slice(&40u32.to_le_bytes());
        header[18..22].copy_from_slice(&(WIDTH as i32).to_le_bytes());
        header[22..26].copy_from_slice(&(-(HEIGHT as i32)).to_le_bytes());
        header[26..28].copy_from_slice(&1u16.to_le_bytes());
        header[28..30].copy_from_slice(&32u16.to_le_bytes());
        let mut file = super::checked(std::fs::File::create_new(path))?;
        super::checked(file.write_all(&header))?;
        super::checked(file.write_all(&self.pixels))
    }
    pub fn check_enter(&self) -> Result<()> {
        self.native.check_enter()
    }
    pub fn input(&mut self) -> Result<Input> {
        self.native.input()
    }
}
fn render_cells(cells: &[u8], strip: &mut [u8]) -> Result<()> {
    if cells.is_empty()
        || cells.len() > 80
        || cells.iter().any(|bits| bits & !0x3f != 0)
        || strip.len() != WIDTH * STRIP_HEIGHT * 4
    {
        return Err("invalid braille strip".into());
    }
    for (i, pixel) in strip.chunks_exact_mut(4).enumerate() {
        pixel.copy_from_slice(if i < WIDTH {
            &[101, 83, 65, 0]
        } else {
            &[20, 16, 12, 0]
        });
    }
    for (i, &cell) in cells.iter().enumerate() {
        let start = i * WIDTH / cells.len();
        let end = (i + 1) * WIDTH / cells.len();
        let width = end - start;
        for dot in 0..6 {
            let x = start + width * (1 + 2 * (dot / 3)) / 4;
            let y = 4 + 5 * (dot % 3);
            let color = if cell & (1 << dot) != 0 {
                [183, 236, 228, 0]
            } else {
                [52, 42, 36, 0]
            };
            let size = if width >= 8 { 3 } else { 2 };
            for dy in 0..size {
                for dx in 0..size {
                    let at = ((y + dy) * WIDTH + (x + dx).min(end - 1)) * 4;
                    strip[at..at + 4].copy_from_slice(&color);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn paint_preview_strip(cells: &[u8], pixels: &mut Vec<u8>) {
    pixels.resize(WIDTH * STRIP_HEIGHT * 4, 0);
    render_cells(cells, pixels).unwrap();
}

// Decode strip samples at the dot origins for these two exact hosted widths.
#[cfg(test)]
pub(super) fn sampled_strip_cells(cells: &[u8]) -> Vec<u8> {
    let (pitch, columns) = match cells.len() {
        20 => (20, [5, 15]),
        80 => (5, [1, 3]),
        _ => panic!("unexpected test geometry"),
    };
    let mut strip = vec![0; WIDTH * STRIP_HEIGHT * 4];
    render_cells(cells, &mut strip).unwrap();
    (0..cells.len()).map(|cell| {
        let mut bits = 0;
        for (col, x) in columns.into_iter().enumerate() {
            for (row, y) in [4, 9, 14].into_iter().enumerate() {
                let p = 4 * (y * WIDTH + cell * pitch + x);
                match &strip[p..p + 4] {
                    [183, 236, 228, 0] => bits |= 1 << (3 * col + row),
                    [52, 42, 36, 0] => {}
                    _ => panic!("missing virtual dot at cell {cell}, column {col}, row {row}"),
                }
            }
        }
        bits
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "opt-in hosted viewer retention with an active peer"]
    fn unavailable_width_retains_the_current_virtual_strip_while_a_peer_updates() {
        use crate::keyboard_workflow::with_console;

        with_console(|local| {
            local.refresh().unwrap();
            for command in ["open", "type status", "enter", "type echo ambernote"] {
                local.command(command).unwrap();
            }
            let local_view = local.view;
            let local_revision = local.revision;
            let local_epoch = local.braille.epoch();
            let local_cells = local.braille.cells().to_vec();
            assert_eq!(local_cells.len(), 40);
            assert_eq!(
                local.braille.description(local_view),
                "CLISHELL terminal focused Shell ready"
            );
            let mut retained = vec![0; WIDTH * STRIP_HEIGHT * 4];
            render_cells(&local_cells, &mut retained).unwrap();
            let expected = retained.clone();

            with_console(|peer| {
                peer.refresh().unwrap();
                peer.command("cells 80").unwrap();
                let mut peer_pixels = vec![0; WIDTH * STRIP_HEIGHT * 4];
                render_cells(peer.braille.cells(), &mut peer_pixels).unwrap();
                let peer_before = peer_pixels.clone();

                assert!(local.command("cells 0").unwrap());
                assert!(render_cells(&[], &mut retained).is_err());
                assert!(retained == expected && peer_pixels == peer_before);

                for command in ["open", "type help", "enter"] {
                    peer.command(command).unwrap();
                }
                assert_eq!(
                    peer.braille.description(peer.view),
                    "CLISHELL terminal focused Commands: status, help, echo"
                );
                render_cells(peer.braille.cells(), &mut peer_pixels).unwrap();
                assert!(peer_pixels != peer_before && peer_pixels != retained);
            });

            assert_eq!(
                (local.view, local.revision, local.braille.epoch()),
                (local_view, local_revision, local_epoch)
            );
            assert_eq!(local.braille.cells(), local_cells);
            assert!(retained == expected);
            render_cells(local.braille.cells(), &mut retained).unwrap();
            assert!(retained == expected);
            // The console fixture checks the private echo result inside its shell.
            local.command("enter").unwrap();
            assert!(
                local
                    .view
                    .history()
                    .map(|line| line.text())
                    .eq(["Shell ready", "Private output"])
            );
        });
    }

    #[test]
    fn check_tile_tracks_host_extent_with_the_strip_included() {
        for (width, height, expected) in [
            (400, 238, (16, 70)),
            (800, 476, (33, 141)),
            (997, 319, (41, 94)),
        ] {
            assert_eq!(
                (
                    sample_axis(CHECK_TILE_X, WIDTH, width),
                    sample_axis(CHECK_TILE_Y, HEIGHT, height),
                ),
                expected
            );
        }
    }

    #[test]
    fn uneven_cell_widths_keep_the_last_two_dot_patterns_separate() {
        let mut cells = [0; 79];
        cells[77] = 0x01; // Upper left dot.
        cells[78] = 0x20; // Lower right dot.
        let mut strip = vec![0; WIDTH * STRIP_HEIGHT * 4];
        render_cells(&cells, &mut strip).unwrap();

        let border = [101, 83, 65, 0];
        let bg = [20, 16, 12, 0];
        let off = [52, 42, 36, 0];
        let on = [183, 236, 228, 0];
        // The last two cells occupy columns 389..394 and 394..400.
        for (y, row) in strip.as_chunks::<4>().0.chunks_exact(WIDTH).enumerate() {
            let expected = match y {
                0 => [border; 11],
                4 | 5 => [bg, on, on, off, off, bg, off, off, bg, off, off],
                9 | 10 => [bg, off, off, off, off, bg, off, off, bg, off, off],
                14 | 15 => [bg, off, off, off, off, bg, off, off, bg, on, on],
                _ => [bg; 11],
            };
            assert_eq!(&row[389..], &expected, "strip row {y}");
        }
    }

    #[test]
    fn forty_dot_cells_update_inside_the_separate_device_strip() {
        let mut strip = vec![0; WIDTH * STRIP_HEIGHT * 4];
        render_cells(&[0; 40], &mut strip).unwrap();
        let blank = strip.clone();
        let mut cells = [0; 40];
        cells[39] = 0x20;
        render_cells(&cells, &mut strip).unwrap();
        assert_ne!(strip, blank);
        assert!(render_cells(&[64; 40], &mut strip).is_err());
        render_cells(&[63; 80], &mut strip).unwrap();
    }
}

pub(crate) fn key(scan: i32, modifier: u8) -> Option<Input> {
    Some(match (scan, modifier) {
        (41, _) => Input::Quit,
        (75, 0) => Input::Previous,
        (78, 0) => Input::Next,
        (62, 0) => Input::Route,
        (63, 0) => Input::History,
        (4..=39 | 43..=44, 0 | 2) | (40 | 42, 0) | (30..=32 | 40, 8) => {
            Input::Key(scan as u8, modifier)
        }
        _ => return None,
    })
}

pub(super) const CHECK_TILE_X: usize = 16;
pub(super) const CHECK_TILE_Y: usize = 70;

// Map a source pixel's center into the current host output in one axis.
// The native sampler has already checked that the destination extent is positive.
fn sample_axis(pixel: usize, source: usize, destination: i32) -> i32 {
    ((2 * pixel as i64 + 1) * i64::from(destination) / (2 * source as i64)) as i32
}
