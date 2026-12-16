//! Hosted terminal presentation and key decoding for the interactive agent.
use std::io::{self, IsTerminal, Write};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Key {
    Tick,
    Up,
    Down,
    Left,
    Right,
    Enter,
    Escape,
    Tab,
    Backspace,
    Interrupt,
    Char(char),
    Other,
}

pub(super) struct Screen {
    terminal: host::Terminal,
}

impl Screen {
    pub(super) fn enter() -> io::Result<Self> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(io::Error::other("a terminal is required; use --plain for line mode"));
        }
        let screen = Self { terminal: host::Terminal::enter()? };
        let mut output = io::stdout().lock();
        output.write_all(b"\x1b[?1049h\x1b[?25l")?;
        output.flush()?;
        Ok(screen)
    }

    pub(super) fn draw(
        &self,
        header: &str,
        tree: &[String],
        selected: usize,
        transcript: &[String],
        input: &str,
        footer: &str,
    ) -> io::Result<()> {
        use std::fmt::Write as _;
        let (width, height) = self.terminal.size();
        let width = width.clamp(16, 240);
        let height = height.clamp(5, 100);
        let rows = height - 4;
        let sidebar = (width / 3).clamp(5, 34);
        let body = width - sidebar - 4;
        let start = (selected + 1).saturating_sub(rows);
        let mut lines = Vec::new();
        for entry in transcript {
            for line in entry.split('\n') {
                let mut current = String::new();
                let mut used = 0;
                for c in line.chars().filter(|&c| safe(c)) {
                    let span = if c.is_ascii() { 1 } else { 2 };
                    if used + span > body {
                        lines.push(std::mem::take(&mut current));
                        used = 0;
                    }
                    used += span;
                    current.push(c);
                }
                lines.push(current);
            }
        }
        let tail = lines.len().saturating_sub(rows);
        let mut frame = String::from("\x1b[?25l\x1b[H");
        let mut row = |text: &str| { let _ = write!(frame, "\x1b[2K{text}\r\n"); };
        let color = std::env::var_os("NO_COLOR").is_none();
        let title = visible(header, width - 1, false);
        if color { row(&format!("\x1b[1;96m{title}\x1b[0m")); } else { row(&title); }
        for i in 0..rows {
            let index = start + i;
            let left = tree.get(index).map_or("", String::as_str);
            let prefix = if index == selected && !left.is_empty() { '>' } else { ' ' };
            let mut left = visible(left, sidebar - 1, false);
            left.extend(std::iter::repeat_n(' ', (sidebar - 1).saturating_sub(cells(&left))));
            let right = lines.get(tail + i).map_or("", String::as_str);
            if color {
                let style = if index == selected { "\x1b[1;96m" } else { "\x1b[2m" };
                row(&format!("{style}{prefix}{left}\x1b[0m \x1b[2m│\x1b[0m {right}"));
            } else {
                row(&format!("{prefix}{left} | {right}"));
            }
        }
        let controls = visible(footer, width - 1, false);
        if color { row(&format!("\x1b[2m{controls}\x1b[0m")); } else { row(&controls); }
        row("");
        let _ = write!(frame, "\x1b[2K> {}\x1b[?25h", visible(input, width - 3, true));
        let mut output = io::stdout().lock();
        output.write_all(frame.as_bytes())?;
        output.flush()
    }

    pub(super) fn read_key(&mut self) -> io::Result<Key> {
        self.terminal.read_key()
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let mut output = io::stdout().lock();
        let _ = output.write_all(b"\x1b[?25h\x1b[?1049l");
        let _ = output.flush();
    }
}

fn safe(c: char) -> bool {
    !c.is_control()
        && !matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

// Conservative width: count every non-ASCII scalar as two cells.
fn cells(s: &str) -> usize {
    s.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum()
}

fn visible(s: &str, width: usize, tail: bool) -> String {
    let mut chars: Vec<_> = s.chars().filter(|&c| safe(c)).collect();
    if tail { chars.reverse(); }
    let mut used = 0;
    let mut keep = Vec::new();
    for c in chars {
        used += if c.is_ascii() { 1 } else { 2 };
        if used > width { break; }
        keep.push(c);
    }
    if tail { keep.reverse(); }
    keep.into_iter().collect()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod host {
    use super::{Key, safe};
    use std::io;
    #[derive(Clone, Copy, Default)]
    #[repr(C)]
    struct Termios {
        input: u32, output: u32, control: u32, local: u32, line: u8, chars: [u8; 32],
        input_speed: u32, output_speed: u32,
    }
    #[repr(C)]
    struct Poll { fd: i32, events: i16, returned: i16 }
    unsafe extern "C" {
        fn tcgetattr(fd: i32, value: *mut Termios) -> i32;
        fn tcsetattr(fd: i32, action: i32, value: *const Termios) -> i32;
        fn cfmakeraw(value: *mut Termios);
        fn ioctl(fd: i32, request: usize, ...) -> i32;
        fn read(fd: i32, dest: *mut std::ffi::c_void, length: usize) -> isize;
        fn poll(fds: *mut Poll, count: usize, timeout_ms: i32) -> i32;
    }
    pub(super) struct Terminal(Termios);
    impl Terminal {
        pub(super) fn enter() -> io::Result<Self> {
            let mut old = Termios::default();
            // SAFETY: termios layout matches the supported Linux x86-64 libc ABI.
            if unsafe { tcgetattr(0, &mut old) } < 0 { return Err(io::Error::last_os_error()); }
            let mut raw = old;
            // SAFETY: raw is a writable copy of the valid terminal attributes.
            unsafe { cfmakeraw(&mut raw) };
            // SAFETY: raw holds valid initialized attributes for this terminal.
            if unsafe { tcsetattr(0, 0, &raw) } < 0 { return Err(io::Error::last_os_error()); }
            Ok(Self(old))
        }
        pub(super) fn size(&self) -> (usize, usize) {
            let mut dimensions = [0u16; 4];
            // SAFETY: TIOCGWINSZ writes four unsigned shorts.
            if unsafe { ioctl(1, 0x5413, dimensions.as_mut_ptr()) } == 0 && dimensions[0] != 0 && dimensions[1] != 0 {
                (usize::from(dimensions[1]), usize::from(dimensions[0]))
            } else { (80, 24) }
        }
        fn byte(timeout_ms: i32) -> io::Result<Option<u8>> {
            let mut item = Poll { fd: 0, events: 1, returned: 0 };
            // SAFETY: one valid pollfd, bounded timeout.
            let n = unsafe { poll(&mut item, 1, timeout_ms) };
            if n == 0 { return Ok(None); }
            if n < 0 { return Err(io::Error::last_os_error()); }
            let mut byte = 0u8;
            // SAFETY: poll made the terminal readable and byte has one writable byte.
            let n = unsafe { read(0, (&mut byte as *mut u8).cast(), 1) };
            match n {
                1 => Ok(Some(byte)),
                0 => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                _ => Err(io::Error::last_os_error()),
            }
        }
        pub(super) fn read_key(&mut self) -> io::Result<Key> {
            let Some(byte) = Self::byte(150)? else { return Ok(Key::Tick); };
            match byte {
                3 => Ok(Key::Interrupt),
                9 => Ok(Key::Tab),
                8 | 127 => Ok(Key::Backspace),
                10 | 13 => Ok(Key::Enter),
                27 => {
                    let Some(next) = Self::byte(45)? else { return Ok(Key::Escape); };
                    if !matches!(next, b'[' | b'O') { return Ok(Key::Other); }
                    for _ in 0..12 {
                        let Some(next) = Self::byte(45)? else { return Ok(Key::Other); };
                        if (0x40..=0x7e).contains(&next) {
                            return Ok(match next {
                                b'A' => Key::Up, b'B' => Key::Down,
                                b'C' => Key::Right, b'D' => Key::Left, _ => Key::Other,
                            });
                        }
                    }
                    Ok(Key::Other)
                }
                byte if byte < 32 => Ok(Key::Other),
                byte if byte < 128 => Ok(Key::Char(byte.into())),
                byte => {
                    let count = match byte {
                        0xc2..=0xdf => 2, 0xe0..=0xef => 3, 0xf0..=0xf4 => 4,
                        _ => return Ok(Key::Other),
                    };
                    let mut bytes = [0u8; 4];
                    bytes[0] = byte;
                    for out in &mut bytes[1..count] {
                        let Some(next) = Self::byte(45)? else { return Ok(Key::Other); };
                        *out = next;
                    }
                    Ok(std::str::from_utf8(&bytes[..count]).ok().and_then(|x| x.chars().next())
                        .filter(|&c| safe(c)).map_or(Key::Other, Key::Char))
                }
            }
        }
    }
    impl Drop for Terminal {
        fn drop(&mut self) {
            // SAFETY: this is the exact state captured on entry.
            let _ = unsafe { tcsetattr(0, 0, &self.0) };
        }
    }
}

#[cfg(windows)]
mod host {
    use super::{Key, safe};
    use std::io;
    type Handle = *mut std::ffi::c_void;
    #[repr(C)]
    #[derive(Default)]
    struct BufferInfo { size: [i16; 2], cursor: [i16; 2], attributes: u16, window: [i16; 4], maximum: [i16; 2] }
    #[repr(C)]
    #[derive(Default)]
    struct Input {
        event_type: u16, pad: u16, down: i32, repeat: u16, virtual_key: u16,
        scan: u16, character: u16, modifiers: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(id: u32) -> Handle;
        fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
        fn ReadConsoleInputW(handle: Handle, result: *mut Input, length: u32, count: *mut u32) -> i32;
        fn GetConsoleMode(handle: Handle, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: Handle, mode: u32) -> i32;
        fn GetConsoleScreenBufferInfo(handle: Handle, info: *mut BufferInfo) -> i32;
    }
    pub(super) struct Terminal { input: Handle, output: Handle, input_mode: u32, output_mode: u32, high: Option<u16> }
    impl Terminal {
        pub(super) fn enter() -> io::Result<Self> {
            // SAFETY: console handles are process-owned; all outputs point to local storage.
            unsafe {
                let input = GetStdHandle(-10i32 as u32);
                let output = GetStdHandle(-11i32 as u32);
                let (mut input_mode, mut output_mode) = (0, 0);
                if GetConsoleMode(input, &mut input_mode) == 0 || GetConsoleMode(output, &mut output_mode) == 0 {
                    return Err(io::Error::last_os_error());
                }
                let guard = Self { input, output, input_mode, output_mode, high: None };
                // Use native key events; disable line, echo and processed Ctrl-C.
                if SetConsoleMode(input, input_mode & !(7 | 0x200)) == 0
                    || SetConsoleMode(output, output_mode | 5) == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(guard)
            }
        }
        pub(super) fn size(&self) -> (usize, usize) {
            let mut info = BufferInfo::default();
            // SAFETY: output is the captured console handle and info has its documented layout.
            if unsafe { GetConsoleScreenBufferInfo(self.output, &mut info) } == 0 {
                return (80, 24);
            }
            let [left, top, right, bottom] = info.window.map(i32::from);
            ((right-left+1).max(1) as usize, (bottom-top+1).max(1) as usize)
        }
        pub(super) fn read_key(&mut self) -> io::Result<Key> {
            // SAFETY: the input handle remains valid; one correctly laid-out INPUT_RECORD.
            let waited = unsafe { WaitForSingleObject(self.input, 150) };
            if waited == 258 { return Ok(Key::Tick); }
            if waited != 0 { return Err(io::Error::last_os_error()); }
            let (mut event, mut count) = (Input::default(), 0);
            // SAFETY: event and count are writable, sized for exactly one console input record.
            if unsafe { ReadConsoleInputW(self.input, &mut event, 1, &mut count) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if count != 1 || event.event_type != 1 || event.down == 0 { return Ok(Key::Tick); }
            let key = match event.virtual_key {
                0x25 => Key::Left, 0x26 => Key::Up, 0x27 => Key::Right, 0x28 => Key::Down,
                0x08 => Key::Backspace, 0x09 => Key::Tab, 0x0d => Key::Enter, 0x1b => Key::Escape,
                0x43 if event.modifiers & 0xc != 0 => Key::Interrupt,
                _ => {
                    let unit = event.character;
                    if unit == 0 { return Ok(Key::Other); }
                    if (0xd800..=0xdbff).contains(&unit) {
                        self.high = Some(unit);
                        return Ok(Key::Other);
                    }
                    let value = if let Some(high) = self.high.take() {
                        if (0xdc00..=0xdfff).contains(&unit) {
                            0x10000 + ((u32::from(high) - 0xd800) << 10) + (u32::from(unit) - 0xdc00)
                        } else { u32::from(unit) }
                    } else { u32::from(unit) };
                    char::from_u32(value).filter(|&c| safe(c)).map_or(Key::Other, Key::Char)
                }
            };
            Ok(key)
        }
    }
    impl Drop for Terminal {
        fn drop(&mut self) {
            // SAFETY: these are modes captured for the same terminal handles.
            unsafe {
                SetConsoleMode(self.input, self.input_mode);
                SetConsoleMode(self.output, self.output_mode);
            }
        }
    }
}

#[cfg(not(any(windows, all(target_os = "linux", target_arch = "x86_64"))))]
mod host {
    use std::io;
    pub(super) struct Terminal;
    impl Terminal {
        pub(super) fn enter() -> io::Result<Self> { Err(io::Error::other("use --plain on this platform")) }
        pub(super) fn size(&self) -> (usize, usize) { (80, 24) }
        pub(super) fn read_key(&mut self) -> io::Result<super::Key> { Ok(super::Key::Tick) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strips_active_controls_and_truncates_by_conservative_width() {
        assert_eq!(visible("x\u{202e}\x1by界z", 4, false), "xy界");
        assert_eq!(visible("abcdefgh界", 4, true), "gh界");
    }
}
