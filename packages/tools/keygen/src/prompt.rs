//! Scoped hidden terminal input. Neither platform reads a redirected stream.
use mrml_crypto::erase_secret_bytes;
use std::io::{self, IsTerminal, Write};

use crate::Result;

pub struct Terminal {
    platform: platform::Mode,
}

impl Terminal {
    pub fn open() -> Result<Self> {
        if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
            return Err(
                "a native terminal on stdin and stderr is required; redirected secrets are refused",
            );
        }
        Ok(Self {
            platform: platform::Mode::open()?,
        })
    }

    pub fn read(&mut self, label: &str, value: &mut [u8; 32]) -> Result<()> {
        let mut stderr = io::stderr().lock();
        stderr
            .write_all(label.as_bytes())
            .map_err(|_| "could not write prompt")?;
        stderr.flush().map_err(|_| "could not flush prompt")?;
        let mut nibbles = 0usize;
        let mut invalid = false;
        erase_secret_bytes(value);
        let mut byte = 0;
        let result = loop {
            if self.platform.read_byte(&mut byte).is_err() {
                break Err("could not read hidden terminal input");
            }
            match byte {
                b'\r' | b'\n' => {
                    if nibbles == value.len() * 2 && !invalid && *value != [0; 32] {
                        break Ok(());
                    }
                    break Err(
                        "enter exactly 64 hex characters from a random 256-bit recovery key",
                    );
                }
                3 | 4 => break Err("recovery key entry cancelled"),
                8 | 127 if nibbles > 0 && !invalid => {
                    nibbles -= 1;
                    value[nibbles / 2] &= if nibbles % 2 == 0 { 0 } else { 0xf0 };
                }
                8 | 127 => {}
                byte @ (b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F')
                    if nibbles < value.len() * 2 && !invalid =>
                {
                    let nibble = match byte {
                        b'0'..=b'9' => byte - b'0',
                        b'a'..=b'f' => byte - b'a' + 10,
                        _ => byte - b'A' + 10,
                    };
                    value[nibbles / 2] |= nibble << if nibbles % 2 == 0 { 4 } else { 0 };
                    nibbles += 1;
                }
                _ => invalid = true,
            }
        };
        erase_secret_bytes(std::slice::from_mut(&mut byte));
        if result.is_err() {
            erase_secret_bytes(value);
        }
        let _ = stderr.write_all(b"\n");
        result
    }

    pub fn finish(mut self) -> Result<()> {
        self.platform.restore()
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use crate::Result;
    use std::ffi::{c_int, c_void};
    use std::mem::MaybeUninit;

    // x86_64 GNU/Linux libc termios ABI, supported by the manifest's
    // x86_64 Linux GNU host target. Not the different kernel ioctl ABI.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Termios {
        input: u32,
        output: u32,
        control: u32,
        local: u32,
        line: u8,
        chars: [u8; 32],
        input_speed: u32,
        output_speed: u32,
    }

    unsafe extern "C" {
        fn tcgetattr(fd: c_int, settings: *mut Termios) -> c_int;
        fn tcsetattr(fd: c_int, action: c_int, settings: *const Termios) -> c_int;
        fn read(fd: c_int, output: *mut c_void, length: usize) -> isize;
    }

    const STDIN: c_int = 0;
    const TC_FLUSH: c_int = 2;

    pub struct Mode {
        original: Termios,
        armed: bool,
    }

    impl Mode {
        pub fn open() -> Result<Self> {
            let mut original = MaybeUninit::<Termios>::zeroed();
            // SAFETY: fd 0 is borrowed for this terminal I/O; libc receives
            // valid writable storage with the x86_64 GNU termios ABI.
            let changed = unsafe { tcgetattr(STDIN, original.as_mut_ptr()) };
            if changed != 0 {
                return Err("stdin is not a controllable native terminal");
            }
            // SAFETY: storage starts zeroed and tcgetattr completed.
            let original = unsafe { original.assume_init() };
            let mut hidden = original;
            const ISIG: u32 = 1;
            const ICANON: u32 = 2;
            const ECHO: u32 = 8;
            const ECHONL: u32 = 64;
            const IEXTEN: u32 = 0x8000;
            hidden.local &= !(ISIG | ICANON | ECHO | ECHONL | IEXTEN);
            hidden.chars[5] = 0; // VTIME
            hidden.chars[6] = 1; // VMIN
            let mut mode = Self {
                original,
                armed: true,
            };
            // SAFETY: hidden is an initialized termios value; queued input
            // is discarded so only input entered after the prompt is used.
            if unsafe { tcsetattr(STDIN, TC_FLUSH, &hidden) } != 0 {
                let _ = mode.restore();
                return Err("could not disable terminal echo");
            }
            Ok(mode)
        }

        pub fn read_byte(&mut self, byte: &mut u8) -> Result<()> {
            // SAFETY: byte grants one writable byte; the native read is bounded.
            if unsafe { read(STDIN, (byte as *mut u8).cast(), 1) } != 1 {
                return Err("terminal read failed");
            }
            Ok(())
        }

        pub fn restore(&mut self) -> Result<()> {
            if self.armed {
                // SAFETY: original was captured from this stdin and is live.
                if unsafe { tcsetattr(STDIN, TC_FLUSH, &self.original) } != 0 {
                    return Err("could not restore terminal mode");
                }
                self.armed = false;
            }
            Ok(())
        }
    }

    impl Drop for Mode {
        fn drop(&mut self) {
            let _ = self.restore();
        }
    }
}

#[cfg(windows)]
mod platform {
    use crate::Result;
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
        fn FlushConsoleInputBuffer(handle: *mut c_void) -> i32;
        fn ReadConsoleA(
            handle: *mut c_void,
            output: *mut u8,
            num_chars: u32,
            read_chars: *mut u32,
            control: *mut c_void,
        ) -> i32;
    }

    pub struct Mode {
        handle: *mut c_void,
        original: u32,
        armed: bool,
    }

    impl Mode {
        pub fn open() -> Result<Self> {
            let handle = std::io::stdin().as_raw_handle();
            let mut original = 0;
            // SAFETY: this borrows the process-owned stdin handle and binds
            // console detection to the same handle used for hidden input.
            if unsafe { GetConsoleMode(handle, &mut original) } == 0 {
                return Err("stdin is not a controllable native console");
            }
            const PROCESSED_INPUT: u32 = 1;
            const LINE_INPUT: u32 = 2;
            const ECHO_INPUT: u32 = 4;
            let mut mode = Self {
                handle,
                original,
                armed: true,
            };
            // SAFETY: handle was accepted by the console and mode preserves
            // flags outside the scoped change. Flush discards queued input.
            let changed = unsafe {
                SetConsoleMode(
                    handle,
                    original & !(PROCESSED_INPUT | LINE_INPUT | ECHO_INPUT),
                ) != 0
                    && FlushConsoleInputBuffer(handle) != 0
            };
            if !changed {
                let _ = mode.restore();
                return Err("could not disable console echo");
            }
            Ok(mode)
        }

        pub fn read_byte(&mut self, byte: &mut u8) -> Result<()> {
            let mut read = 0;
            let control = std::ptr::null_mut();
            // SAFETY: byte and read are writable for one ASCII input unit
            // and the count; the control pointer is optional and null.
            let success = unsafe { ReadConsoleA(self.handle, byte, 1, &mut read, control) };
            if success == 0 || read != 1 {
                return Err("console read failed");
            }
            Ok(())
        }

        pub fn restore(&mut self) -> Result<()> {
            if self.armed {
                // SAFETY: the process-owned handle remains borrowed and
                // original was accepted by GetConsoleMode for this handle.
                if unsafe {
                    FlushConsoleInputBuffer(self.handle) == 0
                        || SetConsoleMode(self.handle, self.original) == 0
                } {
                    return Err("could not restore console mode");
                }
                self.armed = false;
            }
            Ok(())
        }
    }

    impl Drop for Mode {
        fn drop(&mut self) {
            let _ = self.restore();
        }
    }
}
