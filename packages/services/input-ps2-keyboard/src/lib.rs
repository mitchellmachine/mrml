#![no_std]

//! PS/2 keyboard decoder. The shared i8042 broker must route
//! keyboard data and separate command replies before delivery.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyboardEvent {
    Key {
        scan: u8,
        extended: bool,
        pressed: bool,
    },
    /// Pause has no separate release in normal scan set 2.
    Pause,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Prefix {
    #[default]
    None,
    Break,
    Extended,
    ExtendedBreak,
    Pause(usize),
}

/// Selected by the controller owner, never inferred from arbitrary bytes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WireFormat {
    #[default]
    Set2,
    TranslatedSet1,
}

#[derive(Default)]
pub struct Ps2Keyboard {
    format: WireFormat,
    prefix: Prefix,
}

const PAUSE_TAIL: [u8; 7] = [0x14, 0x77, 0xe1, 0xf0, 0x14, 0xf0, 0x77];

impl Ps2Keyboard {
    /// Create a decoder for the established mode of this controller stream.
    pub const fn new(format: WireFormat) -> Self {
        Self {
            format,
            prefix: Prefix::None,
        }
    }

    /// Discard partial input after a transport gap, restart or rebind.
    pub fn reset(&mut self) {
        self.prefix = Prefix::None;
    }

    pub fn push(&mut self, byte: u8) -> Option<KeyboardEvent> {
        if self.format == WireFormat::TranslatedSet1 {
            return self.push_translated(byte);
        }
        use Prefix::*;
        let prefix = core::mem::take(&mut self.prefix);
        self.prefix = match (prefix, byte) {
            (Pause(index), byte) => {
                if PAUSE_TAIL[index] != byte {
                    return Option::None;
                }
                if index + 1 == PAUSE_TAIL.len() {
                    return Some(KeyboardEvent::Pause);
                }
                Pause(index + 1)
            }
            (None, 0xe0) => Extended,
            (None, 0xe1) => Pause(0),
            (None, 0xf0) => Break,
            (Extended, 0xf0) => ExtendedBreak,
            // Repeated or misplaced prefixes never become key data.
            (_, 0xe0 | 0xe1 | 0xf0) => None,
            (prefix, scan) => {
                let extended = matches!(prefix, Extended | ExtendedBreak);
                let valid = if extended {
                    // Includes Print Screen proper (0x7c), but excludes
                    // the fake Shift byte (0x12) in its scan-set-2 sequence.
                    matches!(
                        scan,
                        0x11 | 0x14
                            | 0x1f
                            | 0x27
                            | 0x2f
                            | 0x4a
                            | 0x5a
                            | 0x69
                            | 0x6b
                            | 0x6c
                            | 0x70
                            | 0x71
                            | 0x72
                            | 0x74
                            | 0x75
                            | 0x7a
                            | 0x7c
                            | 0x7d
                    )
                } else {
                    matches!(scan, 0x01 | 0x03..=0x07 | 0x09..=0x0e | 0x11..=0x12
                        | 0x14..=0x16 | 0x1a..=0x1e | 0x21..=0x26 | 0x29..=0x2e
                        | 0x31..=0x36 | 0x3a..=0x3e | 0x41..=0x46 | 0x49..=0x4e
                        | 0x52 | 0x54..=0x55 | 0x58..=0x5b | 0x5d | 0x61 | 0x66
                        | 0x69 | 0x6b..=0x6c | 0x70..=0x7e | 0x83)
                };
                return valid.then_some(KeyboardEvent::Key {
                    scan,
                    extended,
                    pressed: !matches!(prefix, Break | ExtendedBreak),
                });
            }
        };
        Option::None
    }
}

impl Ps2Keyboard {
    // Normalize the supported PC keyboard positions to the set-2 event
    // codes already consumed by the seat. Unknown and fake Shift positions
    // in extended sequences never affect the seat's held-modifier state.
    fn push_translated(&mut self, byte: u8) -> Option<KeyboardEvent> {
        const PAUSE: [u8; 5] = [0x1d, 0x45, 0xe1, 0x9d, 0xc5];
        const BASE: [u8; 89] = [
            0, 0x76, 0x16, 0x1e, 0x26, 0x25, 0x2e, 0x36, 0x3d, 0x3e, 0x46, 0x45, 0x4e, 0x55, 0x66,
            0x0d, 0x15, 0x1d, 0x24, 0x2d, 0x2c, 0x35, 0x3c, 0x43, 0x44, 0x4d, 0x54, 0x5b, 0x5a,
            0x14, 0x1c, 0x1b, 0x23, 0x2b, 0x34, 0x33, 0x3b, 0x42, 0x4b, 0x4c, 0x52, 0x0e, 0x12,
            0x5d, 0x1a, 0x22, 0x21, 0x2a, 0x32, 0x31, 0x3a, 0x41, 0x49, 0x4a, 0x59, 0x7c, 0x11,
            0x29, 0x58, 0x05, 0x06, 0x04, 0x0c, 0x03, 0x0b, 0x83, 0x0a, 0x01, 0x09, 0x77, 0x7e,
            0x6c, 0x75, 0x7d, 0x7b, 0x6b, 0x73, 0x74, 0x79, 0x69, 0x72, 0x7a, 0x70, 0x71, 0, 0,
            0x61, 0x78, 0x07,
        ];
        let prefix = core::mem::take(&mut self.prefix);
        if let Prefix::Pause(index) = prefix {
            if PAUSE[index] == byte {
                if index + 1 == PAUSE.len() {
                    return Some(KeyboardEvent::Pause);
                }
                self.prefix = Prefix::Pause(index + 1);
            }
            return None;
        }
        if byte == 0xe0 || byte == 0xe1 {
            if prefix == Prefix::None {
                self.prefix = if byte == 0xe0 {
                    Prefix::Extended
                } else {
                    Prefix::Pause(0)
                };
            }
            return None;
        }
        let extended = prefix == Prefix::Extended;
        let physical = byte & 0x7f;
        let scan = if extended {
            match physical {
                0x1c => 0x5a,
                0x1d => 0x14,
                0x35 => 0x4a,
                0x37 => 0x7c,
                0x38 => 0x11,
                0x47 => 0x6c,
                0x48 => 0x75,
                0x49 => 0x7d,
                0x4b => 0x6b,
                0x4d => 0x74,
                0x4f => 0x69,
                0x50 => 0x72,
                0x51 => 0x7a,
                0x52 => 0x70,
                0x53 => 0x71,
                0x5b => 0x1f,
                0x5c => 0x27,
                0x5d => 0x2f,
                _ => return None,
            }
        } else {
            *BASE.get(usize::from(physical))?
        };
        (scan != 0).then_some(KeyboardEvent::Key {
            scan,
            extended,
            pressed: byte < 0x80,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controller_translation_keeps_letters_releases_and_pause_distinct() {
        let mut keyboard = Ps2Keyboard::new(WireFormat::TranslatedSet1);
        for (byte, scan, pressed) in [
            (0x23, 0x33, true),
            (0xa3, 0x33, false),
            (0x17, 0x43, true),
            (0x1c, 0x5a, true),
        ] {
            assert_eq!(
                keyboard.push(byte),
                Some(KeyboardEvent::Key {
                    scan,
                    extended: false,
                    pressed
                })
            );
        }
        for byte in [0xe0, 0x2a, 0xe0] {
            assert_eq!(keyboard.push(byte), None);
        }
        assert_eq!(
            keyboard.push(0x37),
            Some(KeyboardEvent::Key {
                scan: 0x7c,
                extended: true,
                pressed: true
            })
        );
        for byte in [0xe1, 0x1d, 0x45, 0xe1, 0x9d] {
            assert_eq!(keyboard.push(byte), None);
        }
        assert_eq!(keyboard.push(0xc5), Some(KeyboardEvent::Pause));
        assert_eq!(keyboard.push(0xe0), None);
        keyboard.reset();
        assert_eq!(
            keyboard.push(0x23),
            Some(KeyboardEvent::Key {
                scan: 0x33,
                extended: false,
                pressed: true
            })
        );
    }

    #[test]
    fn distinguishes_make_break_and_extended_keys() {
        let mut keyboard = Ps2Keyboard::default();
        assert_eq!(
            keyboard.push(0x1c),
            Some(KeyboardEvent::Key {
                scan: 0x1c,
                extended: false,
                pressed: true
            })
        );
        assert_eq!(keyboard.push(0xf0), None);
        assert_eq!(
            keyboard.push(0x1c),
            Some(KeyboardEvent::Key {
                scan: 0x1c,
                extended: false,
                pressed: false
            })
        );
        for prefix in [0xe0, 0xf0] {
            assert_eq!(keyboard.push(prefix), None);
        }
        assert_eq!(
            keyboard.push(0x75),
            Some(KeyboardEvent::Key {
                scan: 0x75,
                extended: true,
                pressed: false
            })
        );
    }

    #[test]
    fn pause_print_screen_and_invalid_sequences_do_not_inject_other_keys() {
        let mut keyboard = Ps2Keyboard::default();
        for byte in [0xe0, 0x12, 0xe0] {
            assert_eq!(keyboard.push(byte), None);
        }
        assert_eq!(
            keyboard.push(0x7c),
            Some(KeyboardEvent::Key {
                scan: 0x7c,
                extended: true,
                pressed: true
            })
        );
        for byte in [0xe1, 0x14, 0x77, 0xe1, 0xf0, 0x14, 0xf0] {
            assert_eq!(keyboard.push(byte), None);
        }
        assert_eq!(keyboard.push(0x77), Some(KeyboardEvent::Pause));
        for byte in [0xe1, 0x1c, 0xff, 0xe0, 0xe0, 0xfe] {
            assert_eq!(keyboard.push(byte), None);
        }
        keyboard.push(0xf0);
        keyboard.reset();
        assert!(matches!(
            keyboard.push(0x1c),
            Some(KeyboardEvent::Key { pressed: true, .. })
        ));
    }
}
