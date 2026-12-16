//! Bounded UTF-16 argument parsing for synthetic Doors console input.

use core::iter::Peekable;

pub const MAX_COMMAND_LINE_UNITS: usize = 256;
pub const MAX_ARGUMENTS: usize = 16;
const MAX_UTF8_COMMAND_LINE_BYTES: usize = 3 * (MAX_COMMAND_LINE_UNITS - 1) + 1;

const QUOTE: u16 = b'"' as u16;
const BACKSLASH: u16 = b'\\' as u16;

// Parsing operates on code units, without converting or normalizing text.
type Units<'a> = Peekable<core::iter::Copied<core::slice::Iter<'a, u16>>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandLineError {
    TooLong,
    MissingTerminator,
    EmbeddedNul,
    InvalidUtf16,
    MissingProgramName,
    UnclosedQuote,
    TooManyArguments,
}

/// Result of copying hosted command-line text or one parsed argument.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandLineRead {
    /// Required destination units, including the trailing NUL.
    Required(u32),
    /// Text units written, excluding the trailing NUL.
    Written(u32),
}

/// Explicit process ANSI page for the offline command-line fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ProcessAnsiCodePage {
    Utf8 = 65001,
}

impl ProcessAnsiCodePage {
    /// Selects a supported process page from its Windows identifier.
    pub const fn from_id(id: u32) -> Option<Self> {
        match id {
            65001 => Some(Self::Utf8),
            _ => None,
        }
    }
}

/// Caller-owned encoding of the original process string.
pub struct ProcessAnsiCommandLine {
    bytes: [u8; MAX_UTF8_COMMAND_LINE_BYTES],
    len: usize,
}

impl ProcessAnsiCommandLine {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Parsed arguments for the fixture's Microsoft C startup grammar subset.
/// Retains both the exact startup string and the parsed argument units.
pub struct ConsoleCommandLine {
    raw: [u16; MAX_COMMAND_LINE_UNITS],
    raw_len: usize,
    units: [u16; MAX_COMMAND_LINE_UNITS],
    ends: [usize; MAX_ARGUMENTS + 1],
    used: usize,
    count: usize,
}

impl ConsoleCommandLine {
    /// Reads an exact, NUL-terminated buffer of at most 256 UTF-16 code units.
    /// Leading separators, empty program names and unclosed quotes are refused.
    pub fn parse(terminated: &[u16]) -> Result<Self, CommandLineError> {
        if terminated.len() > MAX_COMMAND_LINE_UNITS {
            return Err(CommandLineError::TooLong);
        }
        let Some((&0, text)) = terminated.split_last() else {
            return Err(CommandLineError::MissingTerminator);
        };
        if text.contains(&0) {
            return Err(CommandLineError::EmbeddedNul);
        }
        if core::char::decode_utf16(text.iter().copied()).any(|unit| unit.is_err()) {
            return Err(CommandLineError::InvalidUtf16);
        }

        let mut raw = [0; MAX_COMMAND_LINE_UNITS];
        raw[..terminated.len()].copy_from_slice(terminated);
        let mut parsed = Self {
            raw,
            raw_len: terminated.len(),
            units: [0; MAX_COMMAND_LINE_UNITS],
            ends: [0; MAX_ARGUMENTS + 1],
            used: 0,
            count: 0,
        };
        let mut input = text.iter().copied().peekable();
        let mut quoted = false;
        // The program-name token treats backslashes literally, even before a quote.
        while let Some(unit) = input.next_if(|&unit| quoted || !is_separator(unit)) {
            if unit == QUOTE {
                quoted = !quoted;
            } else {
                parsed.emit(unit, 1)?;
            }
        }
        if quoted {
            return Err(CommandLineError::UnclosedQuote);
        }
        if parsed.used == 0 {
            return Err(CommandLineError::MissingProgramName);
        }
        parsed.finish_argument();

        loop {
            while input.next_if(|&unit| is_separator(unit)).is_some() {}
            if input.peek().is_none() {
                return Ok(parsed);
            }
            if parsed.count == MAX_ARGUMENTS {
                return Err(CommandLineError::TooManyArguments);
            }
            parsed.parse_argument(&mut input)?;
            parsed.finish_argument();
        }
    }

    /// Returns the original code units, including the final NUL.
    pub fn raw_units(&self) -> &[u16] {
        &self.raw[..self.raw_len]
    }

    /// Copies the original UTF-16 command line and its trailing NUL.
    ///
    /// A short destination stays unchanged. The raw string keeps its
    /// original quoting and spacing regardless of the parsed arguments.
    pub fn read_into(&self, destination: &mut [u16]) -> CommandLineRead {
        let raw = self.raw_units();
        let Some(prefix) = destination.get_mut(..raw.len()) else {
            return CommandLineRead::Required(raw.len() as u32);
        };
        prefix.copy_from_slice(raw);
        CommandLineRead::Written((raw.len() - 1) as u32)
    }

    /// Encodes the exact raw string, including the final NUL, for the selected
    /// process ANSI page. The UTF-16 source and parsed arguments stay intact.
    pub fn encode_process_ansi(
        &self,
        code_page: ProcessAnsiCodePage,
    ) -> Result<ProcessAnsiCommandLine, CommandLineError> {
        let mut result = ProcessAnsiCommandLine {
            bytes: [0; MAX_UTF8_COMMAND_LINE_BYTES],
            len: 0,
        };
        match code_page {
            ProcessAnsiCodePage::Utf8 => {
                for scalar in core::char::decode_utf16(self.raw_units().iter().copied()) {
                    let scalar = scalar.map_err(|_| CommandLineError::InvalidUtf16)?;
                    let end = result.len + scalar.len_utf8();
                    let slot = result
                        .bytes
                        .get_mut(result.len..end)
                        .ok_or(CommandLineError::TooLong)?;
                    scalar.encode_utf8(slot);
                    result.len = end;
                }
            }
        }
        Ok(result)
    }

    /// Iterates the UTF-16 arguments without their terminators, starting at argv[0].
    pub fn args(&self) -> impl ExactSizeIterator<Item = &[u16]> + '_ {
        self.ends[..=self.count]
            .windows(2)
            .map(|ends| &self.units[ends[0]..ends[1]])
    }

    /// Copies one parsed argument, with argv[0] at index zero.
    ///
    /// A missing index returns `None`. A present empty argument needs one
    /// unit and writes a NUL with `Written(0)`. Missing and short reads
    /// leave the entire destination untouched.
    pub fn read_argument_into(
        &self,
        index: usize,
        destination: &mut [u16],
    ) -> Option<CommandLineRead> {
        let argument = self.args().nth(index)?;
        Some(match crate::copy_terminated_utf16(argument, destination) {
            Ok(written) => CommandLineRead::Written(written),
            Err(required) => CommandLineRead::Required(required),
        })
    }

    fn parse_argument(&mut self, input: &mut Units<'_>) -> Result<(), CommandLineError> {
        let mut quoted = false;
        loop {
            let mut slashes = 0;
            while input.next_if_eq(&BACKSLASH).is_some() {
                slashes += 1;
            }
            if input.next_if_eq(&QUOTE).is_some() {
                self.emit(BACKSLASH, slashes / 2)?;
                if slashes % 2 == 1 || (quoted && input.next_if_eq(&QUOTE).is_some()) {
                    self.emit(QUOTE, 1)?;
                } else {
                    quoted = !quoted;
                }
            } else {
                self.emit(BACKSLASH, slashes)?;
                let Some(unit) = input.next_if(|&unit| quoted || !is_separator(unit)) else {
                    break;
                };
                self.emit(unit, 1)?;
            }
        }
        if quoted {
            return Err(CommandLineError::UnclosedQuote);
        }
        Ok(())
    }

    fn emit(&mut self, unit: u16, count: usize) -> Result<(), CommandLineError> {
        let end = self.used + count;
        self.units
            .get_mut(self.used..end)
            .ok_or(CommandLineError::TooLong)?
            .fill(unit);
        self.used = end;
        Ok(())
    }

    fn finish_argument(&mut self) {
        self.count += 1;
        self.ends[self.count] = self.used;
    }
}

fn is_separator(unit: u16) -> bool {
    unit == u16::from(b' ') || unit == u16::from(b'\t')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_text(text: &str) -> Result<ConsoleCommandLine, CommandLineError> {
        let mut buffer = [0; MAX_COMMAND_LINE_UNITS];
        let len = text.encode_utf16().count();
        assert!(len < buffer.len());
        for (slot, unit) in buffer.iter_mut().zip(text.encode_utf16()) {
            *slot = unit;
        }
        ConsoleCommandLine::parse(&buffer[..=len])
    }

    fn assert_arguments(text: &str, expected: &[&str]) {
        let parsed = parse_text(text).unwrap();
        assert_eq!(parsed.args().len(), expected.len());
        for (actual, expected) in parsed.args().zip(expected) {
            assert!(actual.iter().copied().eq(expected.encode_utf16()));
        }
    }

    #[test]
    fn preserves_program_token_quoted_arguments_empty_arguments_and_utf16() {
        assert_arguments(
            "\"C:\\fixture folder\\console.exe\"\tplain \"two words\" \"\" \"λ\u{1f642}\" ",
            &[
                r"C:\fixture folder\console.exe",
                "plain",
                "two words",
                "",
                "λ🙂",
            ],
        );
        assert_arguments(
            r#""C:\fixture folder\" next"#,
            &[r"C:\fixture folder\", "next"],
        );
    }

    #[test]
    fn applies_msvc_slash_and_double_quote_rules_after_the_program_name() {
        assert_arguments(
            r#"console.exe one\\two odd\"quote even\\"with space" "say ""hello""" pre" mid "post"#,
            &[
                "console.exe",
                r"one\\two",
                "odd\"quote",
                "even\\with space",
                "say \"hello\"",
                "pre mid post",
            ],
        );
    }

    #[test]
    fn refuses_invalid_framing_text_or_program_tokens() {
        assert_eq!(
            ConsoleCommandLine::parse(&[0x41]).err(),
            Some(CommandLineError::MissingTerminator)
        );
        assert_eq!(
            ConsoleCommandLine::parse(&[0x41, 0, 0]).err(),
            Some(CommandLineError::EmbeddedNul)
        );
        assert_eq!(
            ConsoleCommandLine::parse(&[0xd800, 0]).err(),
            Some(CommandLineError::InvalidUtf16)
        );
        for text in ["", " console.exe", "\"\" next"] {
            assert_eq!(
                parse_text(text).err(),
                Some(CommandLineError::MissingProgramName)
            );
        }
        for text in ["\"console.exe", "console.exe \"open"] {
            assert_eq!(
                parse_text(text).err(),
                Some(CommandLineError::UnclosedQuote)
            );
        }
    }

    #[test]
    fn process_utf8_page_encodes_the_raw_string_and_terminator() {
        let text = "p\t\"\u{e9}\u{1f642}\" ";
        let parsed = parse_text(text).unwrap();
        let page = ProcessAnsiCodePage::from_id(65001).unwrap();
        let encoded = parsed.encode_process_ansi(page).unwrap();
        let (nul, bytes) = encoded.bytes().split_last().unwrap();
        assert_eq!(*nul, 0);
        assert_eq!(bytes, text.as_bytes());
        assert!(parsed.raw_units().iter().copied().eq(text.encode_utf16().chain([0])));
        assert!(parsed.args().nth(1).unwrap().iter().copied().eq("\u{e9}\u{1f642}".encode_utf16()));
    }

    #[test]
    fn process_ansi_refuses_unsupported_pages_and_invalid_utf16_and_bounds_expansion() {
        assert_eq!(ProcessAnsiCodePage::from_id(1252), None);
        assert_eq!(ProcessAnsiCodePage::from_id(0), None);
        assert_eq!(
            ConsoleCommandLine::parse(&[0x70, 0xd800, 0]).err(),
            Some(CommandLineError::InvalidUtf16),
        );
        let mut raw = [0x0800; MAX_COMMAND_LINE_UNITS];
        raw[MAX_COMMAND_LINE_UNITS - 1] = 0;
        let parsed = ConsoleCommandLine::parse(&raw).unwrap();
        let encoded = parsed.encode_process_ansi(ProcessAnsiCodePage::Utf8).unwrap();
        assert_eq!(encoded.bytes().len(), MAX_UTF8_COMMAND_LINE_BYTES);
        let (nul, text) = encoded.bytes().split_last().unwrap();
        assert_eq!(*nul, 0);
        assert!(text.as_chunks::<3>().0.iter().all(|unit| *unit == [0xe0, 0xa0, 0x80]));
    }

    #[test]
    fn enforces_both_fixture_limits_without_truncating_arguments() {
        let mut buffer = [0x61; MAX_COMMAND_LINE_UNITS + 1];
        buffer[MAX_COMMAND_LINE_UNITS - 1] = 0;
        assert_eq!(
            ConsoleCommandLine::parse(&buffer[..MAX_COMMAND_LINE_UNITS])
                .unwrap()
                .args()
                .next()
                .unwrap()
                .len(),
            MAX_COMMAND_LINE_UNITS - 1,
        );
        buffer[MAX_COMMAND_LINE_UNITS - 1] = 0x61;
        buffer[MAX_COMMAND_LINE_UNITS] = 0;
        assert_eq!(
            ConsoleCommandLine::parse(&buffer).err(),
            Some(CommandLineError::TooLong)
        );

        let full = "console.exe a b c d e f g h i j k l m n o";
        assert_eq!(parse_text(full).unwrap().args().len(), MAX_ARGUMENTS);
        assert_eq!(
            parse_text("console.exe a b c d e f g h i j k l m n o p").err(),
            Some(CommandLineError::TooManyArguments),
        );
    }
}
