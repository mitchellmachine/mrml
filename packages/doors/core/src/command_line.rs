//! Bounded UTF-16 argument parsing for synthetic Doors console input.

use core::iter::Peekable;

pub const MAX_COMMAND_LINE_UNITS: usize = 256;
pub const MAX_ARGUMENTS: usize = 16;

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

    /// Iterates the UTF-16 arguments without their terminators, starting at argv[0].
    pub fn args(&self) -> impl ExactSizeIterator<Item = &[u16]> + '_ {
        self.ends[..=self.count]
            .windows(2)
            .map(|ends| &self.units[ends[0]..ends[1]])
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
