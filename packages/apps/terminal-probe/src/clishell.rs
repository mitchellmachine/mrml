//! Fixed-size line shell. Only the built-in echo command is recognized.

use crate::Key;

const LIMIT: usize = 32;
const UNKNOWN: [char; 15] = [
    'U', 'N', 'K', 'N', 'O', 'W', 'N', ' ', 'C', 'O', 'M', 'M', 'A', 'N', 'D',
];

/// Only messages generated from this closed vocabulary may cross the
/// ordinary reader boundary. A private command, argument or prompt cannot
/// enter the buffer, including through echo or an unknown command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PublicLine {
    Ready = 1,
    Help = 2,
    Private = 3,
}

impl PublicLine {
    pub fn text(self) -> &'static str {
        match self {
            Self::Ready => "Shell ready",
            Self::Help => "Commands: status, help, echo",
            Self::Private => "Private output",
        }
    }
}

pub struct CliShell {
    history: [PublicLine; 6],
    retained: usize,
    sequence: u64,
    input: [char; LIMIT],
    input_len: usize,
    output: [char; LIMIT],
    output_len: usize,
}

impl Default for CliShell {
    fn default() -> Self {
        Self::new()
    }
}

impl CliShell {
    pub const fn new() -> Self {
        Self {
            history: [PublicLine::Private; 6],
            retained: 0,
            sequence: 0,
            input: [' '; LIMIT],
            input_len: 0,
            output: [' '; LIMIT],
            output_len: 0,
        }
    }

    /// Current editable command line, without the prompt.
    pub fn input(&self) -> &[char] {
        &self.input[..self.input_len]
    }

    /// Most recent command output, without the implicit line break.
    pub fn output(&self) -> &[char] {
        &self.output[..self.output_len]
    }

    /// Oldest to newest. The cursor refers only to the public review line.
    pub fn public_history(&self) -> (u64, &[PublicLine]) {
        (self.sequence, &self.history[..self.retained])
    }

    pub fn key(&mut self, key: Key) {
        match key {
            Key::Text(ch) if (' '..='~').contains(&ch) && self.input_len < LIMIT => {
                self.input[self.input_len] = ch;
                self.input_len += 1;
            }
            Key::Backspace if self.input_len != 0 => {
                self.input_len -= 1;
                self.input[self.input_len] = ' ';
            }
            Key::Enter => self.submit(),
            _ => {}
        }
    }

    fn submit(&mut self) {
        let line = &self.input[..self.input_len];
        self.output.fill(' ');
        self.output_len = 0;
        let mut public = PublicLine::Private;
        if let Some(start) = line.iter().position(|&ch| ch != ' ') {
            let line = &line[start..];
            let end = line.iter().position(|&ch| ch == ' ').unwrap_or(line.len());
            let (command, rest) = line.split_at(end);
            let echo = command.len() == 4
                && command
                    .iter()
                    .map(char::to_ascii_lowercase)
                    .eq(['e', 'c', 'h', 'o']);
            public = if rest.is_empty() && command.iter().copied().eq("status".chars()) {
                PublicLine::Ready
            } else if rest.is_empty() && command.iter().copied().eq("help".chars()) {
                PublicLine::Help
            } else {
                PublicLine::Private
            };
            let mut built_in = [' '; LIMIT];
            let result = if public != PublicLine::Private {
                let text = public.text();
                for (dest, byte) in built_in.iter_mut().zip(text.bytes()) {
                    *dest = char::from(byte);
                }
                &built_in[..text.len()]
            } else if echo {
                // There are no expansions, escapes, flags, operators, or external
                // commands: the remainder of the line is just printable text.
                let first = rest.iter().position(|&ch| ch != ' ').unwrap_or(rest.len());
                &rest[first..]
            } else {
                &UNKNOWN[..]
            };
            self.output_len = result.len();
            self.output[..self.output_len].copy_from_slice(result);
        }
        if self.retained == self.history.len() {
            self.history.rotate_left(1);
        } else {
            self.retained += 1;
        }
        self.history[self.retained - 1] = public;
        self.sequence = self.sequence.saturating_add(1);
        self.input.fill(' ');
        self.input_len = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::string::String;

    fn type_line(shell: &mut CliShell, line: &str) {
        for ch in line.chars() {
            shell.key(Key::Text(ch));
        }
    }

    #[test]
    fn only_echo_executes_and_treats_arguments_as_text() {
        let mut shell = CliShell::new();
        type_line(&mut shell, " ECHO   a | b; $x > y");
        assert!(shell.output().is_empty());
        shell.key(Key::Enter);
        assert_eq!(shell.output().iter().collect::<String>(), "a | b; $x > y");
        assert!(shell.input().is_empty());
        type_line(&mut shell, "echoes hello");
        shell.key(Key::Enter);
        assert_eq!(shell.output(), UNKNOWN);
        type_line(&mut shell, "echo");
        shell.key(Key::Enter);
        assert!(shell.output().is_empty());
    }

    #[test]
    fn line_length_ascii_and_edits_are_bounded() {
        let mut shell = CliShell::new();
        shell.key(Key::Backspace);
        type_line(&mut shell, "é\n\u{1b}echo ");
        for _ in 0..100 {
            shell.key(Key::Text('x'));
        }
        assert_eq!(shell.input().len(), LIMIT);
        shell.key(Key::Backspace);
        shell.key(Key::Text('y'));
        shell.key(Key::Enter);
        assert_eq!(&shell.output()[..26], &['x'; 26]);
        assert_eq!(shell.output()[26], 'y');
        shell.key(Key::Enter);
        assert!(shell.output().is_empty());
    }
}
