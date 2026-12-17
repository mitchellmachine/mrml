//! A bounded LF-delimited input buffer for the hosted console fixtures.

use mrml_doors_linux::input::ConsoleRead;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LineStep {
    Complete(usize),
    Partial(usize),
    Full(usize),
    WouldBlock(usize),
    Eof(usize),
    Closed(usize),
}

/// The example's borrowed byte buffer. A complete line includes its LF.
pub(super) struct LineBuffer<'a> {
    storage: &'a mut [u8],
    len: usize,
}

impl<'a> LineBuffer<'a> {
    pub(super) fn new(storage: &'a mut [u8]) -> Option<Self> {
        if storage.is_empty() {
            return None;
        }
        Some(Self { storage, len: 0 })
    }

    pub(super) fn buffered(&self) -> &[u8] {
        &self.storage[..self.len]
    }

    pub(super) fn clear(&mut self) {
        self.len = 0;
    }

    fn boundary(&self) -> Option<LineStep> {
        if self.buffered().ends_with(b"\n") {
            Some(LineStep::Complete(self.len))
        } else if self.len == self.storage.len() {
            Some(LineStep::Full(self.len))
        } else {
            None
        }
    }

    pub(super) fn advance(&mut self, read: impl FnOnce(&mut [u8]) -> ConsoleRead) -> LineStep {
        if let Some(step) = self.boundary() {
            return step;
        }
        // At most one byte enters the buffer, so the next line stays unread.
        match read(&mut self.storage[self.len..self.len + 1]) {
            ConsoleRead::Progress(_) => {
                self.len += 1;
                self.boundary().unwrap_or(LineStep::Partial(self.len))
            }
            ConsoleRead::WouldBlock => LineStep::WouldBlock(self.len),
            ConsoleRead::Eof => LineStep::Eof(self.len),
            ConsoleRead::Closed => LineStep::Closed(self.len),
            ConsoleRead::NoRequest => unreachable!("the line reader offered one byte"),
        }
    }
}
