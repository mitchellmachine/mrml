use core::{num::NonZeroUsize, task::Poll};

use crate::{CircuitTransport, Error, OutboundStream};

/// Application-level progress for a caller-supplied fixed-size reply buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixedReplyProgress {
    /// The reply is still being read.
    Reading { filled: usize, remaining: usize },
    /// The caller's fixed-size buffer is full.
    Complete,
    /// Clean stream EOF arrived while the reply was incomplete.
    EarlyEof { filled: usize, remaining: usize },
}

/// Read a fixed-size reply from one already-open stream into caller storage.
///
/// Keep this reader across pending steps to preserve the offset and stream
/// binding. When it goes out of scope, the caller can use the buffer and
/// stream again. The caller still validates the reply and drives retirement.
pub struct FixedReply<'a, 'stream, T: CircuitTransport> {
    stream: &'a mut OutboundStream<'stream, T>,
    output: &'a mut [u8],
    filled: usize,
    early_eof: bool,
}

impl<'a, 'stream, T: CircuitTransport> FixedReply<'a, 'stream, T> {
    /// Borrow an open stream and the entire expected reply buffer.
    /// A zero-length reply starts complete.
    pub fn new(stream: &'a mut OutboundStream<'stream, T>, output: &'a mut [u8]) -> Self {
        Self {
            stream,
            output,
            filled: 0,
            early_eof: false,
        }
    }

    /// Observe the last reply progress without polling the stream.
    pub fn progress(&self) -> FixedReplyProgress {
        let filled = self.filled;
        let remaining = self.output.len() - filled;
        if remaining == 0 {
            FixedReplyProgress::Complete
        } else if self.early_eof {
            FixedReplyProgress::EarlyEof { filled, remaining }
        } else {
            FixedReplyProgress::Reading { filled, remaining }
        }
    }

    /// Poll at most one read and consume at most `limit` bytes.
    ///
    /// `Pending` leaves the offset unchanged. A successful partial read returns
    /// `Ready(Reading { .. })`. Completion and early EOF are cached and later
    /// steps return the same progress without driving stream I/O.
    pub fn poll_step(&mut self, limit: NonZeroUsize) -> Result<Poll<FixedReplyProgress>, Error> {
        let progress = self.progress();
        let FixedReplyProgress::Reading { remaining, .. } = progress else {
            return Ok(Poll::Ready(progress));
        };
        let end = self.filled + limit.get().min(remaining);
        match self.stream.poll_read(&mut self.output[self.filled..end])? {
            Poll::Pending => return Ok(Poll::Pending),
            Poll::Ready(0) => self.early_eof = true,
            Poll::Ready(count) => self.filled += count,
        }
        Ok(Poll::Ready(self.progress()))
    }
}
