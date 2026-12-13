//! Bounded incremental verification of one firmware image.
use super::{Sha256, matches_digest};

pub(super) const MAX_CHUNK: usize = 16 * 1024;

/// A stream belongs to one receiving endpoint instance and one pinned role.
pub(super) struct ImageStream<'a> {
    remaining: usize,
    expected: &'a str,
    digest: Option<Sha256>,
}

impl<'a> ImageStream<'a> {
    pub(super) fn new(size: usize, expected: &'a str) -> Self {
        Self {
            remaining: size,
            expected,
            digest: Some(Sha256::new()),
        }
    }

    pub(super) fn push(&mut self, bytes: &[u8]) -> bool {
        if bytes.is_empty() || bytes.len() > MAX_CHUNK || bytes.len() > self.remaining {
            self.digest = None;
            return false;
        }
        let Some(digest) = self.digest.as_mut() else {
            return false;
        };
        digest.update(bytes);
        self.remaining -= bytes.len();
        true
    }

    pub(super) fn finish(self) -> bool {
        self.remaining == 0
            && self
                .digest
                .is_some_and(|digest| matches_digest(digest.finalize(), self.expected))
    }
}
