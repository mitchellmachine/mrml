//! Allocation-free driver input checks shared by the hosted receiver and diagnostic VM.
use super::Sha256;

pub(super) const DESKTOP_5070_TI: (u16, u16, u32) = (0x10de, 0x2c05, 0x030000);

pub(super) fn valid_manifest(target: (u16, u16, u32), record: &[u8], expected: &[u8]) -> bool {
    target == DESKTOP_5070_TI && record == expected
}

pub(super) fn valid_image(bytes: &[u8], size: usize, sha256: &str) -> bool {
    if bytes.len() != size {
        return false;
    }
    let mut image = ImageStream::new(size, sha256);
    bytes.chunks(MAX_CHUNK).all(|chunk| image.push(chunk)) && image.finish()
}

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

fn matches_digest(digest: [u8; 32], sha256: &str) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    sha256.len() == 64
        && digest
            .iter()
            .zip(sha256.as_bytes().as_chunks::<2>().0)
            .all(|(&byte, pair)| *pair == [HEX[(byte >> 4) as usize], HEX[(byte & 15) as usize]])
}

#[cfg(test)]
mod tests {
    use super::*;
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn streamed_member_requires_an_exact_uninterrupted_delivery() {
        let mut incomplete = ImageStream::new(3, ABC);
        assert!(incomplete.push(b"ab"));
        assert!(!incomplete.finish());
        for rejected in [&b""[..], &b"abcd"[..]] {
            let mut stream = ImageStream::new(3, ABC);
            assert!(!stream.push(rejected));
            assert!(!stream.push(b"abc"));
            assert!(!stream.finish());
        }
        let mut oversized = ImageStream::new(MAX_CHUNK + 1, ABC);
        assert!(!oversized.push(&[0; MAX_CHUNK + 1]));
        let mut new_delivery = ImageStream::new(3, ABC);
        assert!(new_delivery.push(b"a") && new_delivery.push(b"bc"));
        assert!(new_delivery.finish());
    }
}
