//! Private, fixed-capacity immutable backing held by one Storage provider.
//!
//! This is byte custody only. A mounted provider must still prove that its
//! original admitted session supplies these exact bytes before it can use the
//! backing for a file or application read.

use core::ptr;

pub(crate) const MAX_PROVIDER_OWNED_BYTES: usize = 1024 * 1024;

pub(crate) struct ProviderOwnedGeneration<const N: usize> {
    bytes: [u8; N],
    generation: u64,
}

/// A noncopyable read of one original owner. Safe Rust prevents replacing the
/// backing while this borrow or a view derived from its bytes is live.
pub(crate) struct ProviderGenerationRead<'a, const N: usize> {
    owner: &'a ProviderOwnedGeneration<N>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProviderGenerationReadError {
    InvalidBlock,
}

impl<const N: usize> ProviderOwnedGeneration<N> {
    pub(crate) fn new(bytes: [u8; N]) -> Result<Self, [u8; N]> {
        if N == 0 || N > MAX_PROVIDER_OWNED_BYTES {
            return Err(bytes);
        }
        Ok(Self {
            bytes,
            generation: 1,
        })
    }

    /// On generation exhaustion the original owner and proposed replacement
    /// both remain with their callers. No borrow can coexist with this write.
    pub(crate) fn replace(&mut self, bytes: [u8; N]) -> Result<(), [u8; N]> {
        let Some(next) = self.generation.checked_add(1) else {
            return Err(bytes);
        };
        self.bytes = bytes;
        self.generation = next;
        Ok(())
    }

    pub(crate) fn read(&self) -> ProviderGenerationRead<'_, N> {
        ProviderGenerationRead { owner: self }
    }
}

impl<const N: usize> ProviderGenerationRead<'_, N> {
    pub(crate) const fn generation(&self) -> u64 {
        self.owner.generation
    }

    pub(crate) fn same_owner(&self, other: &ProviderOwnedGeneration<N>) -> bool {
        ptr::eq(self.owner, other)
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.owner.bytes
    }

    pub(crate) fn read_block(
        &self,
        block: u64,
        block_bytes: usize,
        output: &mut [u8],
    ) -> Result<(), ProviderGenerationReadError> {
        output.fill(0);
        if block_bytes == 0 || output.len() != block_bytes || !N.is_multiple_of(block_bytes) {
            return Err(ProviderGenerationReadError::InvalidBlock);
        }
        let start = usize::try_from(block)
            .ok()
            .and_then(|index| index.checked_mul(block_bytes))
            .ok_or(ProviderGenerationReadError::InvalidBlock)?;
        let end = start
            .checked_add(block_bytes)
            .ok_or(ProviderGenerationReadError::InvalidBlock)?;
        let source = self
            .owner
            .bytes
            .get(start..end)
            .ok_or(ProviderGenerationReadError::InvalidBlock)?;
        output.copy_from_slice(source);
        Ok(())
    }
}
