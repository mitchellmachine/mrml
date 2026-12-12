#![no_std]
#![forbid(unsafe_code)]

//! Ownership contract for a single Network-admitted updater stream.
//! Network retains the stream selection until fenced I/O has drained.
pub mod circuit;
pub mod guest;

use core::num::NonZeroU64;

/// Local provider labels. Only the provider can attest to their association
/// with an actual circuit, operation and scratch slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamOperation {
    pub provider_generation: NonZeroU64,
    pub stream: NonZeroU64,
    pub operation: NonZeroU64,
    pub scratch: NonZeroU64,
}

pub struct UpdateStreamLease<S, B> {
    operation: StreamOperation,
    stream: S,
    binding: B,
}

impl<S, B> UpdateStreamLease<S, B> {
    pub fn operation(&self) -> StreamOperation {
        self.operation
    }

    pub fn binding(&self) -> &B {
        &self.binding
    }

    pub fn into_stream(self) -> S {
        self.stream
    }
}
