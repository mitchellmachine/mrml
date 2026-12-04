#![no_std]
#![forbid(unsafe_code)]

//! Ownership contract for a single Network-admitted updater stream.
//! Issuance requires a future Network provider that fences I/O and drains retirement.
pub struct UpdateStreamLease<S, B> {
    stream: S,
    binding: B,
}

impl<S, B> UpdateStreamLease<S, B> {
    pub fn binding(&self) -> &B {
        &self.binding
    }

    pub fn into_stream(self) -> S {
        self.stream
    }
}