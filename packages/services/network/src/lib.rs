#![cfg_attr(target_os = "uefi", no_std)]
#![forbid(unsafe_code)]

//! Network stream custody and native request dispatch.

pub mod guest_dispatch;
pub mod guest_update;

#[cfg(not(target_os = "uefi"))]
mod hosted;
#[cfg(not(target_os = "uefi"))]
pub use hosted::*;
