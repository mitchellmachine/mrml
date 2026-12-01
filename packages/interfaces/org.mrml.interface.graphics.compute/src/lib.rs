#![no_std]
#![forbid(unsafe_code)]
#[path = "../1.rs"]
mod generated;
pub use generated::*;
mod frame;
pub use frame::{ComputeCall, ComputeReply, REPLY_BYTES};

/// Backend that produced the collected scalar.
pub const BACKEND_CPU: u32 = 1;
pub const BACKEND_GPU: u32 = 2;

pub const REASON_CPU_ONLY: u32 = 1;
pub const REASON_UNKNOWN_LATENCY: u32 = 2;
pub const REASON_LOWER_LATENCY: u32 = 3;
pub const REASON_DEADLINE: u32 = 4;
pub const REASON_DEADLINE_MISS: u32 = 5;
pub const REASON_HYSTERESIS: u32 = 6;
pub const REASON_SESSION_PINNED: u32 = 7;
