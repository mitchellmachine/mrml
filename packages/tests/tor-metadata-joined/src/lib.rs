#![forbid(unsafe_code)]
//! Socket-free TLS, Network lease retirement, and Config metadata verification.

// Compile the service source against the restricted fixture TLS profile so
// both sides use the same origin-policy type. The service package keeps its
// ordinary TLS dependency.
#[cfg(test)]
#[path = "../../../services/tor-metadata/src/handoff.rs"]
pub mod handoff;
#[cfg(test)]
#[path = "../../../services/tor-metadata/src/intake.rs"]
mod intake;
#[cfg(test)]
pub use intake::{ReadError, TorMetadataService};
#[cfg(test)]
use mrml_kernel::{CapabilitySpace, ObjectId};

#[cfg(test)]
mod joined;
