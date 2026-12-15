#![no_std]
//! Gitd application policy, independent of the hosted server and transport implementation.

mod gitd_auth;
mod gitd_edge;
mod gitd_resource;
mod offline_pack_space;
pub mod offline_pack_plan;

pub use gitd_auth::*;
pub use gitd_edge::*;
pub use gitd_resource::*;
