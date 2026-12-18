#![no_std]

mod activation;
mod admission;
mod component_launch;
mod component_resolution;
mod core;
mod interface_catalog;
mod release;
mod runtime_inventory;
mod system_generation;
mod system_release;

pub use activation::*;
pub use admission::*;
pub use component_launch::*;
pub use component_resolution::*;
pub use core::*;
pub use interface_catalog::*;
pub use release::*;
pub use runtime_inventory::*;
pub use system_generation::*;
pub use system_release::*;
mod online_statement;
pub use online_statement::{ONLINE_STATEMENT_PREFIX, StatementError, UnverifiedUpdateStatement};

#[cfg(test)]
mod gigafs_boot_source_fixture;
