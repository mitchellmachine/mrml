//! Hosted checks of the pinned SmolLM2 model and its first gate projection.
#![no_std]
#![cfg_attr(not(test), no_main)]

mod command_matcher;

#[cfg(not(test))]
mod runtime;

mrml_runtime::mrml_entrypoint!(runtime::application_main);
