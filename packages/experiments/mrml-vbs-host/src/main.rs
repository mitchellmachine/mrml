#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

#[cfg(not(test))]
mod runtime;

mrml_runtime::mrml_entrypoint!(runtime::application_main);
