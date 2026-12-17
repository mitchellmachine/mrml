#![no_std]

// Hosted tools include these modules directly. Keep their alloc-backed code
// available to the test harness without linking it into the runtime library.
#[cfg(test)]
pub mod coordination;
#[cfg(test)]
pub mod edit_batch;
#[path = "worker_policy.rs"]
pub mod coding_policy;
pub mod modes;

#[cfg(feature = "runtime")]
pub mod model_locator;

#[cfg(feature = "runtime")]
pub mod agent;
#[cfg(feature = "runtime")]
pub mod client;
#[cfg(feature = "runtime")]
pub mod config;
#[cfg(feature = "runtime")]
pub mod hf;
#[cfg(feature = "runtime")]
pub mod inference_client;
#[cfg(feature = "runtime")]
pub mod response_metadata;
#[cfg(feature = "runtime")]
pub mod rules;
#[cfg(feature = "runtime")]
pub mod tool_call;

#[cfg(feature = "runtime")]
pub use mrml_tools as tools;
#[cfg(feature = "runtime")]
pub use mrml_tools::{diff, encoding};
#[cfg(feature = "runtime")]
pub use mrml_tools::{fs_walk, markdown, platform};

#[cfg(feature = "runtime")]
pub use agent::MrmlAgent;
#[cfg(feature = "runtime")]
pub use config::Config;
pub use modes::{AgentMode, BackendChoice};

#[cfg(feature = "cuda")]
pub fn clear_cuda_allocation_pool() {
    mrml_model::clear_cuda_allocation_pool();
}

#[cfg(feature = "runtime")]
pub use mrml_model::mrml_tensor::gpt_oss::{
    Backend as GptOssBackend, ChatSession as GptOssChat, run_text as run_gpt_oss_text,
    run_text_with_backend as run_gpt_oss_text_with_backend,
};
