//! Application code has no raw syscall, framebuffer or pixel-memory access.
#![forbid(unsafe_code)]
use mrml_interface_graphics_render_v1::{ReplaceOpaqueRequest, ready};

pub fn run(endpoint: u64, provider: u64) -> bool {
    if endpoint >> 32 == 0 || provider >> 32 == 0 {
        return false;
    }
    let draw = ReplaceOpaqueRequest {
        x: 1,
        y: 0,
        width: 2,
        height: 2,
        rgb: 0x12ab34,
    };
    let mut results = [Ok(0)];
    ready::exchange(&[draw], &mut results, |request, reply| {
        if !mrml_task_ipc::send(endpoint, provider, request) {
            return None;
        }
        let receipt = mrml_task_ipc::receive(reply)?;
        (receipt.sender == provider).then_some(receipt.bytes)
    })
    .is_ok()
        && results == [Ok(4)]
}
