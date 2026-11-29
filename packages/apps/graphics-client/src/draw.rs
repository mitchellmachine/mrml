//! Application code has no raw syscall, framebuffer or pixel-memory access.
#![forbid(unsafe_code)]
use mrml_interface_graphics_render_v1::{RESPONSE_BYTES, ReplaceOpaqueRequest};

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
    let Ok(cmd) = draw.encode() else {
        return false;
    };
    if !mrml_task_ipc::send(endpoint, provider, &cmd) {
        return false;
    }
    let mut frame = [0; RESPONSE_BYTES];
    let Some(receipt) = mrml_task_ipc::receive(&mut frame) else {
        return false;
    };
    receipt.sender == provider
        && receipt.bytes == frame.len()
        && draw.decode_response(&frame) == Some(Ok(4))
}
