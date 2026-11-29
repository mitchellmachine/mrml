//! Diagnostic client VM. Its only data mapping is the projected queue page.
#![no_std]
#![no_main]
mod mailbox;
use mrml_interface_graphics_render_v1::{RESPONSE_BYTES, ReplaceOpaqueError, ReplaceOpaqueRequest};

#[unsafe(no_mangle)]
extern "efiapi" fn efi_main() -> ! {
    for (rgb, expected) in [
        (0x12ab34, Ok(4)),
        (0xff3300, Err(ReplaceOpaqueError::PermissionDenied)),
    ] {
        let draw = ReplaceOpaqueRequest {
            x: 1,
            y: 0,
            width: 2,
            height: 2,
            rgb,
        };
        mailbox::publish(&draw.encode().unwrap());
        mailbox::yield_to_runner();
        assert_eq!(
            draw.decode_response(&mailbox::receive::<RESPONSE_BYTES>()),
            Some(expected)
        );
    }
    // The final HLT follows validation of both completions.
    mailbox::yield_to_runner();
    panic!()
}
