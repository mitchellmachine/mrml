//! Link fixture for a freestanding caller of the portable Tor example.
//!
//! A hosted test checks the same caller-owned buffers. The freestanding
//! symbol is a link entry for a loader that supplies a valid x86-64 C ABI
//! stack. Its result stays in memory and the entry parks after the call.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

fn receive_replies(replies: &mut [[u8; 4]; 2], output: &mut [[u8; 4]; 2]) {
    tor_bounded_consumer_loop::consumer_loop::run_with_buffers(replies, output);
}

#[cfg(not(any(target_os = "none", test)))]
fn main() {
    tor_bounded_consumer_loop::local_queue::run();
    let mut replies = [[0; 4]; 2];
    let mut output = [[0; 4]; 2];
    receive_replies(&mut replies, &mut output);
    println!(
        "{} {}",
        core::str::from_utf8(&output[0]).unwrap(),
        core::str::from_utf8(&output[1]).unwrap()
    );
}

#[cfg(target_os = "none")]
// SAFETY: The isolated native fixture supplies the linker's sole _start symbol.
#[unsafe(export_name = "_start")]
extern "C" fn tor_fixture_entry() -> ! {
    let mut replies = [[0; 4]; 2];
    let mut output = [[0; 4]; 2];
    receive_replies(&mut replies, &mut output);
    core::hint::black_box(output);
    park();
}

#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    park();
}

#[cfg(target_os = "none")]
fn park() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn caller_buffers_receive_both_drained_replies() {
        let mut replies = [[0xa5; 4]; 2];
        let mut output = [[0x5a; 4]; 2];
        super::receive_replies(&mut replies, &mut output);
        assert_eq!(output, [*b"slow", *b"fast"]);
    }
}
