/// Best-effort erasure for initialized bytes owned by the caller. Volatile
/// stores prevent ordinary dead-store elimination, not copies or system traces.
#[inline(never)]
pub(crate) fn erase_bytes(buffer: &mut [u8]) {
    for byte in buffer {
        // SAFETY: Each byte is initialized, aligned and exclusively borrowed.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
