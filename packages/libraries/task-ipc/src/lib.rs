//! Synchronous, zero-capability-transfer operations for an x86-64 MRML CPL3
//! task. Only the MRML guest kernel may install this trap gate and launch ABI.
#![no_std]
use core::{arch::asm, num::NonZeroU64};

pub struct Receipt {
    pub sender: u64,
    pub bytes: usize,
}

/// Endpoint-aware receipt. The endpoint is a kernel-recorded object identity
/// for this delivery. It carries no capability rights.
pub struct EndpointReceipt {
    pub endpoint: NonZeroU64,
    pub sender: u64,
    pub bytes: usize,
}

fn call(op: u64, a: u64, b: u64, c: u64, n: u64) -> (u64, u64, u64, u64, u64) {
    let (status, length, count, sender, endpoint);
    // SAFETY: typed callers keep every input/output slice live for this
    // synchronous trap and offer no capability arrays. The MRML kernel checks
    // its userspace pointers, lengths, live task and capability table on use.
    unsafe {
        asm!("int 0x80", inlateout("rax") op => status, in("rdi") a, in("rsi") b,
             inlateout("rdx") c => length, inlateout("r10") n => count,
             inlateout("r8") 0u64 => sender, inlateout("r9") 0u64 => endpoint, options(nostack))
    }
    (status, length, count, sender, endpoint)
}

pub fn send(endpoint: u64, peer: u64, bytes: &[u8]) -> bool {
    call(4, endpoint, peer, bytes.as_ptr() as u64, bytes.len() as u64).0 == 0
}

pub fn receive(bytes: &mut [u8]) -> Option<Receipt> {
    let (status, len, count, sender, _) = call(5, bytes.as_mut_ptr() as u64, bytes.len() as u64, 0, 0);
    (status == 0 && count == 0 && sender >> 32 != 0 && len <= bytes.len() as u64).then_some(
        Receipt {
            sender,
            bytes: len as usize,
        },
    )
}

/// Receives one message with its authenticated endpoint. Older kernels refuse
/// this operation. A refused or malformed completion yields no receipt.
pub fn receive_with_endpoint(bytes: &mut [u8]) -> Option<EndpointReceipt> {
    let (status, len, count, sender, endpoint) =
        call(15, bytes.as_mut_ptr() as u64, bytes.len() as u64, 0, 0);
    if status != 0 || count != 0 || sender >> 32 == 0 || len > bytes.len() as u64 {
        return None;
    }
    Some(EndpointReceipt {
        endpoint: NonZeroU64::new(endpoint)?,
        sender,
        bytes: len as usize,
    })
}

pub fn authorize_exact(capability: u64, object: u64, rights: u16) -> bool {
    call(6, capability, object, u64::from(rights), 0).0 == 0
}
pub fn write_buffer(capability: u64, offset: usize, bytes: &[u8]) -> bool {
    call(
        8,
        capability,
        offset as u64,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
    )
    .0 == 0
}

pub fn exit() -> ! {
    call(3, 0, 0, 0, 0);
    fault()
}
pub fn fault() -> ! {
    // SAFETY: UD2 raises a task-local fault if the kernel returns from exit or
    // this one-shot application cannot validate its response.
    unsafe { asm!("ud2", options(noreturn, nomem, nostack)) }
}
