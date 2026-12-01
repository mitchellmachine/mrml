#![no_main]
#![no_std]

use core::arch::global_asm;
#[cfg(feature = "smollm-head")]
mod head;
#[cfg(feature = "smollm-head")]
use head::matches as check_fixture;
#[cfg(feature = "zipformer-joiner")]
mod joiner;
#[cfg(feature = "zipformer-joiner")]
use joiner::matches as check_fixture;
#[cfg(feature = "reader-scratch")]
mod scratch;
#[cfg(feature = "reader-scratch")]
use scratch::check as check_fixture;
#[cfg(feature = "original-joiner")]
mod mixed_one;
#[cfg(feature = "original-joiner")]
use mixed_one::check as check_fixture;
#[cfg(not(any(
    feature = "smollm-head",
    feature = "zipformer-joiner",
    feature = "reader-scratch",
    feature = "original-joiner"
)))]
extern "sysv64" fn check_fixture() -> bool {
    true
}

// This image is an ordinary application payload, not a service and not a UEFI
// loader. Its PE entry uses only the MRML task syscall boundary. Operation 3
// requests termination; no metadata or image byte grants the operation.
#[cfg(feature = "reader-scratch")]
const WORKSPACE_BYTES: usize = core::mem::size_of::<scratch::Workspace>();
#[cfg(feature = "original-joiner")]
const WORKSPACE_BYTES: usize = core::mem::size_of::<mrml_model_cpu::mixed_one::Workspace>();
#[cfg(not(any(feature = "reader-scratch", feature = "original-joiner")))]
const WORKSPACE_BYTES: usize = 0;
global_asm!(
    r#"
        .section .text$a,"xr"
        .global efi_main
    efi_main:
        // Ensure the signed probe actually uses a relocated absolute address.
        // RIP-relative address formation alone would not check DIR64 fixups.
        lea rax, [rip + efi_main]
        cmp rax, [rip + .Labsolute_entry]
        jne .Ltrap
        push rax
        pop rdi
        cmp rax, rdi
        jne .Ltrap
        .if {check_enabled}
        and rsp, -16
        .if {scratch}
        // The single application entry exclusively lends the zero-fill image
        // region to Rust for this call. No stack-sized workspace temporary.
        lea rdi, [rip + .Lreader_workspace]
        .if {original_joiner}
        // None: this launcher provides no authenticated file handoff.
        // The nullable reference is never sourced from a launch register.
        xor esi, esi
        .else
        mov rsi, rsp
        .endif
        .endif
        call {check}
        test al, al
        jz .Ltrap
        .endif
        mov rax, 3
        xor rdi, rdi
        xor rsi, rsi
        xor rdx, rdx
        xor r10, r10
        xor r8, r8
        xor r9, r9
        int 0x80
    .Ltrap:
        ud2
        .section .rdata,"dr"
        .balign 8
    .Labsolute_entry:
        .quad efi_main
        .if {scratch}
        .section .bss,"bw"
        .balign 4096
    .Lreader_workspace:
        .zero {workspace_bytes}
        .endif
    "#, check_enabled = const cfg!(any(feature = "smollm-head", feature = "zipformer-joiner", feature = "reader-scratch", feature = "original-joiner")) as u8,
    scratch = const cfg!(any(feature = "reader-scratch", feature = "original-joiner")) as u8,
    original_joiner = const cfg!(feature = "original-joiner") as u8,
    workspace_bytes = const WORKSPACE_BYTES, check = sym check_fixture
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
