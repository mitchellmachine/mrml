//! Workspace for the verified reader's page and four SHA-256 index entries.
use core::hint::black_box;
use mrml_model_cpu::extent::{Digest, PAGE_BYTES};

#[repr(C)]
pub(super) struct Workspace {
    page: [u8; PAGE_BYTES],
    index: [Digest; 4],
}

/// The signed image owns a single zero-filled workspace. Check every byte
/// across its image pages and the independent digest slots before normal exit.
pub(super) extern "sysv64" fn check(workspace: &mut Workspace, stack_top: usize) -> bool {
    let start = core::ptr::from_mut(workspace).addr();
    let end = start + core::mem::size_of::<Workspace>();
    if !start.is_multiple_of(4096)
        || !(end <= stack_top - 32768 || start >= stack_top)
        || workspace.page.iter().any(|&v| v != 0)
        || workspace.index != [[0; 32]; 4]
    {
        return false;
    }
    for (i, byte) in workspace.page.iter_mut().enumerate() {
        *byte = pattern(i);
    }
    for (i, digest) in workspace.index.iter_mut().enumerate() {
        digest.fill(0xa0 + i as u8);
    }
    let w = black_box(workspace);
    let valid = w.page.iter().enumerate().all(|(i, &v)| v == pattern(i))
        && w.index
            .iter()
            .enumerate()
            .all(|(i, d)| *d == [0xa0 + i as u8; 32]);
    w.page.fill(0);
    w.index.fill([0; 32]);
    black_box(w);
    valid
}

fn pattern(i: usize) -> u8 {
    (i ^ (i >> 8) ^ (i >> 12) ^ 0x5a) as u8
}
