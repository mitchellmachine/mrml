//! Single-entry freestanding diagnostic. The current entry supplies None.
//! A future in-app file client supplies a borrowed backing after admission.
use mrml_model_cpu::extent::Backing;
use mrml_model_cpu::mixed_one::{Inputs, ORACLE_BYTES, Workspace, run};

const CASES: &[u8; 6 * ORACLE_BYTES] = include_bytes!(env!("MRML_ZIPFORMER_ORACLE"));
// Retain only the 500 synthetic Mixed 1 reference scores in this image.
const REFERENCE: [u8; ORACLE_BYTES] = CASES.as_chunks::<ORACLE_BYTES>().0[1];

pub(super) struct ModelHandoff<'a> {
    pub backing: &'a mut dyn Backing,
}

pub(super) extern "sysv64" fn check(
    workspace: &mut Workspace,
    file: Option<&mut ModelHandoff<'_>>,
) -> bool {
    let mut inputs = file.map(|file| Inputs {
        model: &mut *file.backing,
        oracle: &REFERENCE,
    });
    run(inputs.as_mut(), workspace).is_ok()
}
