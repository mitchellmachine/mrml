//! Compile this fixture to metadata to check the Linux personality values.

#![no_std]
#![forbid(unsafe_code)]

use mrml_doors_linux::{LinuxTermination, SignalNumber};

const TERMINATION_SIGNAL: SignalNumber = match SignalNumber::new(15) {
    Some(signal) => signal,
    None => panic!("expected a valid signal number"),
};

const _: () = {
    let exited = LinuxTermination::Exited(143);
    let signaled = LinuxTermination::Signaled(TERMINATION_SIGNAL);

    assert!(matches!(exited, LinuxTermination::Exited(143)));
    assert!(matches!(
        signaled,
        LinuxTermination::Signaled(signal) if signal.get() == 15
    ));
    assert!(SignalNumber::new(0).is_none());
    assert!(SignalNumber::new(1).is_some());
    assert!(SignalNumber::new(64).is_some());
    assert!(SignalNumber::new(65).is_none());
};
