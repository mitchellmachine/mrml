//! Compile this fixture to metadata to check the Linux personality values.

#![no_std]
#![forbid(unsafe_code)]

use mrml_doors_linux::{LinuxTermination, LinuxWaitStatus, SignalNumber};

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

const _: () = {
    assert!(matches!(
        LinuxWaitStatus::from_raw(0),
        Some(LinuxWaitStatus::Terminated(LinuxTermination::Exited(0)))
    ));
    assert!(matches!(
        LinuxWaitStatus::from_raw(0x8f00),
        Some(LinuxWaitStatus::Terminated(LinuxTermination::Exited(143)))
    ));
    assert!(matches!(
        LinuxWaitStatus::from_raw(0x000f),
        Some(LinuxWaitStatus::Terminated(LinuxTermination::Signaled(signal))) if signal.get() == 15
    ));
    assert!(matches!(
        LinuxWaitStatus::from_raw(0x008b),
        Some(LinuxWaitStatus::Terminated(LinuxTermination::Signaled(signal))) if signal.get() == 11
    ));
    assert!(matches!(
        LinuxWaitStatus::from_raw(0x137f),
        Some(LinuxWaitStatus::Stopped(signal)) if signal.get() == 19
    ));
    assert!(matches!(
        LinuxWaitStatus::from_raw(0xffff),
        Some(LinuxWaitStatus::Continued)
    ));
    assert!(LinuxWaitStatus::from_raw(0x0080).is_none());
    assert!(LinuxWaitStatus::from_raw(0x0001_057f).is_none());
};
