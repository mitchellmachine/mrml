//! Link with the stopped-replacement Config test library and the Linux KVM library.
//! Exercises only pre-device preparation from the exact signed public fixture.
use std::path::PathBuf;
use mrml_kvm::PreparedStoppedWorkloads;

#[test]
fn signed_completed_workloads_prepare_and_withdraw_before_device_access() {
    let public = PathBuf::from(std::env::var_os("MRML_STOPPED_PING_PONG_FIXTURE").unwrap());
    let boot = PathBuf::from(std::env::var_os("MRML_STOPPED_SIGNED_BOOT").unwrap());
    mrml_config::check_completed_pair_constructor(&public, &boot, |pair, refuse| {
        let expected = pair.members().each_ref().map(|member| (member.ram(), 3usize));
        PreparedStoppedWorkloads::with_completed(pair, |prepared| {
            assert_eq!(prepared.workload_pages(), expected);
            if refuse { Err(()) } else { Ok(()) }
        }).expect("both native workload images must be prepared before inspection")
    });
}
