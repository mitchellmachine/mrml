//! Link with the stopped-replacement Config test library and the Linux KVM library.
//! The native case is ignored by default and requires the authenticated two-worker fixture.
use std::path::PathBuf;
use mrml_kvm::PreparedStoppedWorkloads;

// The parent selects each worker by its exact name in this executable.
// These entries run only when spawned by the fixture with its checked session.
mod hosted_recovery_probe {
    pub mod broker_fixture {
        pub mod linux {
            pub mod driver {
                pub mod stopped {
                    #[test]
                    #[ignore = "private broker process of the signed stopped fixture"]
                    fn journal_worker() { mrml_config::fixture_journal_worker(); }

                    #[test]
                    #[ignore = "private Config process of the signed stopped fixture"]
                    fn config_worker() { mrml_config::fixture_config_worker(); }

                    #[test]
                    #[ignore = "private recovery process of the signed stopped fixture"]
                    fn placement_request_worker() { mrml_config::fixture_placement_request_worker(); }
                }
            }
        }
    }
}

/// Records success only after both authenticated slots have been removed.
struct SlotReceiver<'a>(&'a mut bool);

impl mrml_config::FixtureWorkloadReceiver for SlotReceiver<'_> {
    fn receive<C>(
        self,
        owner: mrml_config::RecoveredStoppedWorkloads<C>,
    ) -> Result<(), mrml_config::FixtureWorkloadError<C>> {
        use mrml_config::FixtureWorkloadError::{Backend, BeforeRegistration};

        let pair = mrml_kvm::PreparedWorkloadSlots::from_recovered(owner)
            .map_err(|(error, recovered)| BeforeRegistration {
                error: std::io::Error::other(format!("prepare: {error:?}")),
                recovered,
            })?;
        // Recovery has consumed its one-use permit and reaped both workers.
        let system = match mrml_kvm::KvmSystem::open() {
            Ok(system) => system,
            Err(error) => return Err(BeforeRegistration {
                error: std::io::Error::other(format!("open KVM: {error:?}")),
                recovered: pair.return_unregistered(),
            }),
        };
        match system.with_recovered_workload_slots(pair, |[ping, pong]| {
            if ping.service().domain() == pong.service().domain()
                || ping.staging_object() == pong.staging_object()
                || ping.guest_ram() == pong.guest_ram()
                || ping.vcpu() == pong.vcpu()
            {
                return Err(mrml_kvm::KvmError::InvalidMapping);
            }
            Ok(())
        }) {
            Ok(()) => { *self.0 = true; Ok(()) },
            Err(mrml_kvm::StoppedWorkloadTransferError::BeforeRegistration { error, recovered }) =>
                Err(BeforeRegistration {
                    error: std::io::Error::other(format!("before registration: {error:?}")),
                    recovered,
                }),
            Err(mrml_kvm::StoppedWorkloadTransferError::Withdrawn(e)) =>
                Err(Backend(std::io::Error::other(format!("withdrawn: {e:?}")))),
            Err(mrml_kvm::StoppedWorkloadTransferError::Retained(held)) => {
                let cause = (held.operation_error, held.cleanup_error);
                let withdrawn = held.retry_withdrawal().is_ok();
                Err(Backend(std::io::Error::other(format!(
                    "registration failed {cause:?}, withdrawn: {withdrawn}"
                ))))
            }
        }
    }
}

#[test]
fn registration_entry_type_checks_without_device_access() {
    let _: fn() = signed_pair_registers_and_withdraws_slot_zero_without_entry;
}

#[test]
#[ignore = "requires authenticated stopped fixture, KVM and external ioctl observation"]
fn signed_pair_registers_and_withdraws_slot_zero_without_entry() {
    let mut withdrawn = false;
    mrml_config::with_fixture_registration(SlotReceiver(&mut withdrawn));
    // Config has also checked both RAM pools, both vCPU charges, no runtime
    // period and erased staging before returning to this caller.
    assert!(withdrawn, "the authenticated receiver must complete both detachments");
}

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
