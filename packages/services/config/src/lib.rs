#![cfg_attr(all(test, target_os = "linux"), feature(peer_credentials_unix_socket, linux_pidfd))]
#![no_std]

//! Fixed-capacity policy/configuration service foundation.
//!
//! Setting identifiers select records; they never authorize access. Every
//! read and transaction update repeats exact capability checks against the
//! schema-bound object. Transactions preflight all schema, authority, revision,
//! capacity, and sequence conditions before the first mutation.
//! Control planes establish authority; data planes should take the shortest
//! safe path. Persisted policy is therefore typed control-plane input only: it
//! neither grants capabilities nor becomes an invocation-path data transport.

include!("config/implementation.rs");
#[path = "config/mixed_pair.rs"]
mod mixed_pair;
pub use mixed_pair::{MixedPairError, MixedPairSelection, PreparedMixedPair, PrivateImageStage};
#[path = "config/service_pair.rs"]
mod service_pair;
pub use service_pair::{ServicePairMember, ServicePairPool, ServicePairError, ReservedServiceImage};
#[path = "config/service_guest_pair.rs"]
mod service_guest_pair;
pub use service_guest_pair::{
    CompletedStoppedWorkloads, RecoveredStoppedWorkloads, StoppedServiceImage, ReservedServiceGuest, ServiceDomainResources, ServiceGuestCpuBudget, ServiceGuestPair,
    ServiceGuestPairError, ServicePairCapacity, ServicePairProvisionRequest, StoppedServiceRegistrations,
};
#[path = "config/installed_pair_budget.rs"]
mod installed_pair_budget;
pub use installed_pair_budget::InstalledPairBudgetSetting;
#[path = "config/installed_service_images.rs"]
mod installed_service_images;
pub use installed_service_images::{CheckpointServiceRead, InstalledServiceImages, InstalledServiceRead, RecoveredServicePairError};
include!("config/tests.rs");

#[cfg(test)]
#[path = "../../graphics/src/firmware_receiver_contract_test.rs"]
mod firmware_receiver_contract;

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
#[path = "config/stopped_fixture.rs"]
mod stopped_fixture;

#[cfg(all(test, any(target_os = "windows", target_os = "linux")))]
#[path = "config/stopped_local_outcome.rs"]
mod stopped_local_outcome;

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
pub use tests::{check_completed_pair_constructor, FixtureRegistrationObservation, FixtureWorkloadError, FixtureWorkloadReceiver};
#[cfg(all(test, target_os = "linux", feature = "stopped-replacement-fixture"))]
pub use tests::with_fixture_registration;
#[cfg(all(test, target_os = "linux", feature = "stopped-replacement-fixture"))]
pub use hosted_recovery_probe::broker_fixture::linux::driver::stopped::{
    fixture_config_worker, fixture_journal_worker, fixture_placement_request_worker,
};

#[cfg(all(test, any(target_os = "windows", target_os = "linux")))]
#[path = "config/relay_fixture/mod.rs"]
mod relay_fixture;
#[path = "config/online_update_policy.rs"]
mod online_update_policy;
pub use online_update_policy::{CheckedOnlineStatement, OnlineUpdateKeyRoles};
