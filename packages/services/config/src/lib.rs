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
    CompletedStoppedWorkloads, StoppedServiceImage, ReservedServiceGuest, ServiceDomainResources, ServiceGuestCpuBudget, ServiceGuestPair,
    ServiceGuestPairError, ServicePairCapacity, ServicePairProvisionRequest, StoppedServiceRegistrations,
};
#[path = "config/installed_pair_budget.rs"]
mod installed_pair_budget;
pub use installed_pair_budget::InstalledPairBudgetSetting;
#[path = "config/installed_service_images.rs"]
mod installed_service_images;
pub use installed_service_images::{InstalledServiceImages, InstalledServiceRead};
include!("config/tests.rs");

#[cfg(test)]
#[path = "../../graphics/src/firmware_receiver_contract_test.rs"]
mod firmware_receiver_contract;

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
#[path = "config/stopped_fixture.rs"]
mod stopped_fixture;

#[cfg(all(test, feature = "stopped-replacement-fixture"))]
pub use tests::check_completed_pair_constructor;
