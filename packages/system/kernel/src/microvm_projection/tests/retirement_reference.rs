//! Non-integrated reference guard for an application projection's retirement.
//! The unit-valued guest never runs or receives native backing. The fixture
//! closes the actual admission route and releases actual in-memory ledger
//! entries. Its private result is applicable only to this harness.

use super::{DOMAIN, descriptor, fixture};
use crate::{
    AdmittedApplicationGuestFactory, ApplicationMicrovmEndpoint, Capability, CapabilityError,
    CapabilitySpace, CpuBudgetTable, CpuResourceError, IsolationAdmissionTable,
    IsolationApplicationSpec, IsolationMode, IsolationPlacement, MemoryObjectId, MemoryPoolTable,
    MemoryResourceError, MicrovmProjectionDescriptor, MicrovmProjectionIdentity,
    MicrovmProjectionKind, MicrovmProjectionPlan, MicrovmProjectionRequirements, ObjectId,
    PreparedMicrovmApplicationBackend, PreparedMicrovmGuestRam, RetiredApplicationMicrovm, Rights,
    RoutedIsolationApplication, VcpuReservationId,
    admit_microvm_projection, route_isolation_application,
};

type ReferenceBackend = PreparedMicrovmApplicationBackend<AdmittedApplicationGuestFactory<()>>;

struct ReferenceOwner {
    admission: IsolationAdmissionTable<1>,
    route: RoutedIsolationApplication<ApplicationMicrovmEndpoint>,
    backend: ReferenceBackend,
    plan: Option<MicrovmProjectionPlan<1>>,
    memory: MemoryPoolTable<1, 1>,
    cpu: CpuBudgetTable<1, 1>,
    capabilities: CapabilitySpace<8>,
    memory_object: MemoryObjectId,
    ram_capability: Capability,
    cpu_capability: Capability,
}

struct ReferenceRetirement {
    guest: RetiredApplicationMicrovm,
    projection: MicrovmProjectionIdentity,
    memory: MemoryObjectId,
    vcpus: VcpuReservationId,
}

#[must_use = "the original guest retirement and outstanding projection resources remain owned"]
struct PendingReferenceRelease {
    owner: ReferenceOwner,
    guest: RetiredApplicationMicrovm,
    projection: MicrovmProjectionIdentity,
    reservation: VcpuReservationId,
    vcpus: Option<VcpuReservationId>,
    descriptor: Option<MicrovmProjectionDescriptor>,
    ram: Option<PreparedMicrovmGuestRam>,
}

impl PendingReferenceRelease {
    fn outstanding(&self) -> usize {
        usize::from(self.vcpus.is_some())
            + usize::from(self.descriptor.is_some())
            + usize::from(self.ram.is_some())
    }

    fn complete(mut self) -> Result<ReferenceRetirement, (Self, Refusal)> {
        if let Some(vcpus) = self.vcpus {
            if let Err(error) = self.owner.cpu.release_vcpus(
                vcpus,
                self.owner.cpu_capability,
                &self.owner.capabilities,
            ) {
                return Err((self, Refusal::Vcpus(error)));
            }
            self.vcpus = None;
        }
        if let Some(descriptor) = self.descriptor {
            if let Err(error) = self.owner.capabilities.revoke(descriptor.capability()) {
                return Err((self, Refusal::Projection(error)));
            }
            self.descriptor = None;
        }
        if self.ram.is_some() {
            if let Err(error) = self.owner.memory.release_object(
                self.owner.memory_object,
                self.owner.ram_capability,
                &mut self.owner.capabilities,
            ) {
                return Err((self, Refusal::Ram(error)));
            }
            self.ram = None;
        }
        debug_assert_eq!(self.outstanding(), 0);
        Ok(ReferenceRetirement {
            guest: self.guest,
            projection: self.projection,
            memory: self.owner.memory_object,
            vcpus: self.reservation,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Refusal {
    DifferentGuest,
    IngressOpen,
    AlreadyAttempted,
    AllocationStarted,
    Vcpus(CpuResourceError),
    Projection(CapabilityError),
    Ram(MemoryResourceError),
}

impl ReferenceOwner {
    fn new() -> Self {
        let spec = IsolationApplicationSpec::new(
            DOMAIN,
            ObjectId(0x9100),
            3,
            [0x5a; 64],
            7,
            11,
            IsolationPlacement::Microvm,
        )
        .unwrap();
        let mut admission =
            IsolationAdmissionTable::new(IsolationMode::TotalMicrovm, 7, 11).unwrap();
        let mut backend = ReferenceBackend::new(AdmittedApplicationGuestFactory::new(spec, ()));
        let route = route_isolation_application(&mut admission, &mut backend, spec).unwrap();
        let mut resources = fixture(spec.domain(), 8, 1);
        let kind = MicrovmProjectionKind::InterfaceTransport;
        let interface = descriptor(&mut resources, kind, ObjectId(0xa001), Rights::SIGNAL);
        let requirements =
            MicrovmProjectionRequirements::for_application(spec, 8, 1, &[kind]).unwrap();
        let memory_object = resources.ram.object();
        let plan = admit_microvm_projection(
            requirements,
            resources.ram,
            resources.ram_capability,
            &resources.memory,
            resources.vcpus,
            resources.cpu_capability,
            &resources.cpu,
            [Some(interface)],
            &resources.capabilities,
        )
        .unwrap();

        Self {
            admission,
            route,
            backend,
            plan: Some(plan),
            memory: resources.memory,
            cpu: resources.cpu,
            capabilities: resources.capabilities,
            memory_object,
            ram_capability: resources.ram_capability,
            cpu_capability: resources.cpu_capability,
        }
    }

    fn retire_guest(&mut self) -> RetiredApplicationMicrovm {
        self.backend.retire_guest(self.route.endpoint()).unwrap()
    }

    fn begin_checked(
        mut self,
        guest: RetiredApplicationMicrovm,
    ) -> Result<PendingReferenceRelease, (Self, RetiredApplicationMicrovm, Refusal)> {
        if guest.endpoint() != *self.route.endpoint() {
            return Err((self, guest, Refusal::DifferentGuest));
        }
        if self.route.is_live_in(&self.admission) {
            return Err((self, guest, Refusal::IngressOpen));
        }
        let Some(plan) = self.plan.as_ref() else {
            return Err((self, guest, Refusal::AlreadyAttempted));
        };
        if plan.guest_ram().remaining_pages() != plan.guest_ram().total_pages() {
            return Err((self, guest, Refusal::AllocationStarted));
        }
        let plan = self.plan.take().expect("checked plan remains owned");
        let projection = plan.requirements().identity();
        let (ram, reservation, [descriptor]) = plan.into_parts();
        Ok(PendingReferenceRelease {
            owner: self,
            guest,
            projection,
            reservation,
            vcpus: Some(reservation),
            descriptor,
            ram: Some(ram),
        })
    }

    fn finish(&mut self, guest: RetiredApplicationMicrovm) -> Result<ReferenceRetirement, Refusal> {
        if guest.endpoint() != *self.route.endpoint() {
            return Err(Refusal::DifferentGuest);
        }
        if self.route.is_live_in(&self.admission) {
            return Err(Refusal::IngressOpen);
        }
        // Consume this exact plan before cleanup. A failed or partial cleanup
        // cannot be retried as a fresh proof.
        let plan = self.plan.take().ok_or(Refusal::AlreadyAttempted)?;
        let projection = plan.requirements().identity();
        let (prepared_ram, vcpus, descriptors) = plan.into_parts();
        if prepared_ram.remaining_pages() != prepared_ram.total_pages() {
            return Err(Refusal::AllocationStarted);
        }

        self.cpu
            .release_vcpus(vcpus, self.cpu_capability, &self.capabilities)
            .map_err(Refusal::Vcpus)?;
        for descriptor in descriptors.into_iter().flatten() {
            self.capabilities
                .revoke(descriptor.capability())
                .map_err(Refusal::Projection)?;
        }
        // The harness owns an unbacked commitment that never entered an
        // allocation phase. The ledger also checks mappings and physical backing.
        self.memory
            .release_object(
                self.memory_object,
                self.ram_capability,
                &mut self.capabilities,
            )
            .map_err(Refusal::Ram)?;

        Ok(ReferenceRetirement {
            guest,
            projection,
            memory: self.memory_object,
            vcpus,
        })
    }
}

#[test]
fn exact_completion_requires_route_closure_guest_teardown_and_every_release() {
    let mut owner = ReferenceOwner::new();
    let endpoint = *owner.route.endpoint();
    let plan = owner.plan.as_ref().unwrap();
    let projection = plan.requirements().identity();
    let cap = plan.descriptors().next().unwrap().capability();
    let cpu = plan.vcpus();
    let ram = owner.memory_object;
    owner.route.retire_in(&mut owner.admission).unwrap();
    assert!(!owner.route.is_live_in(&owner.admission));
    let retired = owner.retire_guest();
    assert_eq!(retired.endpoint(), endpoint);
    assert_eq!(owner.backend.active(), None);
    // Closing ingress and logically retiring the unit guest do not release
    // this owner's original projection or its in-memory resource charges.
    assert!(owner.plan.is_some());
    assert!(owner.capabilities.authorize(cap, Rights::SIGNAL).is_ok());
    assert!(owner.memory.object_backing(ram).is_ok());
    assert!(owner
        .cpu
        .inspect_vcpu_reservation(cpu, owner.cpu_capability, &owner.capabilities)
        .is_ok());
    let proof = owner.finish(retired).unwrap();

    assert_eq!(proof.guest.endpoint(), endpoint);
    assert_eq!(proof.projection, projection);
    assert_eq!(proof.memory, ram);
    assert_eq!(proof.vcpus, cpu);
    assert!(owner.plan.is_none());
    assert!(owner.capabilities.authorize(cap, Rights::SIGNAL).is_err());
    assert!(owner.memory.object_backing(ram).is_err());
    assert!(
        owner
            .cpu
            .inspect_vcpu_reservation(cpu, owner.cpu_capability, &owner.capabilities)
            .is_err()
    );
    assert!(owner.backend.retire_guest(&endpoint).is_err());
}

#[test]
fn same_spec_sibling_receipt_cannot_retire_this_projection() {
    let mut owner = ReferenceOwner::new();
    let mut sibling = ReferenceOwner::new();
    let cap = owner
        .plan
        .as_ref()
        .unwrap()
        .descriptors()
        .next()
        .unwrap()
        .capability();
    owner.route.retire_in(&mut owner.admission).unwrap();
    sibling.route.retire_in(&mut sibling.admission).unwrap();
    let wrong = sibling.retire_guest();

    assert_eq!(wrong.endpoint().spec(), owner.route.spec());
    assert_ne!(wrong.endpoint(), *owner.route.endpoint());
    assert_eq!(owner.finish(wrong).err(), Some(Refusal::DifferentGuest));
    assert!(owner.plan.is_some());
    assert!(owner.capabilities.authorize(cap, Rights::SIGNAL).is_ok());
}

#[test]
fn exact_guest_teardown_while_ingress_is_open_leaves_projection_pending() {
    let mut owner = ReferenceOwner::new();
    let retired = owner.retire_guest();

    assert_eq!(owner.finish(retired).err(), Some(Refusal::IngressOpen));
    assert!(owner.plan.is_some());
    assert!(owner.route.is_live_in(&owner.admission));
}

#[test]
fn outstanding_cpu_accounting_prevents_retirement() {
    let mut owner = ReferenceOwner::new();
    let plan = owner.plan.as_ref().unwrap();
    let cpu = plan.vcpus();
    let cap = plan.descriptors().next().unwrap().capability();
    let clock = 100;
    owner
        .cpu
        .start_runtime_period(cpu, owner.cpu_capability, clock, &owner.capabilities)
        .unwrap();
    // Charge the inert ledger. No vCPU is entered.
    let _outstanding = owner
        .cpu
        .authorize_runtime_slice(
            cpu,
            owner.cpu_capability,
            0,
            0,
            0,
            clock,
            10,
            &owner.capabilities,
        )
        .unwrap();

    owner.route.retire_in(&mut owner.admission).unwrap();
    let retired = owner.retire_guest();
    assert_eq!(
        owner.finish(retired).err(),
        Some(Refusal::Vcpus(CpuResourceError::RuntimeSliceInFlight))
    );
    assert!(owner.plan.is_none());
    assert!(owner.capabilities.authorize(cap, Rights::SIGNAL).is_ok());
    assert!(owner.memory.object_backing(owner.memory_object).is_ok());
}

#[test]
fn partial_release_yields_no_retirement() {
    let mut owner = ReferenceOwner::new();
    let cpu = owner.plan.as_ref().unwrap().vcpus();
    // Revoke the fixture's RAM leaf early so the final release cannot confirm
    // that its ledger object was retired.
    owner.capabilities.revoke(owner.ram_capability).unwrap();
    owner.route.retire_in(&mut owner.admission).unwrap();
    let retired = owner.retire_guest();

    assert!(matches!(owner.finish(retired), Err(Refusal::Ram(_))));
    assert!(owner.plan.is_none());
    assert!(
        owner
            .cpu
            .inspect_vcpu_reservation(cpu, owner.cpu_capability, &owner.capabilities)
            .is_err()
    );
    assert!(owner.memory.object_backing(owner.memory_object).is_ok());
}

#[test]
fn checked_partial_release_retains_only_outstanding_resources_and_original_guest() {
    let mut owner = ReferenceOwner::new();
    let endpoint = *owner.route.endpoint();
    let plan = owner.plan.as_ref().unwrap();
    let cpu = plan.vcpus();
    let capability = plan.descriptors().next().unwrap().capability();
    let memory = owner.memory_object;
    // This ordinary fixture refusal occurs after CPU and descriptor release.
    owner.capabilities.revoke(owner.ram_capability).unwrap();
    owner.route.retire_in(&mut owner.admission).unwrap();
    let guest = owner.retire_guest();
    let pending = owner.begin_checked(guest).ok().unwrap();
    assert_eq!(pending.outstanding(), 3);

    let (pending, failure) = pending.complete().err().unwrap();
    assert!(matches!(failure, Refusal::Ram(_)));
    assert_eq!(pending.guest.endpoint(), endpoint);
    assert_eq!(pending.outstanding(), 1);
    assert!(pending.vcpus.is_none());
    assert!(pending.descriptor.is_none());
    assert!(pending.ram.is_some());
    assert!(pending
        .owner
        .cpu
        .inspect_vcpu_reservation(cpu, pending.owner.cpu_capability, &pending.owner.capabilities)
        .is_err());
    assert!(pending
        .owner
        .capabilities
        .authorize(capability, Rights::SIGNAL)
        .is_err());
    assert!(pending.owner.memory.object_backing(memory).is_ok());

    // A second attempt cannot re-release the confirmed CPU or descriptor.
    // The held RAM obligation still prevents a completion result.
    let (pending, failure) = pending.complete().err().unwrap();
    assert!(matches!(failure, Refusal::Ram(_)));
    assert_eq!(pending.outstanding(), 1);
    assert_eq!(pending.guest.endpoint(), endpoint);
    assert!(pending.owner.memory.object_backing(memory).is_ok());

    // A distinct owner with all three releases confirmed can report success.
    let mut successful = ReferenceOwner::new();
    let successful_endpoint = *successful.route.endpoint();
    successful.route.retire_in(&mut successful.admission).unwrap();
    let guest = successful.retire_guest();
    let proof = successful
        .begin_checked(guest)
        .ok()
        .unwrap()
        .complete()
        .ok()
        .unwrap();
    assert_eq!(proof.guest.endpoint(), successful_endpoint);
    assert_ne!(proof.guest.endpoint(), endpoint);
}
