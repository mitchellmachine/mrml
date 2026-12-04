//! Disposable host harness only. Each simulated supervisor owns one kernel runtime.
//! Policy measurements are inert test inputs. No guest image consumes this module.
extern crate std;
use std::{boxed::Box, vec::Vec};
mod local_construction;
mod relay_queue;
use mrml_kernel::{Capability, Endpoint, ObjectId, Rights, TaskId};
use local_construction::{Backing, InstallError, LocalInputs, LocalSupervisor, Selection};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Member {
    vm: u64,
    domain: ObjectId,
    image: [u8; 64],
    workload: Backing,
    relay: Backing,
    vcpu_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Approval {
    selection: Selection,
    members: [Member; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Peer {
    member: Member,
    binding: u64,
    endpoint: ObjectId,
    workload: TaskId,
    relay: TaskId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Route {
    local: Peer,
    remote: Peer,
}

// Only the pair owner constructs these permits. Each is moved once and
// contains no reference or capability for the other VM.
struct LocalPermit(LocalInputs);

impl Member {
    fn local(self, selection: Selection, binding: u64, endpoint: ObjectId) -> LocalInputs {
        LocalInputs {
            selection,
            vm: self.vm,
            domain: self.domain,
            workload_image: self.image,
            workload: self.workload,
            relay: self.relay,
            vcpu_generation: self.vcpu_generation,
            binding,
            endpoint,
        }
    }
}

struct Supervisor {
    local: Box<LocalSupervisor>,
    peer: Peer,
    _endpoint: Endpoint,
}

#[derive(Debug, PartialEq, Eq)]
enum Error {
    Policy,
    Closed,
    Peer,
    Task,
    Grant,
    Cleanup,
}

impl From<InstallError> for Error {
    fn from(e: InstallError) -> Self {
        match e {
            InstallError::Identity => Error::Policy,
            InstallError::Task => Error::Task,
            InstallError::Grant => Error::Grant,
            InstallError::Cleanup => Error::Cleanup,
            InstallError::Closed => Error::Closed,
        }
    }
}
impl Supervisor {
    fn new(member: Member, held: LocalInputs) -> Result<Self, Error> {
        let local = Box::new(LocalSupervisor::new(held)?);
        let [workload, relay] = local.tasks();
        let peer = Peer {
            member,
            binding: held.binding,
            endpoint: held.endpoint,
            workload,
            relay,
        };
        Ok(Self {
            local,
            peer,
            _endpoint: Endpoint::new(held.endpoint),
        })
    }
    fn revoke(&mut self) -> Result<(), Error> {
        self.local.withdraw().map_err(Error::from)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Preparing,
    Bound,
    Retired,
}

struct FixtureIssuer {
    policy: Approval,
    sides: [Supervisor; 2],
    permits: [Option<LocalPermit>; 2],
    phase: Phase,
}

impl FixtureIssuer {
    fn new(policy: Option<Approval>, observed: [(Selection, Member); 2]) -> Result<Self, Error> {
        let policy = policy.ok_or(Error::Policy)?;
        let [a, b] = policy.members;
        if a.vm == b.vm || a.domain == b.domain || a.image == b.image {
            return Err(Error::Policy);
        }
        // One process-local namespace across all test sessions. Retired identities never recur.
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let epoch = NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < u64::MAX / 2).then(|| n + 1)
            })
            .map_err(|_| Error::Policy)?;
        if [a.workload.object, a.relay.object]
            .iter()
            .any(|id| *id == b.workload.object || *id == b.relay.object)
        {
            return Err(Error::Policy);
        }
        let endpoints = [ObjectId(2 * epoch), ObjectId(2 * epoch + 1)];
        let permits = [0, 1].map(|i| {
            Some(LocalPermit(policy.members[i].local(
                policy.selection,
                epoch,
                endpoints[i],
            )))
        });
        let [(s0, first), (s1, second)] = observed;
        Ok(Self {
            permits,
            policy,
            sides: [
                Supervisor::new(first, first.local(s0, epoch, endpoints[0]))?,
                Supervisor::new(second, second.local(s1, epoch, endpoints[1]))?,
            ],
            phase: Phase::Preparing,
        })
    }

    fn routes(&self) -> [Route; 2] {
        let [a, b] = self.sides.each_ref().map(|s| s.peer);
        [
            Route {
                local: a,
                remote: b,
            },
            Route {
                local: b,
                remote: a,
            },
        ]
    }

    fn bind(&mut self, selected: &Approval, routes: [Route; 2]) -> Result<(), Error> {
        if self.phase != Phase::Preparing {
            return Err(Error::Closed);
        }
        let expected = self.routes();
        let result = (|| {
            if selected != &self.policy {
                return Err(Error::Policy);
            }
            for (i, side) in self.sides.iter_mut().enumerate() {
                if side.peer.member != self.policy.members[i] || routes[i] != expected[i] {
                    return Err(Error::Peer);
                }
                let permit = self.permits[i].take().ok_or(Error::Policy)?;
                side.local.prepare(&permit.0)?;
                side.local.verify_leaves()?;
            }
            Ok(())
        })();
        if result.is_err() {
            self.withdraw()?;
        } else {
            self.phase = Phase::Bound;
        }
        result
    }

    fn withdraw(&mut self) -> Result<(), Error> {
        self.phase = Phase::Retired;
        self.permits = [None, None];
        // Attempt both revocations even if the first reports a retained handle.
        let [first, second] = self.sides.each_mut().map(Supervisor::revoke);
        first.and(second)
    }
}

fn activation(sequence: u64, release: u8) -> mrml_package_format::ActivatedSystemRelease {
    use mrml_package_format::{
        ActivatedSystemGeneration, ActivatedSystemRelease, SystemReleaseIdentity,
    };
    let generation = ActivatedSystemGeneration::new(1, [2; 64], [3; 64], sequence, 5, 6).unwrap();
    let identity =
        SystemReleaseIdentity::from_digests([release; 64], [7; 64], Some([9; 64])).unwrap();
    ActivatedSystemRelease::new(generation, identity)
}

fn policy() -> Approval {
    let member = |id| Member {
        vm: id,
        domain: ObjectId(10 + id),
        image: [id as u8; 64],
        workload: Backing {
            object: ObjectId(100 + 2 * id),
            generation: 11,
            root: 0x20_0000,
            entry: 0x40_0000,
            stack_top: 0x70_0000,
        },
        relay: Backing {
            object: ObjectId(101 + 2 * id),
            generation: 13,
            root: 0x30_0000,
            entry: 0x50_0000,
            stack_top: 0x80_0000,
        },
        vcpu_generation: 7,
    };
    Approval {
        selection: Selection {
            activation: activation(5, 8),
            manifest: [10; 64],
            supervisor: [20; 64],
            relay_image: [30; 64],
            abi: local_construction::ABI,
        },
        members: [member(1), member(2)],
    }
}

fn assert_closed(pair: &FixtureIssuer) {
    assert!(pair.phase == Phase::Retired);
    for side in &pair.sides {
        assert_eq!(side.local.leaves(), [None; 2]);
        for task in side.local.tasks() {
            assert_eq!(side.local.runtime().construction_pending(task), Ok(true));
            let ctx = side.local.runtime().context(task).unwrap();
            assert_eq!((ctx.r13, ctx.r14), (0, 0));
        }
    }
}
