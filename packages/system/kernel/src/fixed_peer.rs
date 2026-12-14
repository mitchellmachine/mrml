use core::sync::atomic::AtomicU64;

use super::{TaskRuntime, TaskRuntimeError, allocate_task_runtime_identity};
use crate::{Capability, Endpoint, ObjectId, ReceivedMessage, Rights, TaskId};

static NEXT_BINDING: AtomicU64 = AtomicU64::new(1);

const MAX_DATA: usize = 1500;
const MAX_HEADER: usize = 32;

/// One direction of an owner-installed pair. The endpoint is moved into kernel
/// custody and its SIGNAL capability must already belong to the sending task.
pub struct FixedPeerDirection {
    sender: TaskId,
    endpoint: Endpoint,
    signal: Capability,
    control: Capability,
    pending: Option<u64>,
}

impl FixedPeerDirection {
    pub const fn new(
        sender: TaskId,
        endpoint: Endpoint,
        signal: Capability,
        control: Capability,
    ) -> Self {
        Self {
            sender,
            endpoint,
            signal,
            control,
            pending: None,
        }
    }
}

/// Kernel-owned state. There is no user representation of this binding.
pub struct FixedPeerBinding {
    runtime: u64,
    generation: u64,
    owner: TaskId,
    directions: [FixedPeerDirection; 2],
}

/// Identity of an existing route. Delayed cleanup must name the exact binding
/// it intends to withdraw. This identity carries no capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FixedPeerRouteId {
    runtime: u64,
    generation: u64,
}

/// Instantaneous readback from the owning runtime and binding. These values
/// carry no endpoint, capability, release confirmation, or right to send.
/// A caller must repeat the owner check before using a route after a state
/// transition; a saved snapshot cannot keep the binding admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FixedPeerRouteSnapshot {
    route: FixedPeerRouteId,
    owner: TaskId,
    directions: [(TaskId, ObjectId); 2],
}

impl FixedPeerRouteSnapshot {
    pub const fn route_id(self) -> FixedPeerRouteId {
        self.route
    }
    pub const fn owner(self) -> TaskId {
        self.owner
    }
    pub const fn directions(self) -> [(TaskId, ObjectId); 2] {
        self.directions
    }
}

impl FixedPeerBinding {
    pub const fn route_id(&self) -> FixedPeerRouteId {
        FixedPeerRouteId {
            runtime: self.runtime,
            generation: self.generation,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FixedPeerDelivery {
    generation: u64,
    direction: usize,
    sequence: u64,
}

impl FixedPeerDelivery {
    pub const fn generation(self) -> u64 {
        self.generation
    }

    pub const fn sequence(self) -> u64 {
        self.sequence
    }
}

/// Proof that the current receiver retired one exact kernel-delivered payload.
#[derive(Debug, Eq, PartialEq)]
pub struct FixedPeerReceipt(FixedPeerDelivery);

impl FixedPeerReceipt {
    pub const fn delivery(&self) -> FixedPeerDelivery {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixedPeerError {
    Unauthorized,
    StaleDelivery,
    Pending,
    PacketSize,
    Runtime(TaskRuntimeError),
}

impl<const TASKS: usize, const CAPS: usize> TaskRuntime<TASKS, CAPS> {
    /// Inspect only an existing binding's exact task and endpoint identities.
    /// The same runtime must still own both task-local SIGNAL rights and the
    /// owner's CONTROL rights. This readback does not retain those rights.
    pub fn snapshot_fixed_peer(
        &self,
        binding: &FixedPeerBinding,
    ) -> Result<FixedPeerRouteSnapshot, FixedPeerError> {
        self.authorize_fixed_peer(binding)?;
        Ok(FixedPeerRouteSnapshot {
            route: binding.route_id(),
            owner: binding.owner,
            directions: binding
                .directions
                .each_ref()
                .map(|direction| (direction.sender, direction.endpoint.object())),
        })
    }

    /// Called by trusted owner installation with two already-issued endpoint
    /// objects and task-local handles. Both CONTROL handles must resolve in
    /// the same owner's capability space. No capability is created or copied.
    pub fn install_fixed_peer(
        &self,
        owner: TaskId,
        forward: FixedPeerDirection,
        reverse: FixedPeerDirection,
    ) -> Result<FixedPeerBinding, FixedPeerError> {
        if forward.sender == reverse.sender
            || forward.endpoint.object() == reverse.endpoint.object()
        {
            return Err(FixedPeerError::Unauthorized);
        }
        let mut binding = FixedPeerBinding {
            runtime: self.identity(),
            generation: 0,
            owner,
            directions: [forward, reverse],
        };
        self.authorize_fixed_peer(&binding)?;
        binding.generation =
            allocate_task_runtime_identity(&NEXT_BINDING).map_err(FixedPeerError::Runtime)?;
        Ok(binding)
    }

    fn authorize_fixed_peer(&self, binding: &FixedPeerBinding) -> Result<(), FixedPeerError> {
        if binding.runtime != self.identity() || !self.scheduler.contains(binding.owner) {
            return Err(FixedPeerError::Unauthorized);
        }
        for direction in &binding.directions {
            let object = direction.endpoint.object();
            if !self.scheduler.contains(direction.sender)
                || self
                    .authorize_capability_exact(
                        binding.owner,
                        direction.control,
                        Rights::CONTROL,
                        object,
                    )
                    .is_err()
                || self
                    .authorize_capability_exact(
                        direction.sender,
                        direction.signal,
                        Rights::SIGNAL,
                        object,
                    )
                    .is_err()
            {
                return Err(FixedPeerError::Unauthorized);
            }
        }
        Ok(())
    }

    /// The trusted syscall or service entry supplies the authenticated sender.
    /// There is no receiver parameter and no capability transfer.
    pub fn deliver_fixed_peer(
        &mut self,
        binding: &mut FixedPeerBinding,
        sender: TaskId,
        bytes: &[u8],
        header_length: usize,
    ) -> Result<FixedPeerDelivery, FixedPeerError> {
        self.authorize_fixed_peer(binding)?;
        let index = binding
            .directions
            .iter()
            .position(|direction| direction.sender == sender)
            .ok_or(FixedPeerError::Unauthorized)?;
        let Some(data_length) = bytes.len().checked_sub(header_length) else {
            return Err(FixedPeerError::PacketSize);
        };
        if header_length > MAX_HEADER || data_length > MAX_DATA {
            return Err(FixedPeerError::PacketSize);
        }
        let receiver = binding.directions[1 - index].sender;
        let direction = &mut binding.directions[index];
        if direction.pending.is_some() {
            return Err(FixedPeerError::Pending);
        }
        let delivery = self
            .deliver_ipc_tagged(
                sender,
                receiver,
                &mut direction.endpoint,
                direction.signal,
                bytes,
                &[],
                Some(binding.generation),
            )
            .map_err(FixedPeerError::Runtime)?;
        let sequence = delivery.sequence;
        direction.pending = Some(sequence);
        Ok(FixedPeerDelivery {
            generation: binding.generation,
            direction: index,
            sequence,
        })
    }

    /// Keep the current receiver's exact inbox head under kernel owner
    /// custody for later acknowledgement or withdrawal. An occupied slot,
    /// wrong head, or insufficient capacity leaves the inbox untouched.
    /// Revocation still permits retaining a delivery for exact cleanup.
    pub fn receive_fixed_peer_retained(
        &mut self,
        binding: &FixedPeerBinding,
        delivery: FixedPeerDelivery,
        payload_capacity: usize,
        retained: &mut Option<(FixedPeerDelivery, ReceivedMessage)>,
    ) -> Result<(), FixedPeerError> {
        if retained.is_some() {
            return Err(FixedPeerError::Pending);
        }
        let receiver = self.current().ok_or(FixedPeerError::Unauthorized)?;
        let head = self
            .peek_ipc_envelope(receiver)
            .map_err(FixedPeerError::Runtime)?;
        self.validate_fixed_peer_envelope(binding, receiver, delivery, head)?;
        if head.message().payload().len() > payload_capacity
            || head.message().capability_count() != 0
        {
            return Err(FixedPeerError::Runtime(TaskRuntimeError::ReceiveCapacity));
        }
        let envelope = self
            .receive_ipc_envelope(receiver)
            .map_err(FixedPeerError::Runtime)?;
        *retained = Some((delivery, envelope));
        Ok(())
    }

    /// Confirm an exact completion on the current receiver's retained route.
    /// The expected bytes correlate the operation. Authority comes from the
    /// consumed kernel envelope and the pending delivery in the owned binding.
    pub fn confirm_fixed_peer_receipt(
        &self,
        binding: &mut FixedPeerBinding,
        delivery: FixedPeerDelivery,
        envelope: &ReceivedMessage,
        expected: &[u8],
    ) -> Result<FixedPeerReceipt, FixedPeerError> {
        let receiver = self.current().ok_or(FixedPeerError::Unauthorized)?;
        if envelope.message().payload() != expected {
            return Err(FixedPeerError::StaleDelivery);
        }
        self.retire_fixed_peer(binding, receiver, delivery, envelope)?;
        Ok(FixedPeerReceipt(delivery))
    }

    /// Acknowledge the selected retained delivery and clear its owner slot
    /// only on success. A delayed acknowledgement cannot consume a newer
    /// receipt, even when the payload is identical.
    pub fn confirm_retained_fixed_peer(
        &self,
        binding: &mut FixedPeerBinding,
        delivery: FixedPeerDelivery,
        retained: &mut Option<(FixedPeerDelivery, ReceivedMessage)>,
        expected: &[u8],
    ) -> Result<FixedPeerReceipt, FixedPeerError> {
        let (held, envelope) = retained.as_ref().ok_or(FixedPeerError::StaleDelivery)?;
        if *held != delivery {
            return Err(FixedPeerError::StaleDelivery);
        }
        let receipt = self.confirm_fixed_peer_receipt(binding, delivery, envelope, expected)?;
        *retained = None;
        Ok(receipt)
    }

    /// Return the original endpoint directions together from an owner's
    /// quiescent binding slot. Stale identities and pending deliveries leave
    /// the slot untouched. Revoked send rights do not prevent owner cleanup.
    pub fn withdraw_fixed_peer(
        &self,
        slot: &mut Option<FixedPeerBinding>,
        expected: FixedPeerRouteId,
    ) -> Result<[FixedPeerDirection; 2], FixedPeerError> {
        let binding = slot.as_ref().ok_or(FixedPeerError::StaleDelivery)?;
        if binding.runtime != self.identity() || binding.route_id() != expected {
            return Err(FixedPeerError::StaleDelivery);
        }
        if binding
            .directions
            .iter()
            .any(|direction| direction.pending.is_some())
        {
            return Err(FixedPeerError::Pending);
        }
        Ok(slot.take().ok_or(FixedPeerError::StaleDelivery)?.directions)
    }

    /// The authenticated receiver acknowledges a consumed kernel envelope.
    /// Revocation stops new sends immediately and still permits exact drain.
    pub fn retire_fixed_peer(
        &self,
        binding: &mut FixedPeerBinding,
        receiver: TaskId,
        delivery: FixedPeerDelivery,
        envelope: &ReceivedMessage,
    ) -> Result<(), FixedPeerError> {
        self.validate_fixed_peer_envelope(binding, receiver, delivery, envelope)?;
        binding.directions[delivery.direction].pending = None;
        Ok(())
    }

    fn validate_fixed_peer_envelope(
        &self,
        binding: &FixedPeerBinding,
        receiver: TaskId,
        delivery: FixedPeerDelivery,
        envelope: &ReceivedMessage,
    ) -> Result<(), FixedPeerError> {
        if binding.runtime != self.identity() || delivery.generation != binding.generation {
            return Err(FixedPeerError::StaleDelivery);
        }
        if receiver != binding.directions[1 - delivery.direction].sender
            || !self.scheduler.contains(receiver)
        {
            return Err(FixedPeerError::Unauthorized);
        }
        let direction = &binding.directions[delivery.direction];
        if direction.pending != Some(delivery.sequence)
            || envelope.fixed_peer_generation != Some(binding.generation)
            || envelope.endpoint() != direction.endpoint.object()
            || envelope.sender() != direction.sender
            || envelope.sequence() != delivery.sequence
        {
            return Err(FixedPeerError::StaleDelivery);
        }
        Ok(())
    }
}

/// Borrow of the startup owner's installed route for one exact release.
/// Only a consumed envelope can complete the release. The borrow lasts
/// through receipt processing and never supplies a new endpoint or grant.
pub struct LauncherReceiptRoute<'a> {
    binding: &'a mut FixedPeerBinding,
    launcher: TaskId,
    network: TaskId,
    expected: &'a [u8],
}

impl<'a> LauncherReceiptRoute<'a> {
    pub fn from_startup<const TASKS: usize, const CAPS: usize>(
        runtime: &TaskRuntime<TASKS, CAPS>,
        binding: &'a mut FixedPeerBinding,
        launcher: TaskId,
        network: TaskId,
        control_object: ObjectId,
        reply_object: ObjectId,
        expected: &'a [u8],
    ) -> Result<Self, FixedPeerError> {
        let snapshot = runtime.snapshot_fixed_peer(binding)?;
        if launcher == network
            || !snapshot
                .directions()
                .iter()
                .any(|&(sender, object)| sender == launcher && object == control_object)
            || !snapshot
                .directions()
                .iter()
                .any(|&(sender, object)| sender == network && object == reply_object)
        {
            return Err(FixedPeerError::Unauthorized);
        }
        if expected.is_empty() || expected.len() > MAX_HEADER + MAX_DATA {
            return Err(FixedPeerError::PacketSize);
        }
        Ok(Self {
            binding,
            launcher,
            network,
            expected,
        })
    }

    pub fn confirm<const TASKS: usize, const CAPS: usize>(
        &mut self,
        runtime: &TaskRuntime<TASKS, CAPS>,
        delivery: FixedPeerDelivery,
        envelope: &ReceivedMessage,
    ) -> Result<FixedPeerReceipt, FixedPeerError> {
        if runtime.current() != Some(self.launcher) || envelope.sender() != self.network {
            return Err(FixedPeerError::Unauthorized);
        }
        runtime.confirm_fixed_peer_receipt(self.binding, delivery, envelope, self.expected)
    }
}

/// Trusted native startup lends an already admitted binding for one Network
/// task incarnation. The default dispatcher has no packet route.
#[derive(Default)]
pub struct NetworkPacketDispatcher<'a> {
    network: Option<TaskId>,
    binding: Option<&'a mut FixedPeerBinding>,
}

impl<'a> NetworkPacketDispatcher<'a> {
    pub fn from_startup<const TASKS: usize, const CAPS: usize>(
        runtime: &TaskRuntime<TASKS, CAPS>,
        network: TaskId,
        installed: Option<&'a mut FixedPeerBinding>,
    ) -> Result<Self, FixedPeerError> {
        if let Some(binding) = installed.as_deref() {
            let snapshot = runtime.snapshot_fixed_peer(binding)?;
            if !snapshot
                .directions()
                .iter()
                .any(|&(sender, _)| sender == network)
            {
                return Err(FixedPeerError::Unauthorized);
            }
        }
        Ok(Self {
            network: installed.as_ref().map(|_| network),
            binding: installed,
        })
    }

    /// The trap or native dispatcher supplies the active runtime. The sender
    /// comes from that runtime and the destination from the installed binding.
    pub fn send<const TASKS: usize, const CAPS: usize>(
        &mut self,
        runtime: &mut TaskRuntime<TASKS, CAPS>,
        bytes: &[u8],
        header_length: usize,
    ) -> Result<FixedPeerDelivery, FixedPeerError> {
        let binding = self
            .binding
            .as_deref_mut()
            .ok_or(FixedPeerError::Unauthorized)?;
        let sender = runtime.current().ok_or(FixedPeerError::Unauthorized)?;
        runtime.deliver_fixed_peer(binding, sender, bytes, header_length)
    }

    /// Only the current recipient may acknowledge the kernel-owned envelope.
    pub fn retire<const TASKS: usize, const CAPS: usize>(
        &mut self,
        runtime: &TaskRuntime<TASKS, CAPS>,
        delivery: FixedPeerDelivery,
        envelope: &ReceivedMessage,
    ) -> Result<(), FixedPeerError> {
        let binding = self
            .binding
            .as_deref_mut()
            .ok_or(FixedPeerError::Unauthorized)?;
        let receiver = runtime.current().ok_or(FixedPeerError::Unauthorized)?;
        runtime.retire_fixed_peer(binding, receiver, delivery, envelope)
    }

    /// Resolves guest correlation in the issuer layer. The dispatcher must
    /// receive the consumed envelope from kernel custody, never request bytes.
    pub fn retire_consumed<const TASKS: usize, const CAPS: usize>(
        &mut self,
        runtime: &TaskRuntime<TASKS, CAPS>,
        generation: u64,
        sequence: u64,
        envelope: &ReceivedMessage,
    ) -> Result<(), FixedPeerError> {
        let binding = self
            .binding
            .as_deref_mut()
            .ok_or(FixedPeerError::Unauthorized)?;
        let receiver = runtime.current().ok_or(FixedPeerError::Unauthorized)?;
        let receiver_index = binding
            .directions
            .iter()
            .position(|direction| direction.sender == receiver)
            .ok_or(FixedPeerError::Unauthorized)?;
        runtime.retire_fixed_peer(
            binding,
            receiver,
            FixedPeerDelivery {
                generation,
                direction: 1 - receiver_index,
                sequence,
            },
            envelope,
        )
    }

    /// Checks that verified startup is presenting the same Network registration
    /// and live endpoint authorities that this dispatcher was admitted with.
    pub fn authorizes_network<const TASKS: usize, const CAPS: usize>(
        &self,
        runtime: &TaskRuntime<TASKS, CAPS>,
        network: TaskId,
        peer: TaskId,
    ) -> bool {
        self.network == Some(network)
            && self.binding.as_deref().is_some_and(|binding| {
                network != peer
                    && runtime.snapshot_fixed_peer(binding).is_ok_and(|snapshot| {
                        snapshot
                            .directions()
                            .iter()
                            .any(|&(sender, _)| sender == peer)
                    })
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::x86_64::UserContext;
    use crate::{ObjectId, PhysAddr, Priority};

    fn task(runtime: &mut TaskRuntime<3, 2>, root: u64) -> TaskId {
        runtime
            .create(
                Priority::NORMAL,
                UserContext::new(PhysAddr::new(root).unwrap(), 0x40_0000, 0x70_0000).unwrap(),
            )
            .unwrap()
    }

    #[test]
    fn route_snapshot_comes_from_the_current_runtime_and_live_capabilities() {
        let mut runtime = TaskRuntime::<3, 2>::new(1000, 1).unwrap();
        let owner = task(&mut runtime, 0x20_0000);
        let launcher = task(&mut runtime, 0x30_0000);
        let network = task(&mut runtime, 0x40_0000);
        let control = ObjectId(91);
        let reply = ObjectId(92);
        let [forward, reverse] = [(launcher, control), (network, reply)].map(|(sender, object)| {
            let owner_control = runtime
                .capabilities_mut(owner)
                .unwrap()
                .insert(object, Rights::CONTROL)
                .unwrap();
            let sender_signal = runtime
                .capabilities_mut(sender)
                .unwrap()
                .insert(object, Rights::SIGNAL)
                .unwrap();
            FixedPeerDirection::new(sender, Endpoint::new(object), sender_signal, owner_control)
        });
        let revoke = forward.signal;
        let binding = runtime.install_fixed_peer(owner, forward, reverse).unwrap();
        let snapshot = runtime.snapshot_fixed_peer(&binding).unwrap();
        assert_eq!(snapshot.route_id(), binding.route_id());
        assert_eq!(snapshot.owner(), owner);
        assert_eq!(
            snapshot.directions(),
            [(launcher, control), (network, reply)]
        );

        let other = TaskRuntime::<3, 2>::new(1000, 1).unwrap();
        assert_eq!(
            other.snapshot_fixed_peer(&binding),
            Err(FixedPeerError::Unauthorized)
        );
        runtime.revoke_capability(launcher, revoke).unwrap();
        assert_eq!(
            runtime.snapshot_fixed_peer(&binding),
            Err(FixedPeerError::Unauthorized)
        );
        // The saved value has not changed, but it cannot renew a revoked route.
        assert_eq!(snapshot.route_id(), binding.route_id());
    }

    #[test]
    fn retained_fixed_peer_receive_checks_head_before_dequeue() {
        let mut runtime = TaskRuntime::<3, 2>::new(1000, 1).unwrap();
        let receiver = task(&mut runtime, 0x20_0000);
        let sender = task(&mut runtime, 0x30_0000);
        let owner = task(&mut runtime, 0x40_0000);
        let control = ObjectId(71);
        let reply = ObjectId(72);
        let [forward, reverse] = [(sender, control), (receiver, reply)].map(|(task, object)| {
            let control = runtime
                .capabilities_mut(owner)
                .unwrap()
                .insert(object, Rights::CONTROL)
                .unwrap();
            let signal = runtime
                .capabilities_mut(task)
                .unwrap()
                .insert(object, Rights::SIGNAL)
                .unwrap();
            FixedPeerDirection::new(task, Endpoint::new(object), signal, control)
        });
        let forward_signal = forward.signal;
        let mut binding = runtime.install_fixed_peer(owner, forward, reverse).unwrap();
        runtime.start();
        assert_eq!(runtime.current(), Some(receiver));

        let bytes = b"stopped decision";
        runtime
            .deliver_ipc(
                sender,
                receiver,
                &mut Endpoint::new(control),
                forward_signal,
                bytes,
                &[],
            )
            .unwrap();
        let delivery = runtime
            .deliver_fixed_peer(&mut binding, sender, bytes, 0)
            .unwrap();
        let mut retained = None;
        assert_eq!(
            runtime.receive_fixed_peer_retained(&binding, delivery, bytes.len(), &mut retained),
            Err(FixedPeerError::StaleDelivery)
        );
        assert!(retained.is_none());
        let ordinary = runtime
            .receive_ipc_envelope_bounded(receiver, bytes.len(), 0)
            .unwrap();
        assert_eq!(
            (
                ordinary.sender(),
                ordinary.endpoint(),
                ordinary.message().payload()
            ),
            (sender, control, &bytes[..])
        );
        assert_eq!(
            runtime.receive_fixed_peer_retained(&binding, delivery, bytes.len() - 1, &mut retained),
            Err(FixedPeerError::Runtime(TaskRuntimeError::ReceiveCapacity))
        );
        assert!(retained.is_none());

        runtime.revoke_capability(sender, forward_signal).unwrap();
        runtime
            .receive_fixed_peer_retained(&binding, delivery, bytes.len(), &mut retained)
            .unwrap();
        assert_eq!(
            runtime.receive_fixed_peer_retained(&binding, delivery, bytes.len(), &mut retained),
            Err(FixedPeerError::Pending)
        );
        let (held_delivery, envelope) = retained.as_ref().unwrap();
        assert_eq!(*held_delivery, delivery);
        assert_eq!(
            runtime
                .confirm_fixed_peer_receipt(&mut binding, delivery, envelope, bytes)
                .unwrap()
                .delivery(),
            delivery,
        );
        assert_eq!(
            runtime.confirm_fixed_peer_receipt(&mut binding, delivery, envelope, bytes),
            Err(FixedPeerError::StaleDelivery)
        );
        assert!(
            binding
                .directions
                .iter()
                .all(|direction| direction.pending.is_none())
        );
        assert_eq!(
            [
                binding.directions[0].endpoint.object(),
                binding.directions[1].endpoint.object()
            ],
            [control, reply]
        );
    }

    #[test]
    fn retained_route_acknowledgement_and_withdrawal_are_generation_bound() {
        let mut runtime = TaskRuntime::<3, 2>::new(1000, 1).unwrap();
        let receiver = task(&mut runtime, 0x20_0000);
        let sender = task(&mut runtime, 0x30_0000);
        let owner = task(&mut runtime, 0x40_0000);
        let [forward, reverse] =
            [(sender, ObjectId(81)), (receiver, ObjectId(82))].map(|(task, object)| {
                let control = runtime
                    .capabilities_mut(owner)
                    .unwrap()
                    .insert(object, Rights::CONTROL)
                    .unwrap();
                let signal = runtime
                    .capabilities_mut(task)
                    .unwrap()
                    .insert(object, Rights::SIGNAL)
                    .unwrap();
                FixedPeerDirection::new(task, Endpoint::new(object), signal, control)
            });
        let describe = |direction: &FixedPeerDirection| {
            (
                direction.sender,
                direction.endpoint.object(),
                direction.signal,
                direction.control,
            )
        };
        let original_directions = [describe(&forward), describe(&reverse)];
        let mut slot = Some(runtime.install_fixed_peer(owner, forward, reverse).unwrap());
        runtime.start();
        assert_eq!(runtime.current(), Some(receiver));

        let bytes = b"release";
        let old_route = slot.as_ref().unwrap().route_id();
        let old_delivery = runtime
            .deliver_fixed_peer(slot.as_mut().unwrap(), sender, bytes, 0)
            .unwrap();
        let mut retained = None;
        assert!(matches!(
            runtime.withdraw_fixed_peer(&mut slot, old_route),
            Err(FixedPeerError::Pending)
        ));
        runtime
            .receive_fixed_peer_retained(
                slot.as_ref().unwrap(),
                old_delivery,
                bytes.len(),
                &mut retained,
            )
            .unwrap();
        assert!(matches!(
            runtime.withdraw_fixed_peer(&mut slot, old_route),
            Err(FixedPeerError::Pending)
        ));
        assert_eq!(
            runtime.confirm_retained_fixed_peer(
                slot.as_mut().unwrap(),
                old_delivery,
                &mut retained,
                b"mismatch"
            ),
            Err(FixedPeerError::StaleDelivery),
        );
        assert_eq!(retained.as_ref().unwrap().0, old_delivery);
        assert_eq!(
            runtime
                .confirm_retained_fixed_peer(
                    slot.as_mut().unwrap(),
                    old_delivery,
                    &mut retained,
                    bytes
                )
                .unwrap()
                .delivery(),
            old_delivery,
        );
        assert!(retained.is_none());
        let returned = runtime.withdraw_fixed_peer(&mut slot, old_route).unwrap();
        assert_eq!(returned.each_ref().map(describe), original_directions);
        assert!(slot.is_none());
        assert!(matches!(
            runtime.withdraw_fixed_peer(&mut slot, old_route),
            Err(FixedPeerError::StaleDelivery)
        ));

        let [forward, reverse] = returned;
        slot = Some(runtime.install_fixed_peer(owner, forward, reverse).unwrap());
        let replacement = slot.as_ref().unwrap().route_id();
        assert_ne!(replacement, old_route);
        assert!(matches!(
            runtime.withdraw_fixed_peer(&mut slot, old_route),
            Err(FixedPeerError::StaleDelivery)
        ));
        assert_eq!(slot.as_ref().unwrap().route_id(), replacement);
        let delivery = runtime
            .deliver_fixed_peer(slot.as_mut().unwrap(), sender, bytes, 0)
            .unwrap();
        assert_eq!(
            runtime.receive_fixed_peer_retained(
                slot.as_ref().unwrap(),
                old_delivery,
                bytes.len(),
                &mut retained
            ),
            Err(FixedPeerError::StaleDelivery),
        );
        runtime
            .receive_fixed_peer_retained(
                slot.as_ref().unwrap(),
                delivery,
                bytes.len(),
                &mut retained,
            )
            .unwrap();
        assert_eq!(
            runtime.confirm_retained_fixed_peer(
                slot.as_mut().unwrap(),
                old_delivery,
                &mut retained,
                bytes
            ),
            Err(FixedPeerError::StaleDelivery),
        );
        assert_eq!(retained.as_ref().unwrap().0, delivery);
        runtime
            .confirm_retained_fixed_peer(slot.as_mut().unwrap(), delivery, &mut retained, bytes)
            .unwrap();
        let returned = runtime.withdraw_fixed_peer(&mut slot, replacement).unwrap();
        assert_eq!(returned.each_ref().map(describe), original_directions);
        assert!(slot.is_none());
    }

    #[test]
    fn installed_pair_uses_authenticated_inbox_and_exact_retirement() {
        let mut runtime = TaskRuntime::<3, 2>::new(1000, 1).unwrap();
        let owner = task(&mut runtime, 0x20_0000);
        let left = task(&mut runtime, 0x30_0000);
        let right = task(&mut runtime, 0x40_0000);
        let a = ObjectId(101);
        let b = ObjectId(102);
        let a_control = runtime
            .capabilities_mut(owner)
            .unwrap()
            .insert(a, Rights::CONTROL)
            .unwrap();
        let b_control = runtime
            .capabilities_mut(owner)
            .unwrap()
            .insert(b, Rights::CONTROL)
            .unwrap();
        let a_signal = runtime
            .capabilities_mut(left)
            .unwrap()
            .insert(a, Rights::SIGNAL)
            .unwrap();
        let b_signal = runtime
            .capabilities_mut(right)
            .unwrap()
            .insert(b, Rights::SIGNAL)
            .unwrap();
        assert!(matches!(
            runtime.install_fixed_peer(
                owner,
                FixedPeerDirection::new(left, Endpoint::new(a), a_signal, b_control),
                FixedPeerDirection::new(right, Endpoint::new(b), b_signal, a_control),
            ),
            Err(FixedPeerError::Unauthorized)
        ));
        let mut pair = runtime
            .install_fixed_peer(
                owner,
                FixedPeerDirection::new(left, Endpoint::new(a), a_signal, a_control),
                FixedPeerDirection::new(right, Endpoint::new(b), b_signal, b_control),
            )
            .unwrap();

        assert_eq!(
            runtime.deliver_fixed_peer(&mut pair, owner, b"x", 0),
            Err(FixedPeerError::Unauthorized)
        );
        assert_eq!(
            runtime.deliver_fixed_peer(&mut pair, left, &[0; 1501], 0),
            Err(FixedPeerError::PacketSize)
        );
        assert_eq!(
            runtime.deliver_fixed_peer(&mut pair, left, &[0; 33], 33),
            Err(FixedPeerError::PacketSize)
        );

        runtime.start();
        assert_eq!(runtime.current(), Some(owner));
        let mut closed = NetworkPacketDispatcher::from_startup(&runtime, right, None).unwrap();
        assert_eq!(
            closed.send(&mut runtime, b"closed", 0),
            Err(FixedPeerError::Unauthorized)
        );
        assert!(matches!(
            NetworkPacketDispatcher::from_startup(&runtime, owner, Some(&mut pair)),
            Err(FixedPeerError::Unauthorized)
        ));
        {
            let mut dispatcher =
                NetworkPacketDispatcher::from_startup(&runtime, right, Some(&mut pair)).unwrap();
            assert_eq!(
                dispatcher.send(&mut runtime, b"wrong current task", 0),
                Err(FixedPeerError::Unauthorized)
            );
            runtime.yield_current().unwrap();
            assert_eq!(runtime.current(), Some(left));
            let delivery = dispatcher.send(&mut runtime, b"inline", 0).unwrap();
            assert_eq!(
                dispatcher.send(&mut runtime, b"busy", 0),
                Err(FixedPeerError::Pending)
            );
            runtime.yield_current().unwrap();
            assert_eq!(runtime.current(), Some(right));
            let envelope = runtime.receive_ipc_envelope_bounded(right, 6, 0).unwrap();
            assert_eq!(envelope.sender(), left);
            assert_eq!(envelope.message().payload(), b"inline");
            assert_eq!(
                closed.retire(&runtime, delivery, &envelope),
                Err(FixedPeerError::Unauthorized)
            );
            dispatcher.retire(&runtime, delivery, &envelope).unwrap();
            assert_eq!(
                dispatcher.retire(&runtime, delivery, &envelope),
                Err(FixedPeerError::StaleDelivery)
            );
        }

        let data = [7; MAX_HEADER + MAX_DATA];
        let forward = runtime
            .deliver_fixed_peer(&mut pair, left, &data, MAX_HEADER)
            .unwrap();
        let reverse = runtime
            .deliver_fixed_peer(&mut pair, right, b"reply", 0)
            .unwrap();
        assert_eq!(
            runtime.deliver_fixed_peer(&mut pair, left, b"busy", 0),
            Err(FixedPeerError::Pending)
        );
        let received = runtime
            .receive_ipc_envelope_bounded(right, data.len(), 0)
            .unwrap();
        assert_eq!(received.sender(), left);
        assert_eq!(received.endpoint(), a);
        assert_eq!(received.message().payload(), &data);
        assert_eq!(
            runtime.deliver_fixed_peer(&mut pair, left, b"still busy", 0),
            Err(FixedPeerError::Pending)
        );
        assert_eq!(
            runtime.retire_fixed_peer(&mut pair, left, forward, &received),
            Err(FixedPeerError::Unauthorized)
        );
        let stale = FixedPeerDelivery {
            generation: forward.generation + 1,
            ..forward
        };
        assert_eq!(
            runtime.retire_fixed_peer(&mut pair, right, stale, &received),
            Err(FixedPeerError::StaleDelivery)
        );
        runtime
            .retire_fixed_peer(&mut pair, right, forward, &received)
            .unwrap();
        let next = runtime
            .deliver_fixed_peer(&mut pair, left, b"next", 0)
            .unwrap();
        assert_eq!(
            runtime.retire_fixed_peer(&mut pair, right, forward, &received),
            Err(FixedPeerError::StaleDelivery)
        );
        runtime.revoke_capability(owner, a_control).unwrap();
        assert_eq!(
            runtime.deliver_fixed_peer(&mut pair, left, b"revoked", 0),
            Err(FixedPeerError::Unauthorized)
        );
        let received = runtime.receive_ipc_envelope_bounded(right, 4, 0).unwrap();
        runtime
            .retire_fixed_peer(&mut pair, right, next, &received)
            .unwrap();
        let received = runtime.receive_ipc_envelope_bounded(left, 5, 0).unwrap();
        assert_eq!(received.message().payload(), b"reply");
        // Dequeuing a frame cannot confirm it before the Launcher is current.
        assert_eq!(
            runtime.confirm_fixed_peer_receipt(&mut pair, reverse, &received, b"reply"),
            Err(FixedPeerError::Unauthorized)
        );
        runtime.yield_current().unwrap();
        runtime.yield_current().unwrap();
        assert_eq!(runtime.current(), Some(left));
        assert_eq!(
            runtime.confirm_fixed_peer_receipt(&mut pair, reverse, &received, b"wrong"),
            Err(FixedPeerError::StaleDelivery)
        );
        assert_eq!(
            runtime.deliver_fixed_peer(&mut pair, right, b"after revocation", 0),
            Err(FixedPeerError::Unauthorized)
        );
        let receipt = runtime
            .confirm_fixed_peer_receipt(&mut pair, reverse, &received, b"reply")
            .unwrap();
        assert_eq!(receipt.delivery(), reverse);
        assert_eq!(
            runtime.confirm_fixed_peer_receipt(&mut pair, reverse, &received, b"reply"),
            Err(FixedPeerError::StaleDelivery)
        );
    }
}
