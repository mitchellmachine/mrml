use core::cell::RefCell;
use core::num::NonZeroU64;

use mrml_kernel::arch::x86_64::UserContext;
use mrml_kernel::{
    Endpoint, FixedPeerDirection, NetworkPacketDispatcher, ObjectId, PhysAddr, Priority,
    ReceivedMessage, Rights, TaskId, TaskRuntime,
};
use mrml_network::guest_dispatch::packet::{Delivery, InstalledPacketIo, PacketPort, PacketReply};
use mrml_network_lease::guest::Peer;

type Runtime = TaskRuntime<3, 2>;

// In this hosted component test the call boundary is in process. Only this
// side of it sees kernel state or a consumed envelope.
struct HostedCall<'a, 'b> {
    runtime: &'a RefCell<Runtime>,
    dispatcher: NetworkPacketDispatcher<'b>,
    consumed: &'a RefCell<Option<ReceivedMessage>>,
}

impl InstalledPacketIo for HostedCall<'_, '_> {
    fn authorizes(&self, network: Peer, peer: Peer) -> bool {
        self.dispatcher.authorizes_network(
            &self.runtime.borrow(),
            TaskId::from_token(network.task_token()),
            TaskId::from_token(peer.task_token()),
        )
    }

    fn send(&mut self, bytes: &[u8], header_length: usize) -> Option<Delivery> {
        let sent = self
            .dispatcher
            .send(&mut self.runtime.borrow_mut(), bytes, header_length)
            .ok()?;
        Some(Delivery {
            generation: NonZeroU64::new(sent.generation())?,
            sequence: NonZeroU64::new(sent.sequence())?,
        })
    }

    fn retire(&mut self, delivery: Delivery) -> bool {
        let mut slot = self.consumed.borrow_mut();
        let Some(envelope) = slot.as_ref() else {
            return false;
        };
        if self
            .dispatcher
            .retire_consumed(
                &self.runtime.borrow(),
                delivery.generation.get(),
                delivery.sequence.get(),
                envelope,
            )
            .is_err()
        {
            return false;
        }
        slot.take();
        true
    }
}

fn task(runtime: &mut Runtime, root: u64) -> TaskId {
    runtime
        .create(
            Priority::NORMAL,
            UserContext::new(PhysAddr::new(root).unwrap(), 0x40_0000, 0x70_0000).unwrap(),
        )
        .unwrap()
}

fn direction(
    runtime: &mut Runtime,
    owner: TaskId,
    sender: TaskId,
    object: u64,
) -> FixedPeerDirection {
    let object = ObjectId(object);
    let control = runtime
        .capabilities_mut(owner)
        .unwrap()
        .insert(object, Rights::CONTROL)
        .unwrap();
    let signal = runtime
        .capabilities_mut(sender)
        .unwrap()
        .insert(object, Rights::SIGNAL)
        .unwrap();
    FixedPeerDirection::new(sender, Endpoint::new(object), signal, control)
}

#[test]
fn network_frames_use_kernel_delivery_and_retire_only_consumed_envelope() {
    let mut runtime = Runtime::new(1000, 1).unwrap();
    let owner = task(&mut runtime, 0x20_0000);
    let sender = task(&mut runtime, 0x30_0000);
    let network = task(&mut runtime, 0x40_0000);
    let forward = direction(&mut runtime, owner, sender, 101);
    let reverse = direction(&mut runtime, owner, network, 102);
    let mut binding = runtime.install_fixed_peer(owner, forward, reverse).unwrap();
    let dispatcher =
        NetworkPacketDispatcher::from_startup(&runtime, network, Some(&mut binding)).unwrap();
    runtime.start();
    runtime.yield_current().unwrap();
    assert_eq!(runtime.current(), Some(sender));
    let runtime = RefCell::new(runtime);
    let consumed = RefCell::new(None);
    let mut offer = Some(HostedCall {
        runtime: &runtime,
        dispatcher,
        consumed: &consumed,
    });
    let sender_peer = Peer::from_task_token(sender.token()).unwrap();
    let network_peer = Peer::from_task_token(network.token()).unwrap();
    assert!(PacketPort::take_installed(sender_peer, network_peer, &mut offer).is_none());
    let owner_peer = Peer::from_task_token(owner.token()).unwrap();
    assert!(PacketPort::take_installed(network_peer, owner_peer, &mut offer).is_none());
    let mut port = PacketPort::take_installed(network_peer, sender_peer, &mut offer).unwrap();
    assert!(offer.is_none());

    let frame = [1, 1, 1, b'h', b'p'];
    let PacketReply::Sent(delivery) = port.dispatch(&frame).unwrap() else {
        panic!("expected inline send")
    };
    assert_eq!(port.dispatch(&frame), Ok(PacketReply::Refused));
    let mut retire = [0; 18];
    retire[..2].copy_from_slice(&[1, 2]);
    retire[2..10].copy_from_slice(&delivery.generation.get().to_le_bytes());
    retire[10..18].copy_from_slice(&delivery.sequence.get().to_le_bytes());
    runtime.borrow_mut().yield_current().unwrap();
    assert_eq!(runtime.borrow().current(), Some(network));
    assert_eq!(port.dispatch(&retire), Ok(PacketReply::Refused));
    let envelope = runtime
        .borrow_mut()
        .receive_ipc_envelope_bounded(network, 2, 0)
        .unwrap();
    assert_eq!(envelope.sender(), sender);
    assert_eq!(envelope.message().payload(), b"hp");
    *consumed.borrow_mut() = Some(envelope);
    retire[9] ^= 1;
    assert_eq!(port.dispatch(&retire), Ok(PacketReply::Refused));
    retire[9] ^= 1;
    assert_eq!(port.dispatch(&retire), Ok(PacketReply::Retired));
    assert_eq!(port.dispatch(&retire), Ok(PacketReply::Refused));
}
