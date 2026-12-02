use super::super::tests::Tasks;
use super::*;
use crate::guest_service::{GuestRenderIo, Receipt, serve_once};
use mrml_interface_graphics_render_v1 as wire;
use mrml_kernel::{GraphicsFormat, PhysicalExtent};

struct DrawIo<'a, 'rt, 'r> {
    target: &'a mut ProviderTargetBinding<'rt, 'r, 3, 4>,
    provider: TaskId,
    peer: TaskId,
    write: Capability,
    response: Option<[u8; wire::RESPONSE_BYTES]>,
}

fn draw() -> wire::ReplaceOpaqueRequest {
    wire::ReplaceOpaqueRequest {
        x: 1,
        y: 0,
        width: 2,
        height: 2,
        rgb: 0x12ab34,
    }
}

impl GuestRenderIo for DrawIo<'_, '_, '_> {
    fn receive(&mut self, frame: &mut [u8]) -> Option<Receipt> {
        frame[..wire::REQUEST_BYTES].copy_from_slice(&draw().encode().unwrap());
        Some(Receipt {
            sender: self.peer,
            bytes: wire::REQUEST_BYTES,
            capabilities: 0,
        })
    }
    fn authorize_target_write(&mut self) -> bool {
        self.target
            .authorize_write(self.provider, self.write)
            .is_ok()
    }
    fn write_target(&mut self, offset: usize, bytes: &[u8]) -> bool {
        self.target
            .write(self.provider, self.write, offset as u64, bytes)
            .is_ok()
    }
    fn reply(&mut self, frame: &[u8]) -> bool {
        self.response = Some(frame.try_into().unwrap());
        true
    }
}

fn descriptor(generation: u64) -> GraphicsBufferDescriptor {
    GraphicsBufferDescriptor::new(
        ObjectId(11),
        generation,
        PhysicalExtent::new(4, 2).unwrap(),
        16,
        32,
        GraphicsFormat::Rgba8Srgb,
    )
    .unwrap()
}

#[test]
fn fixed_target_uses_the_projected_leaf_for_each_draw_and_survives_busy_retirement() {
    let mut t = Tasks::new();
    let scheduler = RenderTargetSupervisor::new(&mut t.runtime);
    let target = PrivateRenderTarget::new(descriptor(7), [7; TARGET_BYTES]);
    let stage = |selection, target| {
        ProviderTargetBinding::stage(
            &scheduler,
            t.supervisor,
            t.task,
            t.peer,
            t.endpoint,
            selection,
            t.image,
            target,
        )
    };
    let (error, target) = stage(descriptor(8), target).err().unwrap();
    assert_eq!(error, TargetError::Denied);
    assert_eq!(scheduler.runtime.borrow().context(t.task).unwrap().r12, 0);
    let mut binding = stage(descriptor(7), target).ok().unwrap();
    let entry = binding.with_staged_entry(|entry| *entry).unwrap();
    let write = Capability::from_token(entry.r12);
    let reply = Capability::from_token(entry.r13);
    assert_eq!(
        binding.write(t.peer, write, 0, &[1]),
        Err(TargetError::Denied)
    );
    assert_eq!(
        binding.write(t.task, reply, 0, &[1]),
        Err(TargetError::Denied)
    );
    assert_eq!(
        binding.write(t.task, write, u64::MAX, &[1]),
        Err(TargetError::Range)
    );
    assert_eq!(
        binding.write(t.task, write, 31, &[1, 2]),
        Err(TargetError::Range)
    );

    let mut io = DrawIo {
        target: &mut binding,
        provider: t.task,
        peer: t.peer,
        write,
        response: None,
    };
    serve_once(&mut io, t.peer).unwrap();
    assert_eq!(draw().decode_response(&io.response.unwrap()), Some(Ok(4)));
    let held = scheduler.runtime.borrow();
    assert!(held.construction_pending(t.task).unwrap());
    let (error, mut closed) = binding.retire().err().unwrap();
    assert_eq!(error, TargetError::Busy);
    assert_eq!(
        closed.write(t.task, write, 0, &[0]),
        Err(TargetError::Denied)
    );
    drop(held);
    let pixels = closed.retire().ok().unwrap().into_pixels();
    for row in pixels.chunks_exact(16) {
        assert_eq!(
            row,
            &[
                7, 7, 7, 7, 0x12, 0xab, 0x34, 255, 0x12, 0xab, 0x34, 255, 7, 7, 7, 7
            ]
        );
    }
    let runtime = scheduler.runtime.borrow();
    assert!(
        runtime
            .authorize_capability_exact(t.task, reply, Rights::SIGNAL, t.endpoint.object)
            .is_err()
    );
    assert!(
        runtime
            .authorize_capability_exact(t.task, write, Rights::WRITE, ObjectId(11))
            .is_err()
    );
    assert!(
        runtime
            .authorize_capability_exact(
                t.supervisor,
                t.image,
                Rights::WRITE.union(Rights::DELEGATE),
                ObjectId(11)
            )
            .is_ok()
    );
}

#[test]
fn root_withdrawal_denies_the_next_row_and_retirement_spares_reused_slots() {
    let mut t = Tasks::new();
    let scheduler = RenderTargetSupervisor::new(&mut t.runtime);
    let mut binding = ProviderTargetBinding::stage(
        &scheduler,
        t.supervisor,
        t.task,
        t.peer,
        t.endpoint,
        descriptor(1),
        t.image,
        PrivateRenderTarget::new(descriptor(1), [0; TARGET_BYTES]),
    )
    .ok()
    .unwrap();
    let write = Capability::from_token(scheduler.runtime.borrow().context(t.task).unwrap().r12);
    binding.write(t.task, write, 0, &[1]).unwrap();
    binding.withdraw_target_write().unwrap();
    assert_eq!(binding.with_staged_entry(|_| ()), Err(TargetError::Denied));
    let mut runtime = scheduler.runtime.borrow_mut();
    let replacement = runtime
        .capabilities_mut(t.task)
        .unwrap()
        .insert(ObjectId(11), Rights::WRITE)
        .unwrap();
    assert_ne!(replacement, write);
    drop(runtime);
    assert_eq!(
        binding.write(t.task, write, 16, &[2]),
        Err(TargetError::Denied)
    );
    assert_eq!(
        binding.write(t.task, replacement, 16, &[2]),
        Err(TargetError::Denied)
    );
    let pixels = binding.retire().ok().unwrap().into_pixels();
    assert_eq!(pixels[0], 1);
    assert_eq!(&pixels[1..], &[0; TARGET_BYTES - 1]);
    scheduler
        .runtime
        .borrow()
        .authorize_capability_exact(t.task, replacement, Rights::WRITE, ObjectId(11))
        .unwrap();
}
