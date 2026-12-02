use super::*;
use mrml_kernel::{
    MemoryPoolTable, ObjectId, PAGE_SIZE, PhysicalExtent, reserve_microvm_peer_page_projection,
};

mod peer_pair;
mod ready_bench;

struct Fixture {
    caps: CapabilitySpace<12>,
    _memory: MemoryPoolTable<1, 1, 2>,
    peers: [Capability; 2],
    projection: MicrovmPeerPageProjection,
    write: Capability,
    descriptor: GraphicsBufferDescriptor,
}

impl Fixture {
    fn new(namespace: u16) -> Self {
        let mut caps = CapabilitySpace::new();
        let mut memory = MemoryPoolTable::new(namespace).unwrap();
        let (pool, allocation) = memory
            .create_root(
                1,
                2,
                0,
                Rights::ALLOCATE
                    .union(Rights::CONTROL)
                    .union(Rights::INSPECT),
                &mut caps,
            )
            .unwrap();
        let target_rights = Rights::MAP.union(Rights::INSPECT).union(Rights::CONTROL);
        let peers = [
            caps.insert(ObjectId(100), target_rights).unwrap(),
            caps.insert(ObjectId(101), target_rights).unwrap(),
        ];
        let (projection, _) = reserve_microvm_peer_page_projection(
            &mut memory,
            pool,
            allocation,
            peers[0],
            peers[1],
            0x700,
            0x800,
            &mut caps,
        )
        .unwrap();
        let object = ObjectId(103);
        let write = caps.insert(object, Rights::WRITE).unwrap();
        let descriptor = GraphicsBufferDescriptor::new(
            object,
            1,
            PhysicalExtent::new(4, 2).unwrap(),
            20,
            40,
            GraphicsFormat::Bgra8Srgb,
        )
        .unwrap();
        Self {
            caps,
            _memory: memory,
            peers,
            projection,
            write,
            descriptor,
        }
    }

    fn bind<'a>(
        &self,
        bytes: &'a mut [u8],
        write: Capability,
    ) -> Result<(MicrovmInterfaceQueueConsumer, CpuRenderProvider<'a>), RenderQueueError> {
        CpuRenderProvider::bind(
            RenderTarget {
                descriptor: self.descriptor,
                private_bytes: bytes,
                write,
            },
            BindingGenerations {
                provider: 2,
                system: 3,
                policy: 4,
                binding: 5,
            },
            &self.projection,
            self.peers,
            &self.caps,
        )
    }
}

fn request() -> wire::ReplaceOpaqueRequest {
    wire::ReplaceOpaqueRequest {
        x: 1,
        y: 0,
        width: 2,
        height: 2,
        rgb: 0x0137ef,
    }
}

#[test]
fn projected_request_renders_exact_private_pixels_once_and_returns_only_count() {
    let f = Fixture::new(990);
    let mut pixels = [7; 40];
    let mut page = [0; PAGE_SIZE as usize];
    {
        let (mut client, mut server) = f.bind(&mut pixels, f.write).unwrap();
        client
            .initialize(&mut page, &f.projection, &f.caps)
            .unwrap();
        let call = client
            .submit(
                &mut page,
                &f.projection,
                &f.caps,
                wire::OP_REPLACE_OPAQUE,
                &request().encode().unwrap(),
            )
            .unwrap();
        let reply = server
            .serve(&mut page, &f.projection, &f.caps, call)
            .unwrap();
        assert!(
            server
                .serve(&mut page, &f.projection, &f.caps, call)
                .is_err()
        );
        let mut bytes = [0; wire::RESPONSE_BYTES];
        assert_eq!(
            client
                .consume_response(&mut page, &f.projection, &f.caps, reply, &mut bytes)
                .unwrap(),
            (wire::OP_REPLACE_OPAQUE, wire::RESPONSE_BYTES)
        );
        assert_eq!(request().decode_response(&bytes), Some(Ok(4)));
        assert!(
            client
                .consume_response(&mut page, &f.projection, &f.caps, reply, &mut bytes)
                .is_err()
        );
    }
    for row in pixels.chunks_exact(20) {
        assert_eq!(&row[..4], &[7; 4]);
        assert_eq!(&row[4..12], &[239, 55, 1, 255, 239, 55, 1, 255]);
        assert_eq!(&row[12..], &[7; 8]);
    }
}

#[test]
fn target_requires_exact_write_grant_object_and_extent() {
    let mut f = Fixture::new(991);
    let read = f.caps.insert(f.descriptor.object(), Rights::READ).unwrap();
    let broad = f
        .caps
        .insert(f.descriptor.object(), Rights::WRITE.union(Rights::READ))
        .unwrap();
    let other = f.caps.insert(ObjectId(201), Rights::WRITE).unwrap();
    let mut pixels = [7; 40];
    for invalid in [read, broad, other] {
        assert!(matches!(
            f.bind(&mut pixels, invalid),
            Err(RenderQueueError::TargetDenied)
        ));
    }
    assert!(matches!(
        f.bind(&mut pixels[..32], f.write),
        Err(RenderQueueError::InvalidTarget)
    ));
    assert_eq!(pixels, [7; 40]);
}

#[test]
fn revoke_after_submission_prevents_mutation_even_after_capability_slot_reuse() {
    let mut f = Fixture::new(992);
    let mut pixels = [7; 40];
    let mut page = [0; PAGE_SIZE as usize];
    let (mut client, mut server) = f.bind(&mut pixels, f.write).unwrap();
    client
        .initialize(&mut page, &f.projection, &f.caps)
        .unwrap();
    let call = client
        .submit(
            &mut page,
            &f.projection,
            &f.caps,
            wire::OP_REPLACE_OPAQUE,
            &request().encode().unwrap(),
        )
        .unwrap();
    f.caps.revoke(f.write).unwrap();
    let _replacement = f.caps.insert(f.descriptor.object(), Rights::WRITE).unwrap();
    let reply = server
        .serve(&mut page, &f.projection, &f.caps, call)
        .unwrap();
    let mut response = [0; wire::RESPONSE_BYTES];
    client
        .consume_response(&mut page, &f.projection, &f.caps, reply, &mut response)
        .unwrap();
    assert_eq!(
        request().decode_response(&response),
        Some(Err(wire::ReplaceOpaqueError::PermissionDenied))
    );
    assert_eq!(pixels, [7; 40]);
}

#[test]
fn unsupported_operation_returns_invalid_request_without_writing() {
    // A complete, valid frame on a live target, with only the separately
    // submitted operation outside the render endpoint's supported set.
    check_rejected_calls(&[(9, &request().encode().unwrap())]);
}

#[test]
fn malformed_or_out_of_bounds_requests_do_not_write() {
    let valid = request().encode().unwrap();
    let mut alpha_in_rgb = valid;
    alpha_in_rgb[wire::REQUEST_BYTES - 1] = 0x80;
    let outside = wire::ReplaceOpaqueRequest { x: 3, ..request() }
        .encode()
        .unwrap();
    check_rejected_calls(&[
        (wire::OP_REPLACE_OPAQUE, &valid[..8]),
        (wire::OP_REPLACE_OPAQUE, &outside),
        (wire::OP_REPLACE_OPAQUE, &alpha_in_rgb),
    ]);
}

fn check_rejected_calls(cases: &[(u32, &[u8])]) {
    let f = Fixture::new(993);
    let mut pixels = [7; 40];
    let mut page = [0; PAGE_SIZE as usize];
    let (mut client, mut server) = f.bind(&mut pixels, f.write).unwrap();
    client
        .initialize(&mut page, &f.projection, &f.caps)
        .unwrap();
    for &(op, frame) in cases {
        let call = client
            .submit(&mut page, &f.projection, &f.caps, op, frame)
            .unwrap();
        let reply = server
            .serve(&mut page, &f.projection, &f.caps, call)
            .unwrap();
        let mut response = [0; wire::RESPONSE_BYTES];
        assert_eq!(
            client
                .consume_response(&mut page, &f.projection, &f.caps, reply, &mut response)
                .unwrap()
                .0,
            op
        );
        assert_eq!(
            request().decode_response(&response),
            Some(Err(wire::ReplaceOpaqueError::InvalidRequest))
        );
    }
    assert_eq!(pixels, [7; 40]);
}

#[test]
fn foreign_notification_or_retired_peer_projection_never_writes_target() {
    let mut local = Fixture::new(994);
    let other = Fixture::new(995);
    let mut pixels = [7; 40];
    let mut foreign_pixels = [3; 40];
    let mut page = [0; PAGE_SIZE as usize];
    let mut other_page = [0; PAGE_SIZE as usize];
    let (client, mut server) = local.bind(&mut pixels, local.write).unwrap();
    let (foreign, _) = other.bind(&mut foreign_pixels, other.write).unwrap();
    client
        .initialize(&mut page, &local.projection, &local.caps)
        .unwrap();
    foreign
        .initialize(&mut other_page, &other.projection, &other.caps)
        .unwrap();
    let bytes = request().encode().unwrap();
    let call = client
        .submit(
            &mut page,
            &local.projection,
            &local.caps,
            wire::OP_REPLACE_OPAQUE,
            &bytes,
        )
        .unwrap();
    let wrong = foreign
        .submit(
            &mut other_page,
            &other.projection,
            &other.caps,
            wire::OP_REPLACE_OPAQUE,
            &bytes,
        )
        .unwrap();
    assert!(
        server
            .serve(&mut page, &local.projection, &local.caps, wrong)
            .is_err()
    );
    local.caps.revoke(local.peers[0]).unwrap();
    assert!(
        server
            .serve(&mut page, &local.projection, &local.caps, call)
            .is_err()
    );
    assert_eq!(pixels, [7; 40]);
}

#[test]
fn only_ready_submission_can_render_a_group_and_retired_write_denies_each_item() {
    let mut f = Fixture::new(1149);
    let mut storage = [0; wire::ready::MAX_REQUEST];
    let calls = [
        request(),
        wire::ReplaceOpaqueRequest {
            rgb: 0x102030,
            ..request()
        },
    ];
    let frame = wire::ready::encode(&calls, &mut storage).unwrap();
    let records = wire::ready::records(frame).unwrap();
    let prefix = &frame[..frame.len() - records.len() * wire::REQUEST_BYTES];
    let mut pixels = [7; 40];
    let mut page = [0; PAGE_SIZE as usize];
    let (mut client, mut server) = f.bind(&mut pixels, f.write).unwrap();
    client
        .initialize(&mut page, &f.projection, &f.caps)
        .unwrap();
    let mut output = [0; wire::ready::MAX_REPLY];
    for turn in [1, 2, 0] {
        let call = if turn == 0 {
            client.submit(
                &mut page,
                &f.projection,
                &f.caps,
                wire::OP_REPLACE_OPAQUE,
                frame,
            )
        } else {
            client.submit_ready(
                &mut page,
                &f.projection,
                &f.caps,
                wire::OP_REPLACE_OPAQUE,
                prefix,
                records,
            )
        }
        .unwrap();
        if turn == 2 {
            f.caps.revoke(f.write).unwrap();
        }
        let done = server.serve(&mut page, &f.projection, &f.caps, call);
        if turn == 0 {
            assert_eq!(
                done,
                Err(RenderQueueError::Queue(
                    MicrovmInterfaceQueueError::OutputTooSmall
                ))
            );
            break;
        }
        let done = done.unwrap();
        let (_, n) = client
            .consume_response(&mut page, &f.projection, &f.caps, done, &mut output)
            .unwrap();
        let expected = if turn == 1 {
            Ok(4)
        } else {
            Err(wire::ReplaceOpaqueError::PermissionDenied)
        };
        assert_eq!(n, wire::RESPONSE_BYTES * call.ready_items());
        for result in output[..n].chunks_exact(wire::RESPONSE_BYTES) {
            assert_eq!(request().decode_response(result), Some(expected));
        }
    }
    for row in pixels.chunks_exact(20) {
        assert_eq!(&row[..4], &[7; 4]);
        assert_eq!(&row[4..12], &[0x30, 0x20, 0x10, 255, 0x30, 0x20, 0x10, 255]);
        assert_eq!(&row[12..], &[7; 8]);
    }
}
