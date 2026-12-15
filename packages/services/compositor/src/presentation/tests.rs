use super::*;
use crate::GraphicsRegistryGeneration;
use mrml_kernel::{
    DisplayOutputIdentity, GraphicsBufferDescriptor, GraphicsFormat, IsolationApplicationSpec,
    PhysicalExtent, SurfaceIdentity, prepare_isolation_application_route,
};

const CALL: ObjectId = ObjectId(30);

fn app<const N: usize>(
    table: &mut IsolationAdmissionTable<N>,
    domain: u64,
    artifact: [u8; 64],
) -> RoutedIsolationApplication<()> {
    let spec = IsolationApplicationSpec::new(
        ObjectId(domain),
        ObjectId(domain + 100),
        1,
        artifact,
        1,
        1,
        IsolationPlacement::Microvm,
    )
    .unwrap();
    prepare_isolation_application_route(table, spec)
        .unwrap()
        .commit(table, ())
        .unwrap()
}

struct Objects {
    registry: GraphicsObjectRegistry<4>,
    private: CapabilitySpace<4>,
    handles: AttachmentScope,
    alternative: abi::OpaqueHandle,
    read: Capability,
}

impl Objects {
    fn new() -> Self {
        let mut registry = GraphicsObjectRegistry::new(GraphicsRegistryGeneration::new(7).unwrap());
        let mut private = CapabilitySpace::new();
        let surface = registry
            .register(RegisteredGraphicsObject::Surface {
                capability: private.insert(ObjectId(1), Rights::CONTROL).unwrap(),
                identity: SurfaceIdentity::new(ObjectId(1), 5).unwrap(),
            })
            .unwrap();
        let output = registry
            .register(RegisteredGraphicsObject::Output {
                capability: private.insert(ObjectId(2), Rights::INSPECT).unwrap(),
                identity: DisplayOutputIdentity::new(ObjectId(2), 6).unwrap(),
            })
            .unwrap();
        let mut buffer = |id| {
            let capability = private.insert(ObjectId(id), Rights::READ).unwrap();
            let descriptor = GraphicsBufferDescriptor::new(
                ObjectId(id),
                7,
                PhysicalExtent::new(2, 2).unwrap(),
                12,
                24,
                GraphicsFormat::Bgra8Srgb,
            )
            .unwrap();
            (
                registry
                    .register(RegisteredGraphicsObject::Buffer {
                        capability,
                        descriptor,
                    })
                    .unwrap(),
                capability,
            )
        };
        let (handle, read) = buffer(3);
        let (alternative, _) = buffer(4);
        Self {
            registry,
            private,
            handles: AttachmentScope {
                surface,
                output,
                buffer: handle,
                logical_bounds: abi::LogicalRect {
                    x: 0,
                    y: 0,
                    width: 2,
                    height: 2,
                },
                serial: 7,
            },
            alternative,
            read,
        }
    }
}

fn frame(handles: AttachmentScope, serial: u64) -> abi::SurfaceCallFrame {
    let bounds = handles.logical_bounds;
    let empty = abi::LogicalRect {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    };
    abi::encode_surface_call(
        handles.surface,
        handles.output,
        handles.buffer,
        abi::SurfaceState {
            logical_bounds: bounds,
            scale_numerator: 1,
            scale_denominator: 1,
            buffer_width: 2,
            buffer_height: 2,
            buffer_stride: 12,
            buffer_byte_length: 24,
            format: abi::SurfaceFormat::Bgra8Srgb,
            serial,
            damage_count: 0,
            damage: [empty; abi::MAX_DAMAGE_RECTS],
        },
    )
    .unwrap()
}

fn check_queue(artifact: [u8; 64]) {
    let mut table = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let route = app(&mut table, 10, artifact);
    let mut caller = CapabilitySpace::<1>::new();
    let signal = caller.insert(CALL, Rights::SIGNAL).unwrap();
    let mut o = Objects::new();
    let mut endpoint = SurfacePresentEndpoint::bind(
        &route,
        &table,
        CALL,
        signal,
        &caller,
        o.handles,
        &o.registry,
        &o.private,
    )
    .unwrap();
    let mut queue = crate::SurfaceMicrovmQueue::<1>::new(9).unwrap();
    let other = AttachmentScope {
        buffer: o.alternative,
        ..o.handles
    };
    for (handles, serial, expected) in [
        (other, 40, Err(abi::CommitError::PermissionDenied)),
        (o.handles, 40, Err(abi::CommitError::PermissionDenied)),
        (
            AttachmentScope {
                logical_bounds: abi::LogicalRect {
                    x: 1,
                    ..o.handles.logical_bounds
                },
                ..o.handles
            },
            7,
            Err(abi::CommitError::PermissionDenied),
        ),
        (o.handles, 7, Ok(7)),
        (o.handles, 7, Err(abi::CommitError::StaleObject)),
    ] {
        let submitted = queue.guest_submit(frame(handles, serial)).unwrap();
        let (received, frame) = queue.host_receive().unwrap();
        let response = endpoint.dispatch_commit(
            &route,
            signal,
            &table,
            &caller,
            &mut o.registry,
            &o.private,
            frame.bytes(),
        );
        queue.host_complete(received, response).unwrap();
        let (ticket, reply) = queue.guest_collect().unwrap();
        assert_eq!(submitted, ticket);
        assert_eq!(abi::decode_commit_response(&reply), Ok(expected));
    }
    assert_eq!(
        endpoint
            .current_attachment(&table, &caller, &o.registry, &o.private)
            .unwrap()
            .serial(),
        7
    );
}

#[test]
fn existing_surface_queue_returns_only_scoped_commit_results() {
    check_queue([7; 64]);
}

#[test]
#[ignore = "requires an independently signed application fixture and its pinned public root"]
fn signed_application_identity_admits_a_hosted_surface_commit() {
    extern crate std;
    use mrml_kernel::{ArtifactKind, SignedArtifact, TrustRoot};
    use std::io::Read;
    let path = std::env::var_os("MRML_PRESENT_CLIENT_ENVELOPE").unwrap();
    let text = std::env::var("MRML_GRAPHICS_CLIENT_ROOT").unwrap();
    assert_eq!(text.len(), 128);
    let root = core::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap());
    let mut bytes = std::vec::Vec::new();
    std::fs::File::open(path)
        .unwrap()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= 1024 * 1024);
    let image = SignedArtifact::decode(&bytes)
        .unwrap()
        .verify_executable(
            &TrustRoot::new(ArtifactKind::ApplicationImage, root, 1),
            ArtifactKind::ApplicationImage,
        )
        .unwrap();
    assert_eq!(image.artifact().version(), 1);
    check_queue(*image.artifact().digest());
}

#[test]
fn scoped_commit_rejects_other_caller_grant_and_buffer_without_advancing_serial() {
    let mut table = IsolationAdmissionTable::<2>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let first = app(&mut table, 10, [1; 64]);
    let second = app(&mut table, 11, [2; 64]);
    let mut caller = CapabilitySpace::<2>::new();
    let signal = caller.insert(CALL, Rights::SIGNAL).unwrap();
    let broad = caller
        .insert(CALL, Rights::SIGNAL.union(Rights::READ))
        .unwrap();
    let mut o = Objects::new();
    assert!(matches!(
        SurfacePresentEndpoint::bind(
            &first,
            &table,
            CALL,
            broad,
            &caller,
            o.handles,
            &o.registry,
            &o.private
        ),
        Err(PresentError::Denied)
    ));
    let mut endpoint = SurfacePresentEndpoint::bind(
        &first,
        &table,
        CALL,
        signal,
        &caller,
        o.handles,
        &o.registry,
        &o.private,
    )
    .unwrap();
    let valid = frame(o.handles, 7);
    assert_eq!(
        endpoint.commit(
            &second,
            signal,
            &table,
            &caller,
            &mut o.registry,
            &o.private,
            valid.bytes()
        ),
        Err(PresentError::WrongCaller)
    );
    assert_eq!(
        endpoint.commit(
            &first,
            broad,
            &table,
            &caller,
            &mut o.registry,
            &o.private,
            valid.bytes()
        ),
        Err(PresentError::Denied)
    );
    let other = frame(
        AttachmentScope {
            buffer: o.alternative,
            ..o.handles
        },
        100,
    );
    assert_eq!(
        endpoint.commit(
            &first,
            signal,
            &table,
            &caller,
            &mut o.registry,
            &o.private,
            other.bytes()
        ),
        Err(PresentError::WrongAttachment)
    );
    assert_eq!(
        endpoint.commit(
            &first,
            signal,
            &table,
            &caller,
            &mut o.registry,
            &o.private,
            valid.bytes()
        ),
        Ok(7)
    );
    let binding = endpoint
        .current_attachment(&table, &caller, &o.registry, &o.private)
        .unwrap();
    assert_eq!(
        (
            binding.serial(),
            binding.buffer().object(),
            binding.buffer().stride()
        ),
        (7, ObjectId(3), 12)
    );
    assert_eq!(
        endpoint.commit(
            &first,
            signal,
            &table,
            &caller,
            &mut o.registry,
            &o.private,
            valid.bytes()
        ),
        Err(PresentError::Admission(
            GraphicsProtocolError::InvalidGeneration
        ))
    );
    assert_eq!(
        caller.authorize(signal, Rights::READ),
        Err(mrml_kernel::CapabilityError::PermissionDenied)
    );
}

#[test]
fn replacing_attachment_preserves_surface_serial_and_supersedes_previous_commit() {
    let mut table = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let route = app(&mut table, 10, [1; 64]);
    let mut caller = CapabilitySpace::<2>::new();
    let signal = caller.insert(CALL, Rights::SIGNAL).unwrap();
    let next_object = ObjectId(31);
    let next_signal = caller.insert(next_object, Rights::SIGNAL).unwrap();
    let mut o = Objects::new();
    let mut first = SurfacePresentEndpoint::bind(
        &route,
        &table,
        CALL,
        signal,
        &caller,
        o.handles,
        &o.registry,
        &o.private,
    )
    .unwrap();
    let replacement = AttachmentScope {
        serial: 8,
        buffer: o.alternative,
        ..o.handles
    };
    let mut second = SurfacePresentEndpoint::bind(
        &route,
        &table,
        next_object,
        next_signal,
        &caller,
        replacement,
        &o.registry,
        &o.private,
    )
    .unwrap();
    first
        .commit(
            &route,
            signal,
            &table,
            &caller,
            &mut o.registry,
            &o.private,
            frame(o.handles, 7).bytes(),
        )
        .unwrap();
    assert!(
        second
            .commit(
                &route,
                next_signal,
                &table,
                &caller,
                &mut o.registry,
                &o.private,
                frame(replacement, 6).bytes()
            )
            .is_err()
    );
    assert_eq!(
        first
            .current_attachment(&table, &caller, &o.registry, &o.private)
            .unwrap()
            .serial(),
        7
    );
    second
        .commit(
            &route,
            next_signal,
            &table,
            &caller,
            &mut o.registry,
            &o.private,
            frame(replacement, 8).bytes(),
        )
        .unwrap();
    assert_eq!(
        first.current_attachment(&table, &caller, &o.registry, &o.private),
        Err(PresentError::StaleAttachment)
    );
    assert_eq!(
        second
            .current_attachment(&table, &caller, &o.registry, &o.private)
            .unwrap()
            .serial(),
        8
    );
}

#[test]
fn accepted_attachment_rechecks_live_grants_registry_and_application_generation() {
    for loss in 0..4 {
        let mut table =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let route = app(&mut table, 10, [1; 64]);
        let mut caller = CapabilitySpace::<1>::new();
        let signal = caller.insert(CALL, Rights::SIGNAL).unwrap();
        let mut o = Objects::new();
        let mut endpoint = SurfacePresentEndpoint::bind(
            &route,
            &table,
            CALL,
            signal,
            &caller,
            o.handles,
            &o.registry,
            &o.private,
        )
        .unwrap();
        endpoint
            .commit(
                &route,
                signal,
                &table,
                &caller,
                &mut o.registry,
                &o.private,
                frame(o.handles, 7).bytes(),
            )
            .unwrap();
        let expected = match loss {
            0 => {
                caller.revoke(signal).unwrap();
                caller.insert(CALL, Rights::SIGNAL).unwrap();
                PresentError::Denied
            }
            1 => {
                o.private.revoke(o.read).unwrap();
                o.private.insert(ObjectId(3), Rights::READ).unwrap();
                PresentError::Denied
            }
            2 => {
                let old = o.registry.retire(o.handles.buffer).unwrap();
                assert_ne!(o.registry.register(old).unwrap(), o.handles.buffer);
                PresentError::StaleAttachment
            }
            _ => {
                route.retire_in(&mut table).unwrap();
                assert!(app(&mut table, 10, [1; 64]).is_live_in(&table));
                PresentError::StaleRoute
            }
        };
        assert_eq!(
            endpoint.current_attachment(&table, &caller, &o.registry, &o.private),
            Err(expected)
        );
    }
}

#[test]
fn consecutive_surface_commits_repaint_the_same_private_output() {
    use crate::{BootProjection, publish_total_guest_scanout};
    use mrml_kernel::{
        FramebufferLayout, IsolationServiceSpec, PixelFormat, TotalMicrovmClass,
        prepare_isolation_service_route,
    };

    let mut table = IsolationAdmissionTable::<2>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let client = app(&mut table, 10, [1; 64]);
    let spec = IsolationServiceSpec::new(
        ObjectId(20),
        ObjectId(21),
        1,
        1,
        1,
        1,
        TotalMicrovmClass::MicrovmEligible,
        IsolationPlacement::Microvm,
    )
    .unwrap();
    // Only this hosted fixture associates a commit serial with immutable pixels.
    const IMAGES: [(u64, [u8; 24]); 2] = [(7, [31; 24]), (8, [82; 24])];
    let compositor = prepare_isolation_service_route(&mut table, spec)
        .unwrap()
        .commit(&mut table, &IMAGES)
        .unwrap();
    let mut objects = Objects::new();
    let mut caller = CapabilitySpace::<1>::new();
    let signal = caller.insert(CALL, Rights::SIGNAL).unwrap();
    let selected = DisplayOutputIdentity::new(ObjectId(2), 6).unwrap();
    let mut owner = CapabilitySpace::<1>::new();
    let control = owner.insert(selected.object(), Rights::CONTROL).unwrap();
    let format = PixelFormat::BlueGreenRedReserved;
    let mode = FramebufferLayout::new(16, 2, 2, 2, format).unwrap();
    let mut private_output = [0; 16];
    let mut observations = [[0; 16]; 2];
    let mut comparisons = [None, None];

    for (i, serial) in [7, 8].into_iter().enumerate() {
        let scope = AttachmentScope {
            serial,
            ..objects.handles
        };
        let mut presenter = SurfacePresentEndpoint::bind(
            &client,
            &table,
            CALL,
            signal,
            &caller,
            scope,
            &objects.registry,
            &objects.private,
        )
        .unwrap();
        let receipt = presenter
            .commit(
                &client,
                signal,
                &table,
                &caller,
                &mut objects.registry,
                &objects.private,
                frame(scope, serial).bytes(),
            )
            .unwrap();
        let binding = presenter
            .current_attachment(&table, &caller, &objects.registry, &objects.private)
            .unwrap();
        assert_eq!(
            binding.surface(),
            SurfaceIdentity::new(ObjectId(1), 5).unwrap()
        );
        assert_eq!(binding.output(), selected);
        assert_eq!(binding.buffer().object(), ObjectId(3));
        assert_eq!((receipt, binding.serial()), (serial, serial));
        let source = full_mode_capture_layout(binding, selected, mode).unwrap();
        let next = DisplayOutputIdentity::new(selected.object(), 7).unwrap();
        assert_eq!(
            full_mode_capture_layout(binding, next, mode),
            Err(BootScanoutError::StaleOutput)
        );

        let capture = |bank: &&'static [(u64, [u8; 24]); 2]| {
            bank.iter()
                .find(|(id, _)| *id == receipt)
                .map(|(_, image)| image.as_slice())
        };
        let prepare = || {
            prepare_attachment_readback(
                binding,
                selected,
                mode,
                &table,
                &compositor,
                spec,
                &owner,
                control,
                |bank, attachment| {
                    bank.iter().find(|(id, _)| *id == attachment.serial())
                        .map(|(_, image)| image.as_slice())
                },
            )
            .unwrap()
        };
        comparisons[i] = Some((prepare(), prepare()));
        publish_total_guest_scanout(
            &table,
            &compositor,
            spec,
            &owner,
            control,
            selected,
            selected,
            source,
            mode,
            BootProjection::ExactTopLeft,
            capture,
            &mut private_output,
        )
        .unwrap();
        let color = [31, 82][i];
        for pixel in private_output.chunks_exact(4) {
            assert_eq!(pixel, [color, color, color, 0]);
        }
        let mut regional = private_output;
        regional[0] ^= 1;
        assert_eq!(prepare().matches_region(selected, mode, &regional, 1..2, 0..2), Ok(true));
        assert_eq!(prepare().matches(selected, mode, &regional), Ok(false));
        observations[i] = private_output;
    }

    // Check both saved observations after the second repaint. The only writable
    // destination above is a private array; GOP custody never enters this path.
    for (i, pair) in comparisons.into_iter().enumerate() {
        let (own, other) = pair.unwrap();
        assert_eq!(own.matches(selected, mode, &observations[i]), Ok(true));
        assert_eq!(
            other.matches(selected, mode, &observations[1 - i]),
            Ok(false)
        );
    }
}

#[test]
fn full_mode_capture_preserves_exact_source_pitch_allocation_and_packing() {
    use mrml_kernel::{FramebufferError, FramebufferLayout, PixelFormat};

    let extent = PhysicalExtent::new(2, 2).unwrap();
    let mode = FramebufferLayout::new(16, 2, 2, 2, PixelFormat::BlueGreenRedReserved).unwrap();
    let descriptor = |pitch, bytes, format| {
        GraphicsBufferDescriptor::new(ObjectId(3), 7, extent, pitch, bytes, format).unwrap()
    };
    for (packing, expected) in [
        (GraphicsFormat::Bgra8Srgb, PixelFormat::BlueGreenRedReserved),
        (GraphicsFormat::Rgba8Srgb, PixelFormat::RedGreenBlueReserved),
    ] {
        // Two 12-byte rows plus five spare bytes. Only eight bytes per row are visible.
        let source = capture_layout(descriptor(12, 29, packing), mode).unwrap();
        assert_eq!(source, FramebufferLayout::new(29, 2, 2, 3, expected).unwrap());
    }

    // Legal byte-pitched graphics storage; nine bytes cannot be a whole pixel stride.
    let byte_pitched = descriptor(9, 18, GraphicsFormat::Bgra8Srgb);
    assert_eq!(
        capture_layout(byte_pitched, mode),
        Err(FramebufferError::InvalidStride)
    );
    let tall = FramebufferLayout::new(16, 1, 4, 1, PixelFormat::BlueGreenRedReserved).unwrap();
    assert_eq!(
        capture_layout(descriptor(8, 16, GraphicsFormat::Bgra8Srgb), tall),
        Err(FramebufferError::InvalidDimensions)
    );
}
