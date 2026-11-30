//! Opt-in proof that the built desktop state machine executes in a signed VM.
use super::*;
use mrml_compositor::{BootScanoutError, publish_total_guest_scanout};
use mrml_desktop::{boot_frame, raster};
use mrml_kernel::{DisplayOutputIdentity, FramebufferLayout, PixelFormat};
use mrml_kernel::{
    IsolationAdmissionTable, IsolationMode, IsolationPlacement, IsolationServiceSpec,
    TotalMicrovmClass, VmDeadlineOutcome, prepare_isolation_service_route,
};

const VIRTUAL: u64 = 0xffff_8001_400f_0000;

#[test]
#[ignore = "requires KVM and a release desktop guest diagnostic image"]
fn live_desktop_guest_handles_seat_events_and_withdraws_mailbox() {
    run_live_desktop_guest(false, false);
}

#[test]
#[ignore = "requires KVM, QEMU and all three release USB and desktop guest diagnostics"]
fn live_usb_keyboard_reaches_desktop_microvm_and_scanout() {
    run_live_desktop_guest(true, false);
}

#[test]
#[ignore = "requires KVM, QEMU and signed PS/2 broker and desktop diagnostics"]
fn live_ps2_broker_reaches_clishell_and_scanout() {
    run_live_desktop_guest(false, true);
}

fn run_live_desktop_guest(usb_keyboard: bool, ps2_keyboard: bool) {
    let path = mrml_runtime::environment_variable("MRML_DESKTOP_GUEST_PROBE")
        .expect("set MRML_DESKTOP_GUEST_PROBE to the built release EFI diagnostic");
    let image = mrml_runtime::read_file_bounded(path.as_str(), 1024 * 1024).unwrap();
    let mut signed =
        mrml_runtime::Vector::with_capacity(SIGNED_ARTIFACT_OVERHEAD_BYTES + image.len()).unwrap();
    signed.resize(SIGNED_ARTIFACT_OVERHEAD_BYTES + image.len(), 0);
    write_signed_fixture_bytes(&image, ArtifactKind::VmImage, &mut signed, 41);
    let peer_image = signed_payload_vector(framebuffer_pe(), ArtifactKind::VmImage);
    let root = |bytes: &[u8]| {
        let at = SIGNED_ARTIFACT_HEADER_BYTES;
        TrustRoot::new(
            ArtifactKind::VmImage,
            Sha3_512::digest(&bytes[at..at + LAMPORT_PUBLIC_KEY_BYTES]),
            1,
        )
    };
    let a = SignedArtifact::decode(&signed)
        .unwrap()
        .verify_executable(&root(&signed), ArtifactKind::VmImage)
        .unwrap();
    let b = SignedArtifact::decode(&peer_image)
        .unwrap()
        .verify_executable(&root(&peer_image), ArtifactKind::VmImage)
        .unwrap();
    let layout = |base| {
        KvmLaunchLayout::new(
            0x10_0000,
            16,
            0x20_0000,
            base,
            0x30_0000,
            0xffff_8001_5000_0000,
            0x40_0000,
            0xffff_8001_6000_0000,
            PRIVILEGE_STACK_ARENA_PAGES,
            false,
        )
        .unwrap()
    };
    let mut admission =
        IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let spec = IsolationServiceSpec::new(
        ObjectId(0xd01),
        ObjectId(0xd02),
        1,
        1,
        1,
        1,
        TotalMicrovmClass::MicrovmEligible,
        IsolationPlacement::Microvm,
    )
    .unwrap();
    let prepared = prepare_isolation_service_route(&mut admission, spec).unwrap();
    let system = KvmSystem::open().expect("live KVM needed");
    let mut first = system
        .prepare_guest::<8>(0, &a, &valid_handoff(), layout(0xffff_8001_4000_0000))
        .unwrap();
    let mut second = system
        .prepare_guest::<8>(0, &b, &valid_handoff(), layout(b.image().image_base()))
        .unwrap();

    let mut caps = CapabilitySpace::<8>::new();
    let mut memory = MemoryPoolTable::<1, 1, 2>::new(0xd10).unwrap();
    let (pool, quota) = memory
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
    let right = Rights::MAP.union(Rights::CONTROL).union(Rights::INSPECT);
    let left = caps.insert(ObjectId(0xd11), right).unwrap();
    let right = caps.insert(ObjectId(0xd12), right).unwrap();
    let (projection, _) = reserve_microvm_peer_page_projection(
        &mut memory,
        pool,
        quota,
        left,
        right,
        VIRTUAL / PAGE_SIZE,
        VIRTUAL / PAGE_SIZE,
        &mut caps,
    )
    .unwrap();
    let mut page = PreparedKvmPeerPage::prepare(
        &mut first,
        &mut second,
        &projection,
        left,
        right,
        &caps,
        0x70_0000,
        0x80_0000,
    )
    .unwrap_or_else(|failure| panic!("desktop fixture mailbox: {:?}", failure.error()));
    let route = prepared.commit(&mut admission, ()).unwrap();
    assert!(route.is_live_in(&admission));

    let mut step = |operation: u8, payload: [u8; 4]| {
        let mut packet = [0; 32 + boot_frame::MAX_BYTES];
        packet[0] = operation;
        packet[2..6].copy_from_slice(&payload);
        page.write_second(&packet[..32]).unwrap();
        assert_eq!(
            DeadlineVmBackend::run_with_deadline(page.first, 0, 1_000_000).unwrap(),
            VmDeadlineOutcome::Exit(VmExit::Halted)
        );
        page.read_second(&mut packet).unwrap();
        packet
    };
    if ps2_keyboard {
        let events = super::ps2_broker::capture(&system, &b);
        for (index, [scan, extended, pressed]) in events.into_iter().enumerate() {
            let reply = step(11, [scan, extended, pressed, 0]);
            assert_eq!(reply[0], 0x51);
            if index < 2 {
                assert_eq!(reply[1] & 1, 0, "unfocused typing must not open CLISHELL");
                assert_eq!(reply[12..16], 0u32.to_le_bytes());
            }
        }
        let packed = step(9, [0; 4]);
        assert_eq!(packed[0], 0x51);
        assert_eq!(packed[1] & 1, 1);
        assert_eq!(packed[8..12], u32::from('i').to_le_bytes());
        assert_eq!(packed[12..16], 8u32.to_le_bytes());
        let bytes = usize::from(u16::from_le_bytes(packed[24..26].try_into().unwrap()));
        let mut frame = mrml_runtime::Vector::with_capacity(raster::FRAME_BYTES).unwrap();
        frame.resize(raster::FRAME_BYTES, 0);
        boot_frame::decode(&packed[32..32 + bytes], &mut frame).unwrap();
        let pixel = |x: usize, y: usize| &frame[y * raster::ROW_BYTES + x * 4..][..4];
        assert_eq!(pixel(11, 27), &[248, 234, 214, 0]); // H
        assert_eq!(pixel(18, 27), &[248, 234, 214, 0]); // I
        admission.retire(route.domain()).unwrap();
        page.retire()
            .unwrap_or_else(|(error, _)| panic!("PS/2 desktop retirement: {error:?}"));
        assert_eq!(
            first.page_walk(VIRTUAL).unwrap().physical_address(VIRTUAL),
            None
        );
        return;
    }
    // Tap opens the terminal without a cursor; input still lives in the guest.
    assert_eq!(step(5, [150, 0, 15, 0])[..2], [0x51, 4]);
    let tap = step(6, [150, 0, 15, 0]);
    assert_eq!(tap[..2], [0x51, 5]);
    assert_eq!(tap[16..20], 2u32.to_le_bytes());
    let typed = step(7, 0x03bbu32.to_le_bytes());
    assert_eq!(typed[8..12], 0x03bbu32.to_le_bytes());
    assert_eq!(typed[12..16], 1u32.to_le_bytes());
    assert_eq!(step(2, [0; 4])[..2], [0x51, 7]);
    let motion = step(3, [2, 0, 1, 0]);
    assert_eq!(motion[2..6], [242, 0, 141, 0]);
    assert_eq!(motion[20..24], 1u32.to_le_bytes());
    let mut frame = mrml_runtime::Vector::with_capacity(raster::FRAME_BYTES).unwrap();
    for y in 0..raster::HEIGHT as u16 {
        let [lo, hi] = y.to_le_bytes();
        let row = step(8, [lo, hi, 0, 0]);
        assert_eq!(&row[..2], &[0x51, 7]);
        assert_eq!(
            usize::from(u16::from_le_bytes(row[24..26].try_into().unwrap())),
            raster::ROW_BYTES
        );
        for &byte in &row[32..32 + raster::ROW_BYTES] {
            frame.push(byte);
        }
    }
    let packed = step(9, [0; 4]);
    assert_eq!(&packed[..2], &[0x51, 7]);
    let bytes = usize::from(u16::from_le_bytes(packed[24..26].try_into().unwrap()));
    assert!((boot_frame::HEADER_BYTES..=boot_frame::MAX_BYTES).contains(&bytes));
    let mut frame_from_packet = mrml_runtime::Vector::with_capacity(raster::FRAME_BYTES).unwrap();
    frame_from_packet.resize(raster::FRAME_BYTES, 0);
    boot_frame::decode(&packed[32..32 + bytes], &mut frame_from_packet).unwrap();
    assert_eq!(&frame_from_packet[..], &frame[..]);
    assert_eq!(step(8, [70, 0, 0, 0])[0], 0x52);
    assert_eq!(step(4, [0; 4])[..2], [0x51, 5]);
    assert_eq!(step(0xff, [0; 4])[..2], [0x52, 5]);

    let setup = |bytes, width, height, stride, format| {
        FramebufferLayout::new(bytes, width, height, stride, format).unwrap()
    };
    let source = setup(
        raster::FRAME_BYTES as u64,
        120,
        70,
        120,
        PixelFormat::BlueGreenRedReserved,
    );
    let output = setup(
        124 * 71 * 4,
        122,
        71,
        124,
        PixelFormat::RedGreenBlueReserved,
    );
    let display = DisplayOutputIdentity::new(ObjectId(0xd30), 1).unwrap();
    let display_control = caps.insert(display.object(), Rights::CONTROL).unwrap();
    let mut screen = mrml_runtime::Vector::with_capacity(124 * 71 * 4).unwrap();
    screen.resize(124 * 71 * 4, 0xa7);
    publish_total_guest_scanout(
        &admission,
        &route,
        spec,
        &caps,
        display_control,
        display,
        display,
        source,
        output,
        mrml_compositor::BootProjection::ExactTopLeft,
        |_| Some(&frame_from_packet),
        &mut screen,
    )
    .unwrap();
    let pixel = |x: usize, y: usize| &screen[(y * 124 + x) * 4..][..4];
    assert_eq!(pixel(20, 30), &[16, 23, 34, 0]); // terminal
    assert_eq!(pixel(90, 30), &[35, 52, 73, 0]); // diagnostics
    assert_eq!(pixel(12, 27), &[214, 234, 248, 0]); // typed lambda stroke
    assert_eq!(pixel(11, 27), &[16, 23, 34, 0]); // beside the stroke
    assert_eq!(pixel(85, 39), &[214, 234, 248, 0]); // delivered-key count
    assert_eq!(pixel(60, 35), &[245, 251, 255, 0]); // live guest cursor
    assert_eq!(pixel(120, 35), &[0xa7; 4]); // outside source
    assert_eq!(pixel(0, 70), &[0xa7; 4]);

    if usb_keyboard {
        for ((usage, modifiers), expected) in decode_usb_guest(&system, &b)
            .into_iter()
            .zip(['\0', 'h', 'i'])
        {
            let reply = step(10, [usage, modifiers, 0, 0]);
            assert_eq!(reply[0], 0x51);
            assert_eq!(reply[8..12], (expected as u32).to_le_bytes());
        }
        let packed = step(9, [0; 4]);
        assert_eq!(&packed[..2], &[0x51, 5]);
        assert_eq!(packed[12..16], 4u32.to_le_bytes());
        let bytes = usize::from(u16::from_le_bytes(packed[24..26].try_into().unwrap()));
        boot_frame::decode(&packed[32..32 + bytes], &mut frame_from_packet).unwrap();
        publish_total_guest_scanout(
            &admission,
            &route,
            spec,
            &caps,
            display_control,
            display,
            display,
            source,
            output,
            mrml_compositor::BootProjection::ExactTopLeft,
            |_| Some(&frame_from_packet),
            &mut screen,
        )
        .unwrap();
        // Both glyphs came from the guest's terminal row. The prior lambda
        // has been replaced and pixels outside the destination are untouched.
        let pixel = |x: usize, y: usize| &screen[(y * 124 + x) * 4..][..4];
        assert_eq!(pixel(11, 27), &[214, 234, 248, 0]); // H left stroke
        assert_eq!(pixel(18, 27), &[214, 234, 248, 0]); // I top stroke
        assert_eq!(pixel(120, 35), &[0xa7; 4]);
    }

    admission.retire(route.domain()).unwrap();
    assert_eq!(
        publish_total_guest_scanout(
            &admission,
            &route,
            spec,
            &caps,
            display_control,
            display,
            display,
            source,
            output,
            mrml_compositor::BootProjection::ExactTopLeft,
            |_| panic!("retired guest must not be captured"),
            &mut screen,
        ),
        Err(BootScanoutError::InvalidRoute)
    );
    assert!(!route.is_live_in(&admission));
    page.retire()
        .unwrap_or_else(|(error, _)| panic!("desktop fixture retirement: {error:?}"));
    for guest in [&first, &second] {
        assert_eq!(
            guest.page_walk(VIRTUAL).unwrap().physical_address(VIRTUAL),
            None
        );
    }
}

/// An independent signed input guest receives only bounded HID reports on
/// a separate mailbox. Hosted test code still brokers the work, not MRML IPC.
fn decode_usb_guest(system: &KvmSystem, peer: &VerifiedExecutable<'_>) -> [(u8, u8); 3] {
    let path = mrml_runtime::environment_variable("MRML_USB_KEYBOARD_GUEST_PROBE")
        .expect("set MRML_USB_KEYBOARD_GUEST_PROBE to the built EFI diagnostic");
    let image = mrml_runtime::read_file_bounded(path.as_str(), 1024 * 1024).unwrap();
    let mut signed =
        mrml_runtime::Vector::with_capacity(SIGNED_ARTIFACT_OVERHEAD_BYTES + image.len()).unwrap();
    signed.resize(SIGNED_ARTIFACT_OVERHEAD_BYTES + image.len(), 0);
    write_signed_fixture_bytes(&image, ArtifactKind::VmImage, &mut signed, 42);
    let at = SIGNED_ARTIFACT_HEADER_BYTES;
    let root = TrustRoot::new(
        ArtifactKind::VmImage,
        Sha3_512::digest(&signed[at..at + LAMPORT_PUBLIC_KEY_BYTES]),
        1,
    );
    let source = SignedArtifact::decode(&signed)
        .unwrap()
        .verify_executable(&root, ArtifactKind::VmImage)
        .unwrap();
    let layout = |base| {
        KvmLaunchLayout::new(
            0x10_0000,
            16,
            0x20_0000,
            base,
            0x30_0000,
            0xffff_8001_5000_0000,
            0x40_0000,
            0xffff_8001_6000_0000,
            PRIVILEGE_STACK_ARENA_PAGES,
            false,
        )
        .unwrap()
    };
    let mut decoder = system
        .prepare_guest::<8>(0, &source, &valid_handoff(), layout(0xffff_8001_4000_0000))
        .unwrap();
    let mut buffer_peer = system
        .prepare_guest::<8>(0, peer, &valid_handoff(), layout(peer.image().image_base()))
        .unwrap();
    let mut caps = CapabilitySpace::<8>::new();
    let mut memory = MemoryPoolTable::<1, 1, 2>::new(0xd40).unwrap();
    let (pool, quota) = memory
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
    let rights = Rights::MAP.union(Rights::CONTROL).union(Rights::INSPECT);
    let left = caps.insert(ObjectId(0xd41), rights).unwrap();
    let right = caps.insert(ObjectId(0xd42), rights).unwrap();
    let (projection, _) = reserve_microvm_peer_page_projection(
        &mut memory,
        pool,
        quota,
        left,
        right,
        VIRTUAL / PAGE_SIZE,
        VIRTUAL / PAGE_SIZE,
        &mut caps,
    )
    .unwrap();
    let mut page = PreparedKvmPeerPage::prepare(
        &mut decoder,
        &mut buffer_peer,
        &projection,
        left,
        right,
        &caps,
        0x70_0000,
        0x80_0000,
    )
    .unwrap_or_else(|failure| panic!("USB decoder mailbox: {:?}", failure.error()));
    let reports = super::usb_write_probe::capture_guest_keyboard_reports();
    let routed = route_guest_keyboard_reports(reports);
    let mut step = |operation: u8, report: [u8; 8]| {
        let mut packet = [0; 16];
        packet[0] = operation;
        packet[8..].copy_from_slice(&report);
        page.write_second(&packet).unwrap();
        assert_eq!(
            DeadlineVmBackend::run_with_deadline(page.first, 0, 1_000_000).unwrap(),
            VmDeadlineOutcome::Exit(VmExit::Halted)
        );
        page.read_second(&mut packet).unwrap();
        assert_eq!(&packet[4..], &[0; 12]);
        packet
    };
    let mut presses = [(0, 0); 3];
    for (index, report) in reports.into_iter().enumerate() {
        let reply = step(1, report);
        assert_eq!(reply[0], 0x51);
        if index % 2 == 0 {
            assert_eq!(&reply[1..4], &[0; 3]);
        } else {
            assert_eq!(&reply[1..4], &[1, report[2], report[0]]);
            presses[index / 2] = (reply[2], reply[3]);
        }
    }
    assert_eq!(&step(2, [0; 8])[..4], &[0x51, 0, 0, 0]);
    assert_eq!(&step(1, reports[1])[..4], &[0x51, 0, 0, 0]);
    page.retire()
        .unwrap_or_else(|(error, _)| panic!("USB decoder retirement: {error:?}"));
    assert_eq!(
        decoder
            .page_walk(VIRTUAL)
            .unwrap()
            .physical_address(VIRTUAL),
        None
    );
    assert_eq!(presses, routed);
    routed
}

/// Feed the exact device-generated records through both native IPC inboxes
/// before using their authenticated outputs for the signed desktop fixture.
/// The test host invokes the dispatchers; it is not a native supervisor boot.
fn route_guest_keyboard_reports(reports: [[u8; 8]; 7]) -> [(u8, u8); 3] {
    use mrml_hardware_supervisor::{
        PciObservation, XhciRouteBinding,
        usb_keyboard::{KeyboardInputRoute, KeyboardReportRoute},
    };
    use mrml_input_usb_keyboard::BootKeyboard;
    use mrml_kernel::{DeviceAddress, Priority, TaskRuntime, arch::x86_64::UserContext};

    let mut runtime = TaskRuntime::<3, 4>::new(1_000, 1).unwrap();
    let mut admission =
        IsolationAdmissionTable::<3>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let mut launch = |id| {
        let task = runtime
            .create(
                Priority::NORMAL,
                UserContext::new(
                    PhysAddr::new(0x10_0000 + id * PAGE_SIZE).unwrap(),
                    0x40_0000,
                    0x70_0000,
                )
                .unwrap(),
            )
            .unwrap();
        let spec = IsolationServiceSpec::new(
            ObjectId(id),
            ObjectId(id + 10),
            1,
            1,
            1,
            1,
            TotalMicrovmClass::MicrovmEligible,
            IsolationPlacement::Microvm,
        )
        .unwrap();
        prepare_isolation_service_route(&mut admission, spec)
            .unwrap()
            .commit(&mut admission, task)
            .ok()
            .unwrap()
    };
    let xhci = launch(1);
    let decoder = launch(2);
    let desktop = launch(3);
    let mut caps = CapabilitySpace::<1>::new();
    let device = ObjectId(0xd71);
    let report_object = ObjectId(0xd72);
    let seat_object = ObjectId(0xd73);
    let binding = XhciRouteBinding {
        controller: PciObservation {
            address: DeviceAddress::new(0, 0, 3, 0).unwrap(),
            vendor: 0x1b36,
            device: 0x000d,
            class_revision: 0x0c03_3001,
            incarnation: 1,
        },
        device_object: device,
        device_control: caps.insert(device, Rights::CONTROL).unwrap(),
        spec: xhci.spec(),
    };
    let report_cap = runtime
        .capabilities_mut(*xhci.endpoint())
        .unwrap()
        .insert(report_object, Rights::SIGNAL)
        .unwrap();
    let seat_cap = runtime
        .capabilities_mut(*decoder.endpoint())
        .unwrap()
        .insert(seat_object, Rights::SIGNAL)
        .unwrap();
    let report_route = KeyboardReportRoute::bind(
        &xhci,
        &decoder,
        &admission,
        &caps,
        binding,
        report_object,
        report_cap,
        1,
        &runtime,
    )
    .unwrap();
    let mut route = KeyboardInputRoute::bind(
        report_route,
        &desktop,
        seat_object,
        seat_cap,
        BootKeyboard::bind(3, 1, 1, true).unwrap(),
        &admission,
        &caps,
        &runtime,
    )
    .unwrap();

    let mut presses = [(0, 0); 3];
    for (index, report) in reports.into_iter().enumerate() {
        route
            .forward_report(&admission, &caps, &mut runtime, report)
            .unwrap();
        route
            .dispatch_decoder(&admission, &caps, &mut runtime)
            .unwrap();
        match (
            index % 2,
            route.poll_seat(&admission, &caps, &mut runtime).unwrap(),
        ) {
            (0, None) => {}
            (1, Some(press)) => presses[index / 2] = (press.usage, press.modifiers),
            _ => panic!("raw report did not preserve its authorized key edge"),
        }
    }
    route
        .forward_report(&admission, &caps, &mut runtime, reports[1])
        .unwrap();
    route
        .dispatch_decoder(&admission, &caps, &mut runtime)
        .unwrap();
    runtime
        .revoke_capability(*xhci.endpoint(), report_cap)
        .unwrap();
    assert!(route.poll_seat(&admission, &caps, &mut runtime).is_err());
    assert_eq!(
        route.poll_seat(&admission, &caps, &mut runtime),
        Err(mrml_hardware_supervisor::usb_keyboard::RouteError::Withdrawn),
    );
    presses
}
