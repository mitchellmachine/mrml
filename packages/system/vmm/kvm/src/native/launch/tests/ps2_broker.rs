//! QEMU owns the disposable i8042; a separately signed KVM guest reads it.
extern crate std;
use super::*;
use mrml_input_ps2_broker::discovery::{
    ControllerAdvertisement, IoRange, KeyboardDiscovery, PnpDevice, discover_keyboard,
};
use mrml_kernel::{
    IoReadCompleter, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
    IsolationServiceSpec, TotalMicrovmClass, VmDeadlineOutcome, prepare_isolation_service_route,
};
use std::{
    fs,
    io::{BufRead, BufReader, Read as _, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    string::String,
    thread,
    time::{Duration, Instant},
};

const MAILBOX: u64 = 0xffff_8001_400f_0000;
const KEYS: [(&str, u8); 10] = [
    ("z", 0x1a),
    ("ret", 0x5a),
    ("e", 0x24),
    ("c", 0x21),
    ("h", 0x33),
    ("o", 0x44),
    ("spc", 0x29),
    ("h", 0x33),
    ("i", 0x43),
    ("ret", 0x5a),
];

struct Qemu {
    child: Option<Child>,
    path: PathBuf,
}
impl Drop for Qemu {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        for name in ["halt.rom", "qmp", "qtest"] {
            let _ = fs::remove_file(self.path.join(name));
        }
        let _ = fs::remove_dir(&self.path);
    }
}

struct Channel(BufReader<UnixStream>);
impl Channel {
    fn connect(path: &Path) -> Self {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(stream) = UnixStream::connect(path) {
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                return Self(BufReader::new(stream));
            }
            assert!(Instant::now() < deadline, "QEMU fixture unavailable");
            thread::sleep(Duration::from_millis(20));
        }
    }
    fn reply(&mut self) -> String {
        let mut reply = String::new();
        self.0.by_ref().take(4096).read_line(&mut reply).unwrap();
        assert!(reply.ends_with('\n'));
        reply
    }
    fn qtest(&mut self, command: &str) -> String {
        writeln!(self.0.get_mut(), "{command}").unwrap();
        let reply = self.reply();
        assert!(reply == "OK\n" || reply.starts_with("OK "));
        reply
    }
    fn qmp(&mut self, command: &str) {
        writeln!(self.0.get_mut(), "{command}").unwrap();
        for _ in 0..8 {
            let reply = self.reply();
            assert!(!reply.contains("\"error\""));
            if reply.contains("\"return\"") {
                return;
            }
        }
        panic!("QMP command did not return");
    }
    fn port(&mut self, port: u16) -> u8 {
        assert!(matches!(port, 0x64 | 0x60));
        let reply = self.qtest(&std::format!("inb {port:#x}"));
        u8::from_str_radix(reply.trim().strip_prefix("OK 0x").unwrap(), 16).unwrap()
    }
}

pub(super) fn capture(system: &KvmSystem, peer_image: &VerifiedExecutable<'_>) -> [[u8; 3]; 20] {
    // Synthetic namespace evidence in the shape of MrChromebox GOOG000A
    // with a PNP0303 alias. This is not live firmware or ownership evidence.
    let observation = PnpDevice {
        hardware_id: b"GOOG000A",
        compatible_ids: &[[b'P', b'N', b'P', b'0', b'3', b'0', b'3', 0]],
        status: 0x0f,
        io: &[
            IoRange { base: 0x60, len: 1 },
            IoRange { base: 0x64, len: 1 },
        ],
        irqs: &[1],
    };
    assert_eq!(
        discover_keyboard(ControllerAdvertisement::LegacyBitClear, &[observation]),
        KeyboardDiscovery::AcpiPnpKeyboard
    );
    assert_eq!(
        discover_keyboard(ControllerAdvertisement::LegacyBitClear, &[]),
        KeyboardDiscovery::NotAdvertised
    );

    let path = std::env::temp_dir().join(std::format!("mrml-ps2-kvm-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let mut qemu = Qemu { child: None, path };
    fs::write(qemu.path.join("halt.rom"), [0xf4; 65536]).unwrap();
    qemu.child = Some(
        Command::new("qemu-system-x86_64")
            .args([
                "-machine",
                "q35,accel=tcg",
                "-m",
                "64M",
                "-nodefaults",
                "-display",
                "none",
                "-no-reboot",
                "-bios",
                "halt.rom",
                "-qmp",
                "unix:qmp,server=on,wait=off",
                "-qtest",
                "unix:qtest,server=on,wait=off",
            ])
            .current_dir(&qemu.path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut qtest = Channel::connect(&qemu.path.join("qtest"));
    let mut qmp = Channel::connect(&qemu.path.join("qmp"));
    assert!(qmp.reply().contains("\"QMP\""));
    qmp.qmp(r#"{"execute":"qmp_capabilities"}"#);
    // The fixture owner, not the guest, enables translation. Verify exact
    // readback before dispatch and never send command replies to the guest.
    qtest.qtest("outb 0x64 0x60");
    qtest.qtest("outb 0x60 0x40");
    qtest.qtest("outb 0x64 0x20");
    assert_ne!(qtest.port(0x64) & 1, 0);
    assert_eq!(qtest.port(0x60), 0x40);
    assert_eq!(qtest.port(0x64) & 1, 0);

    let path = mrml_runtime::environment_variable("MRML_PS2_BROKER_GUEST_PROBE")
        .expect("set the PS/2 test guest EFI path");
    let image = mrml_runtime::read_file_bounded(path.as_str(), 1024 * 1024).unwrap();
    let mut signed =
        mrml_runtime::Vector::with_capacity(SIGNED_ARTIFACT_OVERHEAD_BYTES + image.len()).unwrap();
    signed.resize(SIGNED_ARTIFACT_OVERHEAD_BYTES + image.len(), 0);
    write_signed_fixture_bytes(&image, ArtifactKind::VmImage, &mut signed, 43);
    let at = SIGNED_ARTIFACT_HEADER_BYTES;
    let trust = TrustRoot::new(
        ArtifactKind::VmImage,
        Sha3_512::digest(&signed[at..at + LAMPORT_PUBLIC_KEY_BYTES]),
        1,
    );
    let wanted = SignedArtifact::decode(&signed)
        .unwrap()
        .verify_executable(&trust, ArtifactKind::VmImage)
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
    let mut broker = system
        .prepare_guest::<8>(0, &wanted, &valid_handoff(), layout(0xffff_8001_4000_0000))
        .unwrap();
    let mut peer = system
        .prepare_guest::<8>(
            0,
            peer_image,
            &valid_handoff(),
            layout(peer_image.image().image_base()),
        )
        .unwrap();
    let mut caps = CapabilitySpace::<4>::new();
    let mut memory = MemoryPoolTable::<1, 1, 2>::new(0xd90).unwrap();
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
    let roles = Rights::MAP.union(Rights::CONTROL).union(Rights::INSPECT);
    let left = caps.insert(ObjectId(0xd91), roles).unwrap();
    let right = caps.insert(ObjectId(0xd92), roles).unwrap();
    let (projection, _) = reserve_microvm_peer_page_projection(
        &mut memory,
        pool,
        quota,
        left,
        right,
        MAILBOX / PAGE_SIZE,
        MAILBOX / PAGE_SIZE,
        &mut caps,
    )
    .unwrap();
    let mut page = PreparedKvmPeerPage::prepare(
        &mut broker,
        &mut peer,
        &projection,
        left,
        right,
        &caps,
        0x70_0000,
        0x80_0000,
    )
    .unwrap_or_else(|error| panic!("PS/2 broker mailbox: {:?}", error.error()));

    let mut admission =
        IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let spec = IsolationServiceSpec::new(
        ObjectId(0xd93),
        ObjectId(0xd94),
        1,
        1,
        1,
        1,
        TotalMicrovmClass::MicrovmEligible,
        IsolationPlacement::Microvm,
    )
    .unwrap();
    let route = prepare_isolation_service_route(&mut admission, spec)
        .unwrap()
        .commit(&mut admission, ())
        .unwrap();
    let mut policy = IoPortPolicy::<2>::deny_all();
    for port in [0x60, 0x64] {
        policy
            .allow(IoPortRule::new(port, 1, IoDirection::Read).unwrap())
            .unwrap();
        assert!(!policy.permits(port, 1, true));
        assert!(!policy.permits(port, 2, false));
    }
    assert!(!policy.permits(0x61, 1, false));
    let mut step = |command: u8, active: bool| {
        page.write_second(&[command]).unwrap();
        let mut data_pending = false;
        for _ in 0..=65 {
            match page.first.run_with_deadline(0, 1_000_000).unwrap() {
                VmDeadlineOutcome::Exit(VmExit::Io {
                    port, size, write, ..
                }) => {
                    assert!(active && policy.permits(port, size, write));
                    assert_eq!(port, if data_pending { 0x60 } else { 0x64 });
                    let byte = qtest.port(port);
                    data_pending = port == 0x64 && byte & 1 != 0;
                    page.first
                        .complete_io_read(0, port, size, u32::from(byte))
                        .unwrap();
                }
                VmDeadlineOutcome::Exit(VmExit::Halted) => {
                    assert!(!data_pending, "status/data must complete as a pair");
                    let mut reply = [0; 4];
                    page.read_second(&mut reply).unwrap();
                    return reply;
                }
                outcome => panic!("unexpected PS/2 guest exit: {outcome:?}"),
            }
        }
        panic!("PS/2 guest exceeded its port-read budget");
    };
    assert_eq!(step(1, route.is_live_in(&admission)), [0x51, 0, 0, 0]);
    let mut events = [[0; 3]; 20];
    for (index, &(key, scan)) in KEYS.iter().enumerate() {
        for (offset, down) in [true, false].into_iter().enumerate() {
            qmp.qmp(&std::format!(
                r#"{{"execute":"input-send-event","arguments":{{"events":[{{"type":"key","data":{{"down":{down},"key":{{"type":"qcode","data":"{key}"}}}}}}]}}}}"#
            ));
            let observed = step(1, route.is_live_in(&admission));
            assert_eq!(observed, [0x51, scan, 0, u8::from(down)]);
            events[index * 2 + offset].copy_from_slice(&observed[1..]);
        }
    }
    admission.retire(route.domain()).unwrap();
    assert!(!route.is_live_in(&admission));
    assert_eq!(step(0, false), [0x52, 0, 0, 0]);
    assert_eq!(step(1, false), [0x52, 0, 0, 0]);
    page.retire()
        .unwrap_or_else(|(error, _)| panic!("PS/2 mailbox retirement: {error:?}"));
    assert_eq!(
        broker.page_walk(MAILBOX).unwrap().physical_address(MAILBOX),
        None
    );
    events
}
