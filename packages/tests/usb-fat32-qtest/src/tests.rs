use mrml_interface_storage_block_provider_v1::{
    BLOCK_DEVICE_FLAG_READ_ONLY, BlockProviderTransport, BorrowedReadView, BorrowedWriteView,
    OpaqueHandle, ReadError, WriteError, decode_block_device_catalog_record,
    decode_enumerate_response, decode_write_response, encode_enumerate_request,
    encode_write_request, validate_block_device_catalog,
};
use mrml_kernel::{
    CapabilitySpace, MemoryPoolTable, ObjectId, PAGE_SIZE, Rights,
    reserve_microvm_peer_page_projection,
};
use mrml_storage::{MicrovmBlockReadError, bind_microvm_block_read};
use mrml_storage_fat32::provisioned_probe::{
    PROBE_DATA_SECTOR, PROBE_PARTITION_SECTORS, probe_metadata_sector,
};
use mrml_storage_fat32::VerifiedSectorDevice;
use mrml_storage_usb::block_provider::UsbReadProvider;
use mrml_storage_usb::diagnostic_partition::microvm_queue::{
    ProbeQueueConsumer, ProbeQueueError, ProbeQueueGenerations, ProbeQueueProvider,
    bind_probe_write,
};
use mrml_storage_usb::diagnostic_partition::{
    DiagnosticPartition, DiagnosticPartitionAssignment, DiagnosticPartitionError,
};
use mrml_storage_usb::xhci::{
    BulkDma, Controller, ControllerRetirement, DeviceDma, DmaLayout, Error, Platform,
    ProjectionError, RevocablePlatform, ScopedXhci,
};
use std::{
    format, fs,
    io::{self, BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    process::{Child, Command, Stdio},
    string::String,
    thread,
    time::Duration,
};

use mrml_storage_usb::xhci::pci::{PciController, PciError, PciLocation, PciSnapshot};
use mrml_storage_usb::xhci::{DmaAssignment, PciActivation, StartFailure};

const DMA: DmaLayout = DmaLayout {
    device_contexts: 0x10_0000,
    command_ring: 0x10_0100,
    event_segments: 0x10_0200,
    event_ring: 0x10_0300,
};

const BAR: u32 = 0xfeb0_0000;

struct Qtest {
    socket: BufReader<UnixStream>,
    child: Child,
    assigned: Option<DmaAssignment>,
}

impl Drop for Qtest {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct FixtureDir(std::path::PathBuf);

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("qtest.sock"));
        let _ = fs::remove_file(self.0.join("qmp.sock"));
        let _ = fs::remove_file(self.0.join("media.img"));
        let _ = fs::remove_file(self.0.join("halt.rom"));
        let _ = fs::remove_dir(&self.0);
    }
}

impl Qtest {
    fn call(&mut self, message: &str) -> io::Result<String> {
        writeln!(self.socket.get_mut(), "{message}")?;
        let mut line = String::new();
        loop {
            line.clear();
            if self.socket.read_line(&mut line)? == 0 {
                return Err(io::Error::other("QEMU qtest disconnected"));
            }
            if line.starts_with("IRQ ") {
                continue;
            }
            if !line.starts_with("OK") {
                return Err(io::Error::other(line));
            }
            return Ok(line);
        }
    }

    fn value(&mut self, message: &str) -> io::Result<u32> {
        let line = self.call(message)?;
        let s = line
            .trim()
            .strip_prefix("OK 0x")
            .ok_or_else(|| io::Error::other(line.clone()))?;
        u32::from_str_radix(s, 16).map_err(io::Error::other)
    }

    fn config_read(&mut self, offset: u32) -> io::Result<u32> {
        self.call(&format!("outl 0xcf8 {:#x}", 0x8000_1800 | offset))?;
        self.value("inl 0xcfc")
    }

    fn pci_snapshot(&mut self, bytes: u64) -> io::Result<PciSnapshot> {
        Ok(PciSnapshot {
            location: PciLocation {
                segment: 0,
                bus: 0,
                device: 3,
                function: 0,
            },
            configuration_generation: 1,
            vendor_device: self.config_read(0)?,
            class_revision: self.config_read(8)?,
            header_type: (self.config_read(12)? >> 16) as u8,
            command: self.config_read(4)? as u16,
            bar0: self.config_read(0x10)?,
            bar1: self.config_read(0x14)?,
            bar0_bytes: bytes,
        })
    }

    fn enumerate_xhci(&mut self) -> PciSnapshot {
        // Probe only this fixture's PCI function, with both decoders off.
        assert_eq!(self.config_read(4).unwrap() & 7, 0);
        let low = self.config_read(0x10).unwrap();
        let high = self.config_read(0x14).unwrap();
        assert_eq!(low & 0xf, 4);
        self.config(0x10, u32::MAX).unwrap();
        self.config(0x14, u32::MAX).unwrap();
        let mask = (u64::from(self.config_read(0x14).unwrap()) << 32)
            | u64::from(self.config_read(0x10).unwrap() & !0xf);
        let bytes = (!mask).checked_add(1).unwrap();
        self.config(0x10, low).unwrap();
        self.config(0x14, high).unwrap();
        assert_eq!(self.config_read(0x10).unwrap(), low);
        assert_eq!(self.config_read(0x14).unwrap(), high);
        self.config(0x10, BAR).unwrap();
        self.config(0x14, 0).unwrap();
        self.pci_snapshot(bytes).unwrap()
    }

    fn config(&mut self, offset: u32, value: u32) -> io::Result<()> {
        self.call(&format!("outl 0xcf8 {:#x}", 0x8000_1800 | offset))?;
        self.call(&format!("outl 0xcfc {value:#x}"))?;
        Ok(())
    }
}

impl Platform for Qtest {
    type Error = io::Error;
    fn read32(&mut self, offset: u32) -> io::Result<u32> {
        self.value(&format!("readl {:#x}", BAR + offset))
    }
    fn write32(&mut self, offset: u32, value: u32) -> io::Result<()> {
        self.call(&format!("writel {:#x} {value:#x}", BAR + offset))
            .map(|_| ())
    }
    fn dma_write(&mut self, address: u64, bytes: &[u8]) -> io::Result<()> {
        let mut text = format!("write {address:#x} {} 0x", bytes.len());
        use core::fmt::Write as _;
        for byte in bytes {
            write!(text, "{byte:02x}").unwrap();
        }
        self.call(&text).map(|_| ())
    }
    fn dma_read(&mut self, address: u64, bytes: &mut [u8]) -> io::Result<()> {
        let line = self.call(&format!("read {address:#x} {}", bytes.len()))?;
        let payload = line
            .trim()
            .strip_prefix("OK 0x")
            .ok_or_else(|| io::Error::other(line.clone()))?;
        if payload.len() != 2 * bytes.len() || !payload.is_ascii() {
            return Err(io::Error::other("unexpected qtest DMA length"));
        }
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&payload[i * 2..i * 2 + 2], 16).map_err(io::Error::other)?;
        }
        Ok(())
    }
    fn publish_dma(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn acquire_dma(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn wait_tick(&mut self) -> io::Result<()> {
        thread::sleep(Duration::from_millis(1));
        Ok(())
    }
}

impl PciActivation for Qtest {
    fn activation_state(&mut self) -> io::Result<(PciSnapshot, DmaAssignment)> {
        let mapping = self.assigned.expect("fixture aperture assigned");
        Ok((
            self.pci_snapshot(u64::from(mapping.controller.bar0().1))?,
            mapping,
        ))
    }

    fn enable_bus_master(&mut self, expected: DmaAssignment, before: u16) -> io::Result<()> {
        let (live, mapping) = self.activation_state()?;
        assert_eq!(mapping, expected);
        assert_eq!(live.command, before);
        let op = self.read32(0)? & 0xff;
        assert_eq!(self.read32(op)? & 3, 0, "still stopped and out of reset");
        assert_ne!(self.read32(op + 4)? & 1, 0, "halted before enabling");
        assert_eq!(self.read32(op + 0x30)?, 0, "reset cleared old pointers");
        self.call("outl 0xcf8 0x80001804")?;
        self.call(&format!("outw 0xcfc {:#x}", before | 4))?;
        Ok(())
    }
}

impl RevocablePlatform for Qtest {
    fn revoke_after_halt(&mut self) -> io::Result<()> {
        // Synthetic PCI device only: turn off memory decoding and bus
        // mastering. The fixture's isolated guest RAM is destroyed at drop.
        self.config(4, 0)?;
        if self.value("inl 0xcfc")? & 6 != 0 {
            return Err(io::Error::other("emulated PCI command bits still enabled"));
        }
        Ok(())
    }
}

pub type ProbePartition<'a> = dyn VerifiedSectorDevice<Error = DiagnosticPartitionError> + 'a;

/// Run the shared USB fixture and hand the service test a scoped partition.
/// The fixture independently verifies the whole image and retires the controller.
pub fn with_emulated_service_partition(
    super_speed: bool,
    exercise: &mut dyn FnMut(&mut ProbePartition<'_>),
) {
    exercise_qemu(super_speed, Mode::Disk(DiskExercise::Hosted(exercise)));
}

type ProbePipe<'a> = &'a mut dyn mrml_storage_usb::BulkTransport<Error = ()>;

pub fn with_emulated_probe_disk(super_speed: bool, exercise: &mut dyn FnMut(ProbePipe<'_>)) {
    exercise_qemu(super_speed, Mode::Disk(DiskExercise::Bulk(exercise)));
}

mod command_probe;
mod scoped_pipe;
pub use command_probe::CommandIo;
use scoped_pipe::ScopedProbePipe;

pub trait PreflightIo {
    fn capability(&mut self, offset: u32) -> Result<u32, ()>;
    fn write_marker(&mut self, address: u64, bytes: &[u8]) -> Result<(), ()>;
    fn read_marker(&mut self, address: u64, bytes: &mut [u8]) -> Result<(), ()>;
}

const SCRATCH: u64 = 0x10_7fc0;
const MARKER: [u8; 4] = *b"MRML";

struct Preflight<'a, P> {
    platform: &'a mut P,
    offsets: Vec<u32>,
    written: bool,
    read_back: bool,
}

impl<P: Platform> PreflightIo for Preflight<'_, P> {
    fn capability(&mut self, offset: u32) -> Result<u32, ()> {
        if !self.offsets.contains(&offset) || self.written {
            return Err(());
        }
        self.platform.read32(offset).map_err(|_| ())
    }

    fn write_marker(&mut self, address: u64, bytes: &[u8]) -> Result<(), ()> {
        if self.written || address != SCRATCH || bytes != MARKER {
            return Err(());
        }
        self.written = true;
        self.platform.dma_write(address, bytes).map_err(|_| ())
    }

    fn read_marker(&mut self, address: u64, bytes: &mut [u8]) -> Result<(), ()> {
        if !self.written || self.read_back || address != SCRATCH || bytes.len() != MARKER.len() {
            return Err(());
        }
        self.platform.dma_read(address, bytes).map_err(|_| ())?;
        self.read_back = *bytes == MARKER;
        self.read_back.then_some(()).ok_or(())
    }
}

fn run_preflight<P: PciActivation>(platform: &mut P, probe: &mut dyn FnMut(&mut dyn PreflightIo))
where
    P::Error: core::fmt::Debug,
{
    let (before, assignment) = platform.activation_state().unwrap();
    assert_eq!(before.command & 4, 0);
    let mut offsets = vec![0];
    mrml_storage_usb::xhci::inspect_legacy_ownership(0x4000, |offset| {
        offsets.push(offset);
        platform.read32(offset)
    })
    .unwrap();
    let mut adjacent = [0; 16];
    platform.dma_read(SCRATCH - 4, &mut adjacent).unwrap();
    assert_eq!(adjacent, [0; 16]);
    let mut scoped = Preflight {
        platform,
        offsets,
        written: false,
        read_back: false,
    };
    assert!(scoped.capability(0x3000).is_err());
    assert!(scoped.write_marker(SCRATCH + 4, &MARKER).is_err());
    probe(&mut scoped);
    assert!(scoped.written && scoped.read_back);
    platform.dma_read(SCRATCH - 4, &mut adjacent).unwrap();
    assert_eq!(&adjacent[4..8], &MARKER);
    assert_eq!(&adjacent[..4], &[0; 4]);
    assert_eq!(&adjacent[8..], &[0; 8]);
    platform.dma_write(SCRATCH, &[0; 4]).unwrap();
    platform.dma_read(SCRATCH - 4, &mut adjacent).unwrap();
    assert_eq!(adjacent, [0; 16]);
    let (after, observed) = platform.activation_state().unwrap();
    assert_eq!(observed, assignment);
    assert_eq!(after.command, before.command);
}

enum DiskExercise<'a> {
    Hosted(&'a mut dyn FnMut(&mut ProbePartition<'_>)),
    Bulk(&'a mut dyn FnMut(ProbePipe<'_>)),
    #[cfg(test)]
    ControllerWrite,
}

enum Mode<'a> {
    Disk(DiskExercise<'a>),
    #[cfg(test)]
    VtdRead,
    Preflight(&'a mut dyn FnMut(&mut dyn PreflightIo)),
    Command(u8, &'a mut dyn FnMut(&mut dyn CommandIo)),
    Keyboard(&'a mut Option<[[u8; 8]; 7]>),
    KeyboardGuest(&'a mut dyn FnMut(&mut dyn CommandIo)),
}

#[test]
#[ignore = "requires a disposable QEMU xHCI and USB keyboard"]
fn live_qemu_usb_keyboard_reaches_desktop() {
    let keys = capture_emulated_keyboard();
    assert_eq!(keys.map(|key| key.usage), [0x28, 0x0b, 0x0c]);
    let mut desktop = mrml_desktop::Desktop::new(480, 280).unwrap();
    let mut terminal = KeyboardTerminal(None);
    for key in keys {
        desktop.event(mrml_desktop::seat::usb_keyboard(key).unwrap(), &mut terminal).unwrap();
    }
    let input = terminal.0.as_ref().unwrap().input();
    assert_eq!(input, ['h', 'i']);
    assert_eq!(desktop.diagnostics().keys_delivered, 2);
    let mut frame = [0; mrml_desktop::boot_frame::MAX_BYTES];
    let mut blank = frame;
    let rendered = mrml_desktop::boot_frame::encode(&desktop, input, &mut frame).unwrap();
    let empty = mrml_desktop::boot_frame::encode(&desktop, &[], &mut blank).unwrap();
    assert_ne!(&frame[..rendered], &blank[..empty]);
}

#[test]
#[ignore = "requires a disposable QEMU Intel IOMMU"]
fn live_qemu_reads_fixed_vtd_registers_without_writes() {
    exercise_qemu(false, Mode::VtdRead);
}

#[cfg(test)]
fn observe_vtd_reset(qtest: &mut Qtest) {
    use mrml_kernel::{
        MemoryKind, MemoryMap, MemoryRegion, PhysAddr,
        arch::x86_64::{BootVtdInventoryError, BootVtdReadPlan, DmarTopology, McfgTopology, VirtAddr},
    };

    // Independently declared fixture geometry, not ACPI read from QEMU.
    // The CPU stays paused; the fixture accesses only its emulated VT-d page.
    const BASE: u64 = 0xfed9_0000;
    let checksum = |table: &mut [u8]| {
        table[9] = 0u8.wrapping_sub(table.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)));
    };
    let mut dmar = [0u8; 64];
    dmar[..4].copy_from_slice(b"DMAR");
    dmar[4..8].copy_from_slice(&64u32.to_le_bytes());
    dmar[36] = 47;
    dmar[50] = 16;
    dmar[52] = 1;
    dmar[56..64].copy_from_slice(&BASE.to_le_bytes());
    checksum(&mut dmar);
    let mut mcfg = [0u8; 60];
    mcfg[..4].copy_from_slice(b"MCFG");
    mcfg[4..8].copy_from_slice(&60u32.to_le_bytes());
    mcfg[44..52].copy_from_slice(&0xe000_0000u64.to_le_bytes());
    mcfg[55] = 0xff;
    checksum(&mut mcfg);
    let dmar = DmarTopology::<1, 0>::parse(&dmar).unwrap();
    let mcfg = McfgTopology::<1>::parse(&mcfg).unwrap();
    let phys = |base| PhysAddr::new(base).unwrap();
    let arena = MemoryRegion::new(phys(0x20_0000), 1, MemoryKind::BootHostTables).unwrap();
    let aperture = MemoryRegion::new(phys(BASE), 1, MemoryKind::Mmio).unwrap();
    let regions = [arena, aperture];
    let memory = MemoryMap::new(&regions).unwrap();
    let inventory = dmar.boot_vtd_inventory(&mcfg, arena).unwrap();
    let address = VirtAddr::new(0xffff_9000_0000_0000).unwrap();
    let plan = BootVtdReadPlan::<1>::new(&inventory, &memory, address).unwrap();
    let mut reads = 0;
    let observations = plan.observe_fixed(|segment, mapping, register| {
        assert_eq!(segment, 0);
        assert_eq!(mapping.physical_start(), phys(BASE));
        assert_eq!(mapping.virtual_start(), address);
        let (offset, bytes) = register.location();
        assert!(offset + bytes <= PAGE_SIZE as usize);
        let op = match bytes {
            4 => "readl",
            8 => "readq",
            _ => unreachable!(),
        };
        reads += 1;
        let line = qtest.call(&format!("{op} {:#x}", mapping.physical_start().get() + offset as u64)).unwrap();
        let hex = line.trim().strip_prefix("OK 0x").unwrap();
        u64::from_str_radix(hex, 16).ok()
    }).expect("stable fixed registers from the QEMU Intel IOMMU");
    let observation = observations.for_unit(0, phys(BASE)).unwrap();
    assert_eq!(reads, 8);
    assert_eq!(
        dmar.check_observed_boot_vtd_register_ranges(&mcfg, arena, &memory, &observations),
        Ok([Some(aperture)]),
    );
    let bad_regions = [arena, MemoryRegion::new(phys(BASE), 1, MemoryKind::Reserved).unwrap()];
    let bad_map = MemoryMap::new(&bad_regions).unwrap();
    assert_eq!(
        dmar.check_observed_boot_vtd_register_ranges(&mcfg, arena, &bad_map, &observations),
        Err(BootVtdInventoryError::RegisterExtentNotMmio),
    );
    assert_ne!(observation.capability, 0);
    assert_ne!(observation.extended_capability, 0);
    assert_eq!(observation.global_status & 0xc000_0000, 0);
    assert_eq!(observation.root_table_address, 0);
    std::eprintln!("QEMU VT-d: 8 fixed reads, extent checked, translation and root pointer inactive");
}

/// Return complete reports read through the retired, boot-selected xHCI fixture.
/// The first report is all-released; three presses alternate with releases.
pub fn capture_emulated_keyboard_reports() -> [[u8; 8]; 7] {
    let mut result = None;
    exercise_qemu(false, Mode::Keyboard(&mut result));
    result.expect("exact keyboard fixture output")
}

#[cfg(test)]
fn capture_emulated_keyboard() -> [mrml_input_usb_keyboard::KeyPress; 3] {
    use mrml_input_usb_keyboard::{BootKeyStream, BootKeyboard};
    let mut stream = BootKeyStream::new(BootKeyboard::bind(3, 1, 1, true).unwrap());
    let mut keys = capture_emulated_keyboard_reports().into_iter()
        .filter_map(|report| stream.ingest(&report).unwrap());
    let out = core::array::from_fn(|_| keys.next().unwrap());
    assert_eq!(keys.next(), None);
    out
}
/// Give a test VM the only driver turn for the disposable emulated keyboard.
/// No parallel host-side USB protocol driver is started.
pub fn with_emulated_keyboard_driver(probe: &mut dyn FnMut(&mut dyn CommandIo)) {
    exercise_qemu(false, Mode::KeyboardGuest(probe));
}

pub fn with_emulated_probe_preflight(
    super_speed: bool,
    probe: &mut dyn FnMut(&mut dyn PreflightIo),
) {
    exercise_qemu(super_speed, Mode::Preflight(probe));
}

pub fn with_emulated_command_probe(super_speed: bool, probe: &mut dyn FnMut(&mut dyn CommandIo)) {
    exercise_qemu(super_speed, Mode::Command(0, probe));
}

pub fn with_emulated_enumeration_probe(
    super_speed: bool,
    probe: &mut dyn FnMut(&mut dyn CommandIo),
) {
    exercise_qemu(super_speed, Mode::Command(1, probe));
}

pub fn with_emulated_bulk_setup_probe(
    super_speed: bool,
    probe: &mut dyn FnMut(&mut dyn CommandIo),
) {
    exercise_qemu(super_speed, Mode::Command(2, probe));
}

pub fn with_emulated_bulk_read_probe(super_speed: bool, probe: &mut dyn FnMut(&mut dyn CommandIo)) {
    exercise_qemu(super_speed, Mode::Command(3, probe));
}

pub fn with_emulated_bulk_write_probe(
    super_speed: bool,
    probe: &mut dyn FnMut(&mut dyn CommandIo),
) {
    exercise_qemu(super_speed, Mode::Command(4, probe));
}

fn exercise_qemu(super_speed: bool, external: Mode<'_>) {
    let keyboard = matches!(external, Mode::Keyboard(_) | Mode::KeyboardGuest(_));
    #[cfg(test)]
    let vtd_read = matches!(external, Mode::VtdRead);
    #[cfg(not(test))]
    let vtd_read = false;
    let controller_arg = if super_speed {
        "qemu-xhci,id=xhci,addr=03.0"
    } else {
        "qemu-xhci,id=xhci,addr=03.0,p3=0"
    };
    let fixture = if vtd_read { "vtd" } else { "xhci" };
    let dir = std::env::temp_dir().join(format!("mrml-{fixture}-qtest-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let _fixture = FixtureDir(dir.clone());
    let sock = dir.join("qtest.sock");
    let qmp_sock = dir.join("qmp.sock");
    let media = dir.join("media.img");
    let mut expected = synthetic_image();
    if !vtd_read {
        fs::File::create_new(&media)
            .unwrap()
            .write_all(&expected)
            .unwrap();
    }
    let mut command = Command::new("qemu-system-x86_64");
    command
        .args([
            "-machine",
            if keyboard { "q35,accel=tcg,i8042=off" } else { "q35,accel=tcg" },
            "-m",
            "64M",
            "-nodefaults",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            "none",
        ]);
    if vtd_read {
        command.args(["-S", "-device", "intel-iommu"]);
    } else {
        command.args(["-device", controller_arg]);
    }
    if keyboard {
        let rom = dir.join("halt.rom");
        fs::write(&rom, [0xf4; 65536]).unwrap();
        command.args(["-no-reboot", "-bios"]).arg(rom)
            .args(["-device", "usb-kbd,id=keyboard,bus=xhci.0,port=1,usb_version=1"]);
    } else if !vtd_read {
        command
            .args(["-S", "-drive"])
            .arg(format!("if=none,format=raw,id=media,file={}", media.display()))
            .args(["-device", "usb-storage,id=stick,bus=xhci.0,port=1,drive=media"]);
    }
    let mut child = command
        .arg("-qtest")
        .arg(format!("unix:{},server=on,wait=off", sock.display()))
        .arg("-qmp")
        .arg(format!("unix:{},server=on,wait=off", qmp_sock.display()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let socket = (0..100).find_map(|_| {
        if let Ok(stream) = UnixStream::connect(&sock) {
            return Some(stream);
        }
        thread::sleep(Duration::from_millis(10));
        None
    });
    let Some(socket) = socket else {
        let _ = child.kill();
        let _ = child.wait();
        panic!("QEMU qtest socket not available");
    };
    let mut qtest = Qtest {
        socket: BufReader::new(socket),
        child,
        assigned: None,
    };
    qtest
        .socket
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    qtest
        .socket
        .get_ref()
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    #[cfg(test)]
    if vtd_read {
        observe_vtd_reset(&mut qtest);
        return;
    }
    let mut qmp = Qmp::open(&qmp_sock);
    // Configure only the explicitly created emulated controller.
    let snapshot = qtest.enumerate_xhci();
    let pci = PciController::discover(snapshot).unwrap();
    assert_eq!(pci.bar0(), (u64::from(BAR), 0x4000));
    let observed = qtest.pci_snapshot(snapshot.bar0_bytes).unwrap();
    assert_eq!(
        pci.verify_unarmed(PciSnapshot {
            configuration_generation: 2,
            ..observed
        }),
        Err(PciError::AssignmentChanged)
    );
    assert_eq!(qtest.config_read(4).unwrap() & 4, 0);
    pci.verify_unarmed(observed).unwrap();
    qtest.config(4, 2).unwrap();
    // Synthetic guest RAM only. This is not an IOMMU mapping.
    let assignment = DmaAssignment {
        controller: pci,
        mapping_generation: 1,
        device_base: 0x10_0000,
        bytes: 0x8000,
    };
    qtest.assigned = Some(assignment);
    let wrong = DmaAssignment {
        mapping_generation: 2,
        ..assignment
    };
    let Err(StartFailure::Untouched {
        error: Error::InvalidDma,
        platform: mut qtest,
    }) = Controller::start_pci(qtest, wrong, DMA, 100)
    else {
        panic!("stale mapping generation must be rejected before xHCI startup");
    };
    assert_eq!(qtest.config_read(4).unwrap() & 4, 0);
    let invalid_layout = DmaLayout {
        event_ring: 0x10_8000,
        ..DMA
    };
    let Err(StartFailure::Untouched {
        error: Error::InvalidDma,
        platform: mut qtest,
    }) = Controller::start_pci(qtest, assignment, invalid_layout, 100)
    else {
        panic!("DMA outside the aperture must be rejected before startup");
    };
    assert_eq!(qtest.config_read(4).unwrap() & 4, 0);
    let Err((ProjectionError::Assignment, qtest)) =
        ScopedXhci::new(qtest, assignment, [0, 0x1000, 0x1000])
    else {
        panic!("duplicated BAR page must not open a projection");
    };
    let projection = mrml_kernel::DeviceDmaProjection {
        requester: mrml_kernel::DeviceAddress::new(0, 0, 3, 0).unwrap(),
        device: ObjectId(0x1010),
        dma_memory: ObjectId(0x1011),
        bar_generation: 1,
        dma_generation: assignment.mapping_generation,
        dma_allocation_generation: 1,
        bar_base: u64::from(BAR),
        bar_bytes: 0x4000,
        bar_pages: [0, 0x1000, 0x2000],
        dma_base: assignment.device_base,
        dma_bytes: assignment.bytes,
    };
    let mut qtest = qtest;
    for invalid in [
        mrml_kernel::DeviceDmaProjection {
            requester: mrml_kernel::DeviceAddress::new(0, 0, 4, 0).unwrap(),
            ..projection
        },
        mrml_kernel::DeviceDmaProjection {
            dma_generation: 2,
            ..projection
        },
        mrml_kernel::DeviceDmaProjection {
            dma_bytes: 0x4000,
            ..projection
        },
    ] {
        let Err((ProjectionError::Assignment, returned)) =
            ScopedXhci::for_device_projection(qtest, assignment, invalid)
        else {
            panic!("substituted broker projection was accepted");
        };
        qtest = returned;
    }
    let mut projected = ScopedXhci::for_device_projection(qtest, assignment, projection)
        .unwrap_or_else(|(error, _)| panic!("invalid fixture projection: {error:?}"));
    assert!(matches!(
        projected.read32(0x3000),
        Err(ProjectionError::MmioRange)
    ));
    assert!(matches!(
        projected.write32(0x3000, 0),
        Err(ProjectionError::MmioRange)
    ));
    assert!(matches!(
        projected.read32(2),
        Err(ProjectionError::MmioRange)
    ));
    assert!(matches!(
        projected.dma_write(0x10_7ffe, &[0; 4]),
        Err(ProjectionError::DmaRange)
    ));
    let mut denied = [0x5c; 4];
    assert!(matches!(
        projected.dma_read(0xf_fffc, &mut denied),
        Err(ProjectionError::DmaRange)
    ));
    assert_eq!(denied, [0x5c; 4]);
    assert!(matches!(
        projected.enable_bus_master(wrong, 2),
        Err(ProjectionError::Assignment)
    ));
    let external = match external {
        #[cfg(test)]
        Mode::VtdRead => unreachable!(),
        Mode::Preflight(probe) => {
            run_preflight(&mut projected, probe);
            projected.revoke_after_halt().unwrap();
            assert_eq!(
                fs::read(&media).unwrap(),
                expected,
                "preflight must not modify media"
            );
            return;
        }
        Mode::Command(enumerate, probe) => {
            command_probe::run(&mut projected, probe, enumerate);
            if enumerate == 4 {
                qmp.remove_stick();
                sector_mut(&mut expected, FILE_SECTOR)[..3].copy_from_slice(b"new");
            }
            assert_eq!(
                fs::read(&media).unwrap(),
                expected,
                "unexpected bytes in command probe media"
            );
            return;
        }
        Mode::Disk(exercise) => exercise,
        Mode::KeyboardGuest(probe) => {
            let mut broker = KeyboardGuestBroker {
                projected,
                qmp: &mut qmp,
                next_transition: 0,
                activated: false,
                retired: false,
            };
            probe(&mut broker);
            assert_eq!(broker.next_transition, 8);
            assert!(broker.retired, "guest must halt and revoke xHCI");
            return;
        }
        Mode::Keyboard(output) => {
            let mut controller = Controller::start_pci(projected, assignment, DMA, 100).unwrap();
            let port = (1..=u8::MAX)
                .find(|&port| controller.port_status(port).is_ok_and(|status| status.connected))
                .expect("emulated USB keyboard should be connected");
            assert_eq!(controller.port_status(port).unwrap().speed_id, 1);
            let dma = DeviceDma {
                input_context: 0x10_1000,
                output_context: 0x10_2000,
                control_ring: 0x10_3000,
                control_buffer: 0x10_4000,
            };
            assert!(matches!(controller.address_device(port, dma, 100), Err(Error::InvalidPort)));
            controller.address_full_speed_ep0_8(port, dma, 100).unwrap();
            let mut header = [0; 9];
            controller.read_descriptor(2, 0, &mut header, 100).unwrap();
            let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
            let mut configuration = [0; 256];
            let data = configuration.get_mut(..length).expect("bounded emulated configuration");
            controller.read_descriptor(2, 0, data, 100).unwrap();
            use mrml_input_usb_keyboard::{UsbKeyboardSpeed, find_keyboard_function};
            let keyboard = find_keyboard_function(data, UsbKeyboardSpeed::Full).unwrap();
            assert_eq!(keyboard.packet_bytes(), 8);
            assert_eq!(keyboard.interrupt_in(), 0x81);
            use mrml_storage_usb::xhci::{BootKeyboardEndpoint, InterruptInDma};
            let endpoint = BootKeyboardEndpoint {
                configuration: keyboard.configuration(),
                interface: keyboard.interface(),
                address: keyboard.interrupt_in(),
                interval_frames: keyboard.interval_frames(),
            };
            let ring = InterruptInDma { ring: 0x10_5000, report: 0x10_6000 };
            assert!(matches!(
                controller.configure_boot_keyboard(endpoint, InterruptInDma { report: ring.ring, ..ring }, 100),
                Err(Error::InvalidDma)
            ));
            let reports = {
                let mut pipe = controller.configure_boot_keyboard(endpoint, ring, 500).unwrap();
                assert!(matches!(pipe.report(), Err(Error::Unsupported)));
                assert!(matches!(pipe.select_boot_protocol([0; 8]), Err(Error::Unsupported)));
                assert!(keyboard.select_boot(|setup| pipe.select_boot_protocol(setup).is_ok()).is_some());
                qmp.keyboard_event("h", true);
                let mut warmup = pipe.report().unwrap();
                if warmup == [0; 8] {
                    warmup = pipe.report().unwrap();
                }
                assert_eq!(warmup[2], 0x0b);
                qmp.keyboard_event("h", false);
                let mut reports = [[0; 8]; 7];
                reports[0] = pipe.report().unwrap();
                assert_eq!(reports[0], [0; 8]);
                for (index, (code, usage)) in [("ret", 0x28), ("h", 0x0b), ("i", 0x0c)].into_iter().enumerate() {
                    qmp.keyboard_event(code, true);
                    let report = pipe.report().unwrap();
                    assert_eq!(report[2], usage);
                    reports[2 * index + 1] = report;
                    qmp.keyboard_event(code, false);
                    reports[2 * index + 2] = pipe.report().unwrap();
                    assert_eq!(reports[2 * index + 2], [0; 8]);
                }
                reports
            };
            let mut retirement = ControllerRetirement::new(controller);
            retirement.withdraw(100).unwrap();
            retirement.withdraw(100).unwrap();
            *output = Some(reports);
            return;
        }
    };
    let mut controller = Controller::start_pci(projected, assignment, DMA, 100).unwrap();
    let port = (1..=u8::MAX)
        .find(|&port| {
            controller
                .port_status(port)
                .is_ok_and(|status| status.connected)
        })
        .expect("emulated USB disk should be connected");
    assert_eq!(
        controller.port_status(port).unwrap().speed_id,
        if super_speed { 4 } else { 3 }
    );
    controller.no_op(100).unwrap();
    let dma = DeviceDma {
        input_context: 0x10_1000,
        output_context: 0x10_2000,
        control_ring: 0x10_3000,
        control_buffer: 0x10_4000,
    };
    assert!(matches!(
        controller.address_device(
            port,
            DeviceDma {
                input_context: DMA.command_ring,
                ..dma
            },
            100
        ),
        Err(Error::InvalidDma)
    ));
    assert!(matches!(
        controller.address_device(
            port,
            DeviceDma {
                control_buffer: 0x10_8000,
                ..dma
            },
            100
        ),
        Err(Error::InvalidDma)
    ));
    let addressed = controller.address_device(port, dma, 100).unwrap();
    assert_eq!(addressed.port, port);
    assert!((1..=127).contains(&addressed.address));
    assert!(controller.port_status(port).unwrap().enabled);
    let mut descriptor = [0; 18];
    controller
        .read_descriptor(1, 0, &mut descriptor, 100)
        .unwrap();
    assert_eq!(&descriptor[..2], &[18, 1]);
    let mut header = [0; 9];
    controller.read_descriptor(2, 0, &mut header, 100).unwrap();
    let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let mut configuration = [0; 256];
    controller
        .read_descriptor(2, 0, &mut configuration[..length], 100)
        .unwrap();
    let interface = mrml_storage_usb::find_bulk_interface(&configuration[..length]).unwrap();
    assert_ne!(interface.bulk_in & 0x80, 0);
    assert_eq!(interface.bulk_out & 0x80, 0);
    assert!(matches!(
        controller.address_device(port, dma, 100),
        Err(Error::InvalidPort)
    ));
    let bulk_dma = BulkDma {
        input_ring: 0x10_5000,
        output_ring: 0x10_6000,
        buffer: 0x10_7000,
    };
    assert!(matches!(
        controller.configure_bulk(
            &configuration[..length],
            BulkDma {
                buffer: 0x10_8000,
                ..bulk_dma
            },
            1000
        ),
        Err(Error::InvalidDma)
    ));
    let pipe = controller
        .configure_bulk(&configuration[..length], bulk_dma, 1000)
        .unwrap();
    match external {
        #[cfg(test)]
        DiskExercise::ControllerWrite => verify_controller_write(pipe, &mut qmp),
        DiskExercise::Bulk(exercise) => {
            let mut scoped = ScopedProbePipe::new(pipe);
            exercise(&mut scoped);
            assert!(
                scoped.completed(),
                "guest must write, flush and read back once"
            );
            qmp.remove_stick();
        }
        DiskExercise::Hosted(exercise) => {
            let disk = mrml_storage_usb::UsbDisk::probe(pipe).unwrap();
            assert_eq!(disk.sectors(), (START + TOTAL) as u64);
            let session = OpaqueHandle::new(1, 2).unwrap();
            let mut provider = UsbReadProvider::new(disk, session, 3).unwrap();
            exercise_partition(&mut provider, session, exercise);
            let catalog_view = BorrowedWriteView::within(7, 48, 64).unwrap();
            let enumerate = encode_enumerate_request(catalog_view).unwrap();
            let mut catalog = [0xa5; 64];
            let response = provider.enumerate(&enumerate, &mut catalog).unwrap();
            assert_eq!(decode_enumerate_response(&response, 48), Ok(Ok(48)));
            assert_eq!(validate_block_device_catalog(&catalog[7..55]), Ok(1));
            let device = decode_block_device_catalog_record(&catalog[7..55], 0).unwrap();
            assert_eq!(device.session, session);
            assert_eq!(device.flags, BLOCK_DEVICE_FLAG_READ_ONLY);
            assert_eq!(device.logical_block_count, (START + TOTAL) as u64);
            assert_eq!(device.media_generation, 3);

            // Drive the same capability-checked queue a service uses, with
            // the USB adapter attached to QEMU's live xHCI controller.
            let mut caps = CapabilitySpace::<8>::new();
            let mut memory = MemoryPoolTable::<1, 2, 4>::new(0x91).unwrap();
            let (pool, quota) = memory
                .create_root(
                    2,
                    4,
                    0,
                    Rights::ALLOCATE
                        .union(Rights::CONTROL)
                        .union(Rights::INSPECT),
                    &mut caps,
                )
                .unwrap();
            let target = Rights::MAP.union(Rights::INSPECT).union(Rights::CONTROL);
            let client = caps.insert(ObjectId(0x92), target).unwrap();
            let server = caps.insert(ObjectId(0x93), target).unwrap();
            let (projection, _) = reserve_microvm_peer_page_projection(
                &mut memory,
                pool,
                quota,
                client,
                server,
                0x700,
                0x800,
                &mut caps,
            )
            .unwrap();
            let (_, mut consumer, mut endpoint) =
                bind_microvm_block_read(3, 1, 1, 1, session, &projection, client, server, &caps)
                    .unwrap();
            let mut page = [0; PAGE_SIZE as usize];
            consumer.initialize(&mut page, &projection, &caps).unwrap();
            let mut sector = [0x5c; 512];
            let request = consumer
                .submit(FILE_SECTOR as u64, &mut page, &projection, &caps)
                .unwrap();
            let response = endpoint
                .serve(&mut page, &projection, &caps, request, &mut provider)
                .unwrap();
            consumer
                .complete(&mut page, &projection, &caps, response, &mut sector)
                .unwrap();
            assert_eq!(&sector[..3], b"new");
            assert_eq!(&sector[3..], &[0xa5; 509]);

            let expected_errors: &[ReadError] = if super_speed {
                let cap = caps
                    .insert(ObjectId(0xa1), Rights::READ.union(Rights::WRITE))
                    .unwrap();
                let mut view =
                    DiagnosticPartition::open(&mut provider, test_assignment(session), cap, &caps)
                        .unwrap();
                qmp.remove_stick();
                let wire_view = BorrowedReadView::within(0, SECTOR as u64, SECTOR as u64).unwrap();
                let wire = encode_write_request(
                    probe_session(),
                    u64::from(PROBE_DATA_SECTOR),
                    1,
                    wire_view,
                )
                .unwrap();
                for error in [WriteError::IoFailure, WriteError::StaleObject] {
                    let response = view.write(&caps, &wire, &[0x3c; SECTOR]).unwrap();
                    assert_eq!(
                        decode_write_response(&response, SECTOR as u64),
                        Ok(Err(error))
                    );
                }
                &[ReadError::StaleObject]
            } else {
                qmp.remove_stick();
                &[ReadError::IoFailure, ReadError::StaleObject]
            };
            for &error in expected_errors {
                sector.fill(0xc3);
                let request = consumer
                    .submit(FILE_SECTOR as u64, &mut page, &projection, &caps)
                    .unwrap();
                let response = endpoint
                    .serve(&mut page, &projection, &caps, request, &mut provider)
                    .unwrap();
                assert_eq!(
                    consumer.complete(&mut page, &projection, &caps, response, &mut sector),
                    Err(MicrovmBlockReadError::Provider(error))
                );
                assert_eq!(sector, [0xc3; 512]);
            }
            let response = provider.enumerate(&enumerate, &mut catalog).unwrap();
            assert_eq!(decode_enumerate_response(&response, 48), Ok(Ok(16)));
            assert_eq!(validate_block_device_catalog(&catalog[7..23]), Ok(0));
            let mut disk = provider.into_disk();
            assert!(matches!(
                disk.write_sector_verified(4, &[0x3c; 512]),
                Err(mrml_storage_usb::Error::Faulted)
            ));
        }
    }
    let mut retirement = ControllerRetirement::new(controller);
    retirement.withdraw(100).unwrap();
    retirement.withdraw(100).unwrap();
    sector_mut(&mut expected, FILE_SECTOR)[..3].copy_from_slice(b"new");
    let bytes = fs::read(&media).unwrap();
    assert_eq!(bytes.len(), expected.len());
    assert_eq!(
        bytes
            .iter()
            .zip(&expected)
            .position(|(actual, expected)| actual != expected),
        None,
        "unexpected byte offset in persisted image"
    );
}

#[test]
#[ignore = "uses a newly created disposable QEMU USB image"]
fn controller_writer_confirms_one_file_range_and_rejects_unplug() {
    exercise_qemu(true, Mode::Disk(DiskExercise::ControllerWrite));
}

#[cfg(test)]
fn verify_controller_write<T: mrml_storage_usb::BulkTransport>(pipe: T, qmp: &mut Qmp)
where
    T::Error: core::fmt::Debug,
{
    use core::num::NonZeroU64;
    use mrml_storage_usb::block_provider::{ControllerWriteMedium, SectorWriteError};
    let session = OpaqueHandle::new(1, 2).unwrap();
    let generation = NonZeroU64::new(3).unwrap();
    let sector = FILE_SECTOR as u64;
    let disk = mrml_storage_usb::UsbDisk::probe(pipe).unwrap();
    let mut medium = ControllerWriteMedium::new(disk, session, generation);
    let done = medium
        .sector_writer(session, generation, sector, 0..3)
        .unwrap()
        .replace(b"old", b"new")
        .unwrap();
    assert_eq!((done.session(), done.media_generation()), (session, 3));
    assert_eq!((done.sector(), done.bytes()), (sector, 0..3));
    let [write, flush, readback] = done.command_tags();
    assert_eq!(
        (write.checked_add(1), flush.checked_add(1)),
        (Some(flush), Some(readback))
    );

    let pending = medium
        .sector_writer(session, generation, sector, 0..3)
        .unwrap();
    qmp.remove_stick();
    assert!(matches!(
        pending.replace(b"new", b"bad"),
        Err(SectorWriteError::Device(_))
    ));
    assert!(medium.sector_writer(session, generation, sector, 0..3).is_none());
}

#[cfg(test)]
struct KeyboardTerminal(Option<mrml_terminal_probe::CliShell>);

#[cfg(test)]
impl mrml_desktop::TerminalRoute for KeyboardTerminal {
    fn launch_terminal(&mut self) -> Result<core::num::NonZeroU64, mrml_desktop::RouteError> {
        self.0 = Some(mrml_terminal_probe::CliShell::new());
        Ok(core::num::NonZeroU64::MIN)
    }

    fn send_key(&mut self, route: core::num::NonZeroU64, key: mrml_desktop::Key) -> Result<(), mrml_desktop::RouteError> {
        if route != core::num::NonZeroU64::MIN {
            return Err(mrml_desktop::RouteError::Retired);
        }
        self.0.as_mut().ok_or(mrml_desktop::RouteError::Retired)?.key(key);
        Ok(())
    }

    fn retire_terminal(&mut self, _: core::num::NonZeroU64) -> Result<(), mrml_desktop::RouteError> {
        self.0 = None;
        Ok(())
    }
}

struct KeyboardGuestBroker<'a> {
    projected: ScopedXhci<Qtest>,
    qmp: &'a mut Qmp,
    next_transition: u8,
    activated: bool,
    retired: bool,
}

impl Platform for KeyboardGuestBroker<'_> {
    type Error = ();
    fn read32(&mut self, offset: u32) -> Result<u32, ()> {
        if self.retired {
            return Err(());
        }
        self.projected.read32(offset).map_err(|_| ())
    }
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), ()> {
        if self.retired {
            return Err(());
        }
        self.projected.write32(offset, value).map_err(|_| ())
    }
    fn dma_read(&mut self, address: u64, bytes: &mut [u8]) -> Result<(), ()> {
        if self.retired {
            return Err(());
        }
        self.projected.dma_read(address, bytes).map_err(|_| ())
    }
    fn dma_write(&mut self, address: u64, bytes: &[u8]) -> Result<(), ()> {
        if self.retired {
            return Err(());
        }
        self.projected.dma_write(address, bytes).map_err(|_| ())
    }
    fn publish_dma(&mut self) -> Result<(), ()> {
        if self.retired {
            return Err(());
        }
        self.projected.publish_dma().map_err(|_| ())
    }
    fn acquire_dma(&mut self) -> Result<(), ()> {
        if self.retired {
            return Err(());
        }
        self.projected.acquire_dma().map_err(|_| ())
    }
    fn wait_tick(&mut self) -> Result<(), ()> {
        if self.retired {
            return Err(());
        }
        self.projected.wait_tick().map_err(|_| ())
    }
}

impl CommandIo for KeyboardGuestBroker<'_> {
    fn snapshot(&mut self) -> Result<PciSnapshot, ()> {
        if self.retired {
            return Err(());
        }
        self.projected.activation_state().map(|(snapshot, _)| snapshot).map_err(|_| ())
    }
    fn activate(&mut self, before: u16) -> Result<(), ()> {
        if self.activated || self.retired {
            return Err(());
        }
        let (_, exact) = self.projected.activation_state().map_err(|_| ())?;
        self.projected.enable_bus_master(exact, before).map_err(|_| ())?;
        self.activated = true;
        Ok(())
    }
    fn revoke(&mut self) -> Result<(), ()> {
        if !self.activated || self.retired {
            return Err(());
        }
        let operational = self.read32(0)? & 0xff;
        if self.read32(operational)? & 1 != 0 || self.read32(operational + 4)? & 1 == 0 {
            return Err(());
        }
        self.projected.revoke_after_halt().map_err(|_| ())?;
        self.retired = true;
        Ok(())
    }
    fn keyboard_event(&mut self, step: u8) -> Result<(), ()> {
        if !self.activated || self.retired || step != self.next_transition {
            return Err(());
        }
        let &(code, down) = [
            ("h", true),
            ("h", false),
            ("ret", true),
            ("ret", false),
            ("h", true),
            ("h", false),
            ("i", true),
            ("i", false),
        ]
        .get(usize::from(step))
        .ok_or(())?;
        self.qmp.keyboard_event(code, down);
        self.next_transition += 1;
        Ok(())
    }
}

/// QEMU's line-based monitor talks only to the disposable private machine.
struct Qmp(BufReader<UnixStream>);

impl Qmp {
    fn keyboard_event(&mut self, code: &str, down: bool) {
        assert!(matches!(code, "ret" | "h" | "i"));
        writeln!(self.0.get_mut(),
            "{{\"execute\":\"input-send-event\",\"arguments\":{{\"events\":[{{\"type\":\"key\",\"data\":{{\"down\":{down},\"key\":{{\"type\":\"qcode\",\"data\":\"{code}\"}}}}}}]}},\"id\":1}}"
        ).unwrap();
        for _ in 0..8 {
            let reply = self.line();
            if !reply.contains("\"event\"") {
                assert!(reply.contains("\"return\"") && reply.contains("\"id\": 1"), "{reply}");
                return;
            }
        }
        panic!("no QMP keyboard reply");
    }

    fn open(path: &std::path::Path) -> Self {
        let stream = UnixStream::connect(path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut qmp = Self(BufReader::new(stream));
        assert!(qmp.line().starts_with(r#"{"QMP":"#));
        writeln!(qmp.0.get_mut(), r#"{{"execute":"qmp_capabilities"}}"#).unwrap();
        assert!(qmp.line().starts_with(r#"{"return":"#));
        qmp
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        assert_ne!(self.0.read_line(&mut line).unwrap(), 0);
        line
    }

    fn remove_stick(&mut self) {
        writeln!(
            self.0.get_mut(),
            r#"{{"execute":"device_del","arguments":{{"id":"stick"}}}}"#
        )
        .unwrap();
        // Unplug notification may arrive before the command reply.
        let mut removed = false;
        let mut acknowledged = false;
        for _ in 0..8 {
            let line = self.line();
            assert!(!line.starts_with(r#"{"error":"#), "{line}");
            removed |= line.contains(r#""event": "DEVICE_DELETED""#)
                && line.contains(r#""device": "stick""#);
            acknowledged |= line.starts_with(r#"{"return":"#);
            if removed && acknowledged {
                return;
            }
        }
        panic!("QEMU did not confirm deletion of the emulated USB disk");
    }
}

const SECTOR: usize = 512;
const START: usize = 32;
const TOTAL: usize = PROBE_PARTITION_SECTORS as usize;
const FILE_SECTOR: usize = START + PROBE_DATA_SECTOR as usize;
const SERIAL: u32 = 42;

pub const FIXTURE_PARTITION_START: u32 = START as u32;
pub const FIXTURE_VOLUME_SERIAL: u32 = SERIAL;
pub const FIXTURE_DATA_SECTOR: u32 = PROBE_DATA_SECTOR;

fn synthetic_image() -> Vec<u8> {
    // One known partition; exclusive ownership and no aliases follow from
    // constructing the entire disposable image here, not from its name.
    let mut image = vec![0; (START + TOTAL) * SECTOR];
    let mbr = &mut image[..SECTOR];
    mbr[450] = 0x0c;
    mbr[454..458].copy_from_slice(&(START as u32).to_le_bytes());
    mbr[458..462].copy_from_slice(&(TOTAL as u32).to_le_bytes());
    mbr[510..512].copy_from_slice(&[0x55, 0xaa]);

    for sector in 0..PROBE_DATA_SECTOR {
        let metadata = probe_metadata_sector(START as u32, SERIAL, sector).unwrap();
        sector_mut(&mut image, START + sector as usize).copy_from_slice(&metadata);
    }
    let data = sector_mut(&mut image, FILE_SECTOR);
    data.fill(0xa5);
    data[..3].copy_from_slice(b"old");
    image
}

fn sector_mut(image: &mut [u8], lba: usize) -> &mut [u8] {
    &mut image[lba * SECTOR..(lba + 1) * SECTOR]
}

struct TestPartition<'a, 'b, T: mrml_storage_usb::BulkTransport> {
    client: ProbeQueueConsumer,
    server: ProbeQueueProvider<'a, T>,
    projection: mrml_kernel::MicrovmPeerPageProjection,
    page: [u8; PAGE_SIZE as usize],
    caps: &'b CapabilitySpace<12>,
}

impl<T: mrml_storage_usb::BulkTransport> VerifiedSectorDevice for TestPartition<'_, '_, T> {
    type Error = DiagnosticPartitionError;

    fn read_sector(&mut self, sector: u32, output: &mut [u8; SECTOR]) -> Result<(), Self::Error> {
        self.server.read_partition(self.caps, sector, output)
    }

    fn write_sector_verified(
        &mut self,
        sector: u32,
        input: &[u8; SECTOR],
    ) -> Result<(), Self::Error> {
        let request = self
            .client
            .submit(&mut self.page, &self.projection, self.caps, sector, input)
            .map_err(|_| DiagnosticPartitionError::IoFailure)?;
        let response = self
            .server
            .serve(&mut self.page, &self.projection, self.caps, request)
            .map_err(|_| DiagnosticPartitionError::IoFailure)?;
        assert!(matches!(
            self.server
                .serve(&mut self.page, &self.projection, self.caps, request),
            Err(ProbeQueueError::Queue(_))
        ));
        match self
            .client
            .complete(&mut self.page, &self.projection, self.caps, response)
        {
            Ok(()) => Ok(()),
            Err(ProbeQueueError::Provider(WriteError::PermissionDenied)) => {
                Err(DiagnosticPartitionError::Denied)
            }
            Err(ProbeQueueError::Provider(WriteError::StaleObject)) => {
                Err(DiagnosticPartitionError::StaleSession)
            }
            _ => Err(DiagnosticPartitionError::IoFailure),
        }
    }
}

fn probe_session() -> OpaqueHandle {
    OpaqueHandle::new(2, 1).unwrap()
}

fn test_assignment(session: OpaqueHandle) -> DiagnosticPartitionAssignment {
    DiagnosticPartitionAssignment {
        disk_session: session,
        partition_session: probe_session(),
        media_generation: 3,
        partition: ObjectId(0xa1),
        first_lba: START as u32,
        sectors: PROBE_PARTITION_SECTORS,
        file_sector: PROBE_DATA_SECTOR,
    }
}

fn exercise_partition<T>(
    provider: &mut UsbReadProvider<T>,
    session: OpaqueHandle,
    exercise: &mut dyn FnMut(&mut ProbePartition<'_>),
)
where
    T: mrml_storage_usb::BulkTransport,
    T::Error: std::fmt::Debug,
{
    let mut caps = CapabilitySpace::<12>::new();
    let partition_object = ObjectId(0xa1);
    let read_only = caps.insert(partition_object, Rights::READ).unwrap();
    let write_rights = Rights::READ.union(Rights::WRITE);
    let foreign = caps.insert(ObjectId(0xa2), write_rights).unwrap();
    let granted = caps.insert(partition_object, write_rights).unwrap();
    let assignment = test_assignment(session);
    for (changed, cap, expected) in [
        (assignment, read_only, DiagnosticPartitionError::Denied),
        (assignment, foreign, DiagnosticPartitionError::Denied),
        (
            DiagnosticPartitionAssignment {
                partition_session: session,
                ..assignment
            },
            granted,
            DiagnosticPartitionError::InvalidExtent,
        ),
        (
            DiagnosticPartitionAssignment {
                media_generation: 2,
                ..assignment
            },
            granted,
            DiagnosticPartitionError::StaleSession,
        ),
        (
            DiagnosticPartitionAssignment {
                first_lba: (START - 1) as u32,
                ..assignment
            },
            granted,
            DiagnosticPartitionError::InvalidPartitionTable,
        ),
        (
            DiagnosticPartitionAssignment {
                sectors: PROBE_PARTITION_SECTORS + 1,
                ..assignment
            },
            granted,
            DiagnosticPartitionError::InvalidExtent,
        ),
    ] {
        assert!(matches!(
            DiagnosticPartition::open(provider, changed, cap, &caps),
            Err(error) if error == expected
        ));
    }

    let mut memory = MemoryPoolTable::<1, 2, 4>::new(0xa3).unwrap();
    let (pool, quota) = memory
        .create_root(
            2,
            4,
            0,
            Rights::ALLOCATE
                .union(Rights::CONTROL)
                .union(Rights::INSPECT),
            &mut caps,
        )
        .unwrap();
    let peer_rights = Rights::MAP.union(Rights::INSPECT).union(Rights::CONTROL);
    let client_cap = caps.insert(ObjectId(0xa4), peer_rights).unwrap();
    let server_cap = caps.insert(ObjectId(0xa5), peer_rights).unwrap();
    let (projection, _) = reserve_microvm_peer_page_projection(
        &mut memory,
        pool,
        quota,
        client_cap,
        server_cap,
        0x900,
        0xa00,
        &mut caps,
    )
    .unwrap();
    let mut view = DiagnosticPartition::open(provider, assignment, granted, &caps).unwrap();
    let input = [0x3c; SECTOR];
    let wire_view = BorrowedReadView::within(0, SECTOR as u64, SECTOR as u64).unwrap();
    let write = |handle, sector| encode_write_request(handle, sector, 1, wire_view).unwrap();
    for (wire, expected) in [
        (write(probe_session(), 0), WriteError::InvalidRequest),
        (
            write(session, u64::from(PROBE_DATA_SECTOR)),
            WriteError::StaleObject,
        ),
    ] {
        let response = view.write(&caps, &wire, &input).unwrap();
        assert_eq!(
            decode_write_response(&response, SECTOR as u64),
            Ok(Err(expected))
        );
    }

    {
        let (mut client, mut server) = bind_probe_write(
            view,
            ProbeQueueGenerations {
                provider: 5,
                system: 1,
                policy: 1,
                binding: 2,
            },
            &projection,
            client_cap,
            server_cap,
            &caps,
        )
        .unwrap();
        let mut page = [0; PAGE_SIZE as usize];
        client.initialize(&mut page, &projection, &caps).unwrap();
        // The queue's valid peer authority still cannot address the MBR or FAT.
        let request = client
            .submit(&mut page, &projection, &caps, 0, &input)
            .unwrap();
        let response = server
            .serve(&mut page, &projection, &caps, request)
            .unwrap();
        assert_eq!(
            client.complete(&mut page, &projection, &caps, response),
            Err(ProbeQueueError::Provider(WriteError::InvalidRequest))
        );
        let mut partition = TestPartition {
            client,
            server,
            projection,
            page,
            caps: &caps,
        };
        exercise(&mut partition);

        // A stale completion cannot confirm a write or let this consumer send
        // another. Keep the exact on-disk comparison outside the queue.
        assert_eq!(
            partition
                .client
                .complete(&mut partition.page, &partition.projection, &caps, response),
            Err(ProbeQueueError::CompletionUncertain)
        );
        assert_eq!(
            partition.client.submit(
                &mut partition.page,
                &partition.projection,
                &caps,
                PROBE_DATA_SECTOR,
                &input
            ),
            Err(ProbeQueueError::CompletionUncertain)
        );
    }

    let mut view = DiagnosticPartition::open(provider, assignment, granted, &caps).unwrap();
    caps.revoke(granted).unwrap();
    let replacement = caps.insert(partition_object, write_rights).unwrap();
    assert_ne!(granted, replacement);
    let response = view
        .write(
            &caps,
            &write(probe_session(), u64::from(PROBE_DATA_SECTOR)),
            &input,
        )
        .unwrap();
    assert_eq!(
        decode_write_response(&response, SECTOR as u64),
        Ok(Err(WriteError::PermissionDenied))
    );
    let mut output = [0x5c; SECTOR];
    assert_eq!(
        view.read(&caps, PROBE_DATA_SECTOR, &mut output),
        Err(DiagnosticPartitionError::Denied)
    );
    assert_eq!(output, [0x5c; SECTOR]);
}
