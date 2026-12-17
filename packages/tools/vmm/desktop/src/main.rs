//! Native hosted development VMM for an owner-selected disposable desktop.
mod braille;
#[cfg(all(test, target_os = "linux"))]
mod brltty_check;
#[cfg(test)]
mod keyboard_workflow;
mod presentation;
mod reader;
#[cfg(windows)]
mod reader_client;
mod transport;
mod ui;
mod voice;

use braille::Braille;
use mrml_crypto::{LAMPORT_PUBLIC_KEY_BYTES, Sha3_512};
use mrml_desktop::{
    Control,
    semantics::{Announcement, SNAPSHOT_BYTES, Snapshot},
    workspace as raster,
};
use mrml_kernel::{
    ArtifactKind, FramebufferInfo, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
    IsolationServiceSpec, MemoryKind, MemoryRegion, ObjectId, PhysAddr, PixelFormat,
    SignedArtifact, TotalMicrovmClass, TrustRoot, arch::x86_64::PRIVILEGE_STACK_ARENA_PAGES,
    encode_handoff, prepare_isolation_service_route,
};
use std::io::{BufRead, Read, Write};
use transport::Devices;

pub type Result<T> = std::result::Result<T, String>;
fn checked<T, E: std::fmt::Debug>(value: std::result::Result<T, E>) -> Result<T> {
    value.map_err(|e| format!("{e:?}"))
}

fn bounded_file(path: &str, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    checked(
        checked(std::fs::File::open(path))?
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes),
    )?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err("invalid development artifact length".into());
    }
    Ok(bytes)
}

struct Options {
    inspect_only: bool,
    agent: bool,
    screen: bool,
    reader: bool,
    voice: bool,
    check: bool,
    check_retire: bool,
    check_region: Option<presentation::CheckRegion>,
    images: Option<std::path::PathBuf>,
    cells: usize,
}
fn write_desktop_error(mut output: impl Write, error: &str) -> std::io::Result<()> {
    writeln!(output, "MRML desktop: {error}")
}

fn main() {
    if let Err(error) = run() {
        write_desktop_error(std::io::stderr().lock(), &error).expect("failed to write desktop error");
        std::process::exit(1);
    }
}
fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = "mrml-desktop-vmm SIGNED_VM INDEPENDENT_PUBLIC_KEY [--screen] [--reader] [--voice] [--inspect-only | --agent] [--cells 1..80] [--check [--check-region LEFT TOP RIGHT BOTTOM] [--check-retire]]";
    let path = args.next().ok_or(usage)?;
    #[cfg(windows)]
    if matches!(
        path.as_str(),
        "--reader-client-check" | "--reader-client-worker"
    ) {
        let signed = args.next().ok_or(usage)?;
        let key = args.next().ok_or(usage)?;
        let screen = match args.next().as_deref() {
            None => false,
            Some("--screen") if args.next().is_none() => true,
            _ => return Err(usage.into()),
        };
        return if path == "--reader-client-check" {
            reader_client::run(signed, key, screen)
        } else {
            reader_client::worker(signed, key, screen)
        };
    }
    let public_path = args.next().ok_or(usage)?;
    let mut options = Options {
        inspect_only: false,
        agent: false,
        screen: false,
        reader: false,
        voice: false,
        check: false,
        check_retire: false,
        check_region: None,
        images: None,
        cells: 40,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--reader" => options.reader = true,
            "--screen" => options.screen = true,
            "--voice" => options.voice = true,
            "--check" => options.check = true,
            "--check-retire" => options.check_retire = true,
            "--check-region" if options.check_region.is_none() => {
                options.check_region = Some(presentation::CheckRegion::parse(&mut args)?);
            }
            "--check-images" => options.images = Some(args.next().ok_or(usage)?.into()),
            "--inspect-only" => options.inspect_only = true,
            "--agent" => options.agent = true,
            "--cells" => options.cells = checked(args.next().ok_or(usage)?.parse())?,
            _ => return Err(usage.into()),
        }
    }
    if options.check_retire && (!options.check || options.screen || options.reader) {
        return Err("--check-retire requires a headless desktop --check".into());
    }
    if options.check_region.is_some() && (!options.check || options.reader) {
        return Err("--check-region requires the desktop --check frame path".into());
    }
    if (options.inspect_only || options.agent) && (options.screen || options.check) {
        return Err("inspection mode accepts only semantic and local reader options".into());
    }
    #[cfg(not(windows))]
    if options.screen && options.reader {
        return Err("combined screen and reader mode currently requires Windows".into());
    }
    if options.reader && (options.agent || (cfg!(windows) && options.check)) {
        return Err("--reader uses the local keyboard seat or --inspect-only".into());
    }
    if options.images.is_some() && !(options.screen && options.check) {
        return Err("check images require --check and --screen".into());
    }
    let public = bounded_file(&public_path, LAMPORT_PUBLIC_KEY_BYTES)?;
    if public.len() != LAMPORT_PUBLIC_KEY_BYTES {
        return Err("wrong public key length".into());
    }
    let bytes = bounded_file(
        &path,
        1024 * 1024 + mrml_kernel::SIGNED_ARTIFACT_OVERHEAD_BYTES,
    )?;
    let root = TrustRoot::new(ArtifactKind::VmImage, Sha3_512::digest(&public), 1);
    let signed = checked(SignedArtifact::decode(&bytes))?;
    let image = checked(signed.verify_executable(&root, ArtifactKind::VmImage))?;
    // Select only the signed, dedicated, page-aligned RW/NX video region.
    // Port messages cannot supply a GPA or redirect this copy.
    let mut video_address = None;
    for index in 0..image.image().section_count() {
        let section = checked(image.image().section(index))?;
        if !section.readable()
            || !section.writable()
            || section.executable()
            || section.virtual_size() as usize != raster::VIDEO_REGION
            || !section.virtual_address().is_multiple_of(4096)
        {
            continue;
        }
        let data = checked(image.image().section_data(section))?;
        if !data.starts_with(&raster::VIDEO_TAG) {
            continue;
        }
        if data.len() != raster::VIDEO_REGION || video_address.is_some() {
            return Err("ambiguous video backing".into());
        }
        video_address = Some(0x20_0000u64 + u64::from(section.virtual_address()) + 8);
    }
    let video_address = video_address.ok_or("signed fixed video region missing")?;
    let mut entropy = [0; 32];
    checked(mrml_runtime::fill_random(&mut entropy))?;
    let region = |address, pages, kind| {
        checked(MemoryRegion::new(
            checked(PhysAddr::new(address))?,
            pages,
            kind,
        ))
    };
    let regions = [
        region(0x1000, 2, MemoryKind::Free)?,
        region(0x3000, 1, MemoryKind::Kernel)?,
        region(0xa0000, 1, MemoryKind::Mmio)?,
    ];
    let fb = checked(FramebufferInfo::new(
        0xa0000,
        4096,
        16,
        16,
        16,
        PixelFormat::BlueGreenRedReserved,
    ))?;
    let mut handoff = [0; 512];
    let n = checked(encode_handoff(
        image.artifact().version(),
        entropy,
        *image.artifact().digest(),
        false,
        false,
        false,
        0x9000,
        fb,
        &regions,
        &mut handoff,
    ))?;
    #[cfg(target_os = "linux")]
    use mrml_kvm::{KvmLaunchLayout as Layout, KvmSystem as System};
    #[cfg(windows)]
    use mrml_whp::{WhpLaunchLayout as Layout, WhpSystem as System};
    let system = checked(System::open())?;
    let layout = checked(Layout::new(
        0x10_0000,
        16,
        0x20_0000,
        0xffff_8001_4000_0000,
        0x30_0000,
        0xffff_8001_5000_0000,
        0x40_0000,
        0xffff_8001_6000_0000,
        PRIVILEGE_STACK_ARENA_PAGES,
        false,
    ))?;
    let mut admission = checked(IsolationAdmissionTable::<1>::new(
        IsolationMode::TotalMicrovm,
        1,
        1,
    ))?;
    let spec = checked(IsolationServiceSpec::new(
        ObjectId(0xad),
        ObjectId(0xae),
        1,
        1,
        1,
        1,
        TotalMicrovmClass::MicrovmEligible,
        IsolationPlacement::Microvm,
    ))?;
    let pending = checked(prepare_isolation_service_route(&mut admission, spec))?;
    #[cfg(windows)]
    let mut guest = checked(system.prepare_guest(&image, &handoff[..n], layout))?;
    #[cfg(target_os = "linux")]
    let mut guest = checked(system.prepare_guest::<8>(0, &image, &handoff[..n], layout))?;
    let video = options.screen || (options.check && !options.reader);
    let mut devices = Devices::new(
        !options.inspect_only,
        !options.inspect_only && !options.agent,
        video,
    )?;
    let route = pending
        .commit(&mut admission, devices.desktop)
        .map_err(|_| "desktop admission failed")?;
    let mut output_caps = mrml_kernel::CapabilitySpace::<1>::new();
    let display = checked(mrml_kernel::DisplayOutputIdentity::new(ObjectId(0xaf), 1))?;
    let output = video
        .then(|| checked(output_caps.insert(display.object(), mrml_kernel::Rights::CONTROL)))
        .transpose()?;
    let geometry = checked(mrml_kernel::FramebufferLayout::new(
        raster::FRAME_BYTES as u64,
        raster::WIDTH as u32,
        raster::HEIGHT as u32,
        raster::WIDTH as u32,
        PixelFormat::BlueGreenRedReserved,
    ))?;
    let selection = mrml_compositor::hosted_readout::Selection::new(display, geometry);
    let mut report = mrml_compositor::hosted_readout::HostedReadout::new(selection);
    let mut sequence = 0_u64;
    let result = session(&options, |cmd, revision, max| {
        if !route.is_live_in(&admission) {
            return Err("desktop route withdrawn".into());
        }
        let reply = devices.exchange(&mut guest, cmd, revision, max)?;
        if cmd[0] != 2 {
            return Ok(reply);
        }
        let private = capture_fenced_frame(&reply, revision, |buffer| {
            checked(mrml_kernel::VmBackend::read_guest(&guest, video_address, buffer))
        })?;
        let control = output.ok_or("no virtual display grant")?;
        let mut screen = vec![0; raster::FRAME_BYTES];
        if options.check {
            sequence = sequence.checked_add(1).ok_or("hosted frame counter exhausted")?;
            let frame = selection.frame(sequence);
            let full = checked(report.publish_frame(
                frame, selection, &admission, &route, spec, &output_caps, control,
                geometry, &private, &mut screen,
            ))?;
            let prepare = || checked(mrml_compositor::prepare_scanout_readback(
                &admission,
                &route,
                spec,
                &output_caps,
                control,
                display,
                display,
                geometry,
                geometry,
                |_| Some(&private),
            ));
            presentation::check_projection(
                std::io::stdout().lock(), &mut report, frame, full, prepare, &screen, options.check_region,
            )?;
        } else {
            checked(mrml_compositor::publish_total_guest_scanout(
                &admission,
                &route,
                spec,
                &output_caps,
                control,
                display,
                display,
                geometry,
                geometry,
                mrml_compositor::BootProjection::ExactTopLeft,
                |_| Some(&private),
                &mut screen,
            ))?;
        }
        Ok(screen)
    }).and_then(|frame| {
        if let Some(mut backing) = frame {
            presentation::retire_check_output(
                std::io::stdout().lock(), &mut report, selection, &mut backing,
            )?;
        }
        Ok(())
    });
    drop(guest);
    checked(admission.retire(route.domain()))?;
    result
}

/// Read the fixed private raster after the desktop acknowledges this revision.
fn capture_fenced_frame(
    reply: &[u8],
    revision: u32,
    read: impl FnOnce(&mut [u8]) -> Result<()>,
) -> Result<Vec<u8>> {
    if reply != revision.to_le_bytes() {
        return Err("invalid frame fence".into());
    }
    let mut private = vec![0; raster::FRAME_BYTES];
    read(&mut private)?;
    Ok(private)
}

const REVIEW_HINT: &str = concat!(
    "Read your current page with cells. Move review with pan prev or pan next.\n",
    "List public rows with history. Jump to the newest row with review latest. ",
    "Return to keyboard focus with review focus.\n",
    "Read your virtual width and keyboard focus with status. Move keyboard focus with previous or next."
);

type Exchange<'a> = dyn FnMut([u8; 4], u32, usize) -> Result<Vec<u8>> + 'a;
struct Console<'a> {
    exchange: &'a mut Exchange<'a>,
    revision: u32,
    view: Snapshot,
    last_announcement: u32,
    labeled_events: bool,
    braille: Braille,
    window: Option<ui::Screen>,
    reader: Option<reader::Window>,
    voice: Option<voice::Voice>,
}
impl Console<'_> {
    fn refresh(&mut self) -> Result<Vec<Announcement>> {
        self.refresh_to(std::io::stdout())
    }

    fn refresh_to(&mut self, mut output: impl Write) -> Result<Vec<Announcement>> {
        let mut events = Vec::new();
        if self.revision != self.last_announcement {
            let bytes = (self.exchange)(
                [5, 0, 0, 0],
                self.revision,
                mrml_desktop::semantics::EVENT_BYTES,
            )?;
            if mrml_desktop::semantics::read_events(&bytes, self.revision, |e| events.push(e))
                .ok_or("invalid reader batch")?
            {
                self.view = snapshot(self.exchange, self.revision)?;
                if let Some(reader) = &mut self.reader {
                    reader.update(self.view, &events)?;
                }
            }
            let review_evicted = self.braille.update(self.view, self.revision);
            self.last_announcement = self.revision;
            if review_evicted {
                checked(writeln!(output, "Review: earlier row expired; showing oldest retained row"))?;
            }
        }
        presentation::announce(&events, |text, focus| {
            if self.labeled_events {
                let label = if focus {
                    "Keyboard focus"
                } else {
                    "Input submitted | Result ready"
                };
                checked(writeln!(output, "{label}: {text}"))?;
            } else {
                checked(writeln!(output, "{text}"))?;
            }
            if let Some(voice) = &self.voice {
                voice.say(text, focus)?;
            }
            Ok(())
        })?;
        if self.window.is_some() {
            let frame = self.frame()?;
            self.window
                .as_mut()
                .unwrap()
                .present(&frame, self.braille.cells())?;
        }
        Ok(events)
    }
    fn frame(&mut self) -> Result<Vec<u8>> {
        (self.exchange)([2, 0, 0, 0], self.revision, 4)
    }
    fn action(&mut self, cmd: [u8; 4]) -> Result<Vec<Announcement>> {
        let response = (self.exchange)(cmd, self.revision, 4)?;
        let next = u32::from_le_bytes(response.try_into().map_err(|_| "invalid action receipt")?);
        if self.revision.checked_add(1) != Some(next) {
            return Err("invalid revision".into());
        }
        self.revision = next;
        self.refresh()
    }
    fn command(&mut self, line: &str) -> Result<bool> {
        // A local geometry change presents the retained cells just like a cells query.
        let line = if let Some(count) = line.strip_prefix("cells ") {
            if let Err(error) = checked(count.parse()).and_then(|n| self.braille.set_width(n)) {
                println!("{error}");
                return Ok(true);
            }
            "cells"
        } else {
            line
        };
        match line {
            "quit" => return Ok(false),
            "review help" => {
                println!("{REVIEW_HINT}");
                println!("{}", self.braille.review_context());
            }
            "events labeled" => self.labeled_events = true,
            "events plain" => self.labeled_events = false,
            "status" => {
                presentation::write_status(std::io::stdout().lock(), &self.braille, self.view)?;
            }
            "tree" => {
                for (i, n) in self.view.nodes().enumerate() {
                    let generation = if matches!(n, Control::Terminal | Control::CloseTerminal) {
                        self.view.instance()
                    } else {
                        0
                    };
                    println!(
                        "{} parent=workspace id={}.{} role={} name={} focused={} selected={} value={}",
                        i + 1,
                        n.slot(),
                        generation,
                        n.role(),
                        n.accessible_name(),
                        self.view.focus() == n,
                        self.view.selected(n),
                        self.view.value(n)
                    );
                }
            }
            "history" => {
                let history: Vec<_> = self.view.history().collect();
                let latest = self.view.sequence();
                for (i, line) in history.iter().enumerate() {
                    if let Some(voice) = &self.voice {
                        voice.say(line.text(), false)?;
                    }
                    println!(
                        "{} {}",
                        latest - history.len() as u64 + i as u64 + 1,
                        line.text()
                    );
                }
                if let Some((row, column)) = self.view.output_cursor() {
                    println!("output cursor {row} column {column}");
                } else {
                    println!("No public output cursor");
                }
            }
            "cells" | "pan next" | "pan prev" | "review focus" | "review latest" => {
                let window = &mut self.window;
                presentation::review_cells(
                    line,
                    &mut self.braille,
                    self.view,
                    self.revision,
                    |cells| window.as_mut().map_or(Ok(()), |w| w.cells(cells)),
                    self.voice
                        .as_ref()
                        .map(|v| move |text: &str| v.say(text, true)),
                )?;
            }
            line if line.starts_with("focus ") || line.starts_with("activate ") => {
                let (action, id) = line.split_once(' ').ok_or("control ID required")?;
                let (slot, generation) =
                    id.split_once('.').ok_or("use SLOT.GENERATION from tree")?;
                let control =
                    Control::from_slot(checked(slot.parse())?).ok_or("unknown control")?;
                let instance: u64 = checked(generation.parse())?;
                let expected = if matches!(control, Control::Terminal | Control::CloseTerminal) {
                    self.view.instance()
                } else {
                    0
                };
                if !self.view.nodes().any(|n| n == control) || expected != instance {
                    println!("retired or invisible control");
                    return Ok(true);
                }
                self.action([if action == "focus" { 6 } else { 7 }, control.slot(), 0, 0])?;
            }
            line if line.starts_with("route ") => {
                let (cell, epoch) = match line[6..].split_once(' ') {
                    Some((n, e)) => (n, e.parse().ok()),
                    None => (&line[6..], Some(self.braille.epoch())),
                };
                let press = cell
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .zip(epoch)
                    .and_then(|(index, epoch)| {
                        self.braille.route(self.revision, epoch, index).ok()
                    });
                if let Some(command) = press {
                    self.action(command)?;
                } else {
                    println!("Unmapped or stale Braille cell");
                }
            }
            "next" => {
                self.action([3, 0x2b, 0, 0])?;
            }
            "previous" => {
                self.action([3, 0x2b, 2, 0])?;
            }
            "enter" => {
                self.action([3, 0x28, 0, 0])?;
            }
            "open" => {
                self.action([3, 0x28, 8, 0])?;
            }
            "backspace" => {
                self.action([3, 0x2a, 0, 0])?;
            }
            "workspace 1" | "workspace 2" | "workspace 3" => {
                self.action([3, 0x1e + line.as_bytes()[10] - b'1', 8, 0])?;
            }
            line if line.starts_with("type ") => {
                let mut keys = Vec::new();
                for byte in line[5..].bytes() {
                    let usage = match byte.to_ascii_lowercase() {
                        b @ b'a'..=b'z' => 4 + b - b'a',
                        b' ' => 0x2c,
                        b @ b'1'..=b'9' => 0x1e + b - b'1',
                        b'0' => 0x27,
                        _ => return Err("type accepts letters, digits and spaces".into()),
                    };
                    keys.push([3, usage, if byte.is_ascii_uppercase() { 2 } else { 0 }, 0]);
                }
                for key in keys {
                    self.action(key)?;
                }
            }
            _ => println!("Unknown command. Use status, tree, history, cells or quit."),
        }
        Ok(true)
    }
}
fn snapshot(exchange: &mut Exchange<'_>, revision: u32) -> Result<Snapshot> {
    let bytes = exchange([1, 0, 0, 0], revision, SNAPSHOT_BYTES)?;
    Snapshot::parse(bytes.try_into().map_err(|_| "invalid semantic length")?)
        .ok_or("invalid semantic snapshot".into())
}
/// Run the existing local seat and signed guest while an independent AT-SPI
/// client dispatches on its own bus. Each review interval pumps the GTK queue.
#[cfg(target_os = "linux")]
fn linux_reader_check(c: &mut Console<'_>) -> Result<()> {
    let review = |c: &mut Console<'_>| {
        c.reader
            .as_mut()
            .expect("reader fixture window")
            .dispatch_review()
    };
    review(c);
    c.command("enter")?;
    if c.view.focus() != Control::Terminal {
        return Err("terminal did not receive focus".into());
    }
    review(c);
    c.command("type statuz")?;
    c.command("backspace")?;
    c.command("next")?;
    if c.view.focus() != Control::CloseTerminal || c.view.history().count() != 0 {
        return Err("draft edit reached public state".into());
    }
    review(c);
    c.command("previous")?;
    c.command("type s")?;
    let lines = c.action([3, 0x28, 0, 0])?;
    if !lines
        .iter()
        .any(|e| matches!(e,Announcement::Line(line) if line.text()=="Shell ready"))
    {
        return Err("corrected submission missing".into());
    }
    review(c);
    c.command("type echo cedar")?;
    c.command("enter")?;
    let public: Vec<_> = c.view.history().map(|line| line.text()).collect();
    if public != ["Shell ready", "Private output"] || c.view.output_cursor().is_some() {
        return Err("redacted public history mismatch".into());
    }
    review(c);
    // Refocus the terminal so a reader can independently fetch its full retained text.
    c.command("next")?;
    review(c);
    c.command("previous")?;
    review(c);
    println!(
        "PASS KVM reader fixture: corrected seat edit across focus, public and redacted output, CLISHELL refocused for text review"
    );
    Ok(())
}
fn session(
    options: &Options,
    mut exchange: impl FnMut([u8; 4], u32, usize) -> Result<Vec<u8>>,
) -> Result<Option<Vec<u8>>> {
    let view = snapshot(&mut exchange, 1)?;
    let reader = options
        .reader
        .then(|| reader::Window::new(options))
        .transpose()?;
    let mut c = Console {
        exchange: &mut exchange,
        revision: 1,
        view,
        last_announcement: 0,
        labeled_events: false,
        braille: Braille::new(options.cells)?,
        window: if options.screen {
            Some(ui::Screen::new(reader.as_ref())?)
        } else {
            None
        },
        reader,
        voice: options
            .voice
            .then(|| voice::Voice::new(options.check))
            .transpose()?,
    };
    c.refresh()?;
    #[cfg(target_os = "linux")]
    if options.reader && options.check {
        return linux_reader_check(&mut c).map(|()| None);
    }
    if options.check {
        let first = c.frame()?;
        let sample = |frame: &[u8], window: &Option<ui::Screen>| -> Result<[u8; 3]> {
            let at = (ui::CHECK_TILE_Y * raster::WIDTH + ui::CHECK_TILE_X) * 4;
            let expected: [u8; 3] = frame[at..at + 3].try_into().unwrap();
            if let Some(window) = window {
                presentation::check_window_sample(expected, window.sample()?)?;
            }
            Ok(expected)
        };
        let initial = sample(&first, &c.window)?;
        if let (Some(dir), Some(window)) = (&options.images, &c.window) {
            window.save_check_image(&dir.join("workspace.bmp"))?;
        }
        let cells = c.braille.cells().to_vec();
        if let Some(window) = &mut c.window {
            window.check_enter()?;
            let ui::Input::Key(0x28, 0) = window.input()? else {
                return Err("window did not deliver Enter".into());
            };
            c.action([3, 0x28, 0, 0])?;
        } else {
            c.command("enter")?;
        }
        let second = c.frame()?;
        let opened = sample(&second, &c.window)?;
        if initial == opened {
            return Err("unchanged tile sample".into());
        }
        println!(
            "Tile sample changed, window readback {}",
            c.window.is_some()
        );
        if first == second || c.view.focus() != Control::Terminal || c.braille.cells() == cells {
            return Err("focus transition failed".into());
        }
        c.command("type status")?;
        let events = c.action([3, 0x28, 0, 0])?;
        if !events
            .iter()
            .any(|e| matches!(e,Announcement::Line(line) if line.text()=="Shell ready"))
        {
            return Err("public output announcement missing".into());
        }
        if let (Some(dir), Some(window)) = (&options.images, &c.window) {
            window.save_check_image(&dir.join("clishell.bmp"))?;
        }
        c.command("type echo hidden")?;
        let events = c.action([3, 0x28, 0, 0])?;
        if !events
            .iter()
            .any(|e| matches!(e,Announcement::Line(line) if line.text()=="Private output"))
        {
            return Err("private output was not redacted".into());
        }
        while c.braille.route(c.revision, c.braille.epoch(), 0)?[1] == Control::Terminal.slot() {
            c.braille.pan(c.view, c.revision, true)?;
        }
        c.command("route 1")?;
        if c.view.focus() != Control::CloseTerminal
            || !c.view.nodes().any(|n| n == Control::Terminal)
        {
            return Err("routing failed".into());
        }
        println!(
            "PASS two distinct {}x{} frames, keyboard focus, public and redacted speech events, refreshed cells, IPC routing",
            raster::WIDTH,
            raster::HEIGHT
        );
        return Ok(options.check_retire.then_some(second));
    }
    println!(
        "status, events plain/labeled, tree, focus ID, activate ID, history, cells [N], pan next/prev, review focus, review latest (newest public terminal row in the ordinary text console), route CELL, next, previous, enter, open, workspace 1/2/3, type TEXT, backspace, quit"
    );
    if c.window.is_none() && c.reader.is_none() && !options.inspect_only && !options.agent {
        println!("{REVIEW_HINT}\nType review help to repeat these commands.");
    }
    if c.window.is_some() || c.reader.is_some() {
        loop {
            let input = if let Some(window) = &mut c.window {
                window.input()?
            } else {
                c.reader.as_mut().unwrap().input()?
            };
            if options.inspect_only && matches!(input, ui::Input::Key(..) | ui::Input::Route) {
                continue;
            }
            match input {
                ui::Input::Quit => return Ok(None),
                ui::Input::Key(usage, mods) => {
                    c.action([3, usage, mods, 0])?;
                }
                ui::Input::Next => {
                    c.command("pan next")?;
                }
                ui::Input::Previous => {
                    c.command("pan prev")?;
                }
                ui::Input::History => {
                    c.command("history")?;
                }
                ui::Input::Route => {
                    c.command("route 1")?;
                }
            }
        }
    }
    let mut stdin = std::io::stdin().lock();
    loop {
        let mut line = Vec::new();
        if checked((&mut stdin).take(257).read_until(b'\n', &mut line))? == 0 {
            break;
        }
        if line.len() > 256 {
            return Err("input exceeds 256 bytes".into());
        }
        let line = std::str::from_utf8(&line)
            .map_err(|_| "invalid input")?
            .trim_end_matches(['\r', '\n']);
        if options.inspect_only
            && !matches!(
                line,
                "tree" | "history" | "cells" | "pan prev" | "pan next" | "quit"
            )
        {
            println!("inspection only");
            continue;
        }
        if options.agent
            && !(matches!(
                line,
                "tree" | "history" | "cells" | "pan prev" | "pan next" | "quit"
            ) || line.starts_with("focus ")
                || line.starts_with("activate "))
        {
            println!("semantic interaction only");
            continue;
        }
        if !c.command(line)? {
            break;
        }
        checked(std::io::stdout().flush())?;
    }
    Ok(None)
}
