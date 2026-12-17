use super::{Result, braille::Braille};
use mrml_desktop::semantics::{Announcement, Snapshot};

#[derive(Clone, Copy)]
pub(super) struct CheckRegion {
    left: u32,
    top: u32,
    right: u32,
    bottom: u32,
}

impl CheckRegion {
    pub(super) fn parse(args: &mut impl Iterator<Item = String>) -> Result<Self> {
        let mut coordinate = || {
            args.next().and_then(|s| s.parse::<u32>().ok())
                .ok_or_else(|| "--check-region expects four unsigned pixel coordinates".to_owned())
        };
        Ok(Self {
            left: coordinate()?,
            top: coordinate()?,
            right: coordinate()?,
            bottom: coordinate()?,
        })
    }
}

/// Run the optional regional observation and the independent full-frame check
/// against fresh one-use samples of the same immutable capture.
pub(super) fn check_projection<'a>(
    mut report: impl std::io::Write,
    state: &mut mrml_compositor::hosted_readout::HostedReadout,
    frame: mrml_compositor::hosted_readout::LocalFrame,
    full: mrml_compositor::PreparedScanoutReadback<'a>,
    prepare: impl FnOnce() -> Result<mrml_compositor::PreparedScanoutReadback<'a>>,
    rendered: &[u8],
    region: Option<CheckRegion>,
) -> Result<()> {
    let regional = if let Some(r) = region {
        let sample = prepare()?;
        let source = sample.source_layout();
        let origin = sample.output_identity();
        let result = state.compare_region(frame, sample, rendered, r.left..r.right, r.top..r.bottom);
        let verdict = match result {
            Ok(true) => "match",
            Ok(false) => "differs",
            Err(mrml_compositor::BootScanoutError::StaleOutput) => "stale output or frame",
            Err(mrml_compositor::BootScanoutError::Framebuffer(mrml_kernel::FramebufferError::OutOfBounds)) => "unsupported",
            Err(_) => "unavailable",
        };
        super::checked(writeln!(
            report,
            "Hosted region x={}..{} y={}..{} | requested {frame} | capture {}@{} source {}x{}, pitch {} B, {:?}, {} B | region {verdict} | prior full-frame report: {state}",
            r.left, r.right, r.top, r.bottom, origin.object().0, origin.generation(),
            source.width(), source.height(), source.stride() * 4, source.format(), source.byte_length(),
        ))?;
        match result {
            Ok(true) => Ok(()),
            Ok(false) => Err("hosted region pixels differ".into()),
            Err(e) => Err(format!("hosted region {verdict}: {e:?}")),
        }
    } else {
        Ok(())
    };
    check_frame(report, state, frame, full, rendered)?;
    regional
}


pub(super) fn check_window_sample(expected: [u8; 3], observed: [u8; 3]) -> Result<()> {
    if observed != expected {
        return Err("window sample differs from compositor".into());
    }
    Ok(())
}

/// Compare visible pixels in two host-owned buffers for the selected virtual output.
pub(super) fn check_frame(
    mut report: impl std::io::Write,
    state: &mut mrml_compositor::hosted_readout::HostedReadout,
    frame: mrml_compositor::hosted_readout::LocalFrame,
    readback: mrml_compositor::PreparedScanoutReadback<'_>,
    rendered: &[u8],
) -> Result<()> {
    let Some(result) = state.compare(frame, readback, rendered) else {
        return super::checked(writeln!(report, "Hosted comparison ignored | {state}"));
    };
    let matched = super::checked(result)?;
    super::checked(writeln!(report, "Hosted frame observed | {state}"))?;
    if matched {
        Ok(())
    } else {
        Err("hosted compositor pixels differ from the captured frame".into())
    }
}

/// Finish a headless check against the allocation returned by that session.
pub(super) fn retire_check_output(
    mut log: impl std::io::Write,
    state: &mut mrml_compositor::hosted_readout::HostedReadout,
    requested: mrml_compositor::hosted_readout::Selection,
    backing: &mut [u8],
) -> Result<()> {
    if !super::checked(state.retire_private_output(requested, None, backing))? {
        return Err(format!("Private output retirement ignored for {requested} | {state}"));
    }
    super::checked(writeln!(log, "Retired {} private output bytes | {state}", backing.len()))
}

pub(super) fn write_status(
    mut output: impl std::io::Write,
    display: &Braille,
    view: Snapshot,
) -> Result<()> {
    let focus = view.focus();
    super::checked(writeln!(
        output,
        "Virtual cells={} | Keyboard focus={} ({})",
        display.cells().len(),
        focus.accessible_name(),
        focus.role()
    ))
}

pub(super) fn announce(
    events: &[Announcement],
    mut emit: impl FnMut(&str, bool) -> Result<()>,
) -> Result<()> {
    for &event in events {
        let text = match event {
            Announcement::Focus(control, selected) => format!(
                "{} {}{}",
                control.accessible_name(),
                control.role(),
                if selected { " selected" } else { "" }
            ),
            Announcement::Line(line) => line.text().to_owned(),
        };
        emit(&text, matches!(event, Announcement::Focus(..)))?;
    }
    Ok(())
}

/// The cells query presents the retained projection. Only a pan requests speech.
pub(super) fn review_cells(
    command: &str,
    display: &mut Braille,
    view: Snapshot,
    revision: u32,
    present: impl FnOnce(&[u8]) -> Result<()>,
    speak: Option<impl FnOnce(&str) -> Result<()>>,
) -> Result<()> {
    let panning = matches!(command, "pan next" | "pan prev");
    if panning {
        display.pan(view, revision, command == "pan next")?;
    } else if command == "review focus" {
        display.review_focus();
    } else if command == "review latest" && !display.review_latest() {
        println!("No public terminal output");
        return Ok(());
    }
    let dots: String = display
        .cells()
        .iter()
        .map(|&b| char::from_u32(0x2800 + u32::from(b)).unwrap())
        .collect();
    println!(
        "display {} {} {dots}",
        display.epoch(),
        display.description(view)
    );
    present(display.cells())?;
    if let Some(speak) = speak.filter(|_| panning) {
        speak(&display.description(view))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::num::NonZeroU64;
    use mrml_desktop::semantics::{Reader, event_batch, read_events};
    use mrml_desktop::{Desktop, Event, Key, RouteError, TerminalRoute};

    #[test]
    fn hosted_check_reports_observed_frame_and_local_verdict() {
        use mrml_kernel::{
            CapabilitySpace, DisplayOutputIdentity, FramebufferLayout, IsolationAdmissionTable,
            IsolationMode, IsolationPlacement, IsolationServiceSpec, ObjectId, PixelFormat, Rights,
            TotalMicrovmClass, prepare_isolation_service_route,
        };

        let captured = [2, 3, 5, 0, 7, 11, 13, 0];
        let mut admission = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(
            ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
        ).unwrap();
        let route = prepare_isolation_service_route(&mut admission, spec)
            .unwrap().commit(&mut admission, &captured).unwrap();
        let display = DisplayOutputIdentity::new(ObjectId(175), 1).unwrap();
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(display.object(), Rights::CONTROL).unwrap();
        let layout = FramebufferLayout::new(8, 2, 1, 2, PixelFormat::BlueGreenRedReserved).unwrap();
        let prepare = || mrml_compositor::prepare_scanout_readback(
            &admission, &route, spec, &caps, control, display, display, layout, layout,
            |bytes| Some(&bytes[..]),
        ).unwrap();
        let mut rendered = [0; 8];
        mrml_compositor::publish_total_guest_scanout(
            &admission, &route, spec, &caps, control, display, display, layout, layout,
            mrml_compositor::BootProjection::ExactTopLeft, |bytes| Some(&bytes[..]), &mut rendered,
        ).unwrap();

        let selection = mrml_compositor::hosted_readout::Selection::new(display, layout);
        let mut state = mrml_compositor::hosted_readout::HostedReadout::new(selection);
        let mut report = Vec::new();
        check_frame(&mut report, &mut state, selection.frame(1), prepare(), &rendered).unwrap();
        // A subsequent local repaint changes the final visible pixel.
        rendered[6] = 17;
        let frame_error =
            check_frame(&mut report, &mut state, selection.frame(2), prepare(), &rendered).unwrap_err();
        let expected = captured[4..7].try_into().unwrap();
        let observed = rendered[4..7].try_into().unwrap();
        check_window_sample(expected, expected).unwrap();
        let sample_error = check_window_sample(expected, observed).unwrap_err();
        let mut errors = Vec::new();
        crate::write_desktop_error(&mut errors, &frame_error).unwrap();
        crate::write_desktop_error(&mut errors, &sample_error).unwrap();
        assert_eq!(errors, concat!(
            "MRML desktop: hosted compositor pixels differ from the captured frame\n",
            "MRML desktop: window sample differs from compositor\n",
        ).as_bytes());
        assert_eq!(report, concat!(
            "Hosted frame observed | selected 175@1 (2x1, stride 2 px, BlueGreenRedReserved, 8 B) frame 1 | last local match 175@1 (2x1, stride 2 px, BlueGreenRedReserved, 8 B) frame 1 | pixels match | installed submission unobserved\n",
            "Hosted frame observed | selected 175@1 (2x1, stride 2 px, BlueGreenRedReserved, 8 B) frame 2 | last local match 175@1 (2x1, stride 2 px, BlueGreenRedReserved, 8 B) frame 1 | pixels differ | installed submission unobserved\n",
        ).as_bytes());
        print!("{}", std::str::from_utf8(&report).unwrap());
    }

    #[test]
    fn hosted_check_preserves_replacement_mismatch_after_delayed_matches() {
        use core::cell::Cell;
        use mrml_compositor::hosted_readout::{HostedReadout, Selection};
        use mrml_kernel::{
            CapabilitySpace, DisplayOutputIdentity, FramebufferLayout, IsolationAdmissionTable,
            IsolationMode, IsolationPlacement, IsolationServiceSpec, ObjectId, PixelFormat, Rights,
            TotalMicrovmClass, prepare_isolation_service_route,
        };

        let first = [3, 5, 7, 0];
        let repaint = [11, 13, 17, 0];
        let mut table = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(
            ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
        ).unwrap();
        let route = prepare_isolation_service_route(&mut table, spec).unwrap()
            .commit(&mut table, Cell::new(Some(first.as_slice()))).unwrap();
        let old_id = DisplayOutputIdentity::new(ObjectId(3), 7).unwrap();
        let new_id = DisplayOutputIdentity::new(ObjectId(4), 8).unwrap();
        let layout = FramebufferLayout::new(4, 1, 1, 1, PixelFormat::BlueGreenRedReserved).unwrap();
        let old = Selection::new(old_id, layout);
        let new = Selection::new(new_id, layout);
        let mut caps = CapabilitySpace::<2>::new();
        let old_control = caps.insert(old_id.object(), Rights::CONTROL).unwrap();
        let new_control = caps.insert(new_id.object(), Rights::CONTROL).unwrap();
        let capture = |id, control| mrml_compositor::prepare_scanout_readback(
            &table, &route, spec, &caps, control, id, id, layout, layout, Cell::get,
        ).unwrap();

        let mut state = HostedReadout::new(old);
        let mut transcript = Vec::new();
        let mut write = |state: &mut HostedReadout, frame, sample, pixels: &[u8]| {
            check_frame(&mut transcript, state, frame, sample, pixels)
        };
        write(&mut state, old.frame(40), capture(old_id, old_control), &first).unwrap();
        let retired = capture(old_id, old_control);
        state = state.selection_changed(Some(new));
        write(&mut state, new.frame(1), capture(new_id, new_control), &first).unwrap();
        let delayed = capture(new_id, new_control);
        route.endpoint().set(Some(&repaint));
        assert_eq!(
            write(&mut state, new.frame(3), capture(new_id, new_control), &first).unwrap_err(),
            "hosted compositor pixels differ from the captured frame"
        );
        write(&mut state, new.frame(2), delayed, &first).unwrap();
        write(&mut state, old.frame(40), retired, &first).unwrap();
        write(&mut state, new.frame(4), capture(new_id, new_control), &repaint).unwrap();

        let transcript = std::str::from_utf8(&transcript).unwrap();
        let lines: Vec<_> = transcript.lines().collect();
        let layout_text = "(1x1, stride 1 px, BlueGreenRedReserved, 4 B)";
        let expected = |event, selected, frame, last, matched, verdict| format!(
            "{event} | selected {selected} {layout_text} frame {frame} | last local match {last} {layout_text} frame {matched} | pixels {verdict} | installed submission unobserved"
        );
        let observed = "Hosted frame observed";
        let ignored = "Hosted comparison ignored";
        assert_eq!(lines, [
            expected(observed, "3@7", 40, "3@7", 40, "match"),
            expected(observed, "4@8", 1, "4@8", 1, "match"),
            expected(observed, "4@8", 3, "4@8", 1, "differ"),
            expected(ignored, "4@8", 3, "4@8", 1, "differ"),
            expected(ignored, "4@8", 3, "4@8", 1, "differ"),
            expected(observed, "4@8", 4, "4@8", 4, "match"),
        ]);
        print!("{transcript}");
    }

    #[test]
    fn hosted_check_region_reports_source_and_preserves_full_frame_history() {
        use mrml_compositor::{hosted_readout::{HostedReadout, Selection}, prepare_scanout_readback};
        use mrml_kernel::{
            CapabilitySpace, DisplayOutputIdentity, FramebufferLayout, IsolationAdmissionTable,
            IsolationMode, IsolationPlacement, IsolationServiceSpec, ObjectId, PixelFormat, Rights,
            TotalMicrovmClass, prepare_isolation_service_route,
        };

        let pixels = [3, 2, 1, 99, 6, 5, 4, 99, 77, 77, 77, 77];
        let correct = [1, 2, 3, 0, 4, 5, 6, 0];
        let repaint = [8, 2, 3, 0, 4, 5, 6, 0];
        let mut table = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(
            ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
        ).unwrap();
        let route = prepare_isolation_service_route(&mut table, spec).unwrap()
            .commit(&mut table, &pixels).unwrap();
        let source = FramebufferLayout::new(12, 2, 1, 3, PixelFormat::BlueGreenRedReserved).unwrap();
        let mode = FramebufferLayout::new(8, 2, 1, 2, PixelFormat::RedGreenBlueReserved).unwrap();
        let id = DisplayOutputIdentity::new(ObjectId(175), 1).unwrap();
        let old = Selection::new(id, mode);
        let replacement = Selection::new(DisplayOutputIdentity::new(ObjectId(175), 2).unwrap(), mode);
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(id.object(), Rights::CONTROL).unwrap();
        let prepare = || super::super::checked(prepare_scanout_readback(
            &table, &route, spec, &caps, control, id, id, source, mode, |p| Some(&p[..]),
        ));
        let parse = |s: &str| CheckRegion::parse(&mut s.split_whitespace().map(str::to_owned)).unwrap();
        let region = Some(parse("1 0 2 1"));
        let mut state = HostedReadout::new(old);
        let mut report = Vec::new();
        check_projection(&mut report, &mut state, old.frame(1), prepare().unwrap(), prepare, &correct, None).unwrap();
        assert!(check_projection(&mut report, &mut state, old.frame(2), prepare().unwrap(), prepare, &repaint, region).is_err());
        assert!(check_projection(&mut report, &mut state, old.frame(3), prepare().unwrap(), prepare, &repaint, Some(parse("2 0 3 1"))).is_err());
        state = state.selection_changed(Some(replacement));
        assert!(check_projection(&mut report, &mut state, old.frame(3), prepare().unwrap(), prepare, &correct, region).is_err());

        let text = std::str::from_utf8(&report).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 7);
        let layout = "(2x1, stride 2 px, RedGreenBlueReserved, 8 B)";
        let retained = format!("last local match 175@1 {layout} frame 1");
        assert!(lines.iter().all(|line| line.contains(&retained) && line.ends_with("installed submission unobserved")));
        assert!(lines[0].contains("pixels match"));
        assert!(lines[1].starts_with(&format!("Hosted region x=1..2 y=0..1 | requested 175@1 {layout} frame 2")));
        assert!(lines[1].contains("capture 175@1 source 2x1, pitch 12 B, BlueGreenRedReserved, 12 B | region match"));
        assert!(lines[2].contains("pixels differ"));
        assert!(lines[3].contains("x=2..3 y=0..1") && lines[3].contains("region unsupported"));
        assert!(lines[4].contains("pixels differ"));
        assert!(lines[5].contains("region stale output or frame") && lines[5].contains("selected 175@2"));
        assert!(lines[6].starts_with("Hosted comparison ignored") && lines[6].contains("awaiting comparison"));
        print!("{text}");
    }


    #[test]
    fn hosted_check_publication_binds_the_selected_view_before_writing() {
        use mrml_compositor::hosted_readout::{HostedReadout, Selection};
        use mrml_kernel::{
            CapabilitySpace, DisplayOutputIdentity, FramebufferLayout, IsolationAdmissionTable,
            IsolationMode, IsolationPlacement, IsolationServiceSpec, ObjectId, PixelFormat,
            Rights, TotalMicrovmClass, prepare_isolation_service_route,
        };

        let mut table = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm).unwrap();
        let route = prepare_isolation_service_route(&mut table, spec).unwrap().commit(&mut table, ()).unwrap();
        let id = DisplayOutputIdentity::new(ObjectId(175), 1).unwrap();
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(id.object(), Rights::CONTROL).unwrap();
        let rgb = PixelFormat::RedGreenBlueReserved;
        let bgr = PixelFormat::BlueGreenRedReserved;
        let packed = FramebufferLayout::new(8, 1, 2, 1, rgb).unwrap();
        let padded = FramebufferLayout::new(17, 1, 2, 2, bgr).unwrap();
        let old = Selection::new(id, packed);
        let next_id = DisplayOutputIdentity::new(id.object(), 2).unwrap();
        let next = Selection::new(next_id, padded);
        let mut state = HostedReadout::new(old);
        let mut transcript = Vec::new();
        let no_region = || panic!("no region requested");
        let captured = [1, 2, 3, 11, 4, 5, 6, 12];
        let mut screen = [55; 17];
        let full = state.publish_frame(old.frame(1), old, &table, &route, spec, &caps, control,
            packed, &captured, &mut screen[..8]).unwrap();
        assert_eq!(screen[..8], [1, 2, 3, 0, 4, 5, 6, 0]);
        check_projection(&mut transcript, &mut state, old.frame(1), full, no_region, &screen[..8], None).unwrap();

        let full = state.publish_frame(old.frame(2), old, &table, &route, spec, &caps, control,
            packed, &captured, &mut screen[..8]).unwrap();
        screen[6] = 19;
        assert_eq!(check_projection(&mut transcript, &mut state, old.frame(2), full,
            no_region, &screen[..8], None), Err("hosted compositor pixels differ from the captured frame".into()));

        // A layout change alone must be noticed even if the target slice is large enough.
        let before = screen;
        let changed_mode = Selection::new(id, padded);
        for current in [changed_mode, next] {
            assert!(matches!(state.publish_frame(old.frame(2), current, &table, &route, spec,
                &caps, control, packed, &captured, &mut screen[..8]),
                Err(mrml_compositor::BootScanoutError::StaleOutput)));
            assert_eq!(screen, before);
        }
        state = state.selection_changed(Some(next));
        assert!(matches!(state.publish_frame(old.frame(2), old, &table, &route, spec,
            &caps, control, packed, &captured, &mut screen[..8]),
            Err(mrml_compositor::BootScanoutError::StaleOutput)));
        assert_eq!(screen, before);

        screen.fill(55);
        let full = state.publish_frame(next.frame(1), next, &table, &route, spec, &caps,
            control, packed, &captured, &mut screen).unwrap();
        assert_eq!(screen, [3, 2, 1, 0, 55, 55, 55, 55, 6, 5, 4, 0, 55, 55, 55, 55, 55]);
        check_projection(&mut transcript, &mut state, next.frame(1), full, no_region, &screen, None).unwrap();
        let full = state.publish_frame(next.frame(2), next, &table, &route, spec, &caps,
            control, packed, &captured, &mut screen).unwrap();
        screen[8] = 7;
        assert_eq!(check_projection(&mut transcript, &mut state, next.frame(2), full, no_region, &screen, None),
            Err("hosted compositor pixels differ from the captured frame".into()));
        let text = std::str::from_utf8(&transcript).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("selected 175@1") && lines[0].contains("pixels match"));
        assert!(lines[1].contains("selected 175@1") && lines[1].contains("pixels differ"));
        assert!(lines[2].contains("selected 175@2") && lines[2].contains("pixels match"));
        assert!(lines[3].contains("frame 2 | last local match 175@2")
            && lines[3].contains("frame 1 | pixels differ"));
        assert!(lines.iter().all(|line| line.ends_with("installed submission unobserved")));
        print!("{text}");
    }

    #[test]
    fn headless_check_retires_only_its_selected_frame_allocation() {
        use crate::{Options, raster, session};
        use mrml_compositor::hosted_readout::{HostedReadout, Selection};
        use mrml_desktop::{Control, seat};
        use mrml_kernel::{
            CapabilitySpace, DisplayOutputIdentity, FramebufferLayout, IsolationAdmissionTable,
            IsolationMode, IsolationPlacement, IsolationServiceSpec, ObjectId, PixelFormat, Rights,
            TotalMicrovmClass, prepare_isolation_service_route,
        };
        use mrml_terminal_probe::CliShell;

        struct Terminal(CliShell);
        impl TerminalRoute for Terminal {
            fn launch_terminal(&mut self) -> std::result::Result<NonZeroU64, RouteError> {
                Ok(NonZeroU64::MIN)
            }
            fn send_key(&mut self, _: NonZeroU64, key: Key) -> std::result::Result<(), RouteError> {
                self.0.key(key);
                Ok(())
            }
            fn retire_terminal(&mut self, _: NonZeroU64) -> std::result::Result<(), RouteError> {
                unreachable!()
            }
        }
        let mut table = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm).unwrap();
        let route = prepare_isolation_service_route(&mut table, spec).unwrap().commit(&mut table, ()).unwrap();
        let object = ObjectId(175);
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(object, Rights::CONTROL).unwrap();
        let layout = FramebufferLayout::new(raster::FRAME_BYTES as u64, raster::WIDTH as u32,
            raster::HEIGHT as u32, raster::WIDTH as u32, PixelFormat::BlueGreenRedReserved).unwrap();
        let selected = |generation| Selection::new(DisplayOutputIdentity::new(object, generation).unwrap(), layout);
        let (old, next) = (selected(1), selected(2));
        let mut report = HostedReadout::new(old);
        let mut desktop = Desktop::new((raster::WIDTH * 2) as u16, (raster::HEIGHT * 2) as u16).unwrap();
        let mut terminal = Terminal(CliShell::new());
        let mut reader = Reader::default();
        let mut revision = 1;
        let mut batch = event_batch(&mut reader, desktop.public_snapshot(None), revision);
        let mut frames = 0;
        let mut last_allocation = 0;
        let mut log = Vec::new();
        let options = Options { check: true, check_retire: true, inspect_only: false, screen: false,
            agent: false, reader: false, voice: false, cells: 40, check_region: None, images: None };
        let mut backing = session(&options, |cmd, rev, _| {
            assert_eq!(rev, revision);
            match cmd {
                [1, 0, 0, 0] => return Ok(desktop.public_snapshot(Some(&terminal.0)).bytes().to_vec()),
                [5, 0, 0, 0] => return Ok(batch.to_vec()),
                [2, 0, 0, 0] => {
                    frames += 1;
                    let selection = selected(frames);
                    report = report.selection_changed(Some(selection));
                    let mut pixels = vec![0; raster::FRAME_BYTES];
                    crate::checked(raster::render(&desktop, Some(&terminal.0), &mut pixels))?;
                    let mut screen = vec![0; pixels.len()];
                    let frame = selection.frame(1);
                    let sample = crate::checked(report.publish_frame(frame, selection, &table, &route,
                        spec, &caps, control, layout, &pixels, &mut screen))?;
                    check_projection(&mut log, &mut report, frame, sample,
                        || unreachable!("no region requested"), &screen, None)?;
                    last_allocation = screen.as_ptr() as usize;
                    return Ok(screen);
                }
                [3, usage, modifiers, 0] => {
                    let event = seat::usb_keyboard(mrml_input_usb_keyboard::KeyPress { usage, modifiers }).unwrap();
                    desktop.event(event, &mut terminal).unwrap();
                }
                [4, slot, 0, 0] => {
                    let instance = desktop.public_snapshot(Some(&terminal.0)).instance();
                    assert!(desktop.focus_node(Control::from_slot(slot).unwrap(), instance));
                }
                _ => unreachable!(),
            }
            revision += 1;
            batch = event_batch(&mut reader, desktop.public_snapshot(Some(&terminal.0)), revision);
            Ok(revision.to_le_bytes().to_vec())
        }).unwrap().unwrap();

        assert_eq!(frames, 2);
        assert_eq!(backing.as_ptr() as usize, last_allocation);
        let original = backing.clone();
        assert!(original.iter().any(|&b| b != 0));
        let matched = report;
        assert!(retire_check_output(&mut log, &mut report, old, &mut backing).is_err());
        assert_eq!(backing, original);
        assert_eq!(report, matched);
        retire_check_output(&mut log, &mut report, next, &mut backing).unwrap();
        assert!(backing.iter().all(|&b| b == 0));
        let text = String::from_utf8(log).unwrap();
        let expected = format!("Retired {} private output bytes | selected none | last local match {} | no current comparison | installed submission unobserved",
            raster::FRAME_BYTES, next.frame(1));
        assert_eq!(text.lines().last(), Some(expected.as_str()));
        println!("{text}");
    }

    #[test]
    fn reattached_surface_waits_for_its_own_frame_and_keeps_retired_pixels_out_of_padding() {
        use mrml_compositor::hosted_readout::{HostedReadout, Selection};
        use mrml_kernel::{
            CapabilitySpace, DisplayOutputIdentity, FramebufferLayout, IsolationAdmissionTable,
            IsolationMode, IsolationPlacement, IsolationServiceSpec, ObjectId, PixelFormat, Rights,
            TotalMicrovmClass, prepare_isolation_service_route,
        };

        let mut table = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(
            ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
        ).unwrap();
        let route = prepare_isolation_service_route(&mut table, spec).unwrap()
            .commit(&mut table, ()).unwrap();
        let object = ObjectId(175);
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(object, Rights::CONTROL).unwrap();
        let bgr = PixelFormat::BlueGreenRedReserved;
        let rgb = PixelFormat::RedGreenBlueReserved;
        let old = Selection::new(
            DisplayOutputIdentity::new(object, 7).unwrap(),
            FramebufferLayout::new(28, 3, 2, 3, bgr).unwrap(),
        );
        let next = Selection::new(
            DisplayOutputIdentity::new(object, 8).unwrap(),
            FramebufferLayout::new(28, 2, 2, 3, bgr).unwrap(),
        );
        let mut state = HostedReadout::new(old);
        let mut log = Vec::new();
        let mut backing = [0xa5; 28];
        let old_pixels = [
            1, 2, 3, 0, 4, 5, 6, 0, 7, 8, 9, 0,
            10, 11, 12, 0, 13, 14, 15, 0, 16, 17, 18, 0,
        ];
        let sample = state.publish_frame(
            old.frame(4), old, &table, &route, spec, &caps, control,
            FramebufferLayout::new(24, 3, 2, 3, bgr).unwrap(), &old_pixels, &mut backing,
        ).unwrap();
        check_frame(&mut log, &mut state, old.frame(4), sample, &backing).unwrap();
        assert_eq!(&backing[..24], &old_pixels);
        assert_eq!(&backing[24..], &[0xa5; 4]);

        retire_check_output(&mut log, &mut state, old, &mut backing).unwrap();
        assert_eq!(backing, [0; 28]);
        state = state.selection_changed(Some(next));
        let waiting = format!("selected {next} | last local match {} | awaiting comparison | installed submission unobserved", old.frame(4));
        assert_eq!(state.to_string(), waiting);
        assert_eq!(backing, [0; 28]);

        // Column three of each outgoing row is now padding. The captured RGB
        // frame has its own storage and starts at frame one in generation eight.
        let new_pixels = [
            20, 21, 22, 0, 23, 24, 25, 0,
            26, 27, 28, 0, 29, 30, 31, 0,
        ];
        let sample = state.publish_frame(
            next.frame(1), next, &table, &route, spec, &caps, control,
            FramebufferLayout::new(16, 2, 2, 2, rgb).unwrap(), &new_pixels, &mut backing,
        ).unwrap();
        assert_eq!(backing, [
            22, 21, 20, 0, 25, 24, 23, 0, 0, 0, 0, 0,
            28, 27, 26, 0, 31, 30, 29, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ]);
        assert_eq!(state.to_string(), waiting);
        check_frame(&mut log, &mut state, next.frame(1), sample, &backing).unwrap();
        let expected = [
            format!("Hosted frame observed | selected {0} | last local match {0} | pixels match | installed submission unobserved", old.frame(4)),
            format!("Retired 28 private output bytes | selected none | last local match {} | no current comparison | installed submission unobserved", old.frame(4)),
            format!("Hosted frame observed | selected {0} | last local match {0} | pixels match | installed submission unobserved", next.frame(1)),
        ];
        assert_eq!(String::from_utf8(log).unwrap(), expected.join("\n") + "\n");
    }

    #[test]
    fn refused_private_replacement_preserves_current_frame_until_complete_view_is_supplied() {
        use mrml_compositor::{BootScanoutError, hosted_readout::{HostedReadout, Selection}};
        use mrml_kernel::{
            CapabilitySpace, DisplayOutputIdentity, FramebufferError, FramebufferLayout,
            IsolationAdmissionTable, IsolationMode, IsolationPlacement, IsolationServiceSpec,
            ObjectId, PixelFormat, Rights, TotalMicrovmClass, prepare_isolation_service_route,
        };

        let mut table = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(
            ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
        ).unwrap();
        let route = prepare_isolation_service_route(&mut table, spec).unwrap()
            .commit(&mut table, ()).unwrap();
        let object = ObjectId(175);
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(object, Rights::CONTROL).unwrap();
        let bgr = PixelFormat::BlueGreenRedReserved;
        let old = Selection::new(
            DisplayOutputIdentity::new(object, 1).unwrap(),
            FramebufferLayout::new(12, 1, 1, 2, bgr).unwrap(),
        );
        let next = Selection::new(
            DisplayOutputIdentity::new(object, 2).unwrap(),
            FramebufferLayout::new(12, 2, 1, 2, bgr).unwrap(),
        );
        let mut report = HostedReadout::new(old);
        let mut bytes = [0xa5; 12];
        let mut log = Vec::new();
        let sample = report.publish_frame(
            old.frame(3), old, &table, &route, spec, &caps, control,
            FramebufferLayout::new(4, 1, 1, 1, bgr).unwrap(), &[2, 3, 5, 0], &mut bytes,
        ).unwrap();
        check_frame(&mut log, &mut report, old.frame(3), sample, &bytes).unwrap();
        let matched = report;
        let original = bytes;
        assert_eq!(original, [2, 3, 5, 0, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5]);

        // The visible pixel is a valid read view, but retirement needs the full allocation.
        assert_eq!(
            report.retire_private_output(old, Some(next), &mut bytes[..4]),
            Err(BootScanoutError::Framebuffer(FramebufferError::InvalidLength)),
        );
        assert_eq!(bytes, original);
        assert_eq!(report, matched);

        assert_eq!(report.retire_private_output(old, Some(next), &mut bytes), Ok(true));
        assert_eq!(bytes, [0; 12]);
        assert_eq!(report.to_string(), format!(
            "selected {next} | last local match {} | awaiting comparison | installed submission unobserved",
            old.frame(3),
        ));
        let sample = report.publish_frame(
            next.frame(1), next, &table, &route, spec, &caps, control,
            FramebufferLayout::new(8, 2, 1, 2, bgr).unwrap(), &[7, 11, 13, 0, 17, 19, 23, 0], &mut bytes,
        ).unwrap();
        check_frame(&mut log, &mut report, next.frame(1), sample, &bytes).unwrap();

        let current = report;
        let mut cleanup = Vec::new();
        assert_eq!(
            retire_check_output(&mut cleanup, &mut report, old, &mut bytes),
            Err(format!("Private output retirement ignored for {old} | {current}")),
        );
        assert!(cleanup.is_empty());
        assert_eq!(report, current);
        assert_eq!(bytes, [7, 11, 13, 0, 17, 19, 23, 0, 0, 0, 0, 0]);
        retire_check_output(&mut cleanup, &mut report, next, &mut bytes).unwrap();
        assert_eq!(bytes, [0; 12]);
        assert_eq!(String::from_utf8(cleanup).unwrap(), format!(
            "Retired 12 private output bytes | selected none | last local match {} | no current comparison | installed submission unobserved\n",
            next.frame(1),
        ));
    }

    #[test]
    fn region_repaint_preserves_keyboard_focus_through_output_replacement() {
        use crate::raster;
        use mrml_compositor::{hosted_readout::{HostedReadout, Selection}, prepare_scanout_readback};
        use mrml_desktop::{Control, Rect};
        use mrml_kernel::{
            CapabilitySpace, DisplayOutputIdentity, FramebufferLayout, IsolationAdmissionTable,
            IsolationMode, IsolationPlacement, IsolationServiceSpec, ObjectId, PixelFormat, Rights,
            TotalMicrovmClass, prepare_isolation_service_route,
        };
        use mrml_terminal_probe::CliShell;

        // Two independently supplied shell images. No input is routed to the unfocused shell.
        let before = CliShell::new();
        let mut after = CliShell::new();
        for ch in "amber".chars() {
            after.key(Key::Text(ch));
        }
        let mut desktop = Desktop::new((raster::WIDTH * 2) as u16, (raster::HEIGHT * 2) as u16).unwrap();
        desktop.event(Event::SuperEnter, &mut Dummy).unwrap();
        let mut reader = Reader::default();
        event_batch(&mut reader, desktop.public_snapshot(Some(&before)), 1);
        desktop.event(Event::Tab, &mut Dummy).unwrap();
        let close = desktop.public_snapshot(Some(&before));
        assert_eq!(close.focus(), Control::CloseTerminal);
        let mut announcements = Vec::new();
        let mut refresh = |shell: &CliShell, revision| {
            let view = desktop.public_snapshot(Some(shell));
            assert_eq!((view.focus(), view.instance()), (close.focus(), close.instance()));
            let batch = event_batch(&mut reader, view, revision);
            let mut events = Vec::new();
            read_events(&batch, revision, |event| events.push(event)).unwrap();
            announce(&events, |text, focus| {
                announcements.push((text.to_owned(), focus));
                Ok(())
            }).unwrap();
        };
        refresh(&before, 2);
        let render = |shell: &CliShell| {
            let mut image = vec![0; raster::FRAME_BYTES];
            raster::render(&desktop, Some(shell), &mut image).unwrap();
            image
        };
        let initial = render(&before);
        let successor = render(&after);
        // The first input glyph, below the keyboard-focused Close terminal button.
        let region = CheckRegion { left: 24, right: 29, top: 181, bottom: 188 };
        let Rect(_, y, _, height) = desktop.nodes().find(|n| n.control == close.focus()).unwrap().bounds;
        assert!(u32::from(y + height) / 2 <= region.top);
        let span = |row: u32| {
            let base = row as usize * raster::WIDTH;
            (base + region.left as usize) * 4..(base + region.right as usize) * 4
        };
        assert!((region.top..region.bottom).any(|row| initial[span(row)] != successor[span(row)]));

        let mut table = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm).unwrap();
        let route = prepare_isolation_service_route(&mut table, spec).unwrap().commit(&mut table, ()).unwrap();
        let object = ObjectId(175);
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(object, Rights::CONTROL).unwrap();
        let mode = FramebufferLayout::new(raster::FRAME_BYTES as u64, raster::WIDTH as u32,
            raster::HEIGHT as u32, raster::WIDTH as u32, PixelFormat::BlueGreenRedReserved).unwrap();
        let old = Selection::new(DisplayOutputIdentity::new(object, 1).unwrap(), mode);
        let next_id = DisplayOutputIdentity::new(object, 2).unwrap();
        let next = Selection::new(next_id, mode);
        let mut state = HostedReadout::new(old);
        let mut log = Vec::new();
        let mut output = vec![0; raster::FRAME_BYTES];
        let full = state.publish_frame(old.frame(3), old, &table, &route, spec, &caps,
            control, mode, &initial, &mut output).unwrap();
        check_frame(&mut log, &mut state, old.frame(3), full, &output).unwrap();
        retire_check_output(&mut log, &mut state, old, &mut output).unwrap();
        let log_after_retirement = log.len();
        assert!(retire_check_output(&mut log, &mut state, old, &mut output).is_err());
        assert_eq!(log.len(), log_after_retirement);
        refresh(&before, 3);

        state = state.selection_changed(Some(next));
        let mut complete = vec![0; raster::FRAME_BYTES];
        let frame = next.frame(1);
        let full = state.publish_frame(frame, next, &table, &route, spec, &caps,
            control, mode, &successor, &mut complete).unwrap();
        for row in region.top..region.bottom {
            output[span(row)].copy_from_slice(&complete[span(row)]);
        }
        let prepare = || crate::checked(prepare_scanout_readback(
            &table, &route, spec, &caps, control, next_id, next_id, mode, mode,
            |_| Some(successor.as_slice()),
        ));
        assert_eq!(check_projection(&mut log, &mut state, frame, full, prepare, &output, Some(region)),
            Err("hosted compositor pixels differ from the captured frame".into()));
        refresh(&after, 4);
        check_frame(&mut log, &mut state, frame, prepare().unwrap(), &complete).unwrap();
        refresh(&after, 5);

        assert_eq!(announcements, [("Close terminal button".to_owned(), true)]);
        let old_frame = old.frame(3);
        let expected = [
            format!("Hosted frame observed | selected {old_frame} | last local match {old_frame} | pixels match | installed submission unobserved"),
            format!("Retired 345600 private output bytes | selected none | last local match {old_frame} | no current comparison | installed submission unobserved"),
            format!("Hosted region x=24..29 y=181..188 | requested {frame} | capture 175@2 source 400x216, pitch 1600 B, BlueGreenRedReserved, 345600 B | region match | prior full-frame report: selected {next} | last local match {old_frame} | awaiting comparison | installed submission unobserved"),
            format!("Hosted frame observed | selected {frame} | last local match {old_frame} | pixels differ | installed submission unobserved"),
            format!("Hosted frame observed | selected {frame} | last local match {frame} | pixels match | installed submission unobserved"),
        ];
        assert_eq!(String::from_utf8(log).unwrap(), expected.join("\n") + "\n");
    }

    #[test]
    fn first_desktop_frame_reports_region_before_first_full_match() {
        use crate::{capture_fenced_frame, checked, raster};
        use mrml_compositor::hosted_readout::{HostedReadout, Selection};
        use mrml_kernel::{
            CapabilitySpace, DisplayOutputIdentity, FramebufferLayout, IsolationAdmissionTable,
            IsolationMode, IsolationPlacement, IsolationServiceSpec, ObjectId, PixelFormat, Rights,
            TotalMicrovmClass, prepare_isolation_service_route,
        };

        let desktop =
            Desktop::new((raster::WIDTH * 2) as u16, (raster::HEIGHT * 2) as u16).unwrap();
        let revision = 1u32;
        let mut raster_bytes = vec![0; raster::FRAME_BYTES];
        raster::render(&desktop, None, &mut raster_bytes).unwrap();
        let private = capture_fenced_frame(&revision.to_le_bytes(), revision, |buffer| {
            buffer.copy_from_slice(&raster_bytes);
            Ok(())
        })
        .unwrap();

        let mode = FramebufferLayout::new(
            raster::FRAME_BYTES as u64,
            raster::WIDTH as u32,
            raster::HEIGHT as u32,
            raster::WIDTH as u32,
            PixelFormat::BlueGreenRedReserved,
        )
        .unwrap();
        let id = DisplayOutputIdentity::new(ObjectId(175), 1).unwrap();
        let selected = Selection::new(id, mode);
        let mut state = HostedReadout::new(selected);
        let first = selected.frame(1);
        let mut table =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(
            ObjectId(1),
            ObjectId(2),
            1,
            1,
            1,
            1,
            TotalMicrovmClass::MicrovmEligible,
            IsolationPlacement::Microvm,
        )
        .unwrap();
        let route = prepare_isolation_service_route(&mut table, spec)
            .unwrap()
            .commit(&mut table, ())
            .unwrap();
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(id.object(), Rights::CONTROL).unwrap();
        let mut screen = vec![0xa7; raster::FRAME_BYTES];
        let full = state
            .publish_frame(
                first,
                selected,
                &table,
                &route,
                spec,
                &caps,
                control,
                mode,
                &private,
                &mut screen,
            )
            .unwrap();

        // A known background pixel on the empty workspace, in canonical BGRX.
        let at = (100 * raster::WIDTH + 12) * 4;
        assert_eq!(screen[at..at + 4], [34, 24, 17, 0]);
        let region =
            CheckRegion::parse(&mut ["12", "100", "13", "101"].into_iter().map(str::to_owned))
                .unwrap();
        let mut report = Vec::new();
        check_projection(
            &mut report,
            &mut state,
            first,
            full,
            || {
                checked(mrml_compositor::prepare_scanout_readback(
                    &table,
                    &route,
                    spec,
                    &caps,
                    control,
                    id,
                    id,
                    mode,
                    mode,
                    |_| Some(&private),
                ))
            },
            &screen,
            Some(region),
        )
        .unwrap();
        let report = String::from_utf8(report).unwrap();
        let layout = "175@1 (400x216, stride 400 px, BlueGreenRedReserved, 345600 B)";
        let pending = format!(
            "selected {layout} | last local match none | awaiting comparison | installed submission unobserved"
        );
        let matched = format!(
            "selected {layout} frame 1 | last local match {layout} frame 1 | pixels match | installed submission unobserved"
        );
        assert_eq!(
            report,
            format!(
                "Hosted region x=12..13 y=100..101 | requested {layout} frame 1 | capture 175@1 source 400x216, pitch 1600 B, BlueGreenRedReserved, 345600 B | region match | prior full-frame report: {pending}\nHosted frame observed | {matched}\n"
            )
        );
        assert_eq!(state.to_string(), matched);
        print!("{report}");
    }

    struct Dummy;
    impl TerminalRoute for Dummy {
        fn launch_terminal(&mut self) -> std::result::Result<NonZeroU64, RouteError> {
            Ok(NonZeroU64::MIN)
        }
        fn send_key(&mut self, _: NonZeroU64, _: Key) -> std::result::Result<(), RouteError> {
            unreachable!()
        }
        fn retire_terminal(&mut self, _: NonZeroU64) -> std::result::Result<(), RouteError> {
            unreachable!()
        }
    }

    #[test]
    fn console_labels_submitted_results_and_focus_once() {
        use crate::Console;

        let mut desktop = Desktop::new(960, 520).unwrap();
        let mut shell = Default::default();
        let initial = desktop.public_snapshot(Some(&shell));
        let mut views = vec![initial];
        desktop.event(Event::SuperEnter, &mut Dummy).unwrap();
        views.push(desktop.public_snapshot(Some(&shell)));
        for (command, local_result) in [("sample", "UNKNOWN COMMAND"), ("status", "Shell ready")] {
            for ch in command.chars() {
                shell.key(Key::Text(ch));
                views.push(desktop.public_snapshot(Some(&shell)));
            }
            shell.key(Key::Enter);
            assert!(shell.output().iter().copied().eq(local_result.chars()));
            let submitted = desktop.public_snapshot(Some(&shell));
            views.extend([submitted, submitted]); // An unchanged, independently accepted revision.
        }
        let latest = *views.last().unwrap();
        assert_eq!(latest.sequence(), 2);
        assert!(
            latest.history().map(|line| line.text()).eq(["Private output", "Shell ready"])
        );
        desktop.event(Event::Tab, &mut Dummy).unwrap();
        views.push(desktop.public_snapshot(Some(&shell)));

        desktop.event(Event::Previous, &mut Dummy).unwrap();
        views.push(desktop.public_snapshot(Some(&shell)));

        let mut reader = Reader::default();
        let mut exchange = |request: [u8; 4], revision: u32, _: usize| -> Result<Vec<u8>> {
            let view = views[revision as usize - 1];
            match request {
                [5, 0, 0, 0] => Ok(event_batch(&mut reader, view, revision).to_vec()),
                [1, 0, 0, 0] => Ok(view.bytes().to_vec()),
                _ => panic!("unexpected request"),
            }
        };
        let mut console = Console {
            exchange: &mut exchange,
            revision: 1,
            view: initial,
            last_announcement: 0,
            labeled_events: false,
            braille: Braille::new(20).unwrap(),
            window: None,
            reader: None,
            voice: None,
        };
        let mut text = Vec::new();
        console.refresh_to(&mut text).unwrap(); // Existing plain format.
        console.command("events labeled").unwrap();
        for revision in 2..views.len() as u32 {
            console.revision = revision;
            console.refresh_to(&mut text).unwrap();
            assert!(console.refresh_to(&mut text).unwrap().is_empty());
        }
        console.command("events plain").unwrap();
        console.revision = views.len() as u32;
        console.refresh_to(&mut text).unwrap();
        assert_eq!(
            text,
            concat!(
                "Open terminal button\n",
                "Keyboard focus: CLISHELL terminal\n",
                "Input submitted | Result ready: Private output\n",
                "Input submitted | Result ready: Shell ready\n",
                "Keyboard focus: Close terminal button\n",
                "CLISHELL terminal\n",
            ).as_bytes()
        );
    }

    #[test]
    fn status_reports_keyboard_focus_while_review_is_elsewhere() {
        let mut desktop = Desktop::new(960, 520).unwrap();
        let view = desktop.public_snapshot(None);
        let mut display = Braille::new(20).unwrap();
        display.update(view, 1);
        display.pan(view, 1, true).unwrap();
        display.pan(view, 1, true).unwrap();
        assert_eq!(display.description(view), "Task manager button");

        let epoch = display.epoch();
        let mut output = Vec::new();
        write_status(&mut output, &display, view).unwrap();
        assert_eq!(
            output.as_slice(),
            b"Virtual cells=20 | Keyboard focus=Open terminal (button)\n"
        );
        assert_eq!(display.epoch(), epoch);

        desktop.event(Event::Tab, &mut Dummy).unwrap();
        let next = desktop.public_snapshot(None);
        display.update(next, 2);
        output.clear();
        write_status(&mut output, &display, next).unwrap();
        assert_eq!(
            output.as_slice(),
            b"Virtual cells=20 | Keyboard focus=Task manager (button)\n"
        );
    }

    #[test]
    fn terminal_focus_is_announced_once_across_retained_cell_queries() {
        let mut desktop = Desktop::new(960, 520).unwrap();
        let mut reader = Reader::default();
        event_batch(&mut reader, desktop.public_snapshot(None), 1);
        desktop.event(Event::SuperEnter, &mut Dummy).unwrap();
        let view = desktop.public_snapshot(None);
        let batch = event_batch(&mut reader, view, 2);
        let mut events = Vec::new();
        assert_eq!(read_events(&batch, 2, |e| events.push(e)), Some(true));
        let mut display = Braille::new(40).unwrap();
        display.update(view, 2);
        let mut requests = Vec::new();
        announce(&events, |text, focus| {
            requests.push((text.to_owned(), focus));
            Ok(())
        })
        .unwrap();
        assert_eq!(requests, [("CLISHELL terminal".to_owned(), true)]);

        let retained = [
            9, 7, 10, 14, 19, 17, 7, 7, 0, 30, 17, 23, 13, 10, 29, 1, 7, 0, 11, 21, 9, 37, 14, 17,
            25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let epoch = display.epoch();
        assert_eq!(display.cells(), &retained);
        let mut presentations = 0;
        for _ in 0..2 {
            review_cells(
                "cells",
                &mut display,
                view,
                2,
                |cells| {
                    assert_eq!(cells, retained.as_slice());
                    presentations += 1;
                    Ok(())
                },
                Some(|text: &str| {
                    requests.push((text.to_owned(), true));
                    Ok(())
                }),
            )
            .unwrap();
            assert_eq!(display.epoch(), epoch);
        }
        assert_eq!(presentations, 2);
        assert_eq!(requests, [("CLISHELL terminal".to_owned(), true)]);
    }

    #[test]
    fn console_resize_retains_text_position_and_focus_across_refresh() {
        use crate::Console;
        use mrml_desktop::Control;

        let mut desktop = Desktop::new(960, 520).unwrap();
        let before = desktop.public_snapshot(None);
        let mut reader = Reader::default();
        event_batch(&mut reader, before, 1);
        desktop.event(Event::SuperEnter, &mut Dummy).unwrap();
        assert!(desktop.focus_node(Control::OpenTerminal, 0));
        let after = desktop.public_snapshot(None);
        assert_ne!(before, after);
        let batch = event_batch(&mut reader, after, 2);
        let mut exchange = |cmd: [u8; 4], revision: u32, _: usize| -> Result<Vec<u8>> {
            assert_eq!(revision, 2);
            match cmd {
                [5, 0, 0, 0] => Ok(batch.to_vec()),
                [1, 0, 0, 0] => Ok(after.bytes().to_vec()),
                _ => panic!("unexpected desktop action"),
            }
        };
        let mut c = Console {
            exchange: &mut exchange,
            revision: 1,
            last_announcement: 1,
            labeled_events: false,
            view: before,
            braille: Braille::new(14).unwrap(),
            window: None,
            reader: None,
            voice: None,
        };
        c.braille.update(c.view, 1);
        c.command("pan next").unwrap();
        assert_eq!(c.braille.description(c.view), "button focused");
        let initial = c.braille.epoch();

        c.command("cells 8").unwrap();
        let narrow = c.braille.epoch();
        assert!(narrow > initial);
        assert_eq!(c.braille.description(c.view), "button f");
        assert_eq!(c.braille.cells(), &[3, 37, 30, 30, 21, 29, 0, 11]);
        c.command("cells 20").unwrap();
        let wide = c.braille.epoch();
        assert!(wide > narrow);
        let expected = [3, 37, 30, 30, 21, 29, 0, 11, 21, 9, 37, 14, 17, 25, 0, 0, 0, 0, 0, 0];
        assert_eq!(c.braille.cells(), &expected);
        c.command("cells 20").unwrap();
        assert!(c.refresh().unwrap().is_empty());
        assert_eq!(c.braille.epoch(), wide);
        assert_eq!(c.view, before);
        assert_eq!(c.revision, 1);

        // A newly visible terminal changes the public view, with focus still on Open terminal.
        c.revision = 2;
        assert!(c.refresh().unwrap().is_empty());
        assert_eq!(c.view, after);
        assert_eq!(c.view.focus(), Control::OpenTerminal);
        assert_eq!(c.braille.description(c.view), "button focused");
        assert_eq!(c.braille.cells(), &expected);
        assert!(c.braille.epoch() > wide);
        assert_eq!(c.braille.route(2, c.braille.epoch(), 13).unwrap(), [4, 4, 0, 0]);
    }

    #[test]
    fn reverse_pan_returns_to_the_focused_labels_last_text_page() {
        let desktop = Desktop::new(960, 520).unwrap();
        let view = desktop.public_snapshot(None);
        assert_eq!(view.focus(), mrml_desktop::Control::OpenTerminal);
        let full_page = [3, 37, 30, 30, 21, 29, 0, 11, 21, 9, 37, 14, 17, 25];
        let short_page = [0, 11, 21, 9, 37, 14, 17, 25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for (width, last_page, neighbor, expected_cells) in [
            (14, "button focused", "Task manager b", full_page.as_slice()),
            (20, " focused", "Task manager button", short_page.as_slice()),
        ] {
            let mut display = Braille::new(width).unwrap();
            display.update(view, 1);
            let mut presented = Vec::new();
            for (command, expected_text) in [
                ("pan next", last_page),
                ("pan next", neighbor),
                ("pan prev", last_page),
            ] {
                review_cells(
                    command,
                    &mut display,
                    view,
                    1,
                    |cells| {
                        presented.clear();
                        presented.extend_from_slice(cells);
                        Ok(())
                    },
                    None::<fn(&str) -> Result<()>>,
                )
                .unwrap();
                assert_eq!(display.description(view), expected_text);
            }
            assert_eq!(presented.as_slice(), expected_cells);
        }
    }

    #[test]
    fn review_focus_returns_to_the_first_page_without_announcing() {
        let mut desktop = Desktop::new(960, 520).unwrap();
        let view = desktop.public_snapshot(None);
        let mut display = Braille::new(20).unwrap();
        display.update(view, 1);
        let first_page = display.cells().to_vec();
        display.pan(view, 1, true).unwrap();
        display.pan(view, 1, true).unwrap();
        assert_eq!(display.description(view), "Task manager button");
        let away = display.epoch();

        let recenter = |display: &mut Braille, view, revision| {
            let mut shown = Vec::new();
            review_cells(
                "review focus",
                display,
                view,
                revision,
                |cells| {
                    shown.extend_from_slice(cells);
                    Ok(())
                },
                Some(|_: &str| panic!("review focus requested speech")),
            )
            .unwrap();
            shown
        };
        assert_eq!(recenter(&mut display, view, 1), first_page);
        assert_eq!(display.description(view), "Open terminal button");
        assert_eq!(display.route(1, display.epoch(), 0).unwrap(), [4, 4, 0, 0]);
        let centered = display.epoch();
        assert!(centered > away);
        assert_eq!(recenter(&mut display, view, 1), first_page);
        assert_eq!(display.epoch(), centered);

        display.update(desktop.public_snapshot(None), 2);
        assert_eq!(display.cells(), first_page.as_slice());
        assert!(display.epoch() > centered);
        desktop.event(Event::Tab, &mut Dummy).unwrap();
        let moved = desktop.public_snapshot(None);
        assert_eq!(moved.focus(), mrml_desktop::Control::TaskManagerButton);
        display.update(moved, 3);
        display.pan(moved, 3, true).unwrap();
        assert_eq!(display.description(moved), "focused");
        recenter(&mut display, moved, 3);
        assert_eq!(display.description(moved), "Task manager button ");
        assert_eq!(display.route(3, display.epoch(), 0).unwrap(), [4, 5, 0, 0]);
    }

    #[test]
    fn revealing_the_terminal_keeps_the_focused_button_page() {
        use mrml_desktop::Control;

        let mut desktop = Desktop::new(960, 520).unwrap();
        desktop.event(Event::SuperEnter, &mut Dummy).unwrap();
        let button = Control::TaskManagerButton;
        desktop.activate(button, &mut Dummy).unwrap();
        assert!(desktop.focus_node(button, 0));
        let before = desktop.public_snapshot(None);
        assert!(!before.nodes().any(|node| node == Control::Terminal));
        assert_eq!(before.focus(), button);
        let mut reader = Reader::default();
        event_batch(&mut reader, before, 1);
        let mut display = Braille::new(20).unwrap();
        display.update(before, 1);
        display.pan(before, 1, true).unwrap();
        let page = [11, 21, 9, 37, 14, 17, 25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(display.description(before), "focused");
        assert_eq!(display.cells(), page);
        let epoch = display.epoch();

        desktop.event(Event::ActivateFocused, &mut Dummy).unwrap();
        let after = Snapshot::parse(*desktop.public_snapshot(None).bytes()).unwrap();
        assert!(after.nodes().any(|node| node == Control::Terminal));
        assert_eq!(after.focus(), button);
        let batch = event_batch(&mut reader, after, 2);
        assert_eq!(read_events(&batch, 2, |_| {}), Some(true));
        display.update(after, 2);
        assert_eq!(display.description(after), "focused");
        assert_eq!(display.cells(), page);
        assert!(display.epoch() > epoch);
        assert_eq!(display.route(2, display.epoch(), 0).unwrap(), [4, button.slot(), 0, 0]);
    }

    #[test]
    fn terminal_second_page_survives_an_unchanged_public_revision() {
        use mrml_desktop::Control;

        let mut desktop = Desktop::new(960, 520).unwrap();
        let mut reader = Reader::default();
        event_batch(&mut reader, desktop.public_snapshot(None), 1);
        desktop.event(Event::SuperEnter, &mut Dummy).unwrap();
        let view = desktop.public_snapshot(None);
        let mut events = Vec::new();
        let batch = event_batch(&mut reader, view, 2);
        assert_eq!(read_events(&batch, 2, |e| events.push(e)), Some(true));
        assert_eq!(events, [Announcement::Focus(Control::Terminal, false)]);

        let mut display = Braille::new(20).unwrap();
        display.update(view, 2);
        display.pan(view, 2, true).unwrap();
        let epoch = display.epoch();
        let page = [9, 37, 14, 17, 25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(display.description(view), "cused");
        assert_eq!(display.cells(), page);

        // Focusing the visible terminal again is an accepted desktop action.
        assert!(desktop.focus_node(Control::Terminal, view.instance()));
        let next = desktop.public_snapshot(None);
        assert_eq!(next, view);
        let batch = event_batch(&mut reader, next, 3);
        events.clear();
        assert_eq!(read_events(&batch, 3, |e| events.push(e)), Some(false));
        assert!(events.is_empty());
        display.update(next, 3);
        assert_eq!(display.description(next), "cused");
        assert_eq!(display.cells(), page);
        assert!(display.epoch() > epoch);
        assert!(display.route(3, epoch, 0).is_err());
        assert_eq!(display.route(3, display.epoch(), 0).unwrap(), [4, 7, 0, 0]);
    }
}
