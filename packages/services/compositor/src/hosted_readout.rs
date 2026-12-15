//! A hosted diagnostic reader for the public compositor readback API.
#[cfg(test)]
extern crate std;

use crate::{BootScanoutError, PreparedScanoutReadback};
use core::fmt;
use mrml_kernel::{DisplayOutputIdentity, FramebufferLayout};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    output: DisplayOutputIdentity,
    mode: FramebufferLayout,
}

impl fmt::Display for Selection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}@{} ({}x{}, stride {} px, {:?}, {} B)",
            self.output.object().0,
            self.output.generation(),
            self.mode.width(),
            self.mode.height(),
            self.mode.stride(),
            self.mode.format(),
            self.mode.byte_length()
        )
    }
}

/// The hosted repaint producer supplies an increasing number for each new image
/// within a selection. A reread of the same immutable image uses the same number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalFrame {
    selection: Selection,
    number: u64,
}

impl Selection {
    pub fn new(output: DisplayOutputIdentity, mode: FramebufferLayout) -> Self {
        Self { output, mode }
    }

    pub fn frame(self, number: u64) -> LocalFrame {
        LocalFrame { selection: self, number }
    }
}

impl fmt::Display for LocalFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} frame {}", self.selection, self.number)
    }
}

struct FrameReadback<'a> {
    frame: LocalFrame,
    prepared: Result<PreparedScanoutReadback<'a>, BootScanoutError>,
    image: &'a [u8],
}

impl LocalFrame {
    fn readback<'a>(
        self,
        prepared: Result<PreparedScanoutReadback<'a>, BootScanoutError>,
        image: &'a [u8],
    ) -> FrameReadback<'a> {
        FrameReadback { frame: self, prepared, image }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CurrentReadout {
    NoSelection,
    Awaiting(Selection),
    Compared(LocalFrame, Result<bool, BootScanoutError>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostedReadout {
    current: CurrentReadout,
    last_local_match: Option<LocalFrame>,
}

impl HostedReadout {
    pub fn new(selected: Selection) -> Self {
        Self {
            current: CurrentReadout::Awaiting(selected),
            last_local_match: None,
        }
    }

    // The caller supplies a selection snapshot. Reading it cannot request a capture.
    pub fn selection_changed(&self, selected: Option<Selection>) -> Self {
        if matches!(self.current, CurrentReadout::Compared(frame, _) if selected == Some(frame.selection)) {
            return *self;
        }
        Self {
            current: selected.map_or(CurrentReadout::NoSelection, CurrentReadout::Awaiting),
            last_local_match: self.last_local_match,
        }
    }

    /// Retire the caller's private output allocation before reusing it for another
    /// selection or dropping the selection. Pass the current readout and the same
    /// destination view used to publish the outgoing image. Historical metadata
    /// stays available. Repeated notifications and unchanged selections do nothing.
    pub fn retire_private_output(
        &mut self,
        outgoing: Selection,
        replacement: Option<Selection>,
        destination: &mut [u8],
    ) -> Result<bool, BootScanoutError> {
        let selected = match self.current {
            CurrentReadout::NoSelection => return Ok(false),
            CurrentReadout::Awaiting(selection) => selection,
            CurrentReadout::Compared(frame, _) => frame.selection,
        };
        if selected != outgoing || replacement == Some(outgoing) {
            return Ok(false);
        }
        if u64::try_from(destination.len()) != Ok(outgoing.mode.byte_length()) {
            return Err(BootScanoutError::Framebuffer(mrml_kernel::FramebufferError::InvalidLength));
        }
        destination.fill(0);
        *self = self.selection_changed(replacement);
        Ok(true)
    }

    // Only an explicit selection change can replace the output. A comparison may arrive after that choice.
    #[cfg(test)]
    fn observe(mut self, readback: FrameReadback<'_>) -> Self {
        let _ = self.apply(readback);
        self
    }

    /// Publish a fenced, private desktop capture only while its report and owner
    /// still select the requested output and layout. The returned full comparison
    /// borrows the bytes used by the copier.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_frame<'a, E, const N: usize, const D: usize>(
        &self,
        frame: LocalFrame,
        current: Selection,
        admission: &'a mrml_kernel::IsolationAdmissionTable<D>,
        route: &'a mrml_kernel::RoutedIsolationService<E>,
        spec: mrml_kernel::IsolationServiceSpec,
        caps: &'a mrml_kernel::CapabilitySpace<N>,
        control: mrml_kernel::Capability,
        source: FramebufferLayout,
        captured: &'a [u8],
        destination: &mut [u8],
    ) -> Result<PreparedScanoutReadback<'a>, BootScanoutError> {
        if current != frame.selection || !self.accepts(frame) {
            return Err(BootScanoutError::StaleOutput);
        }
        let plan = crate::FullModeSurfacePlan::new(
            frame.selection.output, source, captured.len(), current.mode, destination.len(),
        )?;
        plan.publish_for_readback(
            admission, route, spec, caps, control, current.output, |_| Some(captured), destination,
        )
    }

    /// Returns None when the job no longer belongs to the current report.
    pub fn compare(
        &mut self,
        frame: LocalFrame,
        prepared: PreparedScanoutReadback<'_>,
        rendered: &[u8],
    ) -> Option<Result<bool, BootScanoutError>> {
        self.apply(frame.readback(Ok(prepared), rendered))
    }

    /// Inspect a region for this paint without updating the full-frame history.
    pub fn compare_region(
        &self,
        frame: LocalFrame,
        sample: PreparedScanoutReadback<'_>,
        rendered: &[u8],
        columns: core::ops::Range<u32>,
        rows: core::ops::Range<u32>,
    ) -> Result<bool, BootScanoutError> {
        if !self.accepts(frame) {
            return Err(BootScanoutError::StaleOutput);
        }
        sample.matches_region(frame.selection.output, frame.selection.mode, rendered, columns, rows)
    }

    fn accepts(&self, frame: LocalFrame) -> bool {
        let current = match self.current {
            CurrentReadout::NoSelection => false,
            CurrentReadout::Awaiting(s) => s == frame.selection,
            CurrentReadout::Compared(last, _) => last.selection == frame.selection && last.number <= frame.number,
        };
        current && !self.last_local_match.is_some_and(|last| {
            last.selection == frame.selection && frame.number < last.number
        })
    }


    fn apply(&mut self, readback: FrameReadback<'_>) -> Option<Result<bool, BootScanoutError>> {
        let frame = readback.frame;
        let selected = frame.selection;
        if !self.accepts(frame) {
            return None;
        }
        let comparison = readback.prepared.and_then(|sample| {
            sample.matches(selected.output, selected.mode, readback.image)
        });
        if comparison == Err(BootScanoutError::StaleOutput) {
            return None;
        }
        self.current = CurrentReadout::Compared(frame, comparison);
        if comparison == Ok(true) {
            self.last_local_match = Some(frame);
        }
        Some(comparison)
    }
}

impl fmt::Display for HostedReadout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.current {
            CurrentReadout::NoSelection => f.write_str("selected none")?,
            CurrentReadout::Awaiting(s) => write!(f, "selected {s}")?,
            CurrentReadout::Compared(frame, _) => write!(f, "selected {frame}")?,
        }
        f.write_str(" | last local match ")?;
        match self.last_local_match {
            Some(selection) => write!(f, "{selection}")?,
            None => f.write_str("none")?,
        }
        match self.current {
            CurrentReadout::NoSelection => f.write_str(" | no current comparison")?,
            CurrentReadout::Awaiting(_) => f.write_str(" | awaiting comparison")?,
            CurrentReadout::Compared(_, Ok(true)) => f.write_str(" | pixels match")?,
            CurrentReadout::Compared(_, Ok(false)) => f.write_str(" | pixels differ")?,
            CurrentReadout::Compared(_, Err(reason)) => write!(f, " | {reason:?}")?,
        }
        // Readback has no installed completion input.
        f.write_str(" | installed submission unobserved")
    }
}

#[test]
fn readout_keeps_the_last_local_match_identified_on_a_new_selection() {
    use crate::prepare_scanout_readback;
    use mrml_kernel::{
        CapabilitySpace, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
        IsolationServiceSpec, ObjectId, PixelFormat, Rights, TotalMicrovmClass,
        prepare_isolation_service_route,
    };

    let mut admission =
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
    let pixels = [3, 5, 7, 0, 11, 13, 17, 0];
    let route = prepare_isolation_service_route(&mut admission, spec)
        .unwrap()
        .commit(&mut admission, &pixels)
        .unwrap();
    let object = ObjectId(3);
    let mut caps = CapabilitySpace::<1>::new();
    let control = caps.insert(object, Rights::CONTROL).unwrap();
    let format = PixelFormat::RedGreenBlueReserved;
    let wide = Selection {
        output: DisplayOutputIdentity::new(object, 1).unwrap(),
        mode: FramebufferLayout::new(8, 2, 1, 2, format).unwrap(),
    };
    let tall = Selection {
        output: DisplayOutputIdentity::new(object, 2).unwrap(),
        mode: FramebufferLayout::new(8, 1, 2, 1, format).unwrap(),
    };
    let prepare = |selection: Selection| {
        prepare_scanout_readback(
            &admission,
            &route,
            spec,
            &caps,
            control,
            selection.output,
            selection.output,
            selection.mode,
            selection.mode,
            |endpoint| Some(endpoint.as_slice()),
        )
    };
    let previous = HostedReadout::new(wide).observe(wide.frame(1).readback(prepare(wide), &pixels));
    let changed = previous.selection_changed(Some(tall)).observe(tall.frame(1).readback(prepare(tall), &[0; 8]));
    assert_eq!(changed.last_local_match, Some(wide.frame(1)));
    assert_eq!(
        std::format!("{changed}"),
        "selected 3@2 (1x2, stride 1 px, RedGreenBlueReserved, 8 B) frame 1 | last local match 3@1 (2x1, stride 2 px, RedGreenBlueReserved, 8 B) frame 1 | pixels differ | installed submission unobserved"
    );

    let matched = changed.observe(tall.frame(1).readback(prepare(tall), &pixels));
    assert_eq!(matched.last_local_match, Some(tall.frame(1)));
    assert_eq!(
        std::format!("{matched}"),
        "selected 3@2 (1x2, stride 1 px, RedGreenBlueReserved, 8 B) frame 1 | last local match 3@2 (1x2, stride 1 px, RedGreenBlueReserved, 8 B) frame 1 | pixels match | installed submission unobserved"
    );
}

#[test]
fn readout_describes_both_layouts_while_the_new_capture_is_pending() {
    use crate::prepare_scanout_readback;
    use core::cell::Cell;
    use mrml_kernel::{
        CapabilitySpace, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
        IsolationServiceSpec, ObjectId, PixelFormat, Rights, TotalMicrovmClass,
        prepare_isolation_service_route,
    };

    let mut admission =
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
    let rgb = [3, 5, 7, 0, 11, 13, 17, 0];
    let route = prepare_isolation_service_route(&mut admission, spec)
        .unwrap()
        .commit(&mut admission, Cell::new(Some(rgb.as_slice())))
        .unwrap();
    let object = ObjectId(3);
    let mut caps = CapabilitySpace::<1>::new();
    let control = caps.insert(object, Rights::CONTROL).unwrap();
    let packed = Selection {
        output: DisplayOutputIdentity::new(object, 1).unwrap(),
        mode: FramebufferLayout::new(8, 1, 2, 1, PixelFormat::RedGreenBlueReserved).unwrap(),
    };
    let padded = Selection {
        output: DisplayOutputIdentity::new(object, 2).unwrap(),
        mode: FramebufferLayout::new(16, 1, 2, 2, PixelFormat::BlueGreenRedReserved).unwrap(),
    };
    let prepare = |selected: Selection| {
        prepare_scanout_readback(
            &admission,
            &route,
            spec,
            &caps,
            control,
            selected.output,
            selected.output,
            packed.mode,
            selected.mode,
            Cell::get,
        )
    };

    let previous = HostedReadout::new(packed).observe(packed.frame(1).readback(prepare(packed), &rgb));
    route.endpoint().set(None);
    let pending = previous.selection_changed(Some(padded)).observe(padded.frame(1).readback(prepare(padded), &rgb));
    assert_eq!(
        std::format!("{pending}"),
        concat!(
            "selected 3@2 (1x2, stride 2 px, BlueGreenRedReserved, 16 B) frame 1 | ",
            "last local match 3@1 (1x2, stride 1 px, RedGreenBlueReserved, 8 B) frame 1 | ",
            "CaptureUnavailable | installed submission unobserved"
        )
    );

    route.endpoint().set(Some(&rgb));
    let bgr = [7, 5, 3, 0, 0, 0, 0, 0, 17, 13, 11, 0, 0, 0, 0, 0];
    let matched = pending.observe(padded.frame(1).readback(prepare(padded), &bgr));
    assert!(matches!(
        matched.current,
        CurrentReadout::Compared(_, Ok(true))
    ));
    assert_eq!(matched.last_local_match, Some(padded.frame(1)));
    assert_eq!(pending.last_local_match, Some(packed.frame(1)));
}

#[test]
fn absent_then_reselected_output_retains_only_the_historical_match() {
    use crate::prepare_scanout_readback;
    use core::cell::Cell;
    use mrml_kernel::{
        CapabilitySpace, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
        IsolationServiceSpec, ObjectId, PixelFormat, Rights, TotalMicrovmClass,
        prepare_isolation_service_route,
    };

    let pixels = [4, 5, 6, 0];
    let wide_pixels = [7, 11, 13, 0, 17, 19, 23, 0];
    let calls = Cell::new(0);
    let mut admission =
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
    let route = prepare_isolation_service_route(&mut admission, spec)
        .unwrap()
        .commit(&mut admission, Cell::new(Some(pixels.as_slice())))
        .unwrap();
    let object = ObjectId(3);
    let mut caps = CapabilitySpace::<1>::new();
    let control = caps.insert(object, Rights::CONTROL).unwrap();
    let old = Selection {
        output: DisplayOutputIdentity::new(object, 7).unwrap(),
        mode: FramebufferLayout::new(4, 1, 1, 1, PixelFormat::RedGreenBlueReserved).unwrap(),
    };
    let next = Selection {
        output: DisplayOutputIdentity::new(object, 8).unwrap(),
        ..old
    };
    let prepare = |selected: Selection| {
        prepare_scanout_readback(
            &admission,
            &route,
            spec,
            &caps,
            control,
            selected.output,
            selected.output,
            selected.mode,
            selected.mode,
            |endpoint| {
                calls.set(calls.get() + 1);
                endpoint.get()
            },
        )
    };

    let matched = HostedReadout::new(old).observe(old.frame(1).readback(prepare(old), &pixels));
    let absent = matched.selection_changed(None);
    let awaiting = absent.selection_changed(Some(next));
    for _ in 0..2 {
        assert_eq!(
            std::format!("{absent}"),
            concat!(
                "selected none | last local match 3@7 (1x1, stride 1 px, RedGreenBlueReserved, 4 B) frame 1",
                " | no current comparison | installed submission unobserved"
            )
        );
        assert_eq!(
            std::format!("{awaiting}"),
            concat!(
                "selected 3@8 (1x1, stride 1 px, RedGreenBlueReserved, 4 B)",
                " | last local match 3@7 (1x1, stride 1 px, RedGreenBlueReserved, 4 B) frame 1",
                " | awaiting comparison | installed submission unobserved"
            )
        );
    }
    assert_eq!(calls.get(), 1);
    assert!(route.is_live_in(&admission));
    let compared = awaiting.observe(next.frame(1).readback(prepare(next), &pixels));
    assert_eq!(calls.get(), 2);
    assert_eq!(compared.last_local_match, Some(next.frame(1)));
    assert_eq!(awaiting.last_local_match, Some(old.frame(1)));

    // The same absence can instead be followed by a different selected geometry.
    route.endpoint().set(None);
    let wide = Selection {
        output: DisplayOutputIdentity::new(object, 9).unwrap(),
        mode: FramebufferLayout::new(8, 2, 1, 2, PixelFormat::RedGreenBlueReserved).unwrap(),
    };
    let waiting = absent.selection_changed(Some(wide));
    assert!(matches!(waiting.current, CurrentReadout::Awaiting(s) if s == wide));
    assert_eq!(waiting.last_local_match, Some(old.frame(1)));
    let gap = waiting.observe(wide.frame(1).readback(prepare(wide), &pixels));
    assert!(matches!(gap.current,
        CurrentReadout::Compared(s, Err(BootScanoutError::CaptureUnavailable)) if s.selection == wide
    ));
    assert_eq!(gap.last_local_match, Some(old.frame(1)));

    route.endpoint().set(Some(&wide_pixels));
    let recovered = gap.observe(wide.frame(1).readback(prepare(wide), &wide_pixels));
    assert!(matches!(recovered.current, CurrentReadout::Compared(s, Ok(true)) if s.selection == wide));
    assert_eq!(recovered.last_local_match, Some(wide.frame(1)));
    assert_eq!(gap.last_local_match, Some(old.frame(1)));
}

#[test]
fn granted_bgr_rows_publish_and_match_a_shorter_padded_rgb_stride() {
    use crate::{BootProjection, prepare_scanout_readback, publish_total_guest_scanout};
    use mrml_kernel::{
        CapabilitySpace, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
        IsolationServiceSpec, ObjectId, PixelFormat, Rights, TotalMicrovmClass,
        prepare_isolation_service_route,
    };

    let pixels: [u8; 32] = [
        3, 2, 1, 0x91, 6, 5, 4, 0x92, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5,
        9, 8, 7, 0x93, 12, 11, 10, 0x94, 0xb6, 0xb6, 0xb6, 0xb6, 0xb6, 0xb6, 0xb6, 0xb6,
    ];
    let expected = [
        1, 2, 3, 0, 4, 5, 6, 0, 0x5a, 0x5a, 0x5a, 0x5a,
        7, 8, 9, 0, 10, 11, 12, 0, 0x5a, 0x5a, 0x5a, 0x5a,
    ];
    let source = FramebufferLayout::new(32, 2, 2, 4, PixelFormat::BlueGreenRedReserved).unwrap();
    let output = FramebufferLayout::new(24, 2, 2, 3, PixelFormat::RedGreenBlueReserved).unwrap();
    let mut admission =
        IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let spec = IsolationServiceSpec::new(
        ObjectId(1), ObjectId(2), 1, 1, 1, 1,
        TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
    ).unwrap();
    let route = prepare_isolation_service_route(&mut admission, spec)
        .unwrap()
        .commit(&mut admission, &pixels)
        .unwrap();
    let selected = DisplayOutputIdentity::new(ObjectId(3), 1).unwrap();
    let mut caps = CapabilitySpace::<1>::new();
    let control = caps.insert(selected.object(), Rights::CONTROL).unwrap();
    let mut observed = [0x5a; 24];
    publish_total_guest_scanout(
        &admission, &route, spec, &caps, control, selected, selected, source, output,
        BootProjection::ExactTopLeft, |endpoint| Some(endpoint.as_slice()), &mut observed,
    ).unwrap();
    assert_eq!(observed, expected);

    let prepare = || prepare_scanout_readback(
        &admission, &route, spec, &caps, control, selected, selected, source, output,
        |endpoint| Some(endpoint.as_slice()),
    );
    let selection = Selection { output: selected, mode: output };
    let paint = selection.frame(1);
    let verified = HostedReadout::new(selection).observe(paint.readback(prepare(), &observed));
    assert!(matches!(verified.current, CurrentReadout::Compared(_, Ok(true))));
    assert_eq!(verified.last_local_match, Some(paint));
    let prior = std::format!("{verified}");
    let region = |bytes: &[u8], columns, rows| {
        verified.compare_region(paint, prepare().unwrap(), bytes, columns, rows)
    };

    // Compare just the lower right pixel. Differences in either excluded
    // dimension and destination padding must not affect this observation.
    let mut repaint = expected;
    repaint[4] = 0;
    repaint[12] = 0;
    repaint[20] = 0;
    assert_eq!(region(&repaint, 1..2, 1..2), Ok(true));
    assert_eq!(prepare().unwrap().matches(selected, output, &repaint), Ok(false));
    repaint[16] = 0;
    assert_eq!(region(&repaint, 1..2, 1..2), Ok(false));
    assert_eq!(
        region(&repaint, 2..3, 1..2),
        Err(BootScanoutError::Framebuffer(mrml_kernel::FramebufferError::OutOfBounds))
    );
    assert_eq!(
        region(&repaint[..20], 1..2, 1..2),
        Err(BootScanoutError::Framebuffer(mrml_kernel::FramebufferError::InvalidLength))
    );
    let successor = Selection {
        output: DisplayOutputIdentity::new(selected.object(), 2).unwrap(),
        mode: output,
    };
    let awaiting = verified.selection_changed(Some(successor));
    assert_eq!(
        awaiting.compare_region(paint, prepare().unwrap(), &observed, 1..2, 1..2),
        Err(BootScanoutError::StaleOutput)
    );
    assert_eq!(awaiting.last_local_match, Some(paint));
    assert_eq!(std::format!("{verified}"), prior);
}

#[test]
fn unchanged_selection_reports_a_capture_gap_between_two_local_matches() {
    use crate::prepare_scanout_readback;
    use core::cell::Cell;
    use mrml_kernel::{
        CapabilitySpace, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
        IsolationServiceSpec, ObjectId, PixelFormat, Rights, TotalMicrovmClass,
        prepare_isolation_service_route,
    };

    let first = [8, 13, 21, 0];
    let next = [34, 55, 89, 0];
    let mut admission =
        IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let spec = IsolationServiceSpec::new(
        ObjectId(1), ObjectId(2), 1, 1, 1, 1,
        TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
    ).unwrap();
    let route = prepare_isolation_service_route(&mut admission, spec).unwrap()
        .commit(&mut admission, Cell::new(Some(first.as_slice()))).unwrap();
    let selected = Selection {
        output: DisplayOutputIdentity::new(ObjectId(3), 1).unwrap(),
        mode: FramebufferLayout::new(4, 1, 1, 1, PixelFormat::RedGreenBlueReserved).unwrap(),
    };
    let mut caps = CapabilitySpace::<1>::new();
    let control = caps.insert(selected.output.object(), Rights::CONTROL).unwrap();
    let observe = |previous: HostedReadout, number, snapshot: &[u8]| {
        let prepared = prepare_scanout_readback(
            &admission, &route, spec, &caps, control, selected.output, selected.output,
            selected.mode, selected.mode, Cell::get,
        );
        previous.observe(selected.frame(number).readback(prepared, snapshot))
    };
    let before = observe(HostedReadout::new(selected), 1, &first);
    assert!(matches!(before.current, CurrentReadout::Compared(s, Ok(true)) if s.selection == selected));

    route.endpoint().set(None);
    let gap = observe(before, 1, &first);
    assert!(matches!(gap.current,
        CurrentReadout::Compared(s, Err(BootScanoutError::CaptureUnavailable)) if s.selection == selected
    ));
    assert_eq!(gap.last_local_match, Some(selected.frame(1)));

    route.endpoint().set(Some(&next));
    let repaint = observe(gap, 2, &next);
    assert!(matches!(repaint.current, CurrentReadout::Compared(s, Ok(true)) if s.selection == selected));
    assert_eq!(repaint.last_local_match, Some(selected.frame(2)));
}

#[test]
fn fresh_readback_after_repaint_keeps_the_same_selected_layout() {
    use crate::{BootProjection, prepare_scanout_readback, publish_total_guest_scanout};
    use core::cell::Cell;
    use mrml_kernel::{
        CapabilitySpace, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
        IsolationServiceSpec, ObjectId, PixelFormat, Rights, TotalMicrovmClass,
        prepare_isolation_service_route,
    };

    let first = [1, 2, 3, 0, 4, 5, 6, 0, 7, 8, 9, 0, 10, 11, 12, 0];
    let repaint = [20, 19, 18, 0, 17, 16, 15, 0, 14, 13, 12, 0, 11, 10, 9, 0];
    let mut table =
        IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let spec = IsolationServiceSpec::new(
        ObjectId(1), ObjectId(2), 1, 1, 1, 1,
        TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
    ).unwrap();
    let route = prepare_isolation_service_route(&mut table, spec).unwrap()
        .commit(&mut table, Cell::new(Some(first.as_slice()))).unwrap();
    let selected = Selection {
        output: DisplayOutputIdentity::new(ObjectId(3), 1).unwrap(),
        mode: FramebufferLayout::new(16, 2, 2, 2, PixelFormat::RedGreenBlueReserved).unwrap(),
    };
    let mut caps = CapabilitySpace::<1>::new();
    let grant = caps.insert(selected.output.object(), Rights::CONTROL).unwrap();
    let paint = |output: &mut [u8]| {
        publish_total_guest_scanout(
            &table, &route, spec, &caps, grant, selected.output, selected.output,
            selected.mode, selected.mode, BootProjection::ExactTopLeft, Cell::get, output,
        ).unwrap();
    };
    let reads = Cell::new(0);
    let read = |previous: HostedReadout, number, output: &[u8]| {
        let sample = prepare_scanout_readback(
            &table, &route, spec, &caps, grant, selected.output, selected.output,
            selected.mode, selected.mode, |endpoint| {
                reads.set(reads.get() + 1);
                endpoint.get()
            },
        );
        previous.observe(selected.frame(number).readback(sample, output))
    };

    let mut output = [0xa5; 16];
    paint(&mut output);
    assert_eq!(output, first);
    let initial = read(HostedReadout::new(selected), 1, &output);

    route.endpoint().set(Some(&repaint));
    paint(&mut output);
    assert_eq!(output, repaint);
    let painted = read(initial, 2, &output);
    let unchanged = read(painted, 2, &output);
    assert_eq!(reads.get(), 3);
    assert_eq!(output, repaint);

    for (observation, number) in [(initial, 1), (painted, 2), (unchanged, 2)] {
        assert!(matches!(observation.current, CurrentReadout::Compared(s, Ok(true)) if s.selection == selected));
        assert_eq!(observation.last_local_match, Some(selected.frame(number)));
        assert_eq!(std::format!("{observation}"), std::format!(concat!(
            "selected 3@1 (2x2, stride 2 px, RedGreenBlueReserved, 16 B) frame {}",
            " | last local match 3@1 (2x2, stride 2 px, RedGreenBlueReserved, 16 B) frame {}",
            " | pixels match | installed submission unobserved"
        ), number, number));
    }
}


#[test]
fn delayed_comparison_cannot_replace_the_selected_generations_readout() {
    use crate::prepare_scanout_readback;
    use core::cell::Cell;
    use mrml_kernel::{
        CapabilitySpace, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
        IsolationServiceSpec, ObjectId, PixelFormat, Rights, TotalMicrovmClass,
        prepare_isolation_service_route,
    };

    let first = [2, 3, 5, 0];
    let repaint = [7, 11, 13, 0];
    let replacement = [17, 19, 23, 0];
    let mut admission =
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
    let route = prepare_isolation_service_route(&mut admission, spec)
        .unwrap()
        .commit(&mut admission, Cell::new(Some(first.as_slice())))
        .unwrap();
    let object = ObjectId(3);
    let mut caps = CapabilitySpace::<1>::new();
    let grant = caps.insert(object, Rights::CONTROL).unwrap();
    let old = Selection {
        output: DisplayOutputIdentity::new(object, 1).unwrap(),
        mode: FramebufferLayout::new(4, 1, 1, 1, PixelFormat::RedGreenBlueReserved).unwrap(),
    };
    let next = Selection {
        output: DisplayOutputIdentity::new(object, 2).unwrap(),
        ..old
    };
    let capture = |s: Selection| {
        prepare_scanout_readback(
            &admission,
            &route,
            spec,
            &caps,
            grant,
            s.output,
            s.output,
            s.mode,
            s.mode,
            Cell::get,
        )
        .unwrap()
    };

    for successor_already_matched in [false, true] {
        route.endpoint().set(Some(&first));
        let previous = HostedReadout::new(old).observe(old.frame(1).readback(Ok(capture(old)), &first));
        assert_eq!(previous.last_local_match, Some(old.frame(1)));
        route.endpoint().set(Some(&repaint));
        let late = capture(old);
        let late_at_comparison = capture(old);
        let absent = previous.selection_changed(None);
        assert_eq!(absent.observe(old.frame(2).readback(Ok(capture(old)), &repaint)), absent);

        route.endpoint().set(Some(&replacement));
        let awaiting = absent.selection_changed(Some(next));
        let selected = if successor_already_matched {
            awaiting.observe(next.frame(1).readback(Ok(capture(next)), &replacement))
        } else {
            awaiting
        };
        // First the old request finishes; then a retained sample is compared against
        // the new selection. Neither result belongs to the current generation.
        let reported = selected.observe(old.frame(2).readback(Ok(late), &repaint));
        assert_eq!(reported, selected);
        let reported = reported.observe(next.frame(1).readback(Ok(late_at_comparison), &repaint));
        assert_eq!(reported, selected);
        if successor_already_matched {
            assert_eq!(reported.current, CurrentReadout::Compared(next.frame(1), Ok(true)));
            assert_eq!(reported.last_local_match, Some(next.frame(1)));
        } else {
            assert_eq!(reported.current, CurrentReadout::Awaiting(next));
            assert_eq!(reported.last_local_match, Some(old.frame(1)));
        }
        let fresh = reported.observe(next.frame(1).readback(Ok(capture(next)), &replacement));
        assert_eq!(fresh.current, CurrentReadout::Compared(next.frame(1), Ok(true)));
        assert_eq!(fresh.last_local_match, Some(next.frame(1)));
    }
}

#[test]
fn late_same_generation_repaint_keeps_the_newest_local_match() {
    use crate::prepare_scanout_readback;
    use core::cell::Cell;
    use mrml_kernel::{
        CapabilitySpace, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
        IsolationServiceSpec, ObjectId, PixelFormat, Rights, TotalMicrovmClass,
        prepare_isolation_service_route,
    };

    let first = [3, 5, 7, 0];
    let second = [13, 17, 19, 0];
    let mut table = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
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
        .commit(&mut table, Cell::new(Some(first.as_slice())))
        .unwrap();
    let object = ObjectId(3);
    let mut caps = CapabilitySpace::<1>::new();
    let grant = caps.insert(object, Rights::CONTROL).unwrap();
    let selected = Selection {
        output: DisplayOutputIdentity::new(object, 7).unwrap(),
        mode: FramebufferLayout::new(4, 1, 1, 1, PixelFormat::RedGreenBlueReserved).unwrap(),
    };
    let prepare = || {
        prepare_scanout_readback(
            &table,
            &route,
            spec,
            &caps,
            grant,
            selected.output,
            selected.output,
            selected.mode,
            selected.mode,
            Cell::get,
        )
    };
    let a = selected.frame(10);
    let b = selected.frame(11);
    let c = selected.frame(12);
    // The paint producer assigns IDs before either readback is delivered.
    let older_match = a.readback(prepare(), &first);
    let older_difference = a.readback(prepare(), &second);
    let older_after_gap = a.readback(prepare(), &first);
    route.endpoint().set(Some(&second));
    let report = HostedReadout::new(selected).observe(b.readback(prepare(), &second));
    let expected = std::format!(
        "selected {b} | last local match {b} | pixels match | installed submission unobserved"
    );
    assert_eq!(std::format!("{report}"), expected);
    let late = report
        .selection_changed(Some(selected))
        .observe(older_difference);
    assert_eq!(late, report);
    assert_eq!(std::format!("{late}"), expected);

    // Even identical successive paint bytes are distinct local frames. A newer
    // comparison can differ while history still identifies the last verified frame.
    let different = late.observe(c.readback(prepare(), &first));
    assert_eq!(different.current, CurrentReadout::Compared(c, Ok(false)));
    let after_old_match = different.observe(older_match);
    assert_eq!(after_old_match, different);
    assert_eq!(
        std::format!("{after_old_match}"),
        std::format!(
            "selected {c} | last local match {b} | pixels differ | installed submission unobserved"
        )
    );
    let absent = after_old_match.selection_changed(None);
    let awaiting = absent.selection_changed(Some(selected));
    assert_eq!(awaiting.observe(older_after_gap), awaiting);
    let recovered = awaiting.observe(c.readback(prepare(), &second));
    assert_eq!(recovered.current, CurrentReadout::Compared(c, Ok(true)));
    assert_eq!(recovered.last_local_match, Some(c));
}

#[test]
fn replacement_match_survives_late_output_and_repaint_comparisons() {
    use crate::prepare_scanout_readback;
    use core::cell::Cell;
    use mrml_kernel::{
        CapabilitySpace, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
        IsolationServiceSpec, ObjectId, PixelFormat, Rights, TotalMicrovmClass,
        prepare_isolation_service_route,
    };

    let old_pixels = [3, 5, 7, 0];
    let first_paint = [11, 13, 17, 0];
    let second_paint = [19, 23, 29, 0];
    let mut admission =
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
    let route = prepare_isolation_service_route(&mut admission, spec)
        .unwrap()
        .commit(&mut admission, Cell::new(Some(old_pixels.as_slice())))
        .unwrap();
    let mut caps = CapabilitySpace::<2>::new();
    let old = Selection {
        output: DisplayOutputIdentity::new(ObjectId(3), 7).unwrap(),
        mode: FramebufferLayout::new(4, 1, 1, 1, PixelFormat::RedGreenBlueReserved).unwrap(),
    };
    let replacement = Selection {
        output: DisplayOutputIdentity::new(ObjectId(4), 8).unwrap(),
        mode: old.mode,
    };
    let old_control = caps.insert(old.output.object(), Rights::CONTROL).unwrap();
    let new_control = caps.insert(replacement.output.object(), Rights::CONTROL).unwrap();
    let capture = |s: Selection, control| {
        prepare_scanout_readback(
            &admission, &route, spec, &caps, control, s.output, s.output, s.mode, s.mode, Cell::get,
        )
        .unwrap()
    };

    let report = HostedReadout::new(old).observe(
        old.frame(40).readback(Ok(capture(old, old_control)), &old_pixels),
    );
    assert_eq!(report.last_local_match, Some(old.frame(40)));
    let late_output = old.frame(40).readback(Ok(capture(old, old_control)), &old_pixels);

    let awaiting = report.selection_changed(Some(replacement));
    assert_eq!(awaiting.current, CurrentReadout::Awaiting(replacement));
    assert_eq!(awaiting.last_local_match, Some(old.frame(40)));
    route.endpoint().set(Some(&first_paint));
    let late_repaint = replacement.frame(1).readback(Ok(capture(replacement, new_control)), &first_paint);
    route.endpoint().set(Some(&second_paint));
    let newest = replacement.frame(2);
    let mut report = awaiting.observe(newest.readback(Ok(capture(replacement, new_control)), &second_paint));

    let expected = concat!(
        "selected 4@8 (1x1, stride 1 px, RedGreenBlueReserved, 4 B) frame 2",
        " | last local match 4@8 (1x1, stride 1 px, RedGreenBlueReserved, 4 B) frame 2",
        " | pixels match | installed submission unobserved"
    );
    assert_eq!(std::format!("{report}"), expected);
    for delayed in [late_output, late_repaint] {
        report = report.observe(delayed);
        assert_eq!(report.current, CurrentReadout::Compared(newest, Ok(true)));
        assert_eq!(report.last_local_match, Some(newest));
        assert_eq!(std::format!("{report}"), expected);
    }
}

#[test]
fn retired_private_output_is_cleared_before_the_replacement_first_frame() {
    use mrml_kernel::{
        CapabilitySpace, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
        IsolationServiceSpec, ObjectId, PixelFormat, Rights, TotalMicrovmClass,
        prepare_isolation_service_route,
    };

    let mut admission =
        IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let spec = IsolationServiceSpec::new(
        ObjectId(1), ObjectId(2), 1, 1, 1, 1,
        TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
    ).unwrap();
    let route = prepare_isolation_service_route(&mut admission, spec).unwrap()
        .commit(&mut admission, ()).unwrap();
    let object = ObjectId(3);
    let mut caps = CapabilitySpace::<1>::new();
    let control = caps.insert(object, Rights::CONTROL).unwrap();
    let rgb = PixelFormat::RedGreenBlueReserved;
    let source = FramebufferLayout::new(8, 1, 2, 1, rgb).unwrap();
    let output = FramebufferLayout::new(20, 1, 2, 2, PixelFormat::BlueGreenRedReserved).unwrap();
    let old = Selection::new(DisplayOutputIdentity::new(object, 1).unwrap(), output);
    let next = Selection::new(DisplayOutputIdentity::new(object, 2).unwrap(), output);
    let mut state = HostedReadout::new(old);
    let mut allocation = [0xa5; 22];
    let dest = &mut allocation[1..21];
    let publish = |state: &mut HostedReadout, frame: LocalFrame, pixels: &[u8], dest: &mut [u8]| {
        let sample = state.publish_frame(frame, frame.selection, &admission, &route, spec, &caps,
            control, source, pixels, dest).unwrap();
        assert_eq!(state.compare(frame, sample, dest), Some(Ok(true)));
    };

    publish(&mut state, old.frame(5), &[1, 2, 3, 0, 4, 5, 6, 0], dest);
    assert_eq!(&dest[..4], &[3, 2, 1, 0]);
    assert_eq!(&dest[8..12], &[6, 5, 4, 0]);
    let old_bytes = dest.to_vec();
    assert_eq!(state.retire_private_output(old, Some(old), dest), Ok(false));
    assert_eq!(&*dest, old_bytes.as_slice());
    assert_eq!(state.retire_private_output(old, Some(next), dest), Ok(true));
    assert_eq!(&*dest, &[0; 20]);
    assert_eq!(state.current, CurrentReadout::Awaiting(next));
    assert_eq!(state.last_local_match, Some(old.frame(5)));

    publish(&mut state, next.frame(1), &[7, 8, 9, 0, 10, 11, 12, 0], dest);
    assert_eq!(state.retire_private_output(old, None, dest), Ok(false));
    assert_eq!(state.current, CurrentReadout::Compared(next.frame(1), Ok(true)));
    assert_eq!(&*dest, &[9, 8, 7, 0, 0, 0, 0, 0, 12, 11, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(state.retire_private_output(next, None, dest), Ok(true));
    assert_eq!(state.retire_private_output(next, None, dest), Ok(false));
    assert_eq!(&*dest, &[0; 20]);
    assert_eq!(state.current, CurrentReadout::NoSelection);
    assert_eq!(state.last_local_match, Some(next.frame(1)));
    assert!(std::format!("{state}").ends_with("no current comparison | installed submission unobserved"));
    assert_eq!((allocation[0], allocation[21]), (0xa5, 0xa5));
}
