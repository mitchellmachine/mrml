//! A hosted diagnostic reader for the public compositor readback API.
extern crate std;

use crate::{BootScanoutError, PreparedScanoutReadback};
use core::fmt;
use mrml_kernel::{DisplayOutputIdentity, FramebufferLayout};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Selection {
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

enum CurrentReadout {
    NoSelection,
    Awaiting(Selection),
    Compared(Selection, Result<bool, BootScanoutError>),
}

struct HostedReadout {
    current: CurrentReadout,
    last_local_match: Option<Selection>,
}

impl HostedReadout {
    // The caller supplies a selection snapshot. Reading it cannot request a capture.
    fn selection_changed(&self, selected: Option<Selection>) -> Self {
        Self {
            current: selected.map_or(CurrentReadout::NoSelection, CurrentReadout::Awaiting),
            last_local_match: self.last_local_match,
        }
    }
    fn observe(
        previous: Option<&Self>,
        selected: Selection,
        prepared: Result<PreparedScanoutReadback<'_>, BootScanoutError>,
        private_image: &[u8],
    ) -> Self {
        let comparison = prepared
            .and_then(|sample| sample.matches(selected.output, selected.mode, private_image));
        let last_local_match = if comparison == Ok(true) {
            Some(selected)
        } else {
            previous.and_then(|record| record.last_local_match)
        };
        Self {
            current: CurrentReadout::Compared(selected, comparison),
            last_local_match,
        }
    }
}

impl fmt::Display for HostedReadout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.current {
            CurrentReadout::NoSelection => f.write_str("selected none")?,
            CurrentReadout::Awaiting(s) | CurrentReadout::Compared(s, _) => {
                write!(f, "selected {s}")?
            }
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
    let previous = HostedReadout::observe(None, wide, prepare(wide), &pixels);
    let changed = HostedReadout::observe(Some(&previous), tall, prepare(tall), &[0; 8]);
    assert_eq!(changed.last_local_match, Some(wide));
    assert_eq!(
        std::format!("{changed}"),
        "selected 3@2 (1x2, stride 1 px, RedGreenBlueReserved, 8 B) | last local match 3@1 (2x1, stride 2 px, RedGreenBlueReserved, 8 B) | pixels differ | installed submission unobserved"
    );

    let matched = HostedReadout::observe(Some(&changed), tall, prepare(tall), &pixels);
    assert_eq!(matched.last_local_match, Some(tall));
    assert_eq!(
        std::format!("{matched}"),
        "selected 3@2 (1x2, stride 1 px, RedGreenBlueReserved, 8 B) | last local match 3@2 (1x2, stride 1 px, RedGreenBlueReserved, 8 B) | pixels match | installed submission unobserved"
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

    let previous = HostedReadout::observe(None, packed, prepare(packed), &rgb);
    route.endpoint().set(None);
    let pending = HostedReadout::observe(Some(&previous), padded, prepare(padded), &rgb);
    assert_eq!(
        std::format!("{pending}"),
        concat!(
            "selected 3@2 (1x2, stride 2 px, BlueGreenRedReserved, 16 B) | ",
            "last local match 3@1 (1x2, stride 1 px, RedGreenBlueReserved, 8 B) | ",
            "CaptureUnavailable | installed submission unobserved"
        )
    );

    route.endpoint().set(Some(&rgb));
    let bgr = [7, 5, 3, 0, 0, 0, 0, 0, 17, 13, 11, 0, 0, 0, 0, 0];
    let matched = HostedReadout::observe(Some(&pending), padded, prepare(padded), &bgr);
    assert!(matches!(
        matched.current,
        CurrentReadout::Compared(_, Ok(true))
    ));
    assert_eq!(matched.last_local_match, Some(padded));
    assert_eq!(pending.last_local_match, Some(packed));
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

    let matched = HostedReadout::observe(None, old, prepare(old), &pixels);
    let absent = matched.selection_changed(None);
    let awaiting = absent.selection_changed(Some(next));
    for _ in 0..2 {
        assert_eq!(
            std::format!("{absent}"),
            concat!(
                "selected none | last local match 3@7 (1x1, stride 1 px, RedGreenBlueReserved, 4 B)",
                " | no current comparison | installed submission unobserved"
            )
        );
        assert_eq!(
            std::format!("{awaiting}"),
            concat!(
                "selected 3@8 (1x1, stride 1 px, RedGreenBlueReserved, 4 B)",
                " | last local match 3@7 (1x1, stride 1 px, RedGreenBlueReserved, 4 B)",
                " | awaiting comparison | installed submission unobserved"
            )
        );
    }
    assert_eq!(calls.get(), 1);
    assert!(route.is_live_in(&admission));
    let compared = HostedReadout::observe(Some(&awaiting), next, prepare(next), &pixels);
    assert_eq!(calls.get(), 2);
    assert_eq!(compared.last_local_match, Some(next));
    assert_eq!(awaiting.last_local_match, Some(old));

    // The same absence can instead be followed by a different selected geometry.
    route.endpoint().set(None);
    let wide = Selection {
        output: DisplayOutputIdentity::new(object, 9).unwrap(),
        mode: FramebufferLayout::new(8, 2, 1, 2, PixelFormat::RedGreenBlueReserved).unwrap(),
    };
    let waiting = absent.selection_changed(Some(wide));
    assert!(matches!(waiting.current, CurrentReadout::Awaiting(s) if s == wide));
    assert_eq!(waiting.last_local_match, Some(old));
    let gap = HostedReadout::observe(Some(&waiting), wide, prepare(wide), &pixels);
    assert!(matches!(gap.current,
        CurrentReadout::Compared(s, Err(BootScanoutError::CaptureUnavailable)) if s == wide
    ));
    assert_eq!(gap.last_local_match, Some(old));

    route.endpoint().set(Some(&wide_pixels));
    let recovered = HostedReadout::observe(Some(&gap), wide, prepare(wide), &wide_pixels);
    assert!(matches!(recovered.current, CurrentReadout::Compared(s, Ok(true)) if s == wide));
    assert_eq!(recovered.last_local_match, Some(wide));
    assert_eq!(gap.last_local_match, Some(old));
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

    let prepared = prepare_scanout_readback(
        &admission, &route, spec, &caps, control, selected, selected, source, output,
        |endpoint| Some(endpoint.as_slice()),
    ).unwrap();
    assert_eq!(prepared.matches(selected, output, &observed), Ok(true));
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
    let observe = |previous: Option<&HostedReadout>, snapshot: &[u8]| {
        let prepared = prepare_scanout_readback(
            &admission, &route, spec, &caps, control, selected.output, selected.output,
            selected.mode, selected.mode, Cell::get,
        );
        HostedReadout::observe(previous, selected, prepared, snapshot)
    };
    let before = observe(None, &first);
    assert!(matches!(before.current, CurrentReadout::Compared(s, Ok(true)) if s == selected));

    route.endpoint().set(None);
    let gap = observe(Some(&before), &first);
    assert!(matches!(gap.current,
        CurrentReadout::Compared(s, Err(BootScanoutError::CaptureUnavailable)) if s == selected
    ));
    assert_eq!(gap.last_local_match, Some(selected));

    route.endpoint().set(Some(&next));
    let repaint = observe(Some(&gap), &next);
    assert!(matches!(repaint.current, CurrentReadout::Compared(s, Ok(true)) if s == selected));
    assert_eq!(repaint.last_local_match, Some(selected));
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
    let read = |previous: Option<&HostedReadout>, output: &[u8]| {
        let sample = prepare_scanout_readback(
            &table, &route, spec, &caps, grant, selected.output, selected.output,
            selected.mode, selected.mode, |endpoint| {
                reads.set(reads.get() + 1);
                endpoint.get()
            },
        );
        HostedReadout::observe(previous, selected, sample, output)
    };

    let mut output = [0xa5; 16];
    paint(&mut output);
    assert_eq!(output, first);
    let initial = read(None, &output);

    route.endpoint().set(Some(&repaint));
    paint(&mut output);
    assert_eq!(output, repaint);
    let painted = read(Some(&initial), &output);
    let unchanged = read(Some(&painted), &output);
    assert_eq!(reads.get(), 3);
    assert_eq!(output, repaint);

    for observation in [initial, painted, unchanged] {
        assert!(matches!(observation.current, CurrentReadout::Compared(s, Ok(true)) if s == selected));
        assert_eq!(observation.last_local_match, Some(selected));
        assert_eq!(std::format!("{observation}"), concat!(
            "selected 3@1 (2x2, stride 2 px, RedGreenBlueReserved, 16 B)",
            " | last local match 3@1 (2x2, stride 2 px, RedGreenBlueReserved, 16 B)",
            " | pixels match | installed submission unobserved"
        ));
    }
}
