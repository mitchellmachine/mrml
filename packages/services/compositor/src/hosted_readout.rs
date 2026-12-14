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
            "{}@{} ({}x{})",
            self.output.object().0,
            self.output.generation(),
            self.mode.width(),
            self.mode.height()
        )
    }
}

struct HostedReadout {
    selected: Selection,
    last_local_match: Option<Selection>,
    comparison: Result<bool, BootScanoutError>,
}

impl HostedReadout {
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
            selected,
            last_local_match,
            comparison,
        }
    }
}

impl fmt::Display for HostedReadout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "selected {} | last local match ", self.selected)?;
        match self.last_local_match {
            Some(selection) => write!(f, "{selection}")?,
            None => f.write_str("none")?,
        }
        match self.comparison {
            Ok(true) => f.write_str(" | pixels match")?,
            Ok(false) => f.write_str(" | pixels differ")?,
            Err(reason) => write!(f, " | {reason:?}")?,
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
        "selected 3@2 (1x2) | last local match 3@1 (2x1) | pixels differ | installed submission unobserved"
    );

    let matched = HostedReadout::observe(Some(&changed), tall, prepare(tall), &pixels);
    assert_eq!(matched.last_local_match, Some(tall));
    assert_eq!(
        std::format!("{matched}"),
        "selected 3@2 (1x2) | last local match 3@2 (1x2) | pixels match | installed submission unobserved"
    );
}
