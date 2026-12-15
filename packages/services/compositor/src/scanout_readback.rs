//! Read-only full-mode comparison of two owner-supplied immutable snapshots.
use super::{
    BootScanoutError, Capability, CapabilitySpace, DisplayOutputIdentity, FramebufferError,
    FramebufferLayout, IsolationAdmissionTable, IsolationServiceSpec, RoutedIsolationService,
    output_pixel, validate_output, validate_route,
};

/// Metadata for publishing and then comparing one complete, unscaled virtual output.
/// Constructing a plan does not resolve a buffer, reserve memory or authorize a capture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FullModeSurfacePlan {
    selected: DisplayOutputIdentity,
    source: FramebufferLayout,
    output: FramebufferLayout,
}

impl FullModeSurfacePlan {
    /// Check the proposed views, including any padding and allocation tails in their layouts.
    pub fn new(
        selected: DisplayOutputIdentity,
        source: FramebufferLayout,
        source_bytes: usize,
        output: FramebufferLayout,
        output_bytes: usize,
    ) -> Result<Self, BootScanoutError> {
        check_full_extent(source, output)?;
        if source_bytes != source.byte_length() as usize
            || output_bytes != output.byte_length() as usize
        {
            return Err(BootScanoutError::Framebuffer(
                FramebufferError::InvalidLength,
            ));
        }
        Ok(Self {
            selected,
            source,
            output,
        })
    }

    /// Publish into the owner's private output and retain the very same source snapshot
    /// for a one-use comparison. Runtime route, selection, grant and lengths are rechecked.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_for_readback<'a, E, const N: usize, const D: usize>(
        &self,
        admission: &'a IsolationAdmissionTable<D>,
        route: &'a RoutedIsolationService<E>,
        expected: IsolationServiceSpec,
        capabilities: &'a CapabilitySpace<N>,
        control: Capability,
        current: DisplayOutputIdentity,
        capture: impl FnOnce(&E) -> Option<&'a [u8]>,
        destination: &mut [u8],
    ) -> Result<PreparedScanoutReadback<'a>, BootScanoutError> {
        if destination.len() != self.output.byte_length() as usize {
            return Err(BootScanoutError::Framebuffer(
                FramebufferError::InvalidLength,
            ));
        }
        let sample = prepare_scanout_readback(
            admission,
            route,
            expected,
            capabilities,
            control,
            self.selected,
            current,
            self.source,
            self.output,
            capture,
        )?;
        super::copy_visible_pixels(self.source, sample.frame, self.output, destination)?;
        Ok(sample)
    }
}

fn check_full_extent(
    source: FramebufferLayout,
    output: FramebufferLayout,
) -> Result<(), BootScanoutError> {
    if (source.width(), source.height()) != (output.width(), output.height()) {
        return Err(BootScanoutError::Framebuffer(
            FramebufferError::InvalidDimensions,
        ));
    }
    Ok(())
}

/// One comparison while the admission and grant tables remain borrowed.
#[must_use]
pub struct PreparedScanoutReadback<'a> {
    frame: &'a [u8],
    source: FramebufferLayout,
    output: FramebufferLayout,
    identity: DisplayOutputIdentity,
}

/// Bind the capture to the admitted endpoint and the owner's selected output.
/// The visible dimensions must agree; source and output pitches and formats may differ.
#[allow(clippy::too_many_arguments)]
pub fn prepare_scanout_readback<'a, E, const N: usize, const D: usize>(
    admission: &'a IsolationAdmissionTable<D>,
    route: &'a RoutedIsolationService<E>,
    expected: IsolationServiceSpec,
    capabilities: &'a CapabilitySpace<N>,
    control: Capability,
    binding: DisplayOutputIdentity,
    current: DisplayOutputIdentity,
    source: FramebufferLayout,
    output: FramebufferLayout,
    capture: impl FnOnce(&E) -> Option<&'a [u8]>,
) -> Result<PreparedScanoutReadback<'a>, BootScanoutError> {
    validate_route(admission, route, expected)?;
    validate_output(capabilities, control, binding, current)?;
    check_full_extent(source, output)?;
    let frame = capture(route.endpoint()).ok_or(BootScanoutError::CaptureUnavailable)?;
    if frame.len() != source.byte_length() as usize {
        return Err(BootScanoutError::Framebuffer(
            FramebufferError::InvalidLength,
        ));
    }
    Ok(PreparedScanoutReadback {
        frame,
        source,
        output,
        identity: current,
    })
}

impl PreparedScanoutReadback<'_> {
    /// Identity stamped on this prepared capture.
    pub fn output_identity(&self) -> DisplayOutputIdentity {
        self.identity
    }

    /// Layout of the immutable captured bytes, including original pitch and packing.
    pub fn source_layout(&self) -> FramebufferLayout {
        self.source
    }

    /// Compare canonical visible pixels in a private snapshot. Row padding and
    /// spare allocation bytes carry no image data. Success conveys no ownership.
    pub fn matches(
        self,
        current: DisplayOutputIdentity,
        layout: FramebufferLayout,
        observed: &[u8],
    ) -> Result<bool, BootScanoutError> {
        self.matches_region(current, layout, observed, 0..layout.width(), 0..layout.height())
    }

    /// Compare a nonempty rectangle in two complete snapshots. Coordinates are
    /// half-open ranges in visible output pixels. A match applies only to that rectangle.
    pub fn matches_region(
        self,
        current: DisplayOutputIdentity,
        layout: FramebufferLayout,
        observed: &[u8],
        columns: core::ops::Range<u32>,
        rows: core::ops::Range<u32>,
    ) -> Result<bool, BootScanoutError> {
        if self.identity != current || self.output != layout {
            return Err(BootScanoutError::StaleOutput);
        }
        if observed.len() != layout.byte_length() as usize {
            return Err(BootScanoutError::Framebuffer(
                FramebufferError::InvalidLength,
            ));
        }
        if columns.is_empty() || rows.is_empty()
            || columns.end > layout.width() || rows.end > layout.height()
        {
            return Err(BootScanoutError::Framebuffer(FramebufferError::OutOfBounds));
        }
        let visible = columns.start as usize * 4..columns.end as usize * 4;
        let swap = self.source.format() != layout.format();
        let mut selected_rows = self
            .frame
            .chunks_exact(self.source.stride() as usize * 4)
            .zip(observed.chunks_exact(layout.stride() as usize * 4))
            .skip(rows.start as usize)
            .take((rows.end - rows.start) as usize);
        Ok(selected_rows.all(|(src, dst)| {
            src[visible.clone()]
                .chunks_exact(4)
                .zip(dst[visible.clone()].chunks_exact(4))
                .all(|(pixel, observed)| output_pixel(pixel, swap) == observed)
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_kernel::{
        IsolationMode, IsolationPlacement, ObjectId, PixelFormat, Rights, TotalMicrovmClass,
        prepare_isolation_service_route,
    };

    #[test]
    fn readback_after_readmission_waits_for_the_successors_frame_and_repaint() {
        use crate::{BootProjection, publish_total_guest_scanout};
        use core::cell::Cell;

        const PREVIOUS: &[u8] = &[1, 2, 3, 0, 4, 5, 6, 0];
        const FIRST: &[u8] = &[1, 2, 3, 0, 7, 8, 9, 0];
        const REPAINT: &[u8] = &[9, 8, 7, 0, 7, 8, 9, 0];
        type Capture<'a> = Cell<Option<&'a [u8]>>;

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
        let output = DisplayOutputIdentity::new(ObjectId(3), 1).unwrap();
        let mut caps = CapabilitySpace::<1>::new();
        let grant = caps.insert(output.object(), Rights::CONTROL).unwrap();
        let mode = FramebufferLayout::new(8, 2, 1, 2, PixelFormat::RedGreenBlueReserved).unwrap();
        let publish = |table: &IsolationAdmissionTable<1>,
                       route: &RoutedIsolationService<Capture<'_>>,
                       pixels: &mut [u8]| {
            publish_total_guest_scanout(
                table,
                route,
                spec,
                &caps,
                grant,
                output,
                output,
                mode,
                mode,
                BootProjection::ExactTopLeft,
                Cell::get,
                pixels,
            )
        };

        let old = prepare_isolation_service_route(&mut table, spec)
            .unwrap()
            .commit(&mut table, Capture::new(Some(PREVIOUS)))
            .unwrap();
        let mut observed = [0; 8];
        publish(&table, &old, &mut observed).unwrap();
        assert_eq!(observed, PREVIOUS);

        table.retire(old.domain()).unwrap();
        let successor = prepare_isolation_service_route(&mut table, spec)
            .unwrap()
            .commit(&mut table, Capture::new(None))
            .unwrap();
        assert!(!old.is_live_in(&table));
        assert!(successor.is_live_in(&table));
        let prepare = || {
            prepare_scanout_readback(
                &table,
                &successor,
                spec,
                &caps,
                grant,
                output,
                output,
                mode,
                mode,
                Cell::get,
            )
        };
        assert!(matches!(
            prepare(),
            Err(BootScanoutError::CaptureUnavailable)
        ));
        assert_eq!(
            publish(&table, &successor, &mut observed),
            Err(BootScanoutError::CaptureUnavailable)
        );
        assert_eq!(observed, PREVIOUS);

        // The selected mode and output stay fixed. Only the new endpoint supplies frames.
        for image in [FIRST, REPAINT] {
            successor.endpoint().set(Some(image));
            assert_eq!(
                prepare().unwrap().matches(output, mode, &observed),
                Ok(false)
            );
            publish(&table, &successor, &mut observed).unwrap();
            assert_eq!(observed, image);
            assert_eq!(
                prepare().unwrap().matches(output, mode, &observed),
                Ok(true)
            );
        }
    }

    #[test]
    fn admitted_snapshot_checks_each_visible_pixel_for_the_selected_mode() {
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
            .commit(&mut table, 17)
            .unwrap();
        let id = DisplayOutputIdentity::new(ObjectId(3), 1).unwrap();
        let mut caps = CapabilitySpace::<1>::new();
        let grant = caps.insert(id.object(), Rights::CONTROL).unwrap();
        let rgb = PixelFormat::RedGreenBlueReserved;
        let bgr = PixelFormat::BlueGreenRedReserved;
        let source = FramebufferLayout::new(8, 1, 2, 1, rgb).unwrap();
        let output = FramebufferLayout::new(20, 1, 2, 2, bgr).unwrap();
        let pixels = [1, 2, 3, 77, 4, 5, 6, 88];
        let mut observed = [99; 20];
        observed[..4].copy_from_slice(&[3, 2, 1, 0]);
        observed[8..12].copy_from_slice(&[6, 5, 4, 0]);
        let prepare = || {
            prepare_scanout_readback(
                &table,
                &route,
                spec,
                &caps,
                grant,
                id,
                id,
                source,
                output,
                |endpoint| {
                    assert_eq!(*endpoint, 17);
                    Some(&pixels)
                },
            )
            .unwrap()
        };
        assert_eq!(prepare().matches(id, output, &observed), Ok(true));
        let changed = FramebufferLayout::new(20, 1, 2, 1, bgr).unwrap();
        assert_eq!(
            prepare().matches(id, changed, &observed),
            Err(BootScanoutError::StaleOutput)
        );
        let next = DisplayOutputIdentity::new(id.object(), 2).unwrap();
        assert_eq!(
            prepare().matches(next, output, &observed),
            Err(BootScanoutError::StaleOutput)
        );
        assert_eq!(
            prepare().matches(id, output, &observed[..16]),
            Err(BootScanoutError::Framebuffer(
                FramebufferError::InvalidLength
            ))
        );
        observed[10] ^= 1;
        assert_eq!(prepare().matches(id, output, &observed), Ok(false));
        let wider = FramebufferLayout::new(20, 2, 2, 2, bgr).unwrap();
        assert!(matches!(
            prepare_scanout_readback(
                &table,
                &route,
                spec,
                &caps,
                grant,
                id,
                id,
                source,
                wider,
                |_| panic!("capture for incompatible geometry")
            ),
            Err(BootScanoutError::Framebuffer(
                FramebufferError::InvalidDimensions
            ))
        ));
        assert!(matches!(
            prepare_scanout_readback(
                &table,
                &route,
                spec,
                &caps,
                grant,
                id,
                id,
                source,
                output,
                |_| Some(&pixels[..4])
            ),
            Err(BootScanoutError::Framebuffer(
                FramebufferError::InvalidLength
            ))
        ));
        caps.revoke(grant).unwrap();
        assert!(matches!(
            prepare_scanout_readback(
                &table,
                &route,
                spec,
                &caps,
                grant,
                id,
                id,
                source,
                output,
                |_| panic!("capture after withdrawal")
            ),
            Err(BootScanoutError::WrongAuthority)
        ));
    }

    #[test]
    fn full_mode_surface_plan_publishes_and_compares_one_snapshot() {
        use core::cell::Cell;

        let pixels = [
            1, 2, 3, 90, 4, 5, 6, 91, 70, 71, 72, 73, 8, 9, 10, 92, 80, 81, 82, 83, 84, 85, 86, 87,
            88,
        ];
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
            .commit(&mut admission, &pixels)
            .unwrap();
        let output_id = DisplayOutputIdentity::new(ObjectId(3), 7).unwrap();
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(output_id.object(), Rights::CONTROL).unwrap();
        for (stride, source_len, out_stride, out_len, output_format, expected) in [
            (
                1,
                8,
                1,
                8,
                PixelFormat::RedGreenBlueReserved,
                &[1, 2, 3, 0, 4, 5, 6, 0][..],
            ),
            (
                3,
                25,
                2,
                17,
                PixelFormat::BlueGreenRedReserved,
                &[3, 2, 1, 0, 55, 55, 55, 55, 10, 9, 8, 0, 55, 55, 55, 55, 55][..],
            ),
        ] {
            let source =
                FramebufferLayout::new(source_len, 1, 2, stride, PixelFormat::RedGreenBlueReserved)
                    .unwrap();
            let output = FramebufferLayout::new(out_len, 1, 2, out_stride, output_format).unwrap();
            let plan = FullModeSurfacePlan::new(
                output_id,
                source,
                source_len as usize,
                output,
                out_len as usize,
            )
            .unwrap();
            let captures = Cell::new(0);
            let mut storage = [55; 18];
            let sample = plan
                .publish_for_readback(
                    &admission,
                    &route,
                    spec,
                    &caps,
                    control,
                    output_id,
                    |bytes| {
                        captures.set(captures.get() + 1);
                        Some(&bytes[..source_len as usize])
                    },
                    &mut storage[..out_len as usize],
                )
                .unwrap();
            assert_eq!(&storage[..out_len as usize], expected);
            assert_eq!(
                sample.matches(output_id, output, &storage[..out_len as usize]),
                Ok(true)
            );
            assert_eq!(captures.get(), 1);
            assert_eq!(storage[out_len as usize], 55);

            // The ordinary publication adapter must produce the same complete output view.
            let mut ordinary = [55; 18];
            crate::publish_total_guest_scanout(
                &admission,
                &route,
                spec,
                &caps,
                control,
                output_id,
                output_id,
                source,
                output,
                crate::BootProjection::ExactTopLeft,
                |bytes| Some(&bytes[..source_len as usize]),
                &mut ordinary[..out_len as usize],
            )
            .unwrap();
            assert_eq!(ordinary, storage);

            let successor = DisplayOutputIdentity::new(output_id.object(), 8).unwrap();
            let before = storage;
            assert!(matches!(
                plan.publish_for_readback(
                    &admission,
                    &route,
                    spec,
                    &caps,
                    control,
                    successor,
                    |_| panic!("a replacement selection requires a new plan"),
                    &mut storage[..out_len as usize],
                ),
                Err(BootScanoutError::StaleOutput)
            ));
            assert_eq!(storage, before);
        }
    }

    #[test]
    fn full_mode_surface_plan_requires_a_common_extent_and_exact_views() {
        let id = DisplayOutputIdentity::new(ObjectId(3), 7).unwrap();
        let format = PixelFormat::RedGreenBlueReserved;
        let small = FramebufferLayout::new(8, 1, 2, 1, format).unwrap();
        let wide = FramebufferLayout::new(16, 2, 2, 2, format).unwrap();
        assert_eq!(
            FullModeSurfacePlan::new(id, small, 8, wide, 16),
            Err(BootScanoutError::Framebuffer(
                FramebufferError::InvalidDimensions
            ))
        );
        for (source_bytes, output_bytes) in [(12, 16), (16, 12), (16, 20)] {
            assert_eq!(
                FullModeSurfacePlan::new(id, wide, source_bytes, wide, output_bytes),
                Err(BootScanoutError::Framebuffer(
                    FramebufferError::InvalidLength
                ))
            );
        }
    }

    #[test]
    fn unequal_pitches_compare_only_visible_pixels_in_both_channel_orders() {
        // Two literal encodings of the same four colors, independent of output_pixel.
        let formats = [
            (
                PixelFormat::RedGreenBlueReserved,
                [[1, 2, 3, 0, 4, 5, 6, 0], [7, 8, 9, 0, 10, 11, 12, 0]],
            ),
            (
                PixelFormat::BlueGreenRedReserved,
                [[3, 2, 1, 0, 6, 5, 4, 0], [9, 8, 7, 0, 12, 11, 10, 0]],
            ),
        ];
        let id = DisplayOutputIdentity::new(ObjectId(3), 1).unwrap();
        for (source_format, source_rows) in formats {
            let source = FramebufferLayout::new(24, 2, 2, 3, source_format).unwrap();
            let mut pixels = [0xa5; 24];
            for (row, colors) in pixels.chunks_exact_mut(12).zip(source_rows) {
                row[..8].copy_from_slice(&colors);
            }
            for (output_format, output_rows) in formats {
                let output = FramebufferLayout::new(32, 2, 2, 4, output_format).unwrap();
                let mut observed = [0x5a; 32];
                for (row, colors) in observed.chunks_exact_mut(16).zip(output_rows) {
                    row[..8].copy_from_slice(&colors);
                }
                let compare = |frame: &[u8], snapshot: &[u8]| {
                    PreparedScanoutReadback {
                        frame,
                        source,
                        output,
                        identity: id,
                    }
                    .matches(id, output, snapshot)
                    .unwrap()
                };
                assert!(compare(&pixels, &observed));

                let mut changed_padding = pixels;
                for row in changed_padding.chunks_exact_mut(12) {
                    row[8..].fill(0xff);
                }
                assert!(compare(&changed_padding, &observed));
                for offset in 0..observed.len() {
                    let mut changed = observed;
                    changed[offset] ^= 1;
                    let is_padding = offset % 16 >= 8;
                    assert_eq!(
                        compare(&pixels, &changed),
                        is_padding,
                        "{source_format:?} to {output_format:?}, output byte {offset}"
                    );
                }
            }
        }
    }

    #[test]
    fn identical_pixels_across_output_selections_require_a_current_readback() {
        use crate::{BootProjection, publish_total_guest_scanout};
        use core::cell::Cell;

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
        let frames = [[3, 5, 7, 0, 11, 13, 17, 0]; 3];
        let route = prepare_isolation_service_route(&mut admission, spec)
            .unwrap()
            .commit(&mut admission, Cell::new(None::<&[u8]>))
            .unwrap();
        let object = ObjectId(3);
        let mut caps = CapabilitySpace::<1>::new();
        let grant = caps.insert(object, Rights::CONTROL).unwrap();
        let format = PixelFormat::RedGreenBlueReserved;
        let wide = FramebufferLayout::new(8, 2, 1, 2, format).unwrap();
        let tall = FramebufferLayout::new(8, 1, 2, 1, format).unwrap();
        let mut previous: Option<PreparedScanoutReadback<'_>> = None;
        let mut pixels = [0; 8];
        for ((generation, mode), frame) in
            [(1, wide), (2, wide), (3, tall)].into_iter().zip(&frames)
        {
            let selected = DisplayOutputIdentity::new(object, generation).unwrap();
            let prepare = || {
                prepare_scanout_readback(
                    &admission,
                    &route,
                    spec,
                    &caps,
                    grant,
                    selected,
                    selected,
                    mode,
                    mode,
                    Cell::get,
                )
            };
            let publish = |out: &mut [u8]| {
                publish_total_guest_scanout(
                    &admission,
                    &route,
                    spec,
                    &caps,
                    grant,
                    selected,
                    selected,
                    mode,
                    mode,
                    BootProjection::ExactTopLeft,
                    Cell::get,
                    out,
                )
            };

            // The fixture supplies the selection and explicitly reports no current capture.
            route.endpoint().set(None);
            if let Some(old) = previous.take() {
                assert_eq!(&pixels, frame);
                assert_eq!(
                    old.matches(selected, mode, &pixels),
                    Err(BootScanoutError::StaleOutput)
                );
            }
            let retained = pixels;
            assert!(matches!(
                prepare(),
                Err(BootScanoutError::CaptureUnavailable)
            ));
            assert_eq!(
                publish(&mut pixels),
                Err(BootScanoutError::CaptureUnavailable)
            );
            assert_eq!(pixels, retained);

            route.endpoint().set(Some(frame));
            pixels.fill(0xff);
            publish(&mut pixels).unwrap();
            assert_eq!(&pixels, frame);
            assert_eq!(
                prepare().unwrap().matches(selected, mode, &pixels),
                Ok(true)
            );
            previous = Some(prepare().unwrap());
        }
    }

    #[test]
    fn resized_destination_waits_for_a_complete_black_frame() {
        extern crate std;
        use crate::{BootProjection, publish_total_guest_scanout};
        use core::cell::Cell;

        let format = PixelFormat::RedGreenBlueReserved;
        let small = FramebufferLayout::new(320 * 200 * 4, 320, 200, 320, format).unwrap();
        let large = FramebufferLayout::new(640 * 480 * 4, 640, 480, 640, format).unwrap();
        let first = [3_u8, 5, 7, 0].repeat(320 * 200);
        let black = std::vec![0_u8; 640 * 480 * 4];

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
        let old = DisplayOutputIdentity::new(object, 1).unwrap();
        let current = DisplayOutputIdentity::new(object, 2).unwrap();
        let publish = |selected, layout, destination: &mut [u8]| {
            publish_total_guest_scanout(
                &admission, &route, spec, &caps, grant, selected, selected, layout, layout,
                BootProjection::ExactTopLeft, Cell::get, destination,
            )
        };

        let mut destination = std::vec![0xa5; first.len()];
        publish(old, small, &mut destination).unwrap();
        assert!(destination == first);
        destination.resize(black.len(), 0xa5);
        route.endpoint().set(None);
        assert_eq!(
            publish(current, large, &mut destination),
            Err(BootScanoutError::CaptureUnavailable)
        );
        assert!(destination[..first.len()] == first[..]);
        assert!(destination[first.len()..].iter().all(|&byte| byte == 0xa5));

        route.endpoint().set(Some(black.as_slice()));
        publish(current, large, &mut destination).unwrap();
        assert!(destination.iter().all(|&byte| byte == 0));
        let readback = prepare_scanout_readback(
            &admission, &route, spec, &caps, grant, current, current, large, large, Cell::get,
        )
        .unwrap();
        assert_eq!(readback.matches(current, large, &destination), Ok(true));
    }
}
