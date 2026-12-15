//! Boot scanout rendering performed by the compositor, not the kernel.
use mrml_kernel::{
    Capability, CapabilitySpace, Color, DisplayOutputIdentity, FramebufferError, FramebufferLayout,
    FramebufferSurface, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
    IsolationServiceSpec, Rights, RoutedIsolationService, TotalMicrovmClass,
};

#[path = "scanout_readback.rs"]
mod readback;
pub use readback::{FullModeSurfacePlan, PreparedScanoutReadback, prepare_scanout_readback};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootScanoutError {
    InvalidRoute,
    CaptureUnavailable,
    StaleOutput,
    WrongAuthority,
    Framebuffer(FramebufferError),
}

/// Draw into compositor-private RAM. This grants no display authority.
pub fn render_private_boot_frame(
    layout: FramebufferLayout,
    pixels: &mut [u8],
) -> Result<(), BootScanoutError> {
    let mut surface =
        FramebufferSurface::from_layout(layout, pixels).map_err(BootScanoutError::Framebuffer)?;
    surface
        .fill_rectangle(
            0,
            0,
            layout.width(),
            layout.height(),
            Color {
                red: 0x0b,
                green: 0x3b,
                blue: 0x5a,
            },
        )
        .map_err(BootScanoutError::Framebuffer)?;
    surface
        .mark_kernel_ready(Color {
            red: 0xff,
            green: 0xff,
            blue: 0xff,
        })
        .map_err(BootScanoutError::Framebuffer)
}

/// Select projection without changing display authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootProjection {
    ExactTopLeft,
    FitCentered,
}

/// Publish only from the exact running compositor route under strict Total.
///
/// The trusted supervisor supplies the original admission table, the current
/// route specification, and a capture operation bound to the concrete endpoint.
/// The capture must return a stable frame snapshot, not mutable guest memory.
/// The trusted transport supplies the negotiated source layout and the output
/// owner supplies the current GOP-derived layout. This performs no firmware call
/// or mapping and never gives the guest access to the output aperture.
#[allow(clippy::too_many_arguments)]
pub fn publish_total_guest_scanout<'frame, E, const N: usize, const DOMAINS: usize>(
    admission: &IsolationAdmissionTable<DOMAINS>,
    route: &RoutedIsolationService<E>,
    expected: IsolationServiceSpec,
    capabilities: &CapabilitySpace<N>,
    control: Capability,
    binding: DisplayOutputIdentity,
    current: DisplayOutputIdentity,
    source_layout: FramebufferLayout,
    output_layout: FramebufferLayout,
    projection: BootProjection,
    capture: impl FnOnce(&E) -> Option<&'frame [u8]>,
    scanout: &mut [u8],
) -> Result<(), BootScanoutError> {
    validate_route(admission, route, expected)?;
    validate_output(capabilities, control, binding, current)?;
    let frame = capture(route.endpoint()).ok_or(BootScanoutError::CaptureUnavailable)?;
    match projection {
        BootProjection::ExactTopLeft => {
            copy_visible_pixels(source_layout, frame, output_layout, scanout)
        }
        BootProjection::FitCentered => {
            fit_visible_pixels(source_layout, frame, output_layout, scanout)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn publish_total_guest_panel<E, const N: usize, const DOMAINS: usize>(
    admission: &IsolationAdmissionTable<DOMAINS>,
    route: &RoutedIsolationService<E>,
    expected: IsolationServiceSpec,
    capabilities: &CapabilitySpace<N>,
    control: Capability,
    binding: DisplayOutputIdentity,
    current: DisplayOutputIdentity,
    output: FramebufferLayout,
    reply: &[u8; mrml_boot_frame::BOOT_REPLY_BYTES],
    scanout: &mut [u8],
) -> Result<(), BootScanoutError> {
    prepare_total_guest_panel(
        admission, route, expected, capabilities, control, binding, current, output, reply,
    )?.paint(current, output, scanout)
}

/// One publication from the broker's immutable panel reply. Its lifetime keeps
/// the original admission and grant tables borrowed until painting finishes.
/// MDP2 includes pixels in the same stopped Desktop guest reply. It carries
/// no reference or read authority to another service's backing.
pub struct PreparedBootPanel<'a> {
    panel: mrml_boot_frame::BootPanel<'a>,
    raster: Option<mrml_boot_frame::BootRaster<'a>>,
    identity: DisplayOutputIdentity,
    layout: FramebufferLayout,
}

/// Content validated in the panel reply, independent of the scanout backing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootPanelContent {
    SemanticPanel,
    InlineRaster,
}

/// Snapshot of the selected destination and reply kind at preparation time.
/// It contains no pixels, output capability, renderer identity or present receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootPanelObservation {
    pub output: DisplayOutputIdentity,
    pub layout: FramebufferLayout,
    pub content: BootPanelContent,
}

impl PreparedBootPanel<'_> {
    pub fn observation(&self) -> BootPanelObservation {
        BootPanelObservation {
            output: self.identity,
            layout: self.layout,
            content: if self.raster.is_some() {
                BootPanelContent::InlineRaster
            } else {
                BootPanelContent::SemanticPanel
            },
        }
    }

    pub fn paint(
        self,
        current: DisplayOutputIdentity,
        layout: FramebufferLayout,
        scanout: &mut [u8],
    ) -> Result<(), BootScanoutError> {
        if self.identity != current || self.layout != layout {
            return Err(BootScanoutError::StaleOutput);
        }
        if let Some(raster) = self.raster {
            project_boot_raster(raster, layout, scanout)
        } else {
            crate::boot_panel::paint(self.panel, layout, scanout)
        }.map_err(BootScanoutError::Framebuffer)
    }
}

/// Validate before the output owner opens its writable framebuffer view.
#[allow(clippy::too_many_arguments)]
pub fn prepare_total_guest_panel<'a, E, const N: usize, const DOMAINS: usize>(
    admission: &'a IsolationAdmissionTable<DOMAINS>,
    route: &'a RoutedIsolationService<E>,
    expected: IsolationServiceSpec,
    capabilities: &'a CapabilitySpace<N>,
    control: Capability,
    binding: DisplayOutputIdentity,
    current: DisplayOutputIdentity,
    layout: FramebufferLayout,
    reply: &'a [u8; mrml_boot_frame::BOOT_REPLY_BYTES],
) -> Result<PreparedBootPanel<'a>, BootScanoutError> {
    validate_route(admission, route, expected)?;
    validate_output(capabilities, control, binding, current)?;
    let (panel, raster) = mrml_boot_frame::BootPanel::decode_projection(reply)
        .map_err(|_| BootScanoutError::CaptureUnavailable)?;
    Ok(PreparedBootPanel { panel, raster, identity: current, layout })
}

/// Expand literal guest colors directly into the owner's checked viewport.
/// Splitting at each source row keeps temporary storage constant.
fn project_boot_raster(
    raster: mrml_boot_frame::BootRaster<'_>,
    layout: FramebufferLayout,
    pixels: &mut [u8],
) -> Result<(), FramebufferError> {
    use mrml_boot_frame::{HEIGHT, WIDTH};
    let mut surface = FramebufferSurface::from_layout(layout, pixels)?;
    let (x, y, width, height) = fit_viewport(
        WIDTH, HEIGHT, layout.width() as usize, layout.height() as usize,
    );
    surface.fill_rectangle(0, 0, layout.width(), layout.height(), Color {
        red: 0x0b, green: 0x3b, blue: 0x5a,
    })?;
    let mut offset = 0;
    for (mut count, [blue, green, red, _]) in raster.runs() {
        while count > 0 {
            let row = offset / WIDTH;
            let column = offset % WIDTH;
            let span = count.min(WIDTH - column);
            let left = (column * width).div_ceil(WIDTH);
            let right = ((column + span) * width).div_ceil(WIDTH);
            let top = (row * height).div_ceil(HEIGHT);
            let bottom = ((row + 1) * height).div_ceil(HEIGHT);
            if right > left && bottom > top {
                surface.fill_rectangle(
                    (x + left) as u32, (y + top) as u32,
                    (right - left) as u32, (bottom - top) as u32, Color { red, green, blue },
                )?;
            }
            offset += span;
            count -= span;
        }
    }
    Ok(())
}

fn validate_route<E, const DOMAINS: usize>(
    admission: &IsolationAdmissionTable<DOMAINS>,
    route: &RoutedIsolationService<E>,
    expected: IsolationServiceSpec,
) -> Result<(), BootScanoutError> {
    if admission.mode() != IsolationMode::TotalMicrovm
        || route.class() != TotalMicrovmClass::MicrovmEligible
        || route.placement() != IsolationPlacement::Microvm
        || expected.class() != route.class()
        || expected.placement() != route.placement()
        || expected.domain() != route.domain()
        || expected.interface() != route.interface()
        || expected.interface_generation() != route.interface_generation()
        || expected.provider_generation() != route.provider_generation()
        || expected.system_generation() != route.system_generation()
        || expected.policy_generation() != route.policy_generation()
        || !route.is_live_in(admission)
    {
        return Err(BootScanoutError::InvalidRoute);
    }
    Ok(())
}

fn copy_visible_pixels(
    source: FramebufferLayout,
    guest_frame: &[u8],
    output: FramebufferLayout,
    scanout: &mut [u8],
) -> Result<(), BootScanoutError> {
    if guest_frame.len() != source.byte_length() as usize {
        return Err(BootScanoutError::Framebuffer(
            FramebufferError::InvalidLength,
        ));
    }
    if scanout.len() < output.byte_length() as usize {
        return Err(BootScanoutError::Framebuffer(
            FramebufferError::BufferTooSmall,
        ));
    }
    if source.width() > output.width() || source.height() > output.height() {
        return Err(BootScanoutError::Framebuffer(FramebufferError::OutOfBounds));
    }

    // Layout construction validates the stride and its full extent. All
    // validation precedes the first write. An exact, top-left rectangle is
    // enough for the boot marker; no scaling, clipping or mode switching.
    let source_stride = source.stride() as usize * 4;
    let output_stride = output.stride() as usize * 4;
    let visible = source.width() as usize * 4;
    let rows = source.height() as usize;
    let swap = source.format() != output.format();
    for (src, dst) in guest_frame
        .chunks_exact(source_stride)
        .zip(scanout.chunks_exact_mut(output_stride))
        .take(rows)
    {
        for (pixel, out) in src[..visible]
            .chunks_exact(4)
            .zip(dst[..visible].chunks_exact_mut(4))
        {
            out.copy_from_slice(&output_pixel(pixel, swap));
        }
    }
    Ok(())
}

fn output_pixel(pixel: &[u8], swap: bool) -> [u8; 4] {
    if swap {
        [pixel[2], pixel[1], pixel[0], 0]
    } else {
        [pixel[0], pixel[1], pixel[2], 0]
    }
}

fn fit_viewport(sw: usize, sh: usize, w: usize, h: usize) -> (usize, usize, usize, usize) {
    let scale = (w / sw).min(h / sh);
    let (dw, dh) = if scale != 0 {
        (sw * scale, sh * scale)
    } else if w * sh <= h * sw {
        (w, (w * sh / sw).max(1))
    } else {
        ((h * sw / sh).max(1), h)
    };
    ((w - dw) / 2, (h - dh) / 2, dw, dh)
}

fn fit_visible_pixels(
    source: FramebufferLayout,
    guest_frame: &[u8],
    output: FramebufferLayout,
    scanout: &mut [u8],
) -> Result<(), BootScanoutError> {
    if guest_frame.len() != source.byte_length() as usize {
        return Err(BootScanoutError::Framebuffer(
            FramebufferError::InvalidLength,
        ));
    }
    if scanout.len() < output.byte_length() as usize {
        return Err(BootScanoutError::Framebuffer(
            FramebufferError::BufferTooSmall,
        ));
    }
    // Layouts limit dimensions to 16,384. Products of two dimensions fit
    // usize on the supported targets; row padding and spare bytes stay intact.
    let (sw, sh) = (source.width() as usize, source.height() as usize);
    let (w, h) = (output.width() as usize, output.height() as usize);
    let (x, y, dw, dh) = fit_viewport(sw, sh, w, h);
    let ss = source.stride() as usize * 4;
    let ds = output.stride() as usize * 4;
    let swap = source.format() != output.format();
    let bg = match output.format() {
        mrml_kernel::PixelFormat::RedGreenBlueReserved => [0x0b, 0x3b, 0x5a, 0],
        mrml_kernel::PixelFormat::BlueGreenRedReserved => [0x5a, 0x3b, 0x0b, 0],
    };
    for (dy, row) in scanout.chunks_exact_mut(ds).take(h).enumerate() {
        let inside_y = (y..y + dh).contains(&dy);
        let source_row = if inside_y { (dy - y) * sh / dh * ss } else { 0 };
        for (dx, pixel) in row[..w * 4].chunks_exact_mut(4).enumerate() {
            let value = if inside_y && (x..x + dw).contains(&dx) {
                let offset = source_row + (dx - x) * sw / dw * 4;
                let src = &guest_frame[offset..offset + 4];
                if swap {
                    [src[2], src[1], src[0], 0]
                } else {
                    [src[0], src[1], src[2], 0]
                }
            } else {
                bg
            };
            pixel.copy_from_slice(&value);
        }
    }
    Ok(())
}

fn validate_output<const N: usize>(
    capabilities: &CapabilitySpace<N>,
    control: Capability,
    binding: DisplayOutputIdentity,
    current: DisplayOutputIdentity,
) -> Result<(), BootScanoutError> {
    if binding != current {
        return Err(BootScanoutError::StaleOutput);
    }
    if capabilities.authorize_exact(control, Rights::CONTROL) != Ok(current.object()) {
        return Err(BootScanoutError::WrongAuthority);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_kernel::PixelFormat;

    #[test]
    fn private_raster_projects_to_both_gop_formats_without_touching_other_pixels() {
        let source = FramebufferLayout::new(
            132 * 32 * 4 + 4,
            128,
            32,
            132,
            PixelFormat::BlueGreenRedReserved,
        )
        .unwrap();
        let mut frame = [0xEE; 132 * 32 * 4 + 4];
        render_private_boot_frame(source, &mut frame).unwrap();
        assert_eq!(&frame[128 * 4..132 * 4], &[0xEE; 16]);
        frame[3] = 0xEE;
        for (format, pixel) in [
            (PixelFormat::RedGreenBlueReserved, [0x0b, 0x3b, 0x5a, 0]),
            (PixelFormat::BlueGreenRedReserved, [0x5a, 0x3b, 0x0b, 0]),
        ] {
            let output = FramebufferLayout::new(160 * 40 * 4 + 8, 144, 40, 160, format).unwrap();
            let mut screen = [0xa7; 160 * 40 * 4 + 16];
            copy_visible_pixels(source, &frame, output, &mut screen).unwrap();
            assert_eq!(&screen[..4], &pixel);
            assert_eq!(&screen[(24 * 160 + 16) * 4..][..4], &[255, 255, 255, 0]);
            for row in screen[..160 * 32 * 4].chunks_exact(160 * 4) {
                assert!(row[128 * 4..].iter().all(|&byte| byte == 0xa7));
            }
            assert!(screen[160 * 32 * 4..].iter().all(|&byte| byte == 0xa7));
        }
    }

    #[test]
    fn total_scanout_captures_only_from_current_admitted_microvm() {
        use mrml_kernel::{ObjectId, PixelFormat, prepare_isolation_service_route};

        let spec = |generation, placement| {
            IsolationServiceSpec::new(
                ObjectId(1),
                ObjectId(2),
                1,
                generation,
                3,
                4,
                TotalMicrovmClass::MicrovmEligible,
                placement,
            )
            .unwrap()
        };
        let microvm = spec(5, IsolationPlacement::Microvm);
        let mut admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 3, 4).unwrap();
        let route = prepare_isolation_service_route(&mut admission, microvm)
            .unwrap()
            .commit(&mut admission, 7u64)
            .unwrap();
        let output = DisplayOutputIdentity::new(ObjectId(6), 1).unwrap();
        let mut caps = CapabilitySpace::<5>::new();
        let grant = caps.insert(output.object(), Rights::CONTROL).unwrap();
        let revoked = caps.insert(output.object(), Rights::CONTROL).unwrap();
        caps.revoke(revoked).unwrap();
        let wrong_output = caps.insert(ObjectId(7), Rights::CONTROL).unwrap();
        let inspect = caps.insert(output.object(), Rights::INSPECT).unwrap();
        let broad = caps
            .insert(output.object(), Rights::CONTROL.union(Rights::DELEGATE))
            .unwrap();
        let replaced_output = DisplayOutputIdentity::new(output.object(), 2).unwrap();
        let layout = FramebufferLayout::new(4, 1, 1, 1, PixelFormat::BlueGreenRedReserved).unwrap();
        let frame = [5, 6, 7, 0];
        let mut screen = [0xa7; 4];

        for (capability, current, error) in [
            (grant, replaced_output, BootScanoutError::StaleOutput),
            (revoked, output, BootScanoutError::WrongAuthority),
            (wrong_output, output, BootScanoutError::WrongAuthority),
            (inspect, output, BootScanoutError::WrongAuthority),
            (broad, output, BootScanoutError::WrongAuthority),
        ] {
            assert_eq!(
                publish_total_guest_scanout(
                    &admission,
                    &route,
                    microvm,
                    &caps,
                    capability,
                    output,
                    current,
                    layout,
                    layout,
                    BootProjection::ExactTopLeft,
                    |_| panic!("invalid output authority captured"),
                    &mut screen
                ),
                Err(error)
            );
            assert_eq!(screen, [0xa7; 4]);
        }

        let wrong_provider = spec(6, IsolationPlacement::Microvm);
        assert_eq!(
            publish_total_guest_scanout(
                &admission,
                &route,
                wrong_provider,
                &caps,
                grant,
                output,
                output,
                layout,
                layout,
                BootProjection::ExactTopLeft,
                |_| panic!("wrong provider captured"),
                &mut screen,
            ),
            Err(BootScanoutError::InvalidRoute)
        );
        assert_eq!(screen, [0xa7; 4]);
        publish_total_guest_scanout(
            &admission,
            &route,
            microvm,
            &caps,
            grant,
            output,
            output,
            layout,
            layout,
            BootProjection::ExactTopLeft,
            |endpoint| {
                assert_eq!(*endpoint, 7);
                Some(&frame)
            },
            &mut screen,
        )
        .unwrap();
        assert_eq!(screen, frame);

        admission.retire(microvm.domain()).unwrap();
        let replacement = prepare_isolation_service_route(&mut admission, microvm)
            .unwrap()
            .commit(&mut admission, 8u64)
            .unwrap();
        assert_eq!(
            publish_total_guest_scanout(
                &admission,
                &route,
                microvm,
                &caps,
                grant,
                output,
                output,
                layout,
                layout,
                BootProjection::ExactTopLeft,
                |_| panic!("retired guest captured"),
                &mut screen,
            ),
            Err(BootScanoutError::InvalidRoute)
        );
        assert_eq!(
            publish_total_guest_scanout(
                &admission,
                &replacement,
                microvm,
                &caps,
                grant,
                output,
                output,
                layout,
                layout,
                BootProjection::ExactTopLeft,
                |endpoint| {
                    assert_eq!(*endpoint, 8);
                    None
                },
                &mut screen,
            ),
            Err(BootScanoutError::CaptureUnavailable)
        );

        let mut balanced =
            IsolationAdmissionTable::<1>::new(IsolationMode::HostedRegression, 3, 4).unwrap();
        let native = spec(5, IsolationPlacement::NativeService);
        let native_route = prepare_isolation_service_route(&mut balanced, native)
            .unwrap()
            .commit(&mut balanced, 9u64)
            .unwrap();
        assert_eq!(
            publish_total_guest_scanout(
                &balanced,
                &native_route,
                native,
                &caps,
                grant,
                output,
                output,
                layout,
                layout,
                BootProjection::ExactTopLeft,
                |_| panic!("native fallback captured"),
                &mut screen,
            ),
            Err(BootScanoutError::InvalidRoute)
        );
        assert_eq!(screen, frame);
    }

    #[test]
    fn guest_runs_match_raw_snapshot_projection_with_padding_and_channel_order() {
        use mrml_boot_frame::{BOOT_REPLY_BYTES, BootPanel, COLORS, FRAME_BYTES, HEIGHT, TAG, WIDTH};
        let mut reply = [0; BOOT_REPLY_BYTES];
        let mut raw = [0; FRAME_BYTES];
        let panel = BootPanel { open: true, keys: 0, input: b"", output: b"OK" };
        panel.encode_with_raster(&mut reply, |slot| {
            let mut end = 8usize;
            for (i, span) in raw.chunks_mut(153 * 4).enumerate() {
                let index = i % COLORS.len();
                for pixel in span.chunks_exact_mut(4) {
                    pixel.copy_from_slice(&COLORS[index]);
                }
                slot[end..end + 2].copy_from_slice(&[(span.len() / 4) as u8, index as u8]);
                end += 2;
            }
            slot[..4].copy_from_slice(&TAG);
            slot[4..6].copy_from_slice(&(end as u16).to_le_bytes());
            Ok(())
        }).unwrap();
        let source = FramebufferLayout::new(
            FRAME_BYTES as u64, WIDTH as u32, HEIGHT as u32, WIDTH as u32,
            PixelFormat::BlueGreenRedReserved,
        ).unwrap();
        for (w, h) in [(37, 24), (245, 143)] {
            for format in [PixelFormat::RedGreenBlueReserved, PixelFormat::BlueGreenRedReserved] {
                let layout = FramebufferLayout::new((w + 3) as u64 * h as u64 * 4, w, h, w + 3, format).unwrap();
                let mut expected = [0x7b; 248 * 143 * 4];
                let mut actual = expected;
                fit_visible_pixels(source, &raw, layout, &mut expected).unwrap();
                let (_, raster) = BootPanel::decode_projection(&reply).unwrap();
                project_boot_raster(raster.unwrap(), layout, &mut actual).unwrap();
                assert_eq!(actual.as_slice(), expected.as_slice());
            }
        }
    }

    #[test]
    fn panel_publication_is_bound_to_its_output_and_live_grants() {
        use mrml_kernel::{ObjectId, prepare_isolation_service_route};

        let mut admission = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(
            ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
        ).unwrap();
        let route = prepare_isolation_service_route(&mut admission, spec).unwrap()
            .commit(&mut admission, ()).unwrap();
        let output = DisplayOutputIdentity::new(ObjectId(3), 1).unwrap();
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(output.object(), Rights::CONTROL).unwrap();
        let format = PixelFormat::BlueGreenRedReserved;
        let layout = FramebufferLayout::new(32, 2, 2, 4, format).unwrap();
        let mut reply = [0; mrml_boot_frame::BOOT_REPLY_BYTES];
        mrml_boot_frame::BootPanel { open: false, keys: 0, input: &[], output: &[] }
            .encode(&mut reply).unwrap();
        let mut screen = [0x55; 32];
        let prepare = || prepare_total_guest_panel(
            &admission, &route, spec, &caps, control, output, output, layout, &reply,
        ).unwrap();
        for (identity, observed) in [
            (DisplayOutputIdentity::new(output.object(), 2).unwrap(), layout),
            (output, FramebufferLayout::new(32, 2, 2, 3, format).unwrap()),
        ] {
            assert_eq!(prepare().paint(identity, observed, &mut screen), Err(BootScanoutError::StaleOutput));
            assert_eq!(screen, [0x55; 32]);
        }
        prepare().paint(output, layout, &mut screen).unwrap();
        for row in screen.chunks_exact(16) {
            assert_eq!(row[..8], [27, 22, 19, 0, 27, 22, 19, 0]);
            assert_eq!(row[8..], [0x55; 8]);
        }
        let displayed = screen;
        let raster_prefix = [0x55; mrml_boot_frame::BOOT_REPLY_BYTES];
        assert_eq!(publish_total_guest_panel(
            &admission, &route, spec, &caps, control, output, output, layout, &raster_prefix, &mut screen,
        ), Err(BootScanoutError::CaptureUnavailable));
        caps.revoke(control).unwrap();
        assert_eq!(publish_total_guest_panel(
            &admission, &route, spec, &caps, control, output, output, layout, &reply, &mut screen,
        ), Err(BootScanoutError::WrongAuthority));
        let fresh = caps.insert(output.object(), Rights::CONTROL).unwrap();
        admission.retire(route.domain()).unwrap();
        assert_eq!(publish_total_guest_panel(
            &admission, &route, spec, &caps, fresh, output, output, layout, &reply, &mut screen,
        ), Err(BootScanoutError::InvalidRoute));
        assert_eq!(screen, displayed);
    }

    #[test]
    fn prepared_raster_reframes_when_the_selected_geometry_changes() {
        use mrml_boot_frame::{BOOT_REPLY_BYTES, BootPanel, HEADER_BYTES, HEIGHT, TAG, WIDTH};
        use mrml_kernel::{ObjectId, prepare_isolation_service_route};

        let mut admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(
            ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
        ).unwrap();
        let route = prepare_isolation_service_route(&mut admission, spec).unwrap()
            .commit(&mut admission, ()).unwrap();
        let output = ObjectId(3);
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(output, Rights::CONTROL).unwrap();
        let mut reply = [0; BOOT_REPLY_BYTES];
        BootPanel { open: false, keys: 0, input: &[], output: &[] }
            .encode_with_raster(&mut reply, |slot| {
                let pixels = WIDTH * HEIGHT;
                let max_run = usize::from(u8::MAX);
                let end = HEADER_BYTES + 2 * pixels.div_ceil(max_run);
                slot[..4].copy_from_slice(&TAG);
                slot[4..6].copy_from_slice(&(end as u16).to_le_bytes());
                for (run, start) in slot[HEADER_BYTES..end].chunks_exact_mut(2)
                    .zip((0..pixels).step_by(max_run))
                {
                    run.copy_from_slice(&[(pixels - start).min(max_run) as u8, 0]);
                }
                Ok(())
            }).unwrap();

        // The two modes reuse the same private bytes. The second paint must
        // replace the old image even where the new viewport shows background.
        let mut pixels = [0xa5; 128];
        for (generation, width, height, columns, rows) in [
            (1, 8, 4, 1..7, 0..4),
            (2, 4, 8, 0..4, 3..5),
        ] {
            let identity = DisplayOutputIdentity::new(output, generation).unwrap();
            let layout = FramebufferLayout::new(
                128, width, height, width, PixelFormat::BlueGreenRedReserved,
            ).unwrap();
            let panel = prepare_total_guest_panel(
                &admission, &route, spec, &caps, control, identity, identity, layout, &reply,
            ).unwrap();
            assert_eq!(panel.observation(), BootPanelObservation {
                output: identity, layout, content: BootPanelContent::InlineRaster,
            });
            panel.paint(identity, layout, &mut pixels).unwrap();
            for (i, pixel) in pixels.chunks_exact(4).enumerate() {
                let x = i as u32 % width;
                let y = i as u32 / width;
                let expected = if columns.contains(&x) && rows.contains(&y) {
                    mrml_boot_frame::COLORS[0]
                } else {
                    [0x5a, 0x3b, 0x0b, 0]
                };
                assert_eq!(pixel, expected, "generation {generation} at ({x}, {y})");
            }
        }
    }

    #[test]
    fn centered_inline_panel_matches_a_literal_padded_mode() {
        use mrml_boot_frame::{BOOT_REPLY_BYTES, BootPanel, HEADER_BYTES, HEIGHT, TAG};
        use mrml_kernel::{ObjectId, prepare_isolation_service_route};

        let mut reply = [0; BOOT_REPLY_BYTES];
        BootPanel { open: false, keys: 0, input: b"", output: b"" }
            .encode_with_raster(&mut reply, |slot| {
                // Two 60-pixel runs per row encode four quadrants in a 120x70 panel.
                let end = HEADER_BYTES + HEIGHT * 4;
                slot[..4].copy_from_slice(&TAG);
                slot[4..6].copy_from_slice(&(end as u16).to_le_bytes());
                for (y, row) in slot[HEADER_BYTES..end].chunks_exact_mut(4).enumerate() {
                    let left = if y < 35 { 0 } else { 2 };
                    row.copy_from_slice(&[60, left, 60, left + 1]);
                }
                Ok(())
            })
            .unwrap();

        // Packed RGB reference in screen coordinates, independent of the projector.
        let background = [11, 59, 90, 0];
        let (a, b, c, d) = ([24, 32, 44, 0], [14, 21, 31, 0], [36, 60, 82, 0], [16, 23, 34, 0]);
        let rows: [[[u8; 4]; 4]; 5] = [
            [background; 4], [a, a, b, b], [c, c, d, d], [background; 4], [background; 4],
        ];
        let reference = rows.as_flattened().as_flattened();
        let mut admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(
            ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
        ).unwrap();
        let route = prepare_isolation_service_route(&mut admission, spec).unwrap()
            .commit(&mut admission, reference).unwrap();
        let output = DisplayOutputIdentity::new(ObjectId(3), 1).unwrap();
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(output.object(), Rights::CONTROL).unwrap();
        let format = PixelFormat::RedGreenBlueReserved;
        let packed = FramebufferLayout::new(80, 4, 5, 4, format).unwrap();
        let padded = FramebufferLayout::new(124, 4, 5, 6, format).unwrap();
        let mut storage = [0xa5; 132];
        let screen = &mut storage[4..128];
        let panel = prepare_total_guest_panel(
            &admission, &route, spec, &caps, control, output, output, padded, &reply,
        ).unwrap();
        panel.paint(output, padded, screen).unwrap();
        for (row, expected) in screen[..120].chunks_exact(24).zip(&rows) {
            assert_eq!(&row[..16], expected.as_flattened());
            assert_eq!(&row[16..], &[0xa5; 8]);
        }
        assert_eq!(&screen[120..], &[0xa5; 4]);

        let prepared = prepare_scanout_readback(
            &admission, &route, spec, &caps, control, output, output, packed, padded,
            |endpoint| Some(*endpoint),
        ).unwrap();
        assert_eq!(prepared.matches(output, padded, screen), Ok(true));
        assert_eq!(&storage[..4], &[0xa5; 4]);
        assert_eq!(&storage[128..], &[0xa5; 4]);
    }

    #[test]
    fn viewport_fits_standard_hidpi_portrait_and_small_modes() {
        for (w, h, expected) in [
            (1024, 768, (32, 104, 960, 560)),
            (1920, 1080, (60, 15, 1800, 1050)),
            (3840, 2160, (120, 30, 3600, 2100)),
            (768, 1024, (24, 302, 720, 420)),
            (60, 40, (0, 2, 60, 35)),
            (1, 1, (0, 0, 1, 1)),
        ] {
            assert_eq!(fit_viewport(120, 70, w, h), expected);
        }
    }

    #[test]
    fn changing_source_shape_repaints_both_margins_in_one_output_mode() {
        let rgb = PixelFormat::RedGreenBlueReserved;
        let output = FramebufferLayout::new(64, 4, 4, 4, rgb).unwrap();
        let wide = FramebufferLayout::new(8, 2, 1, 2, rgb).unwrap();
        let tall = FramebufferLayout::new(8, 1, 2, 1, rgb).unwrap();
        let a = [1, 2, 3, 0];
        let b = [4, 5, 6, 0];
        let bg = [0x0b, 0x3b, 0x5a, 0];
        let frame = [a, b];
        let mut pixels = [0xa5; 64];

        // Reuse the same backing so the second fit must clear pixels that now fall in the margins.
        let horizontal = [[bg; 4], [a, a, b, b], [a, a, b, b], [bg; 4]];
        let vertical = [[bg, a, a, bg], [bg, a, a, bg], [bg, b, b, bg], [bg, b, b, bg]];
        for (source, expected) in [(wide, horizontal), (tall, vertical)] {
            fit_visible_pixels(source, frame.as_flattened(), output, &mut pixels).unwrap();
            assert_eq!(pixels.as_slice(), expected.as_flattened().as_flattened());
        }
    }

    #[test]
    fn fit_centers_converts_and_preserves_padding() {
        let source =
            FramebufferLayout::new(12, 2, 1, 3, PixelFormat::BlueGreenRedReserved).unwrap();
        let output =
            FramebufferLayout::new(112, 5, 4, 7, PixelFormat::RedGreenBlueReserved).unwrap();
        let mut screen = [0xa7; 116];
        let frame = [5, 6, 7, 255, 8, 9, 10, 255, 0xde, 0xad, 0xbe, 0xef];
        fit_visible_pixels(source, &frame, output, &mut screen).unwrap();
        let bg = [0x0b, 0x3b, 0x5a, 0];
        for (y, row) in screen[..112].chunks_exact(28).enumerate() {
            for (x, pixel) in row[..20].chunks_exact(4).enumerate() {
                let expected = match (y, x) {
                    (1..=2, 0..=1) => [7, 6, 5, 0],
                    (1..=2, 2..=3) => [10, 9, 8, 0],
                    _ => bg,
                };
                assert_eq!(pixel, expected);
            }
            assert_eq!(&row[20..], &[0xa7; 8]);
        }
        assert_eq!(&screen[112..], &[0xa7; 4]);
        let before = screen;
        assert!(fit_visible_pixels(source, &frame[..11], output, &mut screen).is_err());
        assert!(fit_visible_pixels(source, &frame, output, &mut screen[..111]).is_err());
        assert_eq!(screen, before);
    }

    #[test]
    fn invalid_geometry_and_lengths_never_partially_publish() {
        let layout =
            FramebufferLayout::new(16, 2, 2, 2, PixelFormat::RedGreenBlueReserved).unwrap();
        let small = FramebufferLayout::new(8, 1, 2, 1, PixelFormat::RedGreenBlueReserved).unwrap();
        let guest = [1; 16];
        let mut sink = [0xa7; 16];
        assert_eq!(
            copy_visible_pixels(layout, &guest[..15], layout, &mut sink),
            Err(BootScanoutError::Framebuffer(
                FramebufferError::InvalidLength
            ))
        );
        assert_eq!(
            copy_visible_pixels(layout, &guest, layout, &mut sink[..15]),
            Err(BootScanoutError::Framebuffer(
                FramebufferError::BufferTooSmall
            ))
        );
        assert_eq!(
            copy_visible_pixels(layout, &guest, small, &mut sink),
            Err(BootScanoutError::Framebuffer(FramebufferError::OutOfBounds))
        );
        assert_eq!(sink, [0xa7; 16]);
    }

    #[test]
    fn reused_panel_reply_repaints_inline_then_semantic_on_the_same_output() {
        use mrml_boot_frame::{BOOT_REPLY_BYTES, BootPanel, HEADER_BYTES, HEIGHT, TAG, WIDTH};
        use mrml_kernel::{ObjectId, prepare_isolation_service_route};

        let mut admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(
            ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
        ).unwrap();
        let route = prepare_isolation_service_route(&mut admission, spec).unwrap()
            .commit(&mut admission, ()).unwrap();
        let output = DisplayOutputIdentity::new(ObjectId(3), 1).unwrap();
        let layout = FramebufferLayout::new(8, 2, 1, 2, PixelFormat::RedGreenBlueReserved).unwrap();
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(output.object(), Rights::CONTROL).unwrap();
        let paint = |reply: &[u8; BOOT_REPLY_BYTES], screen: &mut [u8]| {
            let prepared = prepare_total_guest_panel(
                &admission, &route, spec, &caps, control, output, output, layout, reply,
            ).unwrap();
            let observation = prepared.observation();
            prepared.paint(output, layout, screen).unwrap();
            observation
        };

        let model = BootPanel { open: false, keys: 0, input: b"", output: b"" };
        let mut reply = [0; BOOT_REPLY_BYTES];
        model.encode_with_raster(&mut reply, |slot| {
            let end = HEADER_BYTES + HEIGHT * 2;
            slot[..4].copy_from_slice(&TAG);
            slot[4..6].copy_from_slice(&(end as u16).to_le_bytes());
            for (y, row) in slot[HEADER_BYTES..end].chunks_exact_mut(2).enumerate() {
                row.copy_from_slice(&[WIDTH as u8, (y % 2) as u8]);
            }
            Ok(())
        }).unwrap();
        // At 2 by 1 the fitted raster occupies the left pixel; the right is background.
        let mut screen = [0xa5; 8];
        let first = paint(&reply, &mut screen);
        assert_eq!(screen, [24, 32, 44, 0, 11, 59, 90, 0]);

        model.encode(&mut reply).unwrap();
        let second = paint(&reply, &mut screen);
        assert_eq!(screen, [19, 22, 27, 0, 19, 22, 27, 0]);
        assert_eq!(first, BootPanelObservation { output, layout, content: BootPanelContent::InlineRaster });
        assert_eq!(second, BootPanelObservation { output, layout, content: BootPanelContent::SemanticPanel });
    }

    #[test]
    fn observation_distinguishes_panel_content_on_the_same_selected_output() {
        use mrml_boot_frame::{BOOT_REPLY_BYTES, BootPanel, HEADER_BYTES, HEIGHT, TAG, WIDTH};
        use mrml_kernel::{ObjectId, prepare_isolation_service_route};

        let mut admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let spec = IsolationServiceSpec::new(
            ObjectId(1), ObjectId(2), 1, 1, 1, 1,
            TotalMicrovmClass::MicrovmEligible, IsolationPlacement::Microvm,
        ).unwrap();
        let route = prepare_isolation_service_route(&mut admission, spec).unwrap()
            .commit(&mut admission, ()).unwrap();
        let output = DisplayOutputIdentity::new(ObjectId(3), 5).unwrap();
        let layout = FramebufferLayout::new(32, 2, 2, 4, PixelFormat::BlueGreenRedReserved).unwrap();
        let mut caps = CapabilitySpace::<1>::new();
        let control = caps.insert(output.object(), Rights::CONTROL).unwrap();
        let observe = |reply: &[u8; BOOT_REPLY_BYTES]| {
            prepare_total_guest_panel(&admission, &route, spec, &caps, control, output, output, layout, reply)
                .map(|panel| panel.observation())
        };
        let mut reply = [0; BOOT_REPLY_BYTES];
        let panel = BootPanel { open: false, keys: 0, input: &[], output: &[] };
        panel.encode(&mut reply).unwrap();
        let semantic = BootPanelObservation { output, layout, content: BootPanelContent::SemanticPanel };
        assert_eq!(observe(&reply), Ok(semantic));

        panel.encode_with_raster(&mut reply, |slot| {
            // One run per row, alternating two palette entries.
            let end = HEADER_BYTES + 2 * HEIGHT;
            slot[..4].copy_from_slice(&TAG);
            slot[4..6].copy_from_slice(&(end as u16).to_le_bytes());
            for (y, run) in slot[HEADER_BYTES..end].chunks_exact_mut(2).enumerate() {
                run.copy_from_slice(&[WIDTH as u8, (y % 2) as u8]);
            }
            Ok(())
        }).unwrap();
        assert_eq!(observe(&reply), Ok(BootPanelObservation {
            content: BootPanelContent::InlineRaster, ..semantic
        }));
        // An inline-raster tag with an empty slot cannot yield an observation.
        let mut empty = [0; BOOT_REPLY_BYTES];
        empty[..4].copy_from_slice(&reply[..4]);
        assert_eq!(observe(&empty), Err(BootScanoutError::CaptureUnavailable));
    }
}
