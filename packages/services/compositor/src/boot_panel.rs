//! Render a compact Sway-inspired scene at the actual framebuffer geometry.
use mrml_boot_frame::{BootPanel, glyph};
use mrml_kernel::{Color, FramebufferError, FramebufferLayout, FramebufferSurface};

const BG: Color = color(30, 34, 41);
const BAR: Color = color(19, 22, 27);
const SELECTED: Color = color(40, 85, 119);
const TEXT: Color = color(232, 237, 245);
const MUTED: Color = color(158, 174, 194);
const PANE: Color = color(20, 24, 30);
const TITLE: Color = color(49, 60, 74);
const GREEN: Color = color(146, 208, 153);

const fn color(red: u8, green: u8, blue: u8) -> Color {
    Color { red, green, blue }
}

fn ui_scale(w: u32, h: u32) -> u32 {
    // Resolution-based fallback. This is not measured physical density.
    ((w.min(h) + 544) / 576).clamp(1, 6)
}

pub(crate) fn paint(
    model: BootPanel<'_>,
    layout: FramebufferLayout,
    pixels: &mut [u8],
) -> Result<(), FramebufferError> {
    let (w, h) = (layout.width(), layout.height());
    let s = ui_scale(w, h);
    let mut out = FramebufferSurface::from_layout(layout, pixels)?;
    out.fill_rectangle(0, 0, w, h, BG)?;
    let bar = (14 * s).min(h);
    out.fill_rectangle(0, 0, w, bar, BAR)?;
    for (i, label) in [b"1", b"2", b"3"].into_iter().enumerate() {
        let x = (2 + i as u32 * 11) * s;
        if x + 10 * s <= w && 12 * s <= h {
            let tile_height = (12 * s).min(bar - s);
            out.fill_rectangle(
                x,
                s,
                10 * s,
                tile_height,
                if i == 0 { SELECTED } else { BAR },
            )?;
        }
        text(&mut out, layout, x + 2 * s, 4 * s, s, w, label, TEXT)?;
    }
    text(&mut out, layout, 37 * s, 4 * s, s, w, b"MRML", MUTED)?;
    if w >= 180 * s {
        let label = b"WORKSPACE 1";
        // Six columns per character, with no trailing spacing after the last glyph.
        let width = (6 * label.len() as u32 - 1) * s;
        text(&mut out, layout, w - width, 4 * s, s, w, label, MUTED)?;
    }
    let gap = 6 * s;
    let top = bar + gap;
    if w < gap * 2 + 6 * s || h < top + 12 * s + gap {
        return Ok(());
    }
    if !model.open {
        text(
            &mut out,
            layout,
            gap,
            top + 2 * s,
            s,
            w - gap,
            b"ENTER: OPEN TERMINAL",
            MUTED,
        )?;
        return Ok(());
    }

    let side = if w >= 360 * s {
        (w / 5).clamp(72 * s, 124 * s)
    } else {
        0
    };
    let right = if side == 0 {
        w - gap
    } else {
        w - side - gap * 2
    };
    let height = h - top - gap;
    out.fill_rectangle(gap, top, right - gap, height, PANE)?;
    out.fill_rectangle(gap, top, right - gap, (13 * s).min(height), TITLE)?;
    out.fill_rectangle(gap, top, s, height, SELECTED)?;
    let x = gap * 2;
    let limit = right.saturating_sub(2 * s);
    text(
        &mut out,
        layout,
        x,
        top + 3 * s,
        s,
        limit,
        b"CLISHELL",
        TEXT,
    )?;
    text(
        &mut out,
        layout,
        x,
        top + 18 * s,
        s,
        limit,
        b"echo <text>",
        MUTED,
    )?;
    text(
        &mut out,
        layout,
        x,
        top + 31 * s,
        s,
        limit,
        model.output,
        GREEN,
    )?;
    text(&mut out, layout, x, top + 43 * s, s, limit, b"$", GREEN)?;
    text(
        &mut out,
        layout,
        x + 9 * s,
        top + 43 * s,
        s,
        limit,
        model.input,
        TEXT,
    )?;

    if side != 0 {
        let side_x = right + gap;
        out.fill_rectangle(side_x, top, side, height, PANE)?;
        out.fill_rectangle(side_x, top, side, (13 * s).min(height), TITLE)?;
        text(
            &mut out,
            layout,
            side_x + gap,
            top + 3 * s,
            s,
            w - gap,
            b"INPUT",
            TEXT,
        )?;
        let keys = u32::from(model.keys);
        let digits = [
            b'0' + (keys / 100) as u8,
            b'0' + ((keys / 10) % 10) as u8,
            b'0' + (keys % 10) as u8,
        ];
        let start = if keys >= 100 {
            0
        } else if keys >= 10 {
            1
        } else {
            2
        };
        text(
            &mut out,
            layout,
            side_x + gap,
            top + 19 * s,
            s,
            w - gap,
            b"KEYS",
            MUTED,
        )?;
        text(
            &mut out,
            layout,
            side_x + gap,
            top + 31 * s,
            s,
            w - gap,
            &digits[start..],
            TEXT,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn text(
    out: &mut FramebufferSurface<'_>,
    layout: FramebufferLayout,
    mut x: u32,
    y: u32,
    s: u32,
    limit: u32,
    bytes: &[u8],
    color: Color,
) -> Result<(), FramebufferError> {
    if y + 7 * s > layout.height() {
        return Ok(());
    }
    for &b in bytes {
        if x + 5 * s > limit.min(layout.width()) {
            break;
        }
        for (row, bits) in glyph(char::from(b)).into_iter().enumerate() {
            for col in 0..5 {
                if bits & (16 >> col) != 0 {
                    out.fill_rectangle(x + col * s, y + row as u32 * s, s, s, color)?;
                }
            }
        }
        x += 6 * s;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use mrml_kernel::PixelFormat;

    #[test]
    fn workspace_status_fits_at_both_scales() {
        const PANEL: BootPanel<'static> = BootPanel {
            open: false,
            keys: 0,
            input: &[],
            output: &[],
        };
        for (width, height, scale) in [(320usize, 240, 1), (1024, 768, 2)] {
            let stride = width + 3;
            let len = 4 * stride * height;
            let layout = FramebufferLayout::new(
                len as u64,
                width as u32,
                height as u32,
                stride as u32,
                PixelFormat::RedGreenBlueReserved,
            )
            .unwrap();
            let mut frame = std::vec![0xa5; len];
            paint(PANEL, layout, &mut frame).unwrap();

            // Eleven five-pixel glyph cells, with ten one-pixel gaps.
            let left = width - 65 * scale;
            for y in 0..14 * scale {
                let row = &frame[y * stride * 4..][..stride * 4];
                assert_eq!(&row[width * 4..], &[0xa5; 12]);
                for x in (left - scale..width).rev() {
                    let mut expected = [19, 22, 27, 0];
                    if x >= left && (4 * scale..11 * scale).contains(&y) {
                        let column = (x - left) / scale;
                        let ch = b"WORKSPACE 1"[column / 6];
                        let bits = glyph(char::from(ch))[y / scale - 4];
                        if column % 6 < 5 && bits & (16 >> (column % 6)) != 0 {
                            expected = [158, 174, 194, 0];
                        }
                    }
                    assert_eq!(&row[x * 4..][..4], expected, "scale {scale} at ({x},{y})");
                }
            }
        }
    }

    #[test]
    fn geometry_reflows_with_compact_text_across_modes() {
        assert_eq!(ui_scale(1024, 768), 2);
        assert_eq!(ui_scale(1920, 1080), 2);
        assert_eq!(ui_scale(3840, 2160), 4);
        assert_eq!(ui_scale(7680, 4320), 6);
        for (w, h) in [(1, 1), (320, 240), (640, 960), (1024, 768), (3840, 2160)] {
            let stride = w + 1;
            let len = (stride * h * 4) as usize;
            let layout =
                FramebufferLayout::new(len as u64, w, h, stride, PixelFormat::RedGreenBlueReserved)
                    .unwrap();
            let mut frame = std::vec![255; len];
            paint(
                BootPanel {
                    open: true,
                    keys: 8,
                    input: b"",
                    output: b"HI",
                },
                layout,
                &mut frame,
            )
            .unwrap();
            assert_eq!(&frame[..4], &[19, 22, 27, 0]);
            for row in frame.chunks_exact((stride * 4) as usize) {
                assert_eq!(&row[(w * 4) as usize..], &[255; 4]);
            }
            if w == 1024 {
                let px = |x: usize, y: usize| &frame[(y * stride as usize + x) * 4..][..4];
                assert_eq!(px(0, 760), &[30, 34, 41, 0]);
                assert_eq!(px(50, 750), &[20, 24, 30, 0]);
                assert_eq!(px(950, 750), &[20, 24, 30, 0]);
            }
        }
    }

    #[test]
    fn opening_the_scaled_sidebar_preserves_the_bottom_gutters_and_pitch() {
        const HEIGHT: usize = 612;
        const GUARD: u8 = 0xa5;
        const PANEL: BootPanel<'static> = BootPanel {
            open: true,
            keys: 1,
            input: b"",
            output: b"",
        };
        // At scale two the sidebar first appears at 720 pixels.
        for width in [719, 720] {
            let stride = width + 7;
            let len = stride * HEIGHT * 4;
            let layout = FramebufferLayout::new(
                len as u64,
                width as u32,
                HEIGHT as u32,
                stride as u32,
                PixelFormat::BlueGreenRedReserved,
            )
            .unwrap();
            let mut pixels = std::vec![GUARD; len];
            paint(PANEL, layout, &mut pixels).unwrap();

            for (y, row) in pixels.chunks_exact(stride * 4).enumerate() {
                assert_eq!(&row[width * 4..], &[GUARD; 28], "padding {width}x{y}");
                // Row 599 is the final pane row. The last twelve rows are background.
                if y >= 599 {
                    for (x, pixel) in row[..width * 4].chunks_exact(4).enumerate() {
                        let expected = match (y, x) {
                            (599, 12..14) => [119, 85, 40, 0], // accent
                            (599, 552..564) if width == 720 => [41, 34, 30, 0], // gap
                            (599, 14..) if x < width - 12 => [30, 24, 20, 0], // pane
                            _ => [41, 34, 30, 0],
                        };
                        assert_eq!(pixel, expected, "width {width}, pixel ({x}, {y})");
                    }
                }
            }
        }
    }

    #[test]
    fn compact_workspace_tile_and_label_fit_the_visible_area() {
        const STRIDE: usize = 20;
        const GUARD: u8 = 0xa5;
        const PANEL: BootPanel<'static> = BootPanel {
            open: false,
            keys: 0,
            input: &[],
            output: &[],
        };
        for (format, bar, tile, ink) in [
            (
                PixelFormat::RedGreenBlueReserved,
                [19, 22, 27, 0],
                [40, 85, 119, 0],
                [232, 237, 245, 0],
            ),
            (
                PixelFormat::BlueGreenRedReserved,
                [27, 22, 19, 0],
                [119, 85, 40, 0],
                [245, 237, 232, 0],
            ),
        ] {
            // Widths straddle the digit's and tile's right edges; heights
            // straddle the digit's bottom edge and the tile's clipping point.
            for w in [8, 9, 11, 12, 13] {
                for h in [10, 11, 12, 13, 14] {
                    let end = STRIDE * h * 4;
                    let layout = FramebufferLayout::new(
                        (end + 4) as u64,
                        w as u32,
                        h as u32,
                        STRIDE as u32,
                        format,
                    )
                    .unwrap();
                    let mut pixels = [GUARD; STRIDE * 14 * 4 + 8];
                    paint(PANEL, layout, &mut pixels).unwrap();

                    let mut expected = [GUARD; STRIDE * 14 * 4 + 8];
                    for y in 0..h {
                        for x in 0..w {
                            let in_digit = w >= 9
                                && h >= 11
                                && (4..9).contains(&x)
                                && (4..11).contains(&y)
                                && glyph('1')[y - 4] & (16 >> (x - 4)) != 0;
                            let in_tile =
                                w >= 12 && h >= 12 && (2..12).contains(&x) && (1..13).contains(&y);
                            let color = if in_digit {
                                ink
                            } else if in_tile {
                                tile
                            } else {
                                bar
                            };
                            let offset = 4 * (y * STRIDE + x);
                            expected[offset..offset + 4].copy_from_slice(&color);
                        }
                    }
                    assert_eq!(pixels, expected, "{w}x{h} {format:?}");
                }
            }
        }
    }
}
