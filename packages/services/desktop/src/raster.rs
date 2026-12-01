//! Fixed-size diagnostic thumbnail. No framebuffer mapping or output rights.
use crate::{Control, Desktop, Point};

pub use mrml_boot_frame::{FRAME_BYTES, HEIGHT, ROW_BYTES, WIDTH};

pub fn row(desktop: &Desktop, echo: &[char], y: usize, pixels: &mut [u8; ROW_BYTES]) -> bool {
    if desktop.size() != (480, 280) || y >= HEIGHT {
        return false;
    }
    let Ok(mut image) = mrml_graphics::ImageMut::new(
        pixels,
        WIDTH as u32,
        1,
        ROW_BYTES as u32,
        mrml_graphics::SurfaceFormat::Bgra8Srgb,
    ) else {
        return false;
    };
    let occupied = desktop
        .nodes()
        .any(|node| matches!(node.control, Control::Terminal | Control::TaskManager));
    let mut count = [0; 10];
    let digits = decimal(desktop.diagnostics().keys_delivered, &mut count);
    let mut start = 0;
    let mut previous = [0; 3];
    for x in 0..WIDTH {
        let p = Point((x * 4) as u16, (y * 4) as u16);
        let mut rgb = if p.1 < 44 { [24, 32, 44] } else { [14, 21, 31] };
        for n in desktop.nodes() {
            if n.bounds.contains(p) {
                rgb = match n.control {
                    Control::Terminal if p.1 < 96 => [36, 60, 82],
                    Control::Terminal => [16, 23, 34],
                    Control::Diagnostics => [35, 52, 73],
                    Control::TaskManager => [46, 50, 69],
                    _ if n.focused || n.selected => [36, 72, 103],
                    _ => [26, 39, 54],
                };
                if n.focused && p.1 == n.bounds.1 {
                    rgb = [214, 234, 248];
                }
            }
        }
        let text = desktop.nodes().any(|n| match n.control {
            Control::Workspace(id) => lit(
                x,
                y,
                usize::from(n.bounds.0) / 4 + 2,
                2,
                [char::from(b'0' + id)],
            ),
            Control::OpenTerminal => lit(x, y, 36, 2, "TERM".chars()),
            Control::TaskManagerButton => lit(x, y, 65, 2, "TASKS".chars()),
            Control::Terminal => {
                lit(x, y, 5, 16, "TERM".chars())
                    || lit(
                        x,
                        y,
                        5,
                        27,
                        core::iter::once('>')
                            .chain(echo[echo.len().saturating_sub(10)..].iter().copied())
                            .take(11),
                    )
            }
            Control::Diagnostics => {
                lit(x, y, 83, 16, "DIAG".chars())
                    || lit(x, y, 83, 29, "KEYS".chars())
                    || lit(x, y, 83, 39, digits.iter().copied().map(char::from))
            }
            Control::TaskManager => lit(x, y, 5, 16, "TASKS".chars()),
            Control::CloseTerminal => lit(x, y, 70, 16, "X".chars()),
        });
        let empty_workspace = !occupied
            && (lit(x, y, 5, 19, "WORKSPACE".chars()) || lit(x, y, 5, 32, "SUPER ENTER".chars()));
        if text || empty_workspace {
            rgb = [214, 234, 248];
        }
        if let Some(Point(cx, cy)) = desktop.cursor() {
            let (cx, cy) = (usize::from(cx) / 4, usize::from(cy) / 4);
            let arrow = match y.checked_sub(cy) {
                Some(0) => 1,
                Some(1) => 2,
                Some(2) => 3,
                Some(3) => 2,
                Some(4) => 1,
                _ => 0,
            };
            if x.checked_sub(cx).is_some_and(|dx| dx < arrow) {
                rgb = [245, 251, 255];
            }
        }
        if x != 0 && rgb != previous {
            if !paint_span(&mut image, start, x, previous) {
                return false;
            }
            start = x;
        }
        previous = rgb;
    }
    if !paint_span(&mut image, start, WIDTH, previous) {
        return false;
    }
    // The private Graphics API image is opaque BGRA. The boot transport
    // encodes BGRX with a canonical zero reserved byte.
    for pixel in pixels.chunks_exact_mut(4) {
        pixel[3] = 0;
    }
    true
}

fn paint_span(
    image: &mut mrml_graphics::ImageMut<'_>,
    start: usize,
    end: usize,
    rgb: [u8; 3],
) -> bool {
    image
        .replace_opaque(
            mrml_graphics::Rect {
                x: start as u32,
                y: 0,
                width: (end - start) as u32,
                height: 1,
            },
            mrml_graphics::Color {
                red: rgb[0],
                green: rgb[1],
                blue: rgb[2],
            },
        )
        .is_ok()
}

fn decimal(mut value: u32, data: &mut [u8; 10]) -> &[u8] {
    let mut at = data.len();
    loop {
        at -= 1;
        data[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            return &data[at..];
        }
    }
}

fn lit(x: usize, y: usize, sx: usize, sy: usize, chars: impl IntoIterator<Item = char>) -> bool {
    let Some(x) = x.checked_sub(sx) else {
        return false;
    };
    let Some(y) = y.checked_sub(sy).filter(|&row| row < 7) else {
        return false;
    };
    let column = x % 6;
    column < 5
        && chars
            .into_iter()
            .nth(x / 6)
            .is_some_and(|ch| mrml_boot_frame::glyph(ch)[y] & (1 << (4 - column)) != 0)
}
