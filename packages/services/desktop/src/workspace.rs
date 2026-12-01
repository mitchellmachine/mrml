//! The ordinary development desktop renders a complete, private BGRA image
//! using opaque rectangles on the Graphics API CPU reference device.
use crate::{Control, Desktop, Rect};
use mrml_graphics::{Color, ImageMut, SurfaceFormat};
use mrml_terminal_probe::CliShell;
pub const WIDTH: usize = 400;
pub const HEIGHT: usize = 216;
pub const FRAME_BYTES: usize = WIDTH * HEIGHT * 4;
pub const VIDEO_TAG: [u8; 8] = *b"MRMLVD01";
pub const VIDEO_REGION: usize = (8 + FRAME_BYTES).next_multiple_of(4096);

struct Canvas<'a>(ImageMut<'a>);
type Rgb = [u8; 3];
const BACK: Rgb = [17, 24, 34];
const PANEL: Rgb = [25, 36, 48];
const BAR: Rgb = [34, 47, 62];
const BORDER: Rgb = [65, 83, 101];
const FOCUS: Rgb = [96, 221, 198];
const WHITE: Rgb = [231, 240, 244];
const MUTED: Rgb = [174, 193, 207];
impl Canvas<'_> {
    fn rect(&mut self, x: u32, y: u32, w: u32, h: u32, c: Rgb) -> Result<(), mrml_graphics::Error> {
        self.0.replace_opaque(
            mrml_graphics::Rect {
                x,
                y,
                width: w,
                height: h,
            },
            Color {
                red: c[0],
                green: c[1],
                blue: c[2],
            },
        )
    }
    fn text(
        &mut self,
        x: u32,
        y: u32,
        max: usize,
        value: impl Iterator<Item = char>,
        color: Rgb,
    ) -> Result<(), mrml_graphics::Error> {
        for (position, ch) in value.take(max).enumerate() {
            let left = x + (position * 6) as u32;
            for (row, bits) in mrml_boot_frame::glyph(ch).into_iter().enumerate() {
                let mut col = 0;
                while col < 5 {
                    if bits & (16 >> col) == 0 {
                        col += 1;
                        continue;
                    }
                    let start = col;
                    col += 1;
                    while col < 5 && bits & (16 >> col) != 0 {
                        col += 1;
                    }
                    self.rect(left + start, y + row as u32, col - start, 1, color)?;
                }
            }
        }
        Ok(())
    }
    fn panel(
        &mut self,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        focused: bool,
        title: &str,
    ) -> Result<(), mrml_graphics::Error> {
        self.rect(x, y, w, h, if focused { FOCUS } else { BORDER })?;
        self.rect(x + 1, y + 1, w - 2, h - 2, PANEL)?;
        self.rect(x + 1, y + 1, w - 2, 16, if focused { FOCUS } else { BAR })?;
        self.text(
            x + 5,
            y + 5,
            ((w - 10) / 6) as usize,
            title.chars(),
            if focused { BACK } else { WHITE },
        )
    }
}

pub fn render(
    desktop: &Desktop,
    shell: Option<&CliShell>,
    pixels: &mut [u8],
) -> Result<(), mrml_graphics::Error> {
    if desktop.size() != (WIDTH as u16 * 2, HEIGHT as u16 * 2) {
        return Err(mrml_graphics::Error::InvalidImage);
    }
    let mut c = Canvas(ImageMut::new(
        pixels,
        WIDTH as u32,
        HEIGHT as u32,
        (WIDTH * 4) as u32,
        SurfaceFormat::Bgra8Srgb,
    )?);
    c.rect(0, 0, WIDTH as u32, HEIGHT as u32, BACK)?;
    c.rect(0, 0, WIDTH as u32, 22, BAR)?;
    c.text(342, 8, 8, "MRML".chars(), MUTED)?;
    if !desktop
        .nodes()
        .any(|node| matches!(node.control, Control::Terminal | Control::TaskManager))
    {
        c.text(14, 50, 30, "Empty workspace".chars(), WHITE)?;
        c.text(14, 67, 36, "Super Enter opens CLISHELL".chars(), MUTED)?;
    }
    for node in desktop.nodes() {
        let Rect(x, y, w, h) = node.bounds;
        let (x, y, w, h) = (
            u32::from(x) / 2,
            u32::from(y) / 2,
            u32::from(w) / 2,
            u32::from(h) / 2,
        );
        match node.control {
            Control::Workspace(_) | Control::OpenTerminal | Control::TaskManagerButton => {
                let fill = if node.selected { [52, 85, 92] } else { BAR };
                c.rect(x, y, w, h, if node.focused { FOCUS } else { fill })?;
                c.rect(x + 1, y + 1, w - 2, h - 2, fill)?;
                if node.selected {
                    c.rect(x + 1, y + h - 3, w - 2, 2, FOCUS)?;
                }
                let title = match node.control {
                    Control::TaskManagerButton => "Tasks",
                    _ => node.label,
                };
                c.text(x + 4, y + 5, ((w - 5) / 6) as usize, title.chars(), WHITE)?;
            }
            Control::Terminal => {
                c.panel(x, y, w, h, node.focused, "CLISHELL")?;
                if let Some(shell) = shell {
                    let (_, history) = shell.public_history();
                    for (i, line) in history.iter().enumerate() {
                        c.text(
                            x + 6,
                            y + 26 + 12 * i as u32,
                            ((w - 12) / 6) as usize,
                            line.text().chars(),
                            MUTED,
                        )?;
                    }
                    // The local visual shell retains its ordinary echo. The
                    // reader and Braille receive only the public history.
                    let last = y + h - 46;
                    if history.last() == Some(&mrml_terminal_probe::PublicLine::Private) {
                        c.text(
                            x + 6,
                            last,
                            ((w - 12) / 6) as usize,
                            shell.output().iter().copied(),
                            WHITE,
                        )?;
                    }
                    c.text(
                        x + 6,
                        last + 17,
                        ((w - 12) / 6) as usize,
                        core::iter::once('>')
                            .chain(core::iter::once(' '))
                            .chain(shell.input().iter().copied()),
                        FOCUS,
                    )?;
                    let col = shell.input().len() + 2;
                    c.rect(x + 6 + 6 * col as u32, last + 25, 5, 1, FOCUS)?;
                }
            }
            Control::CloseTerminal => {
                c.rect(
                    x + 1,
                    y + 1,
                    w - 2,
                    15,
                    if node.focused { FOCUS } else { BAR },
                )?;
                c.text(
                    x + w / 2 - 2,
                    y + 5,
                    1,
                    "X".chars(),
                    if node.focused { BACK } else { WHITE },
                )?;
            }
            Control::TaskManager => {
                c.panel(x, y, w, h, node.focused, "MicroVM task manager")?;
                c.text(x + 6, y + 28, 32, "Task list unavailable".chars(), MUTED)?;
            }
            Control::Diagnostics => {
                c.panel(x, y, w, h, node.focused, "Diagnostics")?;
                c.text(x + 5, y + 29, 19, "Desktop microVM".chars(), WHITE)?;
                c.text(x + 5, y + 42, 19, "CPU renderer".chars(), MUTED)?;
                c.text(x + 5, y + 68, 19, "Keyboard".chars(), WHITE)?;
                for (i, line) in [
                    "Tab: next",
                    "Shift Tab: previous",
                    "Enter: activate",
                    "F6: read history",
                ]
                .iter()
                .enumerate()
                {
                    c.text(x + 5, y + 81 + 12 * i as u32, 19, line.chars(), MUTED)?;
                }
            }
        }
    }
    Ok(())
}
