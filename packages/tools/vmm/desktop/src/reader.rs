//! Native readers receive only the validated public semantic snapshot.
//! There is no VM route, key injector, framebuffer or private string here.
use super::{Control, Result, Snapshot, ui::Input};
use mrml_desktop::semantics::Announcement;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Node {
    control: Option<Control>,
    id: String,
    name: &'static str,
    value: String,
    detail: String,
    selected: bool,
    focused: bool,
}
impl Node {
    #[cfg(windows)]
    fn root() -> Self {
        Self {
            control: None,
            id: "workspace".into(),
            name: "MRML workspace",
            value: String::new(),
            detail: String::new(),
            selected: false,
            focused: false,
        }
    }
    fn from_view(view: Snapshot, control: Control) -> Self {
        let terminal = control == Control::Terminal;
        let generation = if terminal || control == Control::CloseTerminal {
            view.instance()
        } else {
            0
        };
        let value = if terminal {
            view.history()
                .map(|line| line.text())
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            view.value(control).into()
        };
        let detail = if terminal {
            view.output_cursor().map_or_else(
                || "No public output cursor".into(),
                |(row, column)| format!("Public output cursor, row {row}, column {column}"),
            )
        } else {
            String::new()
        };
        Self {
            control: Some(control),
            id: format!("{}.{generation}", control.slot()),
            name: control.accessible_name(),
            value,
            detail,
            selected: view.selected(control),
            focused: view.focus() == control,
        }
    }
}

#[cfg(windows)]
#[path = "reader_windows.rs"]
mod platform;
#[cfg(target_os = "linux")]
#[path = "reader_linux.rs"]
mod platform;
pub use platform::Window;

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_desktop::semantics::SNAPSHOT_BYTES;
    #[test]
    #[ignore = "opt-in hosted reader and virtual strip parity"]
    fn terminal_history_matches_rendered_strip_across_cell_widths() {
        crate::keyboard_workflow::with_console(|console| {
            console.refresh().unwrap();
            for command in ["open", "type status", "enter", "type echo ambernote", "enter"] {
                console.command(command).unwrap();
            }
            let view = console.view;
            let revision = console.revision;
            let terminal = Node::from_view(view, Control::Terminal);
            assert_eq!((terminal.id.as_str(), terminal.name), ("7.1", "CLISHELL"));
            assert!(terminal.focused);
            assert_eq!(terminal.value, "Shell ready\nPrivate output");
            assert_eq!(terminal.detail, "No public output cursor");

            // Six-dot cells for the full public label, followed by blank cells.
            let label = "CLISHELL terminal focused Shell ready Private output";
            let dots = [
                9, 7, 10, 14, 19, 17, 7, 7, 0, 30, 17, 23, 13, 10, 29, 1, 7, 0,
                11, 21, 9, 37, 14, 17, 25, 0, 14, 19, 17, 7, 7, 0, 23, 17, 1,
                25, 61, 0, 15, 23, 10, 39, 1, 30, 17, 0, 21, 37, 30, 15, 37, 30,
            ];
            for width in [20, 80, 20] {
                console.command(&format!("cells {width}")).unwrap();
                let visible = width.min(label.len());
                assert_eq!(console.braille.description(console.view), &label[..visible]);
                let sampled = crate::ui::sampled_strip_cells(console.braille.cells());
                assert_eq!(sampled.len(), width);
                assert_eq!(&sampled[..visible], &dots[..visible]);
                assert!(sampled[visible..].iter().all(|cell| *cell == 0));
                let mut events = Vec::new();
                assert!(console.refresh_to(&mut events).unwrap().is_empty());
                assert!(events.is_empty());
                assert_eq!(console.revision, revision);
                assert_eq!(console.view, view);
                assert_eq!(Node::from_view(console.view, Control::Terminal), terminal);
            }
        });
    }

    #[test]
    fn terminal_projection_retains_six_public_lines_and_the_full_incarnation() {
        let mut bytes = [0u8; SNAPSHOT_BYTES];
        bytes[..12].copy_from_slice(&[1, 8, 7, 1, 1, 2, 3, 4, 5, 7, 8, 9]);
        bytes[13..19].copy_from_slice(&[1, 3, 1, 3, 1, 3]);
        bytes[19] = 6;
        bytes[20..28].copy_from_slice(&17u64.to_le_bytes());
        bytes[28..36].copy_from_slice(&u64::MAX.to_le_bytes());
        let view = Snapshot::parse(bytes).unwrap();
        let node = Node::from_view(view, Control::Terminal);
        assert_eq!(node.id, "7.18446744073709551615");
        assert_eq!(node.value.lines().count(), 6);
        assert!(
            node.value
                .lines()
                .all(|line| matches!(line, "Shell ready" | "Private output"))
        );
        assert_eq!(node.detail, "No public output cursor");
        assert!(node.focused);
        assert_eq!(
            Node::from_view(view, Control::CloseTerminal).id,
            "8.18446744073709551615"
        );
        assert!(Node::from_view(view, Control::Workspace(1)).selected);
        assert_eq!(Node::from_view(view, Control::Workspace(1)).id, "1.0");
    }
}

#[cfg(test)]
pub(super) fn public_terminal_fields(view: Snapshot) -> (String, String, String) {
    let node = Node::from_view(view, Control::Terminal);
    (node.id, node.value, node.detail)
}
