use super::{Result, braille::Braille};
use mrml_desktop::semantics::{Announcement, Snapshot};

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
    if command != "cells" {
        display.pan(view, revision, command == "pan next")?;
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
    if let Some(speak) = speak.filter(|_| command != "cells") {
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
