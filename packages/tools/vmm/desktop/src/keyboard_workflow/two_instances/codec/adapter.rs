//! Read-only bridge for the private two-terminal fixture.
use super::*;
use crate::reader::public_terminal_fields;

impl View {
    // Each v1 slice describes one terminal for the existing reader formatter.
    // Only the slice selected by the combined focus key drives announcements.
    fn terminal_slice(&self, key: ControlKey) -> Option<Snapshot> {
        if key.0 != Control::Terminal {
            return None;
        }
        let history = self.histories.iter().find(|h| h.owner.get() == key.1)?;
        let mut bytes = [0; SNAPSHOT_BYTES];
        bytes[..12].copy_from_slice(&[1, 8, 7, self.workspace, 1, 2, 3, 4, 5, 7, 8, 9]);
        for (byte, line) in bytes[13..19].iter_mut().zip(&history.lines) {
            *byte = *line as u8;
        }
        bytes[19] = history.lines.len() as u8;
        bytes[20..28].copy_from_slice(&history.sequence.to_le_bytes());
        bytes[28..36].copy_from_slice(&key.1.to_le_bytes());
        if let Some(last) = history
            .lines
            .last()
            .filter(|line| **line != PublicLine::Private)
        {
            bytes[36] = last.text().len().try_into().ok()?;
        }
        Snapshot::parse(bytes)
    }
}

struct LocalReader {
    review: ControlKey,
    events: Reader,
}

struct Reading {
    focused: (String, String, String),
    reviewed: (String, String, String),
    announcements: Vec<Announcement>,
}

impl LocalReader {
    fn read(&mut self, wire: &[u8]) -> Option<Reading> {
        let view = View::decode(wire)?;
        let focused = view.terminal_slice(view.focus)?;
        let reviewed = view.terminal_slice(self.review)?;
        let mut announcements = Vec::new();
        self.events
            .update(focused, |event| announcements.push(event));
        Some(Reading {
            focused: public_terminal_fields(focused),
            reviewed: public_terminal_fields(reviewed),
            announcements,
        })
    }
}

#[test]
#[ignore = "opt-in hosted public reader with a private v2 snapshot"]
fn review_reads_only_the_selected_public_history() {
    let mut a = Pane::open(0);
    let mut b = Pane::open(a.instance.get());
    for key in [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28] {
        a.press(key);
    } // status
    for key in [
        0x0b, 0x08, 0x0f, 0x13, 0x28, 0x08, 0x06, 0x0b, 0x12, 0x2c, 0x05, 0x28,
    ] {
        b.press(key); // help; echo b
    }

    let snapshot = |a: &Pane, b: &Pane, revision| {
        let mut view = View::from_v1(a.view(), revision);
        view.histories
            .extend(View::from_v1(b.view(), revision).histories);
        view.encode().unwrap()
    };
    let wire = snapshot(&a, &b, 7);
    let mut reader = LocalReader {
        review: (Control::Terminal, b.instance.get()),
        events: Reader::default(),
    };
    let first = reader.read(&wire).unwrap();
    // The existing v1 node formatter provides the compatibility oracle.
    assert_eq!(first.focused, public_terminal_fields(a.view()));
    assert_eq!(first.reviewed, public_terminal_fields(b.view()));
    assert_eq!(
        first.focused,
        (
            "7.1".into(),
            "Shell ready".into(),
            "Public output cursor, row 1, column 11".into()
        )
    );
    assert_eq!(
        first.reviewed,
        (
            "7.2".into(),
            "Commands: status, help, echo\nPrivate output".into(),
            "No public output cursor".into()
        )
    );
    assert_eq!(
        first.announcements,
        [Announcement::Focus(Control::Terminal, false)]
    );

    a.press(0x1b);
    assert_eq!(a.route.shell.as_ref().unwrap().input(), &['x']);
    assert_eq!(snapshot(&a, &b, 7), wire);
    let next = snapshot(&a, &b, 8);
    assert_eq!(next[4..8], 8u32.to_le_bytes());
    assert_eq!(next[..4], wire[..4]);
    assert_eq!(next[8..], wire[8..]);
    let refreshed = reader.read(&next).unwrap();
    assert_eq!(refreshed.focused, first.focused);
    assert_eq!(refreshed.reviewed, first.reviewed);
    assert!(refreshed.announcements.is_empty());
}
