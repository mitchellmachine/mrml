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
        self.read_view(&View::decode(wire)?)
    }

    fn read_view(&mut self, view: &View) -> Option<Reading> {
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

mod publisher_lifetime {
    use super::super::ordering::{Publisher, Subscription};
    use super::*;
    use std::rc::Rc;

    // Identity is carried by the host callback, outside the snapshot bytes.
    // Queued callbacks keep their original allocation alive.
    struct Delivery {
        source: Rc<()>,
        frame: [u8; WIRE_BYTES],
    }

    struct Source {
        identity: Rc<()>,
        revisions: Publisher,
        desktop: Pair,
    }

    impl Source {
        fn capture(&mut self) -> Delivery {
            Delivery {
                source: self.identity.clone(),
                frame: self
                    .revisions
                    .publish(&self.desktop)
                    .expect("valid hosted publication"),
            }
        }
    }

    enum Observation {
        NoTerminals { revision: u32 },
        Terminals(Reading),
    }

    impl Observation {
        fn expect_terminals(self) -> Reading {
            match self {
                Self::Terminals(reading) => reading,
                Self::NoTerminals { .. } => panic!("expected a terminal observation"),
            }
        }
    }

    enum Owner {
        Withdrawn,
        Subscribed {
            active: Rc<()>,
            revisions: Subscription,
            reader: LocalReader,
        },
    }

    impl Owner {
        fn attach(panes: Pair) -> (Self, Source) {
            let active = Rc::new(());
            let reader = LocalReader {
                review: (panes.review.0, panes.review.1.get()),
                events: Reader::default(),
            };
            let source = Source {
                identity: active.clone(),
                revisions: Publisher::default(),
                desktop: panes,
            };
            (
                Self::Subscribed {
                    active,
                    revisions: Subscription::default(),
                    reader,
                },
                source,
            )
        }

        fn replace(&mut self, panes: Pair) -> Source {
            let (next, source) = Self::attach(panes);
            *self = next;
            source
        }

        fn withdraw(&mut self) {
            *self = Self::Withdrawn;
        }

        fn current_view(&self) -> Option<&View> {
            match self {
                Self::Withdrawn => None,
                Self::Subscribed { revisions, .. } => revisions.current(),
            }
        }

        fn receive(&mut self, delivery: &Delivery) -> Option<Observation> {
            let Self::Subscribed {
                active,
                revisions,
                reader,
            } = self
            else {
                return None;
            };
            if !Rc::ptr_eq(active, &delivery.source) {
                return None;
            }
            let view = revisions.newest(&delivery.frame)?;
            if view.histories.is_empty() {
                reader.events = Reader::default();
                return Some(Observation::NoTerminals {
                    revision: view.revision,
                });
            }
            reader.read_view(view).map(Observation::Terminals)
        }
    }

    fn terminals(first_keys: &[u8], second_keys: &[u8]) -> Pair {
        let mut first = Pane::open(0);
        let mut second = Pane::open(first.instance.get());
        for &key in first_keys {
            first.press(key);
        }
        for &key in second_keys {
            second.press(key);
        }
        Pair {
            focus: (Control::Terminal, first.instance),
            review: (Control::Terminal, second.instance),
            panes: [first, second],
        }
    }

    #[test]
    #[ignore = "opt-in hosted reader with publisher replacement"]
    fn callbacks_stay_with_their_publisher_across_replacement() {
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let focus = [Announcement::Focus(Control::Terminal, false)];
        let (mut owner, mut old) = Owner::attach(terminals(&status, &help));
        let first = owner.receive(&old.capture()).unwrap().expect_terminals();
        assert_eq!(first.announcements, focus);
        assert_eq!(first.focused.1, "Shell ready");
        assert_eq!(first.reviewed.1, "Commands: status, help, echo");
        let delayed = old.capture();

        // The successor deliberately reuses both terminal numbers and starts at revision one.
        let mut new = owner.replace(terminals(&help, &status));
        let fresh = new.capture();
        assert_eq!(View::decode(&fresh.frame).unwrap().revision, 1);
        assert_eq!(View::decode(&delayed.frame).unwrap().revision, 2);
        assert!(owner.receive(&delayed).is_none());
        let presented = owner.receive(&fresh).unwrap().expect_terminals();
        assert_eq!(presented.focused.0, first.focused.0);
        assert_eq!(presented.reviewed.0, first.reviewed.0);
        assert_ne!(presented.focused.0, presented.reviewed.0);
        assert_eq!(presented.focused.1, "Commands: status, help, echo");
        assert_eq!(presented.reviewed.1, "Shell ready");
        assert_eq!(presented.announcements, focus);
        assert!(owner.receive(&delayed).is_none());
        assert!(owner.receive(&fresh).is_none());

        new.desktop.panes[0].press(0x1b); // unsent x
        assert_eq!(
            new.desktop.panes[0].route.shell.as_ref().unwrap().input(),
            &['x']
        );
        let updated = new.capture();
        assert_eq!(updated.frame[..4], fresh.frame[..4]);
        assert_eq!(updated.frame[8..], fresh.frame[8..]);
        let refresh = owner.receive(&updated).unwrap().expect_terminals();
        assert_eq!(refresh.focused, presented.focused);
        assert_eq!(refresh.reviewed, presented.reviewed);
        assert!(refresh.announcements.is_empty());
    }

    #[test]
    #[ignore = "opt-in hosted reader with a withdrawn publisher"]
    fn withdrawn_reader_stays_unavailable_until_a_fresh_publication() {
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let (mut owner, mut old) = Owner::attach(terminals(&status, &[]));
        let published = old.capture();
        let initial = owner.receive(&published).unwrap().expect_terminals();
        assert_eq!(initial.focused.1, "Shell ready");
        assert_eq!(owner.current_view().unwrap().revision, 1);

        old.desktop.panes[0].press(0x1b); // x, never submitted
        assert_eq!(
            old.desktop.panes[0].route.shell.as_ref().unwrap().input(),
            &['x']
        );
        let pending = old.capture();
        assert_eq!(pending.frame[..4], published.frame[..4]);
        assert_eq!(pending.frame[8..], published.frame[8..]);

        owner.withdraw();
        drop(old);
        assert!(owner.current_view().is_none());
        assert!(owner.receive(&pending).is_none());
        assert!(owner.current_view().is_none());

        let mut fresh = owner.replace(terminals(&[], &status));
        assert!(!Rc::ptr_eq(&pending.source, &fresh.identity));
        assert!(owner.current_view().is_none());
        let first = fresh.capture();
        let reading = owner.receive(&first).unwrap().expect_terminals();
        assert_eq!(owner.current_view().unwrap().revision, 1);
        assert_eq!(
            reading.focused,
            public_terminal_fields(fresh.desktop.panes[0].view())
        );
        assert!(reading.focused.1.is_empty());
        assert_eq!(reading.reviewed.1, "Shell ready");
        assert_eq!(
            reading.announcements,
            [Announcement::Focus(Control::Terminal, false)]
        );
        assert!(owner.receive(&first).is_none());
    }

    #[test]
    #[ignore = "opt-in hosted observation with no visible terminals"]
    fn live_empty_terminal_view_is_distinct_from_withdrawal() {
        let (mut owner, source) = Owner::attach(terminals(&[], &[]));
        let desktop = Desktop::new(960, 520).unwrap();
        let empty = View::from_v1(desktop.public_snapshot(None), 1);
        let delivery = Delivery {
            source: source.identity.clone(),
            frame: empty.encode().unwrap(),
        };

        assert!(matches!(
            owner.receive(&delivery),
            Some(Observation::NoTerminals { revision: 1 })
        ));
        assert_eq!(owner.current_view(), Some(&empty));
        assert!(owner.receive(&delivery).is_none());
        assert_eq!(owner.current_view(), Some(&empty));

        owner.withdraw();
        assert!(owner.receive(&delivery).is_none());
        assert!(owner.current_view().is_none());
    }
}
