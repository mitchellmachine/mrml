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

#[derive(Debug, PartialEq, Eq)]
struct MissingReview(ControlKey);

struct Reading {
    focused: (String, String, String),
    reviewed: std::result::Result<(String, String, String), MissingReview>,
    announcements: Vec<Announcement>,
    review_notice: Option<&'static str>,
}

impl LocalReader {
    fn read(&mut self, wire: &[u8]) -> Option<Reading> {
        self.read_view(&View::decode(wire)?)
    }

    fn render(&self, view: &View, focused: Snapshot) -> Reading {
        let reviewed = view
            .terminal_slice(self.review)
            .map(public_terminal_fields)
            .ok_or(MissingReview(self.review));
        Reading {
            focused: public_terminal_fields(focused),
            reviewed,
            announcements: Vec::new(),
            review_notice: None,
        }
    }

    fn read_view(&mut self, view: &View) -> Option<Reading> {
        let focused = view.terminal_slice(view.focus)?;
        let mut reading = self.render(view, focused);
        self.events
            .update(focused, |event| reading.announcements.push(event));
        Some(reading)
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
    assert_eq!(first.reviewed, Ok(public_terminal_fields(b.view())));
    assert_eq!(
        first.focused,
        (
            "7.1".into(),
            "Shell ready".into(),
            "Public output cursor, row 1, column 11".into()
        )
    );
    assert_eq!(
        first.reviewed.as_ref().unwrap(),
        &(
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

    // This borrow keeps the publication current while it is offered to readers.
    struct CurrentPublication<'a> {
        clock: &'a Publisher,
        delivery: Delivery,
    }

    impl CurrentPublication<'_> {
        fn deliver_to(&self, subscriber: &mut SubscriberStrip) -> Option<Observation> {
            let acknowledged = subscriber.owner.current_view().map(|view| view.revision);
            let revision = self.clock.current_revision();
            if acknowledged == Some(revision) {
                return None;
            }
            let input = if acknowledged.and_then(|last| last.checked_add(1)) == Some(revision) {
                SubscriberInput::Update(&self.delivery)
            } else {
                SubscriberInput::FullSnapshot(&self.delivery)
            };
            subscriber.apply(input)
        }
    }

    struct Source {
        identity: Rc<()>,
        revisions: Publisher,
        desktop: Pair,
    }

    impl Source {
        fn subscribe(&self, review: ControlKey) -> Owner {
            Owner::subscribed(&self.identity, review, Subscription::default())
        }

        fn publish_current(&mut self) -> CurrentPublication<'_> {
            let delivery = self.capture();
            CurrentPublication {
                clock: &self.revisions,
                delivery,
            }
        }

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
        fn subscribed(identity: &Rc<()>, review: ControlKey, revisions: Subscription) -> Self {
            Self::Subscribed {
                active: identity.clone(),
                revisions,
                reader: LocalReader {
                    review,
                    events: Reader::default(),
                },
            }
        }

        fn attach(panes: Pair) -> (Self, Source) {
            let review = (panes.review.0, panes.review.1.get());
            let source = Source {
                identity: Rc::new(()),
                revisions: Publisher::default(),
                desktop: panes,
            };
            (source.subscribe(review), source)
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

        // A v1 terminal slice names just one app instance. Only project to
        // the strip when it can also describe the actual keyboard focus.
        fn review_strip_slice(&self) -> Option<(Snapshot, u32)> {
            let Self::Subscribed {
                reader, revisions, ..
            } = self
            else {
                return None;
            };
            let view = revisions.current()?;
            if reader.review != view.focus {
                return None;
            }
            Some((view.terminal_slice(reader.review)?, view.revision))
        }

        // A redraw only formats this subscription's latest accepted public snapshot.
        fn redraw(&self) -> Option<Observation> {
            let Self::Subscribed {
                revisions, reader, ..
            } = self
            else {
                return None;
            };
            let view = revisions.current()?;
            if view.histories.is_empty() {
                return Some(Observation::NoTerminals {
                    revision: view.revision,
                });
            }
            Some(Observation::Terminals(
                reader.render(view, view.terminal_slice(view.focus)?),
            ))
        }

        // Explicit subscriber navigation follows only the currently accepted focus.
        fn review_focus(&mut self) -> Option<Observation> {
            let Self::Subscribed {
                revisions, reader, ..
            } = self
            else {
                return None;
            };
            let view = revisions.current()?;
            let focused = view.terminal_slice(view.focus)?;
            reader.review = view.focus;
            Some(Observation::Terminals(reader.render(view, focused)))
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
        assert_eq!(
            first.reviewed.as_ref().unwrap().1,
            "Commands: status, help, echo"
        );
        let delayed = old.capture();

        // The successor deliberately reuses both terminal numbers and starts at revision one.
        let mut new = owner.replace(terminals(&help, &status));
        let fresh = new.capture();
        assert_eq!(View::decode(&fresh.frame).unwrap().revision, 1);
        assert_eq!(View::decode(&delayed.frame).unwrap().revision, 2);
        assert!(owner.receive(&delayed).is_none());
        let presented = owner.receive(&fresh).unwrap().expect_terminals();
        assert_eq!(presented.focused.0, first.focused.0);
        assert_eq!(
            presented.reviewed.as_ref().unwrap().0,
            first.reviewed.as_ref().unwrap().0
        );
        assert_ne!(presented.focused.0, presented.reviewed.as_ref().unwrap().0);
        assert_eq!(presented.focused.1, "Commands: status, help, echo");
        assert_eq!(presented.reviewed.as_ref().unwrap().1, "Shell ready");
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
        assert_eq!(reading.reviewed.unwrap().1, "Shell ready");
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

    #[test]
    #[ignore = "opt-in hosted redraw across independent read subscriptions"]
    fn redraw_keeps_each_subscribers_accepted_focus_and_review() {
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let (mut left, mut source) = Owner::attach(terminals(&status, &help));
        let a = source.desktop.panes[0].instance;
        let b = source.desktop.panes[1].instance;
        let mut right = source.subscribe((Control::Terminal, a.get()));
        let initial = source.capture();
        left.receive(&initial).unwrap();
        right.receive(&initial).unwrap();
        source.desktop.panes[0].press(0x1b);
        assert_eq!(
            source.desktop.panes[0]
                .route
                .shell
                .as_ref()
                .unwrap()
                .input(),
            &['x']
        );
        source.desktop.focus = (Control::Terminal, b);
        let moved = source.capture();
        let update = left.receive(&moved).unwrap().expect_terminals();
        assert_eq!(
            update.announcements,
            [Announcement::Focus(Control::Terminal, false)]
        );
        assert!(left.receive(&initial).is_none());

        let a_fields = public_terminal_fields(source.desktop.panes[0].view());
        let b_fields = public_terminal_fields(source.desktop.panes[1].view());
        assert_eq!(a_fields.1, "Shell ready");
        assert_eq!(b_fields.1, "Commands: status, help, echo");
        let l = left.redraw().unwrap().expect_terminals();
        let r = right.redraw().unwrap().expect_terminals();
        assert_eq!(
            (&l.focused, l.reviewed.as_ref().unwrap()),
            (&b_fields, &b_fields)
        );
        assert_eq!(
            (&r.focused, r.reviewed.as_ref().unwrap()),
            (&a_fields, &a_fields)
        );
        assert!(l.announcements.is_empty() && r.announcements.is_empty());
        let catch_up = right.receive(&moved).unwrap().expect_terminals();
        assert_eq!(
            (&catch_up.focused, catch_up.reviewed.as_ref().unwrap()),
            (&b_fields, &a_fields)
        );
        assert_eq!(
            catch_up.announcements,
            [Announcement::Focus(Control::Terminal, false)]
        );

        let desktop = Desktop::new(960, 520).unwrap();
        let empty = Delivery {
            source: source.identity.clone(),
            frame: View::from_v1(desktop.public_snapshot(None), 3)
                .encode()
                .unwrap(),
        };
        left.withdraw();
        assert!(left.redraw().is_none());
        assert!(right.receive(&empty).is_some());
        assert!(right.receive(&moved).is_none());
        assert!(matches!(
            right.redraw(),
            Some(Observation::NoTerminals { revision: 3 })
        ));
        assert!(left.receive(&empty).is_none());
        assert!(left.redraw().is_none());
    }

    #[test]
    #[ignore = "opt-in hosted recovery of a missing terminal review target"]
    fn missing_review_keeps_the_live_focus_until_explicit_navigation() {
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let (mut left, mut source) = Owner::attach(terminals(&status, &help));
        let a = source.desktop.panes[0].instance;
        let b = source.desktop.panes[1].instance;
        let mut right = source.subscribe((Control::Terminal, a.get()));
        let initial = source.capture();
        let first = left.receive(&initial).unwrap().expect_terminals();
        assert_eq!(first.reviewed.unwrap().1, "Commands: status, help, echo");
        right.receive(&initial).unwrap();

        source.desktop.focused().press(0x1b); // unsent x
        assert_eq!(
            source
                .desktop
                .focused()
                .route
                .shell
                .as_ref()
                .unwrap()
                .input(),
            &['x']
        );
        source.desktop.close(b);
        let remaining = source.capture();
        let focus = public_terminal_fields(source.desktop.focused().view());
        assert_eq!(focus.1, "Shell ready");
        let received = left.receive(&remaining).unwrap().expect_terminals();
        let painted = left.redraw().unwrap().expect_terminals();
        for reading in [received, painted] {
            assert_eq!(reading.focused, focus);
            assert_eq!(
                reading.reviewed,
                Err(MissingReview((Control::Terminal, b.get())))
            );
            assert!(reading.announcements.is_empty());
        }
        let other = right.receive(&remaining).unwrap().expect_terminals();
        assert_eq!(other.reviewed.as_ref(), Ok(&focus));
        assert!(other.announcements.is_empty());
        let recovered = left.review_focus().unwrap().expect_terminals();
        assert_eq!(recovered.reviewed.as_ref(), Ok(&focus));
        assert!(recovered.announcements.is_empty());
        let after = left.redraw().unwrap().expect_terminals();
        assert_eq!(after.reviewed, recovered.reviewed);
        assert!(after.announcements.is_empty());
        let view = left.current_view().unwrap();
        assert_eq!(Some(view), right.current_view());
        assert_eq!(view.focus, (Control::Terminal, a.get()));
        assert_eq!(view.revision, 2);

        // Only the explicitly recovered, focused v1 slice is rendered here.
        let slice = view.terminal_slice(view.focus).unwrap();
        let mut strip = crate::braille::Braille::new(40).unwrap();
        strip.update(slice, view.revision);
        assert_eq!(
            strip.description(slice),
            "CLISHELL terminal focused Shell ready"
        );
        assert_eq!(
            &strip.cells()[26..],
            &[14, 19, 17, 7, 7, 0, 23, 17, 1, 25, 61, 0, 0, 0]
        );
    }

    #[test]
    #[ignore = "opt-in hosted review after terminal slot reuse"]
    fn review_recovery_after_slot_reuse_is_local_to_one_subscriber() {
        let (mut left, mut source) = Owner::attach(terminals(&[], &[]));
        let b = source.desktop.panes[1].instance;
        let retired = (Control::Terminal, b.get());
        let mut right = source.subscribe(retired);
        let original = source.capture();
        left.receive(&original).unwrap();
        right.receive(&original).unwrap();
        source.desktop.close(b);
        let c = source.desktop.open_in_vacancy();
        assert_ne!(c, b);
        source.desktop.focus = (Control::Terminal, c);
        let replacement = source.capture();
        source.desktop.focused().press(0x1b); // unsent x
        assert_eq!(
            source
                .desktop
                .focused()
                .route
                .shell
                .as_ref()
                .unwrap()
                .input(),
            &['x']
        );
        assert_eq!(source.desktop.public_frame(2).unwrap(), replacement.frame);

        for owner in [&mut left, &mut right] {
            let reading = owner.receive(&replacement).unwrap().expect_terminals();
            assert_eq!(reading.focused.0, format!("7.{}", c.get()));
            assert!(reading.focused.1.is_empty());
            assert_eq!(reading.reviewed, Err(MissingReview(retired)));
            assert_eq!(
                reading.announcements,
                [Announcement::Focus(Control::Terminal, false)]
            );
        }
        let follow = left.review_focus().unwrap().expect_terminals();
        assert_eq!(follow.reviewed.as_ref(), Ok(&follow.focused));
        assert!(follow.announcements.is_empty());
        let other = right.redraw().unwrap().expect_terminals();
        assert_eq!(other.reviewed, Err(MissingReview(retired)));
        assert!(other.announcements.is_empty());

        let view = left.current_view().unwrap();
        let slice = view.terminal_slice(view.focus).unwrap();
        let mut strip = crate::braille::Braille::new(40).unwrap();
        strip.update(slice, view.revision);
        assert_eq!(strip.description(slice), "CLISHELL terminal focused");
        assert_eq!(&strip.cells()[25..], &[0; 15]);
    }

    #[test]
    #[ignore = "opt-in hosted navigation across an empty publication"]
    fn review_recovery_in_an_empty_view_is_not_deferred() {
        let (mut owner, source) = Owner::attach(terminals(&[], &[]));
        let b = source.desktop.panes[1].instance.get();
        let idle = Desktop::new(960, 520).unwrap();
        let empty = Delivery {
            source: source.identity.clone(),
            frame: View::from_v1(idle.public_snapshot(None), 1)
                .encode()
                .unwrap(),
        };
        assert!(matches!(
            owner.receive(&empty),
            Some(Observation::NoTerminals { revision: 1 })
        ));
        assert!(owner.review_focus().is_none());
        assert!(matches!(
            owner.redraw(),
            Some(Observation::NoTerminals { revision: 1 })
        ));

        let next = Pane::open(b);
        let delivery = Delivery {
            source: source.identity.clone(),
            frame: View::from_v1(next.view(), 2).encode().unwrap(),
        };
        let current = owner.receive(&delivery).unwrap().expect_terminals();
        assert_eq!(current.focused, public_terminal_fields(next.view()));
        assert_eq!(current.reviewed, Err(MissingReview((Control::Terminal, b))));
        assert_eq!(
            current.announcements,
            [Announcement::Focus(Control::Terminal, false)]
        );
        let follow = owner.review_focus().unwrap().expect_terminals();
        assert_eq!(follow.reviewed.as_ref(), Ok(&current.focused));
        assert!(follow.announcements.is_empty());
    }

    #[test]
    #[ignore = "opt-in hosted two-terminal review with a paged virtual strip"]
    fn review_page_tracks_only_the_reviewed_terminals_public_content() {
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let (_, mut source) = Owner::attach(terminals(&status, &[]));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let b = (Control::Terminal, source.desktop.panes[1].instance.get());
        let mut owner = source.subscribe(a);
        let mut strip = crate::braille::Braille::new(20).unwrap();
        let first = owner.receive(&source.capture()).unwrap().expect_terminals();
        assert_eq!(
            first.announcements,
            [Announcement::Focus(Control::Terminal, false)]
        );
        assert_eq!(owner.current_view().unwrap().focus, a);
        let (slice, rev) = owner.review_strip_slice().unwrap();
        strip.update(slice, rev);
        strip.pan(slice, rev, true).unwrap();
        let page = [
            9, 37, 14, 17, 25, 0, 14, 19, 17, 7, 7, 0, 23, 17, 1, 25, 61, 0, 0, 0,
        ];
        assert_eq!(strip.description(slice), "cused Shell ready");
        assert_eq!(strip.cells(), page);

        for key in help {
            source.desktop.panes[1].press(key);
        }
        let update = owner.receive(&source.capture()).unwrap().expect_terminals();
        assert_eq!(
            owner.current_view().unwrap().terminal_lines(b),
            Some([PublicLine::Help].as_slice())
        );
        assert_eq!(update.reviewed, first.reviewed);
        assert!(update.announcements.is_empty());
        let (next, revision) = owner.review_strip_slice().unwrap();
        assert_eq!((next, revision), (slice, rev + 1));
        strip.update(next, revision);
        assert_eq!(strip.description(next), "cused Shell ready");
        assert_eq!(strip.cells(), page);
        assert!(
            owner
                .redraw()
                .unwrap()
                .expect_terminals()
                .announcements
                .is_empty()
        );

        for key in help {
            source.desktop.focused().press(key);
        }
        let changed = owner.receive(&source.capture()).unwrap().expect_terminals();
        assert_eq!(
            changed.announcements,
            [Announcement::Line(PublicLine::Help)]
        );
        assert_eq!(
            changed.reviewed.unwrap().1,
            "Shell ready\nCommands: status, help, echo"
        );
        let (next, revision) = owner.review_strip_slice().unwrap();
        strip.update(next, revision);
        assert_eq!(strip.description(next), "CLISHELL terminal fo");
        assert_eq!(
            strip.cells(),
            [
                9, 7, 10, 14, 19, 17, 7, 7, 0, 30, 17, 23, 13, 10, 29, 1, 7, 0, 11, 21
            ]
        );
        assert!(
            owner
                .redraw()
                .unwrap()
                .expect_terminals()
                .announcements
                .is_empty()
        );
    }

    #[test]
    #[ignore = "opt-in hosted split review and keyboard focus"]
    fn review_page_is_unavailable_for_a_separately_focused_terminal() {
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let (mut owner, mut source) = Owner::attach(terminals(&status, &help));
        let a = source.desktop.panes[0].instance;
        let b = source.desktop.panes[1].instance;
        let first = owner.receive(&source.capture()).unwrap().expect_terminals();
        assert_eq!(first.focused.0, format!("7.{a}"));
        assert_eq!(first.focused.1, "Shell ready");
        let reviewed = first.reviewed.unwrap();
        assert_eq!(reviewed.0, format!("7.{b}"));
        assert_eq!(reviewed.1, "Commands: status, help, echo");
        assert!(owner.review_strip_slice().is_none());

        source.desktop.focused().press(0x1b); // unsubmitted x in A
        assert_eq!(
            source
                .desktop
                .focused()
                .route
                .shell
                .as_ref()
                .unwrap()
                .input(),
            &['x']
        );
        let next = owner.receive(&source.capture()).unwrap().expect_terminals();
        assert_eq!(next.focused, first.focused);
        assert_eq!(next.reviewed, Ok(reviewed));
        assert!(next.announcements.is_empty());
        assert!(owner.review_strip_slice().is_none());
        let after = owner.redraw().unwrap().expect_terminals();
        assert_eq!(after.focused, next.focused);
        assert_eq!(after.reviewed, next.reviewed);
        assert!(after.announcements.is_empty());
    }

    #[test]
    #[ignore = "opt-in hosted announcements across a terminal focus change"]
    fn background_lines_are_quiet_until_focus_and_do_not_replay() {
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let (_, mut source) = Owner::attach(terminals(&[], &[]));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let b = source.desktop.panes[1].instance;
        let mut immediate = source.subscribe(a);
        let mut batched = source.subscribe(a);
        let first = source.capture();
        for owner in [&mut immediate, &mut batched] {
            let reading = owner.receive(&first).unwrap().expect_terminals();
            assert_eq!(
                reading.announcements,
                [Announcement::Focus(Control::Terminal, false)]
            );
        }

        // Only the first subscriber receives the intervening public revisions.
        for command in [&status[..], &help[..]] {
            for &key in command {
                source.desktop.panes[1].press(key);
            }
            let reading = immediate
                .receive(&source.capture())
                .unwrap()
                .expect_terminals();
            assert!(reading.announcements.is_empty());
            assert_eq!(reading.reviewed.as_ref(), Ok(&reading.focused));
            assert!(reading.focused.1.is_empty());
        }
        let before_draft = source.desktop.public_frame(3).unwrap();
        source.desktop.panes[1].press(0x1b);
        assert_eq!(
            source.desktop.panes[1]
                .route
                .shell
                .as_ref()
                .unwrap()
                .input(),
            &['x']
        );
        assert_eq!(source.desktop.public_frame(3).unwrap(), before_draft);

        source.desktop.focus = (Control::Terminal, b);
        let moved = source.capture();
        for owner in [&mut immediate, &mut batched] {
            let reading = owner.receive(&moved).unwrap().expect_terminals();
            assert_eq!(reading.focused.0, format!("7.{b}"));
            assert_eq!(
                reading.focused.1,
                "Shell ready\nCommands: status, help, echo"
            );
            assert_eq!(reading.reviewed.unwrap().0, format!("7.{}", a.1));
            assert_eq!(
                reading.announcements,
                [Announcement::Focus(Control::Terminal, false)]
            );
            assert!(
                owner
                    .redraw()
                    .unwrap()
                    .expect_terminals()
                    .announcements
                    .is_empty()
            );
        }

        source.desktop.focused().press(0x2a); // erase the unsent draft
        for key in status {
            source.desktop.focused().press(key);
        }
        let submitted = source.capture();
        for owner in [&mut immediate, &mut batched] {
            let reading = owner.receive(&submitted).unwrap().expect_terminals();
            assert_eq!(
                reading.announcements,
                [Announcement::Line(PublicLine::Ready)]
            );
            assert_eq!(
                reading.focused.1,
                "Shell ready\nCommands: status, help, echo\nShell ready"
            );
        }
    }

    #[test]
    #[ignore = "opt-in hosted review after skipping the close revision"]
    fn later_output_preserves_the_missing_review_until_follow_focus() {
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let (mut owner, mut source) = Owner::attach(terminals(&[], &help));
        let a = source.desktop.panes[0].instance;
        let b = source.desktop.panes[1].instance;
        let initial = owner.receive(&source.capture()).unwrap().expect_terminals();
        assert_eq!(initial.reviewed.unwrap().0, format!("7.{b}"));

        source.desktop.close(b);
        let _skipped_close = source.capture();
        for key in status {
            source.desktop.focused().press(key);
        }
        let current = owner.receive(&source.capture()).unwrap().expect_terminals();
        assert_eq!(owner.current_view().unwrap().revision, 3);
        assert_eq!(current.focused.0, format!("7.{a}"));
        assert_eq!(current.focused.1, "Shell ready");
        assert_eq!(
            current.announcements,
            [Announcement::Line(PublicLine::Ready)]
        );
        assert_eq!(
            current.reviewed,
            Err(MissingReview((Control::Terminal, b.get())))
        );
        assert!(owner.review_strip_slice().is_none());
        let repaint = owner.redraw().unwrap().expect_terminals();
        assert_eq!(repaint.reviewed, current.reviewed);
        assert!(repaint.announcements.is_empty());

        let chosen = owner.review_focus().unwrap().expect_terminals();
        assert_eq!(chosen.focused, current.focused);
        assert_eq!(chosen.reviewed, Ok(current.focused));
        assert!(chosen.announcements.is_empty());
        let (slice, revision) = owner.review_strip_slice().unwrap();
        assert_eq!((slice.instance(), revision), (a.get(), 3));
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ReviewPreview<'a> {
        revision: u32,
        focused: ControlKey,
        reviewed: ControlKey,
        sequence: u64,
        lines: &'a [PublicLine],
    }

    impl ReviewPreview<'_> {
        fn heading(&self) -> String {
            let role = self.reviewed.0;
            let mut label = format!("{} {}", role.accessible_name(), role.role());
            if self.focused == self.reviewed {
                label.push_str(" focused");
            }
            label
        }

        // The decoded history is bounded to six rows and its sequence covers all of them.
        fn rows(&self) -> impl Iterator<Item = (u64, usize, PublicLine)> + '_ {
            let base = self.sequence - self.lines.len() as u64;
            let mut start = self.heading().len() + 1;
            self.lines.iter().enumerate().map(move |(index, &line)| {
                let row = (base + index as u64 + 1, start, line);
                start += line.text().len() + 1;
                row
            })
        }

        fn label(&self) -> String {
            let mut label = self.heading();
            for line in self.lines {
                label.push(' ');
                label.push_str(line.text());
            }
            label
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ReviewPage {
        revision: u32,
        reviewed: ControlKey,
        focused: ControlKey,
        first_cell: usize,
        page_containing_first_cell: usize,
        text: String,
        continues: bool,
    }

    impl ReviewPreview<'_> {
        // The private preview labels use one ASCII byte per virtual cell.
        // Width may change while the first visible cell stays unaligned.
        fn page_at(&self, first_cell: usize, width: usize) -> Option<ReviewPage> {
            if !(1..=80).contains(&width) {
                return None;
            }
            let label = self.label();
            if first_cell >= label.len() {
                return None;
            }
            let end = first_cell + width.min(label.len() - first_cell);
            Some(ReviewPage {
                revision: self.revision,
                reviewed: self.reviewed,
                focused: self.focused,
                first_cell,
                page_containing_first_cell: first_cell / width + 1,
                text: label.get(first_cell..end)?.to_owned(),
                continues: end < label.len(),
            })
        }
    }

    #[test]
    #[ignore = "opt-in private subscriber page summary"]
    fn public_review_pages_distinguish_focus_and_continuation() {
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let (mut narrow, mut source) = Owner::attach(terminals(&[], &help));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let b = (Control::Terminal, source.desktop.panes[1].instance.get());
        let mut wide = source.subscribe(b);
        let first = source.capture();
        source.desktop.panes[0].press(0x1b); // unsent x
        assert_eq!(
            source.desktop.panes[0]
                .route
                .shell
                .as_ref()
                .unwrap()
                .input(),
            &['x']
        );
        assert_eq!(source.desktop.public_frame(1).unwrap(), first.frame);
        narrow.receive(&first).unwrap();
        wide.receive(&first).unwrap();

        let narrow_page = narrow
            .review_preview()
            .unwrap()
            .unwrap()
            .page_at(20, 20)
            .unwrap();
        assert_eq!(
            (
                narrow_page.revision,
                narrow_page.reviewed,
                narrow_page.focused
            ),
            (1, b, a)
        );
        assert_eq!(
            (
                narrow_page.first_cell,
                narrow_page.page_containing_first_cell
            ),
            (20, 2)
        );
        assert_eq!(narrow_page.text, "mmands: status, help");
        assert!(narrow_page.continues);
        let wide_page = wide
            .review_preview()
            .unwrap()
            .unwrap()
            .page_at(0, 80)
            .unwrap();
        assert_eq!(
            (wide_page.revision, wide_page.reviewed, wide_page.focused),
            (1, b, a)
        );
        assert_eq!(wide_page.page_containing_first_cell, 1);
        assert_eq!(
            wide_page.text,
            "CLISHELL terminal Commands: status, help, echo"
        );
        assert!(!wide_page.continues);

        for key in status {
            source.desktop.panes[1].press(key);
        }
        let update = source.capture();
        assert!(
            narrow
                .receive(&update)
                .unwrap()
                .expect_terminals()
                .announcements
                .is_empty()
        );
        let tail = narrow
            .review_preview()
            .unwrap()
            .unwrap()
            .page_at(40, 20)
            .unwrap();
        assert_eq!((tail.revision, tail.reviewed, tail.focused), (2, b, a));
        assert_eq!(tail.page_containing_first_cell, 3);
        assert_eq!(tail.text, ", echo Shell ready");
        assert!(!tail.continues);
        assert_eq!(
            wide.review_preview().unwrap().unwrap().page_at(0, 80),
            Some(wide_page)
        );
    }

    #[test]
    #[ignore = "opt-in private page summary across virtual width change"]
    fn resized_review_page_reports_the_retained_first_cell() {
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let (_, mut source) = Owner::attach(terminals(&help, &[]));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let mut reader = source.subscribe(a);
        reader.receive(&source.capture()).unwrap();
        let preview = reader.review_preview().unwrap().unwrap();
        let (snapshot, revision) = reader.review_strip_slice().unwrap();
        let mut strip = crate::braille::Braille::new(20).unwrap();
        strip.update(snapshot, revision);
        strip.pan(snapshot, revision, true).unwrap();

        for (width, expected_page, text, continues) in [
            (20, 2, "cused Commands: stat", true),
            (80, 1, "cused Commands: status, help, echo", false),
            (20, 2, "cused Commands: stat", true),
        ] {
            strip.set_width(width).unwrap();
            let first = strip.first_visible_cell();
            let page = preview.page_at(first, strip.cells().len()).unwrap();
            assert_eq!(
                (page.revision, page.reviewed, page.focused),
                (revision, a, a)
            );
            assert_eq!(
                (page.first_cell, page.page_containing_first_cell),
                (20, expected_page)
            );
            assert_eq!(page.continues, continues);
            assert_eq!(page.text, text);
            assert_eq!(page.text, strip.description(snapshot));
            assert_eq!(strip.cells(), &crate::braille::preview_cells(text)[..width]);
        }
    }

    impl Owner {
        fn review_preview(&self) -> Option<std::result::Result<ReviewPreview<'_>, MissingReview>> {
            let Self::Subscribed {
                reader, revisions, ..
            } = self
            else {
                return None;
            };
            let view = revisions.current()?;
            Some(
                view.histories.iter()
                    .find(|h| reader.review == (Control::Terminal, h.owner.get()))
                    .ok_or(MissingReview(reader.review))
                    .map(|h| ReviewPreview {
                        revision: view.revision,
                        focused: view.focus,
                        reviewed: reader.review,
                        sequence: h.sequence,
                        lines: &h.lines,
                    }),
            )
        }
    }

    #[test]
    #[ignore = "opt-in typed hosted review preview"]
    fn preview_uses_reviewed_history_and_actual_keyboard_identity() {
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let (mut owner, mut source) = Owner::attach(terminals(&help, &status));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let b = (Control::Terminal, source.desktop.panes[1].instance.get());
        let first = source.capture();
        source.desktop.panes[1].press(0x1b); // private, unsent x
        assert_eq!(
            source.desktop.panes[1]
                .route
                .shell
                .as_ref()
                .unwrap()
                .input(),
            &['x']
        );
        assert_eq!(source.desktop.public_frame(1).unwrap(), first.frame);
        owner.receive(&source.capture()).unwrap();
        let preview = owner.review_preview().unwrap().unwrap();
        assert_eq!(
            (preview.revision, preview.focused, preview.reviewed),
            (2, a, b)
        );
        assert_eq!(preview.lines, &[PublicLine::Ready]);
        assert_eq!(preview.label(), "CLISHELL terminal Shell ready");
        let cells = crate::braille::preview_cells(&preview.label());
        let expected = [
            9, 7, 10, 14, 19, 17, 7, 7, 0, 30, 17, 23, 13, 10, 29, 1, 7, 0, 14, 19, 17, 7, 7, 0,
            23, 17, 1, 25, 61,
        ];
        assert_eq!(&cells[..expected.len()], &expected);
        assert!(cells[expected.len()..].iter().all(|&cell| cell == 0));
        assert_eq!(crate::ui::sampled_strip_cells(&cells), cells);
        assert!(owner.review_strip_slice().is_none());

        owner.review_focus().unwrap();
        let focused = owner.review_preview().unwrap().unwrap();
        assert_eq!(
            (focused.revision, focused.focused, focused.reviewed),
            (2, a, a)
        );
        assert_eq!(
            focused.label(),
            "CLISHELL terminal focused Commands: status, help, echo"
        );
        for _ in 0..2 {
            for key in help {
                source.desktop.focused().press(key);
            }
        }
        owner.receive(&source.capture()).unwrap();
        let long = owner.review_preview().unwrap().unwrap().label();
        assert!(long.len() > 80);
        let bounded = crate::braille::preview_cells(&long);
        assert_eq!(bounded, crate::braille::preview_cells(&long[..80]));
        assert_eq!(crate::ui::sampled_strip_cells(&bounded), bounded);
    }

    #[test]
    #[ignore = "opt-in typed preview across delayed delivery and terminal removal"]
    fn preview_follows_one_accepted_revision_through_removal() {
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let (mut owner, mut source) = Owner::attach(terminals(&status, &[]));
        let a = source.desktop.panes[0].instance;
        let b = source.desktop.panes[1].instance;
        let reviewed = (Control::Terminal, b.get());
        let delayed = source.capture();
        owner.receive(&delayed).unwrap();
        let initial = owner.review_preview().unwrap().unwrap();
        assert_eq!(
            (initial.revision, initial.focused, initial.reviewed),
            (1, (Control::Terminal, a.get()), reviewed)
        );
        assert!(initial.lines.is_empty());

        source.desktop.focus = (Control::Terminal, b);
        for key in help {
            source.desktop.focused().press(key);
        }
        let latest = source.capture();
        owner.receive(&latest).unwrap();
        assert!(owner.receive(&delayed).is_none());
        let current = owner.review_preview().unwrap().unwrap();
        assert_eq!(
            (current.revision, current.focused, current.reviewed),
            (2, reviewed, reviewed)
        );
        assert_eq!(current.lines, &[PublicLine::Help]);
        assert_eq!(
            current.label(),
            "CLISHELL terminal focused Commands: status, help, echo"
        );

        source.desktop.close(b);
        let reading = owner.receive(&source.capture()).unwrap().expect_terminals();
        assert_eq!(reading.focused.1, "Shell ready");
        assert_eq!(reading.reviewed, Err(MissingReview(reviewed)));
        assert!(owner.receive(&latest).is_none());
        assert_eq!(owner.current_view().unwrap().revision, 3);
        assert_eq!(owner.review_preview(), Some(Err(MissingReview(reviewed))));
        owner.withdraw();
        assert!(owner.review_preview().is_none());
    }

    impl Owner {
        fn paint_preview(&self, width: usize, pixels: &mut Vec<u8>) {
            let cells = match self.review_preview() {
                Some(Ok(preview)) => crate::braille::preview_cells(&preview.label()),
                Some(Err(_)) | None => [0; 80],
            };
            assert!((1..=cells.len()).contains(&width));
            crate::ui::paint_preview_strip(&cells[..width], pixels);
        }
    }

    #[test]
    #[ignore = "opt-in retained virtual review strip"]
    fn retained_preview_clears_on_missing_review_and_withdrawal() {
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let (mut owner, mut source) = Owner::attach(terminals(&status, &help));
        let b = source.desktop.panes[1].instance;
        let mut pixels = Vec::new();
        let mut expected = Vec::new();
        let mut blank = Vec::new();
        crate::ui::paint_preview_strip(&[0; 80], &mut blank);

        owner.receive(&source.capture()).unwrap();
        owner.paint_preview(80, &mut pixels);
        let b_cells =
            crate::braille::preview_cells("CLISHELL terminal Commands: status, help, echo");
        crate::ui::paint_preview_strip(&b_cells, &mut expected);
        assert!(pixels == expected && pixels != blank);

        source.desktop.close(b);
        owner.receive(&source.capture()).unwrap();
        assert_eq!(
            owner.review_preview(),
            Some(Err(MissingReview((Control::Terminal, b.get()))))
        );
        owner.paint_preview(80, &mut pixels);
        assert!(
            pixels == blank,
            "missing review must erase the entire previous strip"
        );

        let recovered = owner.review_focus().unwrap().expect_terminals();
        assert_eq!(recovered.reviewed.unwrap().1, "Shell ready");
        assert!(recovered.announcements.is_empty());
        owner.paint_preview(80, &mut pixels);
        let a_cells = crate::braille::preview_cells("CLISHELL terminal focused Shell ready");
        crate::ui::paint_preview_strip(&a_cells, &mut expected);
        assert!(pixels == expected && pixels != blank);

        owner.withdraw();
        assert!(owner.review_preview().is_none());
        owner.paint_preview(80, &mut pixels);
        assert!(pixels == blank, "withdrawal must erase the recovered strip");
    }

    #[test]
    #[ignore = "opt-in independently retained hosted review strips"]
    fn subscribers_keep_distinct_strip_widths_through_target_loss_and_recovery() {
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let (mut wide, mut source) = Owner::attach(terminals(&status, &help));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let b = source.desktop.panes[1].instance;
        let mut narrow = source.subscribe(a);
        let mut narrow_pixels = Vec::new();
        let mut wide_pixels = Vec::new();
        let render = |cells: &[u8]| {
            let mut pixels = Vec::new();
            crate::ui::paint_preview_strip(cells, &mut pixels);
            pixels
        };
        let a_cells = crate::braille::preview_cells("CLISHELL terminal focused Shell ready");
        let b_cells =
            crate::braille::preview_cells("CLISHELL terminal Commands: status, help, echo");
        let a20 = render(&a_cells[..20]);
        let a80 = render(&a_cells);
        let b80 = render(&b_cells);
        let blank80 = render(&[0; 80]);
        assert!(a20 != a80 && b80 != a80 && b80 != blank80);
        let initial = source.capture();
        narrow.receive(&initial).unwrap();
        wide.receive(&initial).unwrap();
        narrow.paint_preview(20, &mut narrow_pixels);
        wide.paint_preview(80, &mut wide_pixels);
        assert!(narrow_pixels == a20 && wide_pixels == b80);

        source.desktop.close(b);
        let closed = source.capture();
        narrow.receive(&closed).unwrap();
        narrow.paint_preview(20, &mut narrow_pixels);
        assert!(narrow_pixels == a20 && wide_pixels == b80);
        wide.receive(&closed).unwrap();
        assert_eq!(
            wide.review_preview(),
            Some(Err(MissingReview((Control::Terminal, b.get()))))
        );
        wide.paint_preview(80, &mut wide_pixels);
        assert!(wide_pixels == blank80 && narrow_pixels == a20);

        let recovered = wide.review_focus().unwrap().expect_terminals();
        assert!(recovered.announcements.is_empty());
        wide.paint_preview(80, &mut wide_pixels);
        assert!(wide_pixels == a80 && narrow_pixels == a20);
        let still_reviewing = narrow.review_preview().unwrap().unwrap();
        assert_eq!((still_reviewing.reviewed, still_reviewing.revision), (a, 2));
    }

    // A local subscriber consumes ordered lifecycle inputs from one publisher.
    // Only its preferences survive a disconnect. Reconnect samples the publisher's
    // revision boundary; no pane, command channel or draft is given to the reducer.
    enum SubscriberInput<'a> {
        Reconnect(&'a Rc<()>, &'a Publisher),
        Update(&'a Delivery),
        FullSnapshot(&'a Delivery),
        Disconnect,
    }

    impl Source {
        fn connected(&self) -> SubscriberInput<'_> {
            SubscriberInput::Reconnect(&self.identity, &self.revisions)
        }
    }

    struct ReviewAnchor {
        revision: u32,
        focused: ControlKey,
        reviewed: ControlKey,
        oldest: u64,
        row: u64,
        column: usize,
        line: PublicLine,
    }

    impl ReviewAnchor {
        fn after_rollover(&self, preview: &ReviewPreview<'_>) -> Option<(usize, bool)> {
            if self.revision.checked_add(1) != Some(preview.revision)
                || (self.focused, self.reviewed) != (preview.focused, preview.reviewed)
            {
                return None;
            }
            let (oldest, start, _) = preview.rows().next()?;
            if oldest <= self.oldest {
                return None;
            }
            if self.row < oldest {
                return Some((start, true));
            }
            let (_, start, _) = preview.rows()
                .find(|&(row, _, line)| row == self.row && line == self.line)?;
            Some((start + self.column, false))
        }
    }

    struct SubscriberStrip {
        publisher: Rc<()>,
        review: ControlKey,
        width: usize,
        first_cell: usize,
        owner: Owner,
        pixels: Vec<u8>,
    }

    impl SubscriberStrip {
        fn new(publisher: &Rc<()>, review: ControlKey, width: usize) -> Self {
            let owner = Owner::Withdrawn;
            let mut pixels = Vec::new();
            owner.paint_preview(width, &mut pixels);
            Self {
                publisher: publisher.clone(),
                review,
                width,
                first_cell: 0,
                owner,
                pixels,
            }
        }

        fn current_page(&self) -> Option<ReviewPage> {
            self.owner
                .review_preview()?
                .ok()?
                .page_at(self.first_cell, self.width)
        }

        fn paint_page(&mut self) {
            let cells = self
                .current_page()
                .map_or([0; 80], |page| crate::braille::preview_cells(&page.text));
            crate::ui::paint_preview_strip(&cells[..self.width], &mut self.pixels);
        }

        fn next_review_page(&mut self) -> bool {
            if !self.current_page().is_some_and(|page| page.continues) {
                return false;
            }
            self.first_cell += self.width;
            self.paint_page();
            true
        }

        fn row_anchor(&self) -> Option<ReviewAnchor> {
            let preview = self.owner.review_preview()?.ok()?;
            let oldest = preview.rows().next()?.0;
            let (row, start, line) = preview.rows().find(|&(_, start, line)| {
                (start..=start + line.text().len()).contains(&self.first_cell)
            })?;
            Some(ReviewAnchor {
                revision: preview.revision,
                focused: preview.focused,
                reviewed: preview.reviewed,
                oldest,
                row,
                column: self.first_cell - start,
                line,
            })
        }

        fn review_latest(&mut self) -> Option<()> {
            let start = self.owner.review_preview()?.ok()?.rows().last()?.1;
            self.first_cell = start;
            self.paint_page();
            Some(())
        }

        fn follow_focus(&mut self) -> Option<Observation> {
            let focus = self.owner.current_view()?.focus;
            let observation = self.owner.review_focus()?;
            self.review = focus;
            self.first_cell = 0;
            self.paint_page();
            Some(observation)
        }

        // Compare only the subscriber's accepted public presentation across updates.
        fn reviewed_label(&self) -> Option<(ControlKey, String)> {
            let preview = self.owner.review_preview()?.ok()?;
            Some((preview.reviewed, preview.label()))
        }

        fn apply(&mut self, input: SubscriberInput<'_>) -> Option<Observation> {
            match input {
                SubscriberInput::Disconnect => {
                    self.owner.withdraw();
                    self.first_cell = 0;
                    self.paint_page();
                }
                SubscriberInput::Reconnect(identity, clock) => {
                    if matches!(self.owner, Owner::Withdrawn)
                        && Rc::ptr_eq(&self.publisher, identity)
                    {
                        self.owner =
                            Owner::subscribed(identity, self.review, clock.subscribe_from_now());
                    }
                }
                SubscriberInput::Update(delivery) | SubscriberInput::FullSnapshot(delivery) => {
                    let previous = if self.first_cell == 0 {
                        None
                    } else {
                        self.reviewed_label()
                    };
                    let anchor = self.row_anchor();
                    let mut observation = self.owner.receive(delivery)?;
                    // A full snapshot restores readable history. Only a changed focus
                    // is an announcement; historical rows are not new submissions.
                    if matches!(input, SubscriberInput::FullSnapshot(_))
                        && let Observation::Terminals(reading) = &mut observation
                    {
                        reading.announcements.retain(|event| matches!(event, Announcement::Focus(..)));
                    }
                    let rollover = anchor.and_then(|anchor| {
                        anchor.after_rollover(&self.owner.review_preview()?.ok()?)
                    });
                    if let Some((offset, expired)) = rollover {
                        self.first_cell = offset;
                        if expired && let Observation::Terminals(reading) = &mut observation {
                            reading.review_notice = Some("Review: earlier row expired; showing oldest retained row");
                        }
                    } else if self.first_cell != 0 && previous != self.reviewed_label() {
                        self.first_cell = 0;
                    }
                    self.paint_page();
                    return Some(observation);
                }
            }
            None
        }
    }

    fn expected_pixels(label: &str, width: usize) -> Vec<u8> {
        let cells = crate::braille::preview_cells(label);
        let mut pixels = Vec::new();
        crate::ui::paint_preview_strip(&cells[..width], &mut pixels);
        pixels
    }

    #[test]
    #[ignore = "opt-in ordered private subscriber inputs"]
    fn ordered_inputs_preserve_each_subscribers_review_and_strip() {
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let (_, mut source) = Owner::attach(terminals(&status, &help));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let b = (Control::Terminal, source.desktop.panes[1].instance.get());
        let mut narrow = SubscriberStrip::new(&source.identity, a, 20);
        let mut wide = SubscriberStrip::new(&source.identity, b, 80);
        let a20 = expected_pixels("CLISHELL terminal focused Shell ready", 20);
        let b80 = expected_pixels("CLISHELL terminal Commands: status, help, echo", 80);
        let blank80 = expected_pixels("", 80);
        let focus = [Announcement::Focus(Control::Terminal, false)];
        narrow.apply(source.connected());
        wide.apply(source.connected());

        let first = source.capture();
        source.desktop.panes[1].press(0x1b); // private unsent x in B
        assert_eq!(
            source.desktop.panes[1]
                .route
                .shell
                .as_ref()
                .unwrap()
                .input(),
            &['x']
        );
        assert_eq!(source.desktop.public_frame(1).unwrap(), first.frame);
        for strip in [&mut narrow, &mut wide] {
            let reading = strip
                .apply(SubscriberInput::Update(&first))
                .unwrap()
                .expect_terminals();
            assert_eq!(reading.announcements, focus);
        }
        assert!(narrow.pixels == a20 && wide.pixels == b80 && wide.pixels != blank80);
        wide.apply(SubscriberInput::Disconnect);
        assert!(wide.pixels == blank80 && wide.owner.redraw().is_none());
        let intermediate = source.capture();
        assert!(wide.apply(SubscriberInput::Update(&intermediate)).is_none());
        let reading = narrow
            .apply(SubscriberInput::Update(&intermediate))
            .unwrap()
            .expect_terminals();
        assert!(reading.announcements.is_empty());
        assert!(narrow.pixels == a20 && wide.pixels == blank80);

        wide.apply(source.connected());
        assert!(wide.pixels == blank80 && wide.owner.redraw().is_none());
        let fresh = source.capture();
        let reading = wide
            .apply(SubscriberInput::Update(&fresh))
            .unwrap()
            .expect_terminals();
        assert_eq!(reading.announcements, focus);
        let preview = wide.owner.review_preview().unwrap().unwrap();
        assert_eq!(
            (preview.focused, preview.reviewed, preview.revision),
            (a, b, 3)
        );
        assert_eq!(preview.lines, &[PublicLine::Help]);
        assert!(wide.pixels == b80);
        let unchanged = narrow.owner.review_preview().unwrap().unwrap();
        assert_eq!((unchanged.reviewed, unchanged.revision), (a, 2));
        assert!(narrow.pixels == a20);
    }

    #[test]
    #[ignore = "opt-in hosted subscriber full snapshot after a delivery gap"]
    fn full_snapshot_after_missed_delivery_resumes_without_replaying_history() {
        let (_, mut source) = Owner::attach(terminals(&[], &[]));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let mut peer = SubscriberStrip::new(&source.identity, a, 20);
        let mut lagging = SubscriberStrip::new(&source.identity, a, 80);
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        peer.apply(source.connected());
        lagging.apply(source.connected());
        let first = source.publish_current();
        for strip in [&mut peer, &mut lagging] {
            let live = first.deliver_to(strip).unwrap().expect_terminals();
            assert_eq!(
                live.announcements,
                [Announcement::Focus(Control::Terminal, false)]
            );
        }
        for key in status {
            source.desktop.focused().press(key);
        }
        let ready = source.publish_current();
        for strip in [&mut peer, &mut lagging] {
            let live = ready.deliver_to(strip).unwrap().expect_terminals();
            assert_eq!(live.announcements, [Announcement::Line(PublicLine::Ready)]);
            assert_eq!(live.focused.2, "Public output cursor, row 1, column 11");
        }

        for key in [0x0b, 0x08, 0x0f, 0x13, 0x28] {
            source.desktop.focused().press(key);
        }
        let missed = source.publish_current();
        let live = missed.deliver_to(&mut peer).unwrap().expect_terminals();
        assert_eq!(live.announcements, [Announcement::Line(PublicLine::Help)]);
        source.desktop.focused().press(0x1b); // Unsubmitted x changes no public row.
        assert_eq!(
            source
                .desktop
                .focused()
                .route
                .shell
                .as_ref()
                .unwrap()
                .input(),
            &['x']
        );
        let full = source.publish_current();
        let peer_now = full.deliver_to(&mut peer).unwrap().expect_terminals();
        assert!(peer_now.announcements.is_empty());
        let peer_pixels = peer.pixels.clone();
        assert_eq!(lagging.owner.current_view().unwrap().revision, 2);

        let resumed = full.deliver_to(&mut lagging).unwrap().expect_terminals();
        assert_eq!(lagging.owner.current_view().unwrap().revision, 4);
        assert_eq!(resumed.focused, peer_now.focused);
        assert_eq!(
            resumed.focused.1,
            "Shell ready\nCommands: status, help, echo"
        );
        assert_eq!(resumed.focused.2, "Public output cursor, row 2, column 28");
        assert!(resumed.announcements.is_empty());
        assert_eq!(
            lagging.pixels,
            expected_pixels(
                "CLISHELL terminal focused Shell ready Commands: status, help, echo",
                80
            )
        );
        assert!(full.deliver_to(&mut lagging).is_none());
        assert_eq!(peer.owner.current_view().unwrap().revision, 4);
        assert_eq!(peer.pixels, peer_pixels);

        source.desktop.focused().press(0x2a); // Remove the draft before submitting status.
        for key in status {
            source.desktop.focused().press(key);
        }
        let next = source.publish_current();
        for strip in [&mut lagging, &mut peer] {
            let live = next.deliver_to(strip).unwrap().expect_terminals();
            assert_eq!(live.announcements, [Announcement::Line(PublicLine::Ready)]);
            assert_eq!(live.focused.2, "Public output cursor, row 3, column 11");
        }
    }

    #[test]
    #[ignore = "opt-in hosted rejoin comparison on one owned publication"]
    fn rejoined_reader_matches_fresh_reader_on_first_publication() {
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let (_, mut source) = Owner::attach(terminals(&[], &status));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let b = (Control::Terminal, source.desktop.panes[1].instance.get());
        let mut returning = SubscriberStrip::new(&source.identity, a, 80);
        let mut peer = SubscriberStrip::new(&source.identity, b, 20);
        returning.apply(source.connected());
        peer.apply(source.connected());
        let first = source.publish_current();
        first.deliver_to(&mut returning).unwrap();
        let mut peer_events = first
            .deliver_to(&mut peer)
            .unwrap()
            .expect_terminals()
            .announcements;
        returning.apply(SubscriberInput::Disconnect);
        assert_eq!(returning.pixels, expected_pixels("", 80));

        for key in [0x0b, 0x08, 0x0f, 0x13, 0x28] {
            source.desktop.focused().press(key);
        }
        let changed = source.publish_current();
        peer_events.extend(
            changed
                .deliver_to(&mut peer)
                .unwrap()
                .expect_terminals()
                .announcements,
        );
        assert!(changed.deliver_to(&mut returning).is_none());
        let mut fresh = SubscriberStrip::new(&source.identity, a, 80);
        fresh.apply(source.connected());
        returning.apply(source.connected());
        source.desktop.focused().press(0x1b); // Leave an unsent x in the focused shell.
        let current = source.publish_current();
        let peer_before = current.deliver_to(&mut peer).unwrap().expect_terminals();
        assert!(peer_before.announcements.is_empty());
        let peer_pixels = peer.pixels.clone();
        let initial_focus = Announcement::Focus(Control::Terminal, false);
        assert_eq!(
            peer_events,
            [initial_focus, Announcement::Line(PublicLine::Help)]
        );

        let resumed = current
            .deliver_to(&mut returning)
            .unwrap()
            .expect_terminals();
        let initial = current.deliver_to(&mut fresh).unwrap().expect_terminals();
        assert_eq!(resumed.focused, initial.focused);
        assert_eq!(resumed.reviewed, initial.reviewed);
        assert_eq!(resumed.reviewed, Ok(resumed.focused.clone()));
        assert_eq!(resumed.focused.1, "Commands: status, help, echo");
        assert_eq!(resumed.focused.2, "Public output cursor, row 1, column 28");
        assert_eq!(resumed.announcements, [initial_focus]);
        assert_eq!(resumed.announcements, initial.announcements);
        assert_eq!(returning.pixels, fresh.pixels);
        assert_eq!(
            returning.pixels,
            expected_pixels("CLISHELL terminal focused Commands: status, help, echo", 80)
        );

        assert!(current.deliver_to(&mut peer).is_none());
        let unchanged = peer.owner.redraw().unwrap().expect_terminals();
        assert_eq!(unchanged.reviewed, peer_before.reviewed);
        assert_eq!(unchanged.focused, peer_before.focused);
        assert_eq!(
            unchanged.reviewed.unwrap().2,
            "Public output cursor, row 1, column 11"
        );
        peer_events.extend(unchanged.announcements);
        assert_eq!(
            peer_events,
            [initial_focus, Announcement::Line(PublicLine::Help)]
        );
        assert_eq!(peer.owner.current_view().unwrap().revision, 3);
        assert_eq!(peer.pixels, peer_pixels);
    }

    #[test]
    #[ignore = "opt-in private reconnect revision boundary"]
    fn reconnect_waits_for_a_publication_after_the_disconnect_gap() {
        let (_, mut source) = Owner::attach(terminals(&[], &[]));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let mut strip = SubscriberStrip::new(&source.identity, a, 32);
        strip.apply(source.connected());
        let first = source.capture();
        strip.apply(SubscriberInput::Update(&first)).unwrap();
        strip.apply(SubscriberInput::Disconnect);
        let during_gap = source.capture();
        strip.apply(source.connected());
        for delayed in [&first, &during_gap] {
            assert!(strip.apply(SubscriberInput::Update(delayed)).is_none());
        }
        assert!(strip.owner.redraw().is_none() && strip.pixels == expected_pixels("", 32));

        let fresh = source.capture();
        let reading = strip
            .apply(SubscriberInput::Update(&fresh))
            .unwrap()
            .expect_terminals();
        assert_eq!(
            reading.announcements,
            [Announcement::Focus(Control::Terminal, false)]
        );
        strip.apply(source.connected()); // repeated connected notification
        assert!(strip.apply(SubscriberInput::Update(&fresh)).is_none());
        assert!(strip.apply(SubscriberInput::Update(&during_gap)).is_none());
        let current = strip.owner.review_preview().unwrap().unwrap();
        assert_eq!((current.revision, current.reviewed), (3, a));
        assert!(strip.pixels == expected_pixels(&current.label(), 32));
    }

    #[test]
    #[ignore = "opt-in private split-focus rollover and reader-local latest"]
    fn split_review_reports_expiry_then_selects_latest_on_the_reviewed_terminal() {
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let (_, mut source) = Owner::attach(terminals(&help, &status.repeat(6)));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let b = (Control::Terminal, source.desktop.panes[1].instance.get());
        let mut reviewer = SubscriberStrip::new(&source.identity, b, 8);
        let mut peer = SubscriberStrip::new(&source.identity, a, 80);
        reviewer.apply(source.connected());
        peer.apply(source.connected());
        let first = source.publish_current();
        first.deliver_to(&mut reviewer).unwrap();
        let original = first.deliver_to(&mut peer).unwrap().expect_terminals();
        let peer_pixels = peer.pixels.clone();
        let peer_start = peer.first_cell;
        for _ in 0..3 {
            assert!(reviewer.next_review_page());
        }
        assert_eq!(reviewer.row_anchor().unwrap().row, 1);

        for key in status {
            source.desktop.panes[1].press(key);
        }
        let seventh = source.publish_current();
        let update = seventh.deliver_to(&mut reviewer).unwrap().expect_terminals();
        assert_eq!(update.review_notice, Some("Review: earlier row expired; showing oldest retained row"));
        assert!(update.announcements.is_empty());
        assert_eq!(reviewer.first_cell, 18); // First character of retained row 2.
        assert_eq!(reviewer.row_anchor().unwrap().row, 2);
        assert_eq!(reviewer.pixels, expected_pixels("Shell re", 8));
        assert!(seventh.deliver_to(&mut reviewer).is_none());
        assert!(reviewer.owner.redraw().unwrap().expect_terminals().review_notice.is_none());

        let live = seventh.deliver_to(&mut peer).unwrap().expect_terminals();
        assert_eq!(live.focused, original.focused); // Includes A's public history and output cursor.
        assert!(live.announcements.is_empty() && live.review_notice.is_none());
        reviewer.review_latest().unwrap();
        let page = reviewer.current_page().unwrap();
        assert_eq!((page.reviewed, page.focused, page.first_cell), (b, a, 78));
        assert_eq!(reviewer.row_anchor().unwrap().row, 7);
        assert_eq!(reviewer.pixels, expected_pixels("Shell re", 8));
        let peer_page = peer.current_page().unwrap();
        assert_eq!((peer_page.reviewed, peer_page.focused, peer_page.first_cell), (a, a, peer_start));
        assert_eq!(peer.pixels, peer_pixels);
    }

    #[test]
    #[ignore = "opt-in independent review selection after row expiry"]
    fn follow_focus_after_expiry_reanchors_only_the_requesting_reader() {
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let (_, mut source) = Owner::attach(terminals(&help, &status.repeat(6)));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let b = (Control::Terminal, source.desktop.panes[1].instance.get());
        let mut reader = SubscriberStrip::new(&source.identity, b, 20);
        let mut peer = SubscriberStrip::new(&source.identity, b, 24);
        reader.apply(source.connected());
        peer.apply(source.connected());
        let first = source.publish_current();
        for strip in [&mut reader, &mut peer] {
            first.deliver_to(strip).unwrap();
            assert!(strip.next_review_page());
            assert_eq!(strip.row_anchor().unwrap().row, 1);
        }
        let peer_page = peer.current_page().unwrap();
        let peer_pixels = peer.pixels.clone();

        // B rolls while A retains keyboard focus. Only the first reader takes delivery yet.
        for key in status {
            source.desktop.panes[1].press(key);
        }
        let rolled = source.publish_current();
        let expired = rolled.deliver_to(&mut reader).unwrap().expect_terminals();
        let notice = Some("Review: earlier row expired; showing oldest retained row");
        assert_eq!(expired.review_notice, notice);
        let previous = reader.row_anchor().unwrap();
        assert_eq!((previous.reviewed, previous.row), (b, 2));

        let switched = reader.follow_focus().unwrap().expect_terminals();
        assert_eq!(switched.focused, expired.focused);
        assert_eq!(switched.reviewed, Ok(switched.focused));
        assert_eq!(switched.review_notice, None);
        assert!(switched.announcements.is_empty());
        let heading = reader.current_page().unwrap();
        assert_eq!((heading.reviewed, heading.focused, heading.first_cell), (a, a, 0));
        assert!(reader.row_anchor().is_none()); // The heading is outside A's history.
        reader.review_latest().unwrap();
        let current = reader.row_anchor().unwrap();
        assert_eq!((current.reviewed, current.focused, current.row, current.column), (a, a, 1, 0));
        assert_eq!(current.revision, previous.revision);
        assert_eq!(reader.pixels, expected_pixels("Commands: status, he", 20));

        assert_eq!(peer.current_page(), Some(peer_page));
        assert_eq!(peer.pixels, peer_pixels);
        // Switching the first reader cannot consume the second reader's own expiry.
        let independent = rolled.deliver_to(&mut peer).unwrap().expect_terminals();
        assert_eq!(independent.review_notice, notice);
        let anchor = peer.row_anchor().unwrap();
        assert_eq!((anchor.reviewed, anchor.focused, anchor.row), (b, a, 2));
    }

    #[test]
    #[ignore = "opt-in private split-focus review on a wider strip"]
    fn widening_review_keeps_the_first_cell_and_the_peer_strip() {
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let (_, mut source) = Owner::attach(terminals(&status, &help));
        for key in status {
            source.desktop.panes[1].press(key);
        }
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let b = (Control::Terminal, source.desktop.panes[1].instance.get());
        let mut reader = SubscriberStrip::new(&source.identity, b, 20);
        let mut peer = SubscriberStrip::new(&source.identity, a, 80);
        reader.apply(source.connected());
        peer.apply(source.connected());
        let publication = source.publish_current();
        publication.deliver_to(&mut reader).unwrap();
        publication.deliver_to(&mut peer).unwrap();

        assert!(reader.next_review_page());
        let before = reader.current_page().unwrap();
        assert_eq!((before.reviewed, before.focused, before.first_cell), (b, a, 20));
        assert_eq!(before.page_containing_first_cell, 2);
        assert!(before.continues);
        assert_eq!(before.text, "mmands: status, help");
        assert_eq!(reader.pixels, expected_pixels(&before.text, 20));
        let peer_page = peer.current_page().unwrap();
        assert_eq!((peer_page.reviewed, peer_page.focused), (a, a));
        assert_eq!(peer_page.text, "CLISHELL terminal focused Shell ready");
        let peer_pixels = peer.pixels.clone();
        assert_eq!(peer_pixels, expected_pixels(&peer_page.text, 80));

        reader.width = 40;
        reader.paint_page();
        let after = reader.current_page().unwrap();
        assert_eq!((after.reviewed, after.focused, after.first_cell), (b, a, 20));
        assert_eq!(after.revision, before.revision);
        assert_eq!(after.page_containing_first_cell, 1);
        assert!(!after.continues);
        assert_eq!(after.text, "mmands: status, help, echo Shell ready");
        assert_eq!(reader.pixels, expected_pixels(&after.text, 40));
        assert_eq!(peer.current_page(), Some(peer_page));
        assert_eq!(peer.pixels, peer_pixels);
    }

    #[test]
    #[ignore = "opt-in private split-focus review at a narrower width"]
    fn narrower_strip_keeps_older_row_with_focus_in_peer_terminal() {
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let (_, mut source) = Owner::attach(terminals(&status, &help));
        for key in status {
            source.desktop.panes[1].press(key);
        }
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let b = (Control::Terminal, source.desktop.panes[1].instance.get());
        let mut reviewer = SubscriberStrip::new(&source.identity, b, 20);
        let mut peer = SubscriberStrip::new(&source.identity, a, 80);
        reviewer.apply(source.connected());
        peer.apply(source.connected());
        let publication = source.publish_current();
        publication.deliver_to(&mut reviewer).unwrap();
        publication.deliver_to(&mut peer).unwrap();

        let preview = reviewer.owner.review_preview().unwrap().unwrap();
        assert_eq!(preview.lines, &[PublicLine::Help, PublicLine::Ready]);
        assert!(reviewer.next_review_page());
        let before = reviewer.current_page().unwrap();
        assert_eq!((before.reviewed, before.focused, before.first_cell), (b, a, 20));
        assert_eq!(before.text, "mmands: status, help");
        let peer_page = peer.current_page().unwrap();
        assert_eq!((peer_page.reviewed, peer_page.focused, peer_page.first_cell), (a, a, 0));
        assert_eq!(peer_page.text, "CLISHELL terminal focused Shell ready");
        assert_eq!(peer.pixels, expected_pixels(&peer_page.text, 80));
        let peer_pixels = peer.pixels.clone();

        // Repaint the same accepted publication with only B's viewer narrowed.
        reviewer.width = 13;
        reviewer.paint_page();
        let after = reviewer.current_page().unwrap();
        assert_eq!(after.revision, before.revision);
        assert_eq!((after.reviewed, after.focused, after.first_cell), (b, a, 20));
        assert_eq!(after.text, "mmands: statu");
        assert_eq!(reviewer.pixels, expected_pixels("mmands: statu", 13));
        assert_eq!(peer.current_page(), Some(peer_page));
        assert_eq!(peer.pixels, peer_pixels);
    }

    #[test]
    #[ignore = "opt-in subscriber-owned cursor with independent review and focus"]
    fn subscriber_owns_review_position_until_explicit_follow_focus() {
        let help = [0x0b, 0x08, 0x0f, 0x13, 0x28];
        let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
        let (_, mut source) = Owner::attach(terminals(&[], &help.repeat(3)));
        let a = (Control::Terminal, source.desktop.panes[0].instance.get());
        let b = (Control::Terminal, source.desktop.panes[1].instance.get());
        let mut narrow = SubscriberStrip::new(&source.identity, b, 20);
        let mut wide = SubscriberStrip::new(&source.identity, b, 80);
        let first = source.capture();
        // Subscribe at the current publisher boundary. Only the next snapshot is delivered.
        narrow.apply(source.connected());
        wide.apply(source.connected());
        source.desktop.panes[1].press(0x1b); // B's unsent x
        assert_eq!(
            source.desktop.panes[1]
                .route
                .shell
                .as_ref()
                .unwrap()
                .input(),
            &['x']
        );
        assert_eq!(first.frame, source.desktop.public_frame(1).unwrap());
        let shared = source.capture();
        for subscriber in [&mut narrow, &mut wide] {
            subscriber.apply(SubscriberInput::Update(&shared)).unwrap();
            assert!(subscriber.next_review_page());
        }
        let narrow_text = "mmands: status, help";
        let wide_text = "ands: status, help, echo";
        assert!(narrow.pixels == expected_pixels(narrow_text, 20));
        assert!(wide.pixels == expected_pixels(wide_text, 80));

        for key in status {
            source.desktop.focused().press(key);
        }
        let updated = source.capture();
        for (subscriber, first_cell, text) in
            [(&mut narrow, 20, narrow_text), (&mut wide, 80, wide_text)]
        {
            let reading = subscriber
                .apply(SubscriberInput::Update(&updated))
                .unwrap()
                .expect_terminals();
            assert_eq!(
                reading.announcements,
                [Announcement::Line(PublicLine::Ready)]
            );
            let page = subscriber.current_page().unwrap();
            assert_eq!((page.revision, page.reviewed, page.focused), (3, b, a));
            assert_eq!((page.first_cell, page.text.as_str()), (first_cell, text));
            assert!(subscriber.pixels == expected_pixels(text, subscriber.width));
        }

        let recovered = narrow.follow_focus().unwrap().expect_terminals();
        assert!(recovered.announcements.is_empty());
        let page = narrow.current_page().unwrap();
        assert_eq!((page.focused, page.reviewed, page.first_cell), (a, a, 0));
        assert!(narrow.pixels == expected_pixels("CLISHELL terminal fo", 20));
        let other = wide.current_page().unwrap();
        assert_eq!(
            (other.reviewed, other.focused, other.first_cell),
            (b, a, 80)
        );
        assert!(wide.pixels == expected_pixels(wide_text, 80));

        // New reviewed content starts at the beginning. The independent A reader stays put.
        source.desktop.panes[1].press(0x2a); // erase private x before submitting help
        for key in help {
            source.desktop.panes[1].press(key);
        }
        let changed = source.capture();
        wide.apply(SubscriberInput::Update(&changed)).unwrap();
        let changed_page = wide.current_page().unwrap();
        assert_eq!((changed_page.reviewed, changed_page.first_cell), (b, 0));
        assert!(narrow.pixels == expected_pixels("CLISHELL terminal fo", 20));
    }
}
