//! A read-only subscription to one private host publisher for its lifetime.
use super::*;

#[derive(Default)]
pub(super) struct Publisher {
    revision: u32,
}

impl Publisher {
    pub(super) fn current_revision(&self) -> u32 {
        self.revision
    }

    pub(super) fn subscribe_from_now(&self) -> Subscription {
        Subscription {
            after_revision: self.revision,
            current: None,
        }
    }

    pub(super) fn publish(&mut self, pair: &Pair) -> Option<[u8; WIRE_BYTES]> {
        let next = self.revision.checked_add(1)?;
        let frame = pair.public_frame(next)?;
        self.revision = next;
        Some(frame)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Update {
    Newer,
    Unchanged,
    Stale,
}

#[derive(Default)]
pub(super) struct Subscription {
    after_revision: u32,
    current: Option<View>,
}

impl Subscription {
    pub(super) fn current(&self) -> Option<&View> {
        self.current.as_ref()
    }

    pub(super) fn newest(&mut self, wire: &[u8; WIRE_BYTES]) -> Option<&View> {
        if self.observe(wire)? != Update::Newer {
            return None;
        }
        self.current.as_ref()
    }
    // Complete snapshots can skip intervening revisions. Equal revisions
    // identify immutable content within this publisher's lifetime.
    fn observe(&mut self, wire: &[u8; WIRE_BYTES]) -> Option<Update> {
        let incoming = View::decode(wire)?;
        if incoming.revision <= self.after_revision {
            return Some(Update::Stale);
        }
        if let Some(current) = &self.current {
            match incoming.revision.cmp(&current.revision) {
                std::cmp::Ordering::Less => return Some(Update::Stale),
                std::cmp::Ordering::Equal => {
                    return (incoming == *current).then_some(Update::Unchanged);
                }
                std::cmp::Ordering::Greater => {}
            }
        }
        self.current = Some(incoming);
        Some(Update::Newer)
    }
}

#[test]
#[ignore = "opt-in hosted read-only revision ordering"]
fn replacement_view_survives_duplicate_and_delayed_publications() {
    let mut first = Pane::open(0);
    let second = Pane::open(first.instance.get());
    for key in [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28] {
        first.press(key); // status
    }
    let (a, b) = (first.instance, second.instance);
    let mut pair = Pair {
        panes: [first, second],
        focus: (Control::Terminal, a),
        review: (Control::Terminal, b),
    };
    let mut publisher = Publisher::default();
    let mut reader = Subscription::default();
    let original = publisher.publish(&pair).unwrap();
    assert_eq!(reader.observe(&original), Some(Update::Newer));
    let first_view = reader.current.as_ref().unwrap();
    assert_eq!(first_view.revision, 1);
    assert_eq!(first_view.focus, (Control::Terminal, a.get()));
    assert_eq!(
        first_view.terminal_lines(first_view.focus),
        Some([PublicLine::Ready].as_slice())
    );

    pair.close(a);
    let closed = publisher.publish(&pair).unwrap();
    let c = pair.open_in_vacancy();
    let replacement = publisher.publish(&pair).unwrap();
    assert_eq!(reader.observe(&replacement), Some(Update::Newer));
    let current = reader.current.clone().unwrap();
    assert_eq!(current.revision, 3);
    assert_eq!(current.focus, (Control::Terminal, b.get()));
    assert_eq!(current.terminal_lines((Control::Terminal, a.get())), None);
    assert_eq!(
        current.terminal_lines((Control::Terminal, c.get())),
        Some([].as_slice())
    );

    for (wire, outcome) in [
        (&replacement, Update::Unchanged),
        (&closed, Update::Stale),
        (&original, Update::Stale),
    ] {
        assert_eq!(reader.observe(wire), Some(outcome));
        assert_eq!(reader.current.as_ref(), Some(&current));
    }
}
