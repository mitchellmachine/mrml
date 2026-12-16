//! Hosted publication from the existing two-pane fixture, with caller-owned revisions.
use super::*;

impl Pair {
    pub(super) fn public_frame(&self, revision: u32) -> Option<[u8; WIRE_BYTES]> {
        let [mut combined, other] = self
            .panes
            .each_ref()
            .map(|pane| View::from_v1(pane.view(), revision));
        if combined.workspace != other.workspace || combined.task_manager != other.task_manager {
            return None;
        }
        combined.focus = (self.focus.0, self.focus.1.get());
        combined.histories.extend(other.histories);
        combined.encode()
    }
}

#[test]
#[ignore = "opt-in hosted producer using two independent in-memory desktops"]
fn replacing_a_publishes_only_current_public_histories() {
    let mut first = Pane::open(0);
    let mut second = Pane::open(first.instance.get());
    for key in [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28] {
        first.press(key); // status
    }
    for key in [0x0b, 0x08, 0x0f, 0x13, 0x28] {
        second.press(key); // help
    }
    let (a, b) = (first.instance, second.instance);
    let target = (Control::Terminal, b);
    let mut pair = Pair { panes: [first, second], focus: target, review: target };
    let original = pair.public_frame(1).unwrap();
    let before = View::decode(&original).unwrap();
    let survivor = History { owner: b, sequence: 1, lines: vec![PublicLine::Help] };
    assert_eq!(before.histories, [
        History { owner: a, sequence: 1, lines: vec![PublicLine::Ready] },
        survivor.clone(),
    ]);
    assert_eq!(before.revision, 1);
    assert_eq!(before.focus, (Control::Terminal, b.get()));

    // Vary only the private edit, holding the public revision fixed.
    pair.panes[0].press(0x1b);
    assert_eq!(pair.panes[0].route.shell.as_ref().unwrap().input(), &['x']);
    assert_eq!(pair.public_frame(1).unwrap(), original);

    pair.close(a);
    let after_close = View::decode(&pair.public_frame(2).unwrap()).unwrap();
    assert_eq!(after_close.revision, 2);
    assert_eq!(after_close.focus, before.focus);
    assert_eq!(after_close.histories.as_slice(), std::slice::from_ref(&survivor));

    let c = pair.open_in_vacancy();
    let replacement = View::decode(&pair.public_frame(3).unwrap()).unwrap();
    assert!(c > a && c > b);
    assert_eq!(replacement.revision, 3);
    assert_eq!(replacement.focus, before.focus);
    assert_eq!(replacement.histories, [
        History { owner: c, sequence: 0, lines: Vec::new() },
        survivor,
    ]);
}
