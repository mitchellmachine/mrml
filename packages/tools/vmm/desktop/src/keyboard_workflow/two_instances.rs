//! Two independent single-terminal desktops under one test-only focus policy.
use super::*;
use mrml_input_usb_keyboard::KeyPress;

type Object = (Control, NonZeroU64);

struct Pane {
    desktop: Desktop,
    route: Route,
    instance: NonZeroU64,
}

impl Pane {
    fn open(previous_generation: u64) -> Self {
        let mut route = Route { generation: previous_generation, ..Route::default() };
        let mut desktop = Desktop::new(960, 520).unwrap();
        desktop.activate(Control::OpenTerminal, &mut route).unwrap();
        let instance = NonZeroU64::new(desktop.public_snapshot(route.shell.as_ref()).instance())
            .unwrap();
        Self { desktop, route, instance }
    }

    fn view(&self) -> Snapshot {
        self.desktop.public_snapshot(self.route.shell.as_ref())
    }

    fn press(&mut self, usage: u8) {
        let event = seat::usb_keyboard(KeyPress { usage, modifiers: 0 }).unwrap();
        self.desktop.event(event, &mut self.route).unwrap();
    }
}

struct Pair {
    panes: [Pane; 2],
    focus: Object,
    review: Object,
}

impl Pair {
    fn controls(&self) -> Vec<Object> {
        self.panes.iter().flat_map(|pane| {
            pane.view().nodes()
                .filter(|role| matches!(role, Control::Terminal | Control::CloseTerminal))
                .map(|role| (role, pane.instance))
                .collect::<Vec<_>>()
        }).collect()
    }

    fn reviewed_value(&self) -> &'static str {
        let (role, instance) = self.review;
        let pane = self.panes.iter().find(|pane| pane.instance == instance).unwrap();
        let view = pane.view();
        assert_eq!(view.instance(), instance.get());
        assert!(view.nodes().any(|node| node == role));
        view.value(role)
    }

    fn focused(&mut self) -> &mut Pane {
        assert_eq!(self.focus.0, Control::Terminal);
        self.panes.iter_mut().find(|p| p.instance == self.focus.1 && p.route.shell.is_some())
            .unwrap()
    }

    fn close_focused(&mut self) {
        let pane = self.focused();
        pane.desktop.activate(Control::CloseTerminal, &mut pane.route).unwrap();
        // This fixture covers closing one of two visible terminals.
        let remaining = self.controls();
        self.focus = remaining.iter().copied().find(|(role, _)| *role == Control::Terminal)
            .unwrap();
        if !remaining.contains(&self.review) {
            self.review = self.focus;
        }
    }
}

#[test]
#[ignore = "opt-in hosted two-instance model"]
fn focus_and_review_across_close() {
    let first = Pane::open(0);
    let mut second = Pane::open(first.instance.get());
    // Submit "status" and leave a new "x" draft in the terminal under review.
    for usage in [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28, 0x1b] {
        second.press(usage);
    }
    let (a, b) = (first.instance, second.instance);
    assert_ne!(a, b);
    let mut pair = Pair {
        panes: [first, second],
        focus: (Control::Terminal, a),
        review: (Control::Terminal, b),
    };
    assert_eq!(pair.controls(), [
        (Control::Terminal, a), (Control::CloseTerminal, a),
        (Control::Terminal, b), (Control::CloseTerminal, b),
    ]);

    let mut reader = Reader::default();
    let mut events = Vec::new();
    reader.update(pair.focused().view(), |event| events.push(event));
    assert_eq!(events, [Announcement::Focus(Control::Terminal, false)]);
    events.clear();
    let before = pair.panes.each_ref().map(Pane::view);
    for usage in [0x04, 0x05] { // a, b
        pair.focused().press(usage);
    }
    assert_eq!(pair.review, (Control::Terminal, b));
    assert_eq!(pair.panes[0].route.shell.as_ref().unwrap().input(), &['a', 'b']);
    assert_eq!(pair.panes[1].route.shell.as_ref().unwrap().input(), &['x']);
    let after = pair.panes.each_ref().map(Pane::view);
    assert_eq!(after, before);
    assert!(after[0].history().next().is_none());
    assert!(after[1].history().map(|line| line.text()).eq(["Shell ready"]));
    assert_eq!(pair.reviewed_value(), "Shell ready");
    reader.update(pair.focused().view(), |event| events.push(event));
    assert!(events.is_empty());

    pair.close_focused();
    assert!(pair.panes[0].route.shell.is_none());
    assert_eq!(pair.controls(), [(Control::Terminal, b), (Control::CloseTerminal, b)]);
    assert_eq!(pair.focus, (Control::Terminal, b));
    assert_eq!(pair.review, (Control::Terminal, b));
    assert_eq!(pair.reviewed_value(), "Shell ready");
    let survivor = pair.focused().view();
    assert_eq!(survivor.instance(), b.get());
    reader.update(survivor, |event| events.push(event));
    assert_eq!(events, [Announcement::Focus(Control::Terminal, false)]);
    events.clear();
    reader.update(survivor, |event| events.push(event));
    assert!(events.is_empty());
    pair.focused().press(0x06); // c
    assert_eq!(pair.panes[1].route.shell.as_ref().unwrap().input(), &['x', 'c']);
}
