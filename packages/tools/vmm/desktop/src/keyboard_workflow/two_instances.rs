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

    fn close(&mut self, instance: NonZeroU64) {
        assert!(self.controls().contains(&(Control::CloseTerminal, instance)));
        let pane = self.panes.iter_mut().find(|pane| pane.instance == instance).unwrap();
        pane.desktop.activate(Control::CloseTerminal, &mut pane.route).unwrap();

        let remaining = self.controls();
        if !remaining.contains(&self.focus) {
            // Both close scenarios have a surviving visible terminal.
            self.focus = remaining.iter().copied().find(|(role, _)| *role == Control::Terminal)
                .unwrap();
        }
        if !remaining.contains(&self.review) {
            self.review = self.focus;
        }
    }

    fn open_in_vacancy(&mut self) -> NonZeroU64 {
        // Retired panes retain their generation until their position is reused.
        let latest = self.panes.iter().map(|p| p.instance.get()).max().unwrap();
        let vacant = self.panes.iter_mut().find(|p| p.route.shell.is_none()).unwrap();
        *vacant = Pane::open(latest);
        vacant.instance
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

    pair.close(a);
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

#[test]
#[ignore = "opt-in hosted two-instance model"]
fn replacing_background_terminal_preserves_reader_and_input() {
    let mut first = Pane::open(0);
    let mut second = Pane::open(first.instance.get());
    // Give A public history that would be visible if its replacement inherited it.
    for usage in [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28] {
        first.press(usage); // status, Enter
    }
    assert_eq!(first.view().value(Control::Terminal), "Shell ready");
    second.press(0x1b); // x, unsubmitted
    let (a, b) = (first.instance, second.instance);
    let target = (Control::Terminal, b);
    let mut pair = Pair { panes: [first, second], focus: target, review: target };
    let before = pair.focused().view();
    let mut reader = Reader::default();
    let mut initial = Vec::new();
    reader.update(before, |event| initial.push(event));
    assert_eq!(initial, [Announcement::Focus(Control::Terminal, false)]);

    let mut check_b = |pair: &mut Pair| {
        assert_eq!((pair.focus, pair.review), (target, target));
        assert_eq!(pair.reviewed_value(), "Empty");
        let view = pair.focused().view();
        assert_eq!(view.instance(), b.get());
        assert_eq!(view, before);
        let mut events = Vec::new();
        reader.update(view, |event| events.push(event));
        assert!(events.is_empty());
    };

    pair.close(a);
    assert_eq!(pair.controls(), [target, (Control::CloseTerminal, b)]);
    check_b(&mut pair);

    let c = pair.open_in_vacancy();
    assert!(c > a && c > b);
    assert_eq!(pair.controls(), [
        (Control::Terminal, c), (Control::CloseTerminal, c), target, (Control::CloseTerminal, b),
    ]);
    check_b(&mut pair);
    pair.focused().press(0x06); // c
    assert_eq!(pair.focused().route.shell.as_ref().unwrap().input(), &['x', 'c']);
    let replacement = &pair.panes[0];
    assert_eq!(replacement.view().instance(), c.get());
    assert!(replacement.view().history().next().is_none());
    assert!(replacement.route.shell.as_ref().unwrap().input().is_empty());
}

mod codec;

#[test]
#[ignore = "opt-in hosted delivery of one public revision to two console readers"]
fn shared_publication_reaches_two_console_readers() {
    use mrml_desktop::semantics::EVENT_BYTES;
    use std::cell::Cell;

    // One immutable snapshot and event batch for both read-only console connections.
    type Publication = (u32, Snapshot, [u8; EVENT_BYTES]);
    fn connection(
        current: &Cell<Publication>,
    ) -> impl FnMut([u8; 4], u32, usize) -> Result<Vec<u8>> + '_ {
        |request, revision, bytes| {
            let (published, view, events) = current.get();
            assert_eq!(revision, published);
            match (request, bytes) {
                ([1, 0, 0, 0], SNAPSHOT_BYTES) => Ok(view.bytes().to_vec()),
                ([5, 0, 0, 0], EVENT_BYTES) => Ok(events.to_vec()),
                _ => panic!("unexpected request from read-only console"),
            }
        }
    }
    fn subscribe<'a>(link: &'a mut Exchange<'a>, width: usize) -> Console<'a> {
        let view = snapshot(link, 1).unwrap();
        Console {
            exchange: link,
            revision: 1,
            view,
            last_announcement: 0,
            labeled_events: true,
            braille: Braille::new(width).unwrap(),
            reader: None,
            window: None,
            voice: None,
        }
    }
    fn observe(
        c: &mut Console<'_>,
        revision: u32,
        expected: &str,
        label: &str,
        cursor: Option<(u64, u8)>,
    ) {
        // The fixture delivers the next committed revision; Console reduces its actual event batch.
        assert_eq!(revision, c.last_announcement + 1);
        c.revision = revision;
        let mut text = Vec::new();
        c.refresh_to(&mut text).unwrap();
        assert_eq!(text, expected.as_bytes());
        assert_eq!(c.last_announcement, revision);
        assert_eq!(c.view.output_cursor(), cursor);
        assert_eq!(
            c.braille.cells(),
            &braille::preview_cells(label)[..c.braille.cells().len()]
        );
        let epoch = c.braille.epoch();
        text.clear();
        assert!(c.refresh_to(&mut text).unwrap().is_empty());
        assert!(text.is_empty());
        assert_eq!(c.braille.epoch(), epoch);
    }

    let mut pane = Pane::open(0);
    let mut reader = Reader::default();
    let mut publication =
        |revision, view| (revision, view, event_batch(&mut reader, view, revision));
    let initial = pane.view();
    let current = Cell::new(publication(1, initial));
    let mut first_link = connection(&current);
    let mut second_link = connection(&current);
    let mut first = subscribe(&mut first_link, 20);
    let mut second = subscribe(&mut second_link, 40);
    for c in [&mut first, &mut second] {
        observe(
            c,
            1,
            "Keyboard focus: CLISHELL terminal\n",
            "CLISHELL terminal focused",
            None,
        );
    }

    for usage in [0x16, 0x17, 0x04, 0x17, 0x18, 0x16] {
        pane.press(usage);
    }
    assert!(
        pane.route
            .shell
            .as_ref()
            .unwrap()
            .input()
            .iter()
            .copied()
            .eq("status".chars())
    );
    assert_eq!(pane.view(), initial);
    current.set(publication(2, pane.view()));
    for c in [&mut second, &mut first] {
        observe(c, 2, "", "CLISHELL terminal focused", None);
    }

    pane.press(0x28); // Submit the draft.
    current.set(publication(3, pane.view()));
    observe(
        &mut first,
        3,
        "Input submitted | Result ready: Shell ready\n",
        "CLISHELL terminal focused Shell ready",
        Some((1, 11)),
    );
    assert_eq!(second.view, initial);
    assert_eq!(second.last_announcement, 2);
    observe(
        &mut second,
        3,
        "Input submitted | Result ready: Shell ready\n",
        "CLISHELL terminal focused Shell ready",
        Some((1, 11)),
    );

    pane.press(0x2b); // Tab to the Close button without activating it.
    current.set(publication(4, pane.view()));
    for c in [&mut second, &mut first] {
        observe(
            c,
            4,
            "Keyboard focus: Close terminal button\n",
            "Close terminal button focused",
            Some((1, 11)),
        );
        assert_eq!(c.view.focus(), Control::CloseTerminal);
        assert_eq!(c.view.instance(), pane.instance.get());
    }
}
