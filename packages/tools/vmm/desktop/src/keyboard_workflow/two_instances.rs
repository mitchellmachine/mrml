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

#[test]
#[ignore = "opt-in resized partial public row across append and expiry"]
fn widened_partial_page_stays_anchored_until_its_row_expires() {
    let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
    let mut pane = Pane::open(0);
    for key in status {
        pane.press(key);
    }
    let first = pane.view();
    let mut events = Reader::default();
    let current = Cell::new((1, first, event_batch(&mut events, first, 1)));
    let mut link = connection(&current);
    let mut peer_link = connection(&current);
    let mut review = subscribe(&mut link, 4);
    let mut peer = subscribe(&mut peer_link, 20);
    for c in [&mut review, &mut peer] {
        c.refresh_to(Vec::new()).unwrap();
    }
    review.command("review latest").unwrap();
    review.command("pan next").unwrap();
    assert_eq!(review.braille.description(first), "l re");
    let peer_epoch = peer.braille.epoch();
    review.command("cells 16").unwrap();
    assert_eq!(review.braille.first_visible_cell(), 30);
    assert_eq!(review.braille.description(first), "l ready");
    assert_eq!(
        review.braille.cells(),
        &braille::preview_cells("l ready")[..16]
    );
    assert_eq!(peer.braille.epoch(), peer_epoch);
    for revision in 2..=7 {
        for key in status {
            pane.press(key);
        }
        let view = pane.view();
        assert_eq!(view.sequence(), u64::from(revision));
        current.set((revision, view, event_batch(&mut events, view, revision)));
        for (c, expired) in [(&mut review, revision == 7), (&mut peer, false)] {
            c.revision = revision;
            let mut text = Vec::new();
            assert_eq!(
                c.refresh_to(&mut text).unwrap(),
                [Announcement::Line(mrml_terminal_probe::PublicLine::Ready)]
            );
            assert!(c.refresh_to(&mut text).unwrap().is_empty());
            let result = "Input submitted | Result ready: Shell ready\n";
            let notice = if expired {
                "Review: earlier row expired; showing oldest retained row\n"
            } else {
                ""
            };
            assert_eq!(text, format!("{notice}{result}").as_bytes());
            assert_eq!(c.view.focus(), Control::Terminal);
            assert_eq!(c.view.instance(), first.instance());
        }
        let (offset, text) = if revision == 7 {
            (26, "Shell ready Shel")
        } else {
            (30, "l ready Shell re")
        };
        assert_eq!(review.braille.first_visible_cell(), offset);
        assert_eq!(review.braille.description(view), text);
        assert_eq!(review.braille.cells(), &braille::preview_cells(text)[..16]);
        assert_eq!(peer.braille.first_visible_cell(), 0);
    }
    let peer_epoch = peer.braille.epoch();
    review.command("review latest").unwrap();
    assert_eq!(review.braille.first_visible_cell(), 86);
    assert_eq!(review.braille.description(review.view), "Shell ready");
    assert_eq!(
        review.braille.cells(),
        &braille::preview_cells("Shell ready")[..16]
    );
    assert_eq!(peer.braille.epoch(), peer_epoch);
}

#[test]
#[ignore = "opt-in hosted review across public row eviction"]
fn evicted_review_reports_once_while_peer_reads_live_output() {
    let status = [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28];
    let mut pane = Pane::open(0);
    for key in status.repeat(6) {
        pane.press(key);
    }
    let before = pane.view();
    let mut reader = Reader::default();
    let current = Cell::new((1, before, event_batch(&mut reader, before, 1)));
    let mut link = connection(&current);
    let mut peer_link = connection(&current);
    let mut review = subscribe(&mut link, 8);
    let mut peer = subscribe(&mut peer_link, 20);
    review.refresh_to(Vec::new()).unwrap();
    peer.refresh_to(Vec::new()).unwrap();
    for _ in 0..4 {
        review.command("pan next").unwrap();
    }
    assert_eq!(review.braille.first_visible_cell(), 32);
    assert_eq!(review.braille.description(before), "ready Sh");
    peer.command("review latest").unwrap();
    let old_peer_offset = peer.braille.first_visible_cell();
    for key in status {
        pane.press(key);
    }
    let after = pane.view();
    assert!(before.history().eq(after.history()));
    assert_eq!((before.sequence(), after.sequence()), (6, 7));
    current.set((2, after, event_batch(&mut reader, after, 2)));
    for (c, notice) in [
        (
            &mut review,
            "Review: earlier row expired; showing oldest retained row\n",
        ),
        (&mut peer, ""),
    ] {
        c.revision = 2;
        let mut output = Vec::new();
        assert_eq!(
            c.refresh_to(&mut output).unwrap(),
            [Announcement::Line(mrml_terminal_probe::PublicLine::Ready)]
        );
        assert!(c.refresh_to(&mut output).unwrap().is_empty());
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!("{notice}Input submitted | Result ready: Shell ready\n")
        );
        assert_eq!(c.view.focus(), Control::Terminal);
    }
    assert_eq!(review.braille.first_visible_cell(), 26);
    assert_eq!(
        review.braille.cells(),
        &braille::preview_cells("Shell re")[..8]
    );
    assert_eq!(peer.braille.first_visible_cell(), old_peer_offset - 12);
    peer.command("review latest").unwrap();
    let peer_epoch = peer.braille.epoch();
    review.command("pan next").unwrap();
    assert_eq!(review.braille.description(after), "ady Shel");
    review.command("review latest").unwrap();
    assert_eq!(review.braille.first_visible_cell(), old_peer_offset);
    assert_eq!(review.braille.description(after), "Shell re");
    assert_eq!(peer.braille.epoch(), peer_epoch);
    assert_eq!(peer.braille.description(after), "Shell ready");

    // A redraw of the same public state has no delivery for either subscriber.
    current.set((3, after, event_batch(&mut reader, after, 3)));
    for c in [&mut review, &mut peer] {
        c.revision = 3;
        let mut output = Vec::new();
        assert!(c.refresh_to(&mut output).unwrap().is_empty());
        assert!(output.is_empty());
        assert_eq!(c.braille.first_visible_cell(), old_peer_offset);
    }

    for key in [0x0b, 0x08, 0x0f, 0x13, 0x28] { // help, Enter
        pane.press(key);
    }
    let later = pane.view();
    current.set((4, later, event_batch(&mut reader, later, 4)));
    for c in [&mut review, &mut peer] {
        c.revision = 4;
        let mut output = Vec::new();
        assert_eq!(
            c.refresh_to(&mut output).unwrap(),
            [Announcement::Line(mrml_terminal_probe::PublicLine::Help)]
        );
        assert!(c.refresh_to(&mut output).unwrap().is_empty());
        assert_eq!(output, b"Input submitted | Result ready: Commands: status, help, echo\n");
        assert_eq!(c.view.focus(), Control::Terminal);
        assert_eq!(c.view.instance(), before.instance());
        // The first ready row has fallen out. The previously latest row survives.
        assert_eq!(c.braille.first_visible_cell(), old_peer_offset - 12);
    }
    assert_eq!(review.braille.description(later), "Shell re");
    assert_eq!(peer.braille.description(later), "Shell ready Commands");
    let peer_epoch = peer.braille.epoch();
    review.command("review latest").unwrap();
    assert_eq!(review.braille.description(later), "Commands");
    assert_eq!(review.braille.cells(), &braille::preview_cells("Commands")[..8]);
    assert_eq!(peer.braille.epoch(), peer_epoch);
    review.command("pan prev").unwrap();
    let earlier = old_peer_offset - 8;
    assert_eq!(review.braille.first_visible_cell(), earlier);
    assert_eq!(review.braille.description(later), "l ready ");
    let review_epoch = review.braille.epoch();
    peer.command("review latest").unwrap();
    assert_eq!(peer.braille.description(later), "Commands: status, he");
    assert_eq!(review.braille.epoch(), review_epoch);
    assert_eq!(review.braille.first_visible_cell(), earlier);
}

#[test]
#[ignore = "opt-in public two-reader operator walkthrough"]
fn public_review_walkthrough() {
    fn page(c: &Console<'_>, offset: usize, text: &str) {
        assert_eq!(c.view.focus(), Control::Terminal);
        assert_eq!(c.braille.first_visible_cell(), offset);
        assert_eq!(c.braille.description(c.view), text);
        assert_eq!(
            c.braille.cells(),
            &braille::preview_cells(text)[..c.braille.cells().len()]
        );
    }
    with_console(|host| {
        // Both console parsers see the same desktop. Only the operator sends seat commands.
        let shared = std::cell::RefCell::new(&mut *host.exchange);
        let mut seat = |op, rev, len| shared.borrow_mut()(op, rev, len);
        let mut read = |op: [u8; 4], rev, len| {
            assert!(matches!(op, [1, 0, 0, 0] | [5, 0, 0, 0]));
            shared.borrow_mut()(op, rev, len)
        };
        let mut operator = subscribe(&mut seat, 16);
        let mut peer = subscribe(&mut read, 20);
        operator.command("review help").unwrap();
        operator.refresh().unwrap();
        peer.refresh_to(Vec::new()).unwrap();
        for cmd in ["open", "type help", "enter", "type status"] {
            println!("operator> {cmd}");
            operator.command(cmd).unwrap();
            peer.revision = operator.revision;
            peer.refresh_to(Vec::new()).unwrap();
        }
        println!("peer> pan next");
        peer.command("pan next").unwrap();
        for _ in 0..2 {
            println!("operator> pan next");
            operator.command("pan next").unwrap();
        }
        page(&operator, 32, "ds: status, help");
        page(&peer, 20, "cused Commands: stat");

        println!("operator> enter");
        operator.command("enter").unwrap();
        peer.revision = operator.revision;
        let mut event = Vec::new();
        peer.refresh_to(&mut event).unwrap();
        assert_eq!(event, b"Input submitted | Result ready: Shell ready\n");
        println!("peer: {}", std::str::from_utf8(&event).unwrap().trim_end());
        page(&operator, 32, "ds: status, help");
        // Consult help while each reader is midway through a different page.
        for (name, console, offset, text) in [
            ("operator", &mut operator, 32, "ds: status, help"),
            ("peer", &mut peer, 20, "cused Commands: stat"),
        ] {
            let epoch = console.braille.epoch();
            let revision = console.revision;
            println!("{name}> review help");
            console.command("review help").unwrap();
            console.command("status").unwrap();
            console.command("cells").unwrap();
            page(console, offset, text);
            assert_eq!(console.braille.epoch(), epoch);
            assert_eq!(console.revision, revision);
            let mut quiet = Vec::new();
            assert!(console.refresh_to(&mut quiet).unwrap().is_empty());
            assert!(quiet.is_empty());
        }
        let peer_epoch = peer.braille.epoch();
        let view = peer.view;
        assert_eq!(view.output_cursor(), Some((2, 11)));
        for (cmd, offset, text) in [
            ("cells", 32, "ds: status, help"),
            ("review latest", 55, "Shell ready"),
            ("pan prev", 39, "tus, help, echo "),
            ("review focus", 0, "CLISHELL termina"),
        ] {
            println!("operator> {cmd}");
            operator.command(cmd).unwrap();
            page(&operator, offset, text);
            page(&peer, 20, "cused Commands: stat");
            assert_eq!(operator.view, view);
            assert_eq!(peer.braille.epoch(), peer_epoch);
            assert_eq!(operator.revision, peer.revision);
            for c in [&mut operator, &mut peer] {
                let mut quiet = Vec::new();
                assert!(c.refresh_to(&mut quiet).unwrap().is_empty());
                assert!(quiet.is_empty());
            }
        }
        println!("peer> cells");
        peer.command("cells").unwrap();

        // Reading history on the peer is local. Only the operator can move the seat.
        println!("peer> history");
        peer.command("history").unwrap();
        page(&peer, 20, "cused Commands: stat");
        assert_eq!(peer.braille.epoch(), peer_epoch);
        for (cmd, focus, notice, operator_page, peer_page) in [
            ("next", Control::CloseTerminal, "Keyboard focus: Close terminal button\n",
             "Close terminal b", "Close terminal butto"),
            ("previous", Control::Terminal, "Keyboard focus: CLISHELL terminal\n",
             "CLISHELL termina", "CLISHELL terminal fo"),
        ] {
            println!("operator> {cmd}");
            operator.command(cmd).unwrap();
            peer.revision = operator.revision;
            let mut output = Vec::new();
            assert_eq!(peer.refresh_to(&mut output).unwrap(), [Announcement::Focus(focus, false)]);
            assert_eq!(output, notice.as_bytes());
            for (console, text) in [(&mut operator, operator_page), (&mut peer, peer_page)] {
                assert_eq!(console.view.focus(), focus);
                assert_eq!(console.view.instance(), view.instance());
                assert_eq!(console.view.output_cursor(), Some((2, 11)));
                assert_eq!(console.braille.first_visible_cell(), 0);
                assert_eq!(console.braille.description(console.view), text);
                assert_eq!(console.braille.cells(), &braille::preview_cells(text)[..text.len()]);
                let mut quiet = Vec::new();
                assert!(console.refresh_to(&mut quiet).unwrap().is_empty());
                assert!(quiet.is_empty());
            }
        }
    });
}

#[test]
#[ignore = "opt-in local jump to the latest public terminal row"]
fn review_latest_moves_only_the_requesting_console() {
    let mut pane = Pane::open(0);
    let mut reader = Reader::default();
    let empty = pane.view();
    let current = Cell::new((1, empty, event_batch(&mut reader, empty, 1)));
    let mut link = connection(&current);
    let mut peer_link = connection(&current);
    let mut local = subscribe(&mut link, 8);
    let mut peer = subscribe(&mut peer_link, 20);
    for c in [&mut local, &mut peer] {
        c.refresh_to(Vec::new()).unwrap();
    }
    local.command("pan next").unwrap();
    let empty_epoch = local.braille.epoch();
    local.command("review latest").unwrap();
    assert_eq!(local.braille.first_visible_cell(), 8);
    assert_eq!(local.braille.epoch(), empty_epoch);

    for key in [
        0x0b, 0x08, 0x0f, 0x13, 0x28, 0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28, 0x2b,
    ] {
        pane.press(key); // Publish help and status, then focus Close terminal.
    }
    let view = pane.view();
    current.set((2, view, event_batch(&mut reader, view, 2)));
    for c in [&mut local, &mut peer] {
        c.revision = 2;
        c.refresh_to(Vec::new()).unwrap();
        assert_eq!(c.view.focus(), Control::CloseTerminal);
    }
    peer.command("pan prev").unwrap();
    peer.command("pan prev").unwrap();
    let peer_epoch = peer.braille.epoch();
    let before = local.braille.epoch();
    local.command("review latest").unwrap();
    let jumped = local.braille.epoch();
    assert!(jumped > before);
    local.command("review latest").unwrap();
    assert_eq!(local.braille.epoch(), jumped);
    assert_eq!(local.braille.description(view), "Shell re");
    assert_eq!(
        local.braille.cells(),
        &braille::preview_cells("Shell re")[..8]
    );
    assert_eq!(
        local.braille.route(2, jumped, 0).unwrap(),
        [4, Control::Terminal.slot(), 0, 0]
    );
    local.command("pan next").unwrap();
    assert_eq!(local.braille.description(view), "ady");
    assert_eq!(peer.braille.first_visible_cell(), 20);
    assert_eq!(peer.braille.description(view), "mmands: status, help");
    assert_eq!(
        peer.braille.cells(),
        &braille::preview_cells("mmands: status, help")[..20]
    );
    assert_eq!(peer.braille.epoch(), peer_epoch);
    for c in [&mut local, &mut peer] {
        let mut quiet = Vec::new();
        assert!(c.refresh_to(&mut quiet).unwrap().is_empty());
        assert!(quiet.is_empty());
        assert_eq!(c.view, view);
        assert_eq!(c.revision, 2);
    }
}

#[test]
#[ignore = "opt-in hosted delivery of one public revision to two console readers"]
fn shared_publication_reaches_two_console_readers() {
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

#[test]
#[ignore = "opt-in independent cell widths on one hosted publication"]
fn off_focus_resize_preserves_peer_until_keyboard_focus_moves() {
    fn check_page(c: &Console<'_>, width: usize, offset: usize, text: &str) {
        assert_eq!(c.braille.first_visible_cell(), offset);
        assert_eq!(c.braille.description(c.view), text);
        assert_eq!(c.braille.cells(), &braille::preview_cells(text)[..width]);
    }

    let mut pane = Pane::open(0);
    for key in [0x0b, 0x08, 0x0f, 0x13, 0x28, 0x1b, 0x2b] {
        pane.press(key); // Submit help, leave x unsent, then Tab to Close.
    }
    let initial = pane.view();
    assert_eq!(initial.focus(), Control::CloseTerminal);
    let mut reader = Reader::default();
    let current = Cell::new((1, initial, event_batch(&mut reader, initial, 1)));
    let mut first_link = connection(&current);
    let mut peer_link = connection(&current);
    let mut first = subscribe(&mut first_link, 20);
    let mut peer = subscribe(&mut peer_link, 9);
    for c in [&mut first, &mut peer] {
        let mut initial_text = Vec::new();
        c.refresh_to(&mut initial_text).unwrap();
        assert_eq!(initial_text, b"Keyboard focus: Close terminal button\n");
    }

    peer.command("pan next").unwrap();
    check_page(&peer, 9, 9, "minal but");
    let peer_epoch = peer.braille.epoch();
    first.command("pan prev").unwrap();
    check_page(&first, 20, 40, ", echo");
    first.command("pan prev").unwrap();
    check_page(&first, 20, 20, "mmands: status, help");
    first.command("cells 13").unwrap();
    check_page(&first, 13, 20, "mmands: statu");
    first.command("pan next").unwrap();
    check_page(&first, 13, 33, "s, help, echo");
    first.command("pan next").unwrap();
    check_page(&first, 13, 0, "Close termina");
    check_page(&peer, 9, 9, "minal but");
    assert_eq!(peer.braille.epoch(), peer_epoch);
    for c in [&mut first, &mut peer] {
        let mut quiet = Vec::new();
        assert!(c.refresh_to(&mut quiet).unwrap().is_empty());
        assert!(quiet.is_empty());
        assert_eq!((c.last_announcement, c.view), (1, initial));
    }

    let previous = seat::usb_keyboard(KeyPress {
        usage: 0x2b,
        modifiers: 2,
    })
    .unwrap();
    pane.desktop.event(previous, &mut pane.route).unwrap(); // Shift+Tab
    let focused = pane.view();
    assert_eq!(focused.focus(), Control::Terminal);
    current.set((2, focused, event_batch(&mut reader, focused, 2)));
    for (c, width) in [(&mut first, 13), (&mut peer, 9)] {
        c.revision = 2;
        let mut text = Vec::new();
        assert_eq!(
            c.refresh_to(&mut text).unwrap(),
            [Announcement::Focus(Control::Terminal, false)]
        );
        assert!(c.refresh_to(&mut text).unwrap().is_empty());
        assert_eq!(text, b"Keyboard focus: CLISHELL terminal\n");
        check_page(c, width, 0, &"CLISHELL terminal focused"[..width]);
        assert_eq!(c.view.output_cursor(), Some((1, 28)));
    }
    assert_eq!(pane.route.shell.as_ref().unwrap().input(), &['x']);
}

#[test]
#[ignore = "opt-in hosted review after a terminal closes"]
fn reviewed_terminal_close_returns_two_readers_to_open() {
    let mut pane = Pane::open(0);
    for key in [0x0b, 0x08, 0x0f, 0x13, 0x28, 0x2b] {
        pane.press(key); // Submit help and Tab to Close terminal.
    }
    let before = pane.view();
    assert_eq!(before.focus(), Control::CloseTerminal);
    let mut reader = Reader::default();
    let current = Cell::new((1, before, event_batch(&mut reader, before, 1)));
    let mut first_link = connection(&current);
    let mut peer_link = connection(&current);
    let mut first = subscribe(&mut first_link, 20);
    let mut peer = subscribe(&mut peer_link, 9);
    for c in [&mut first, &mut peer] {
        c.refresh_to(Vec::new()).unwrap();
    }
    first.command("pan prev").unwrap();
    assert_eq!(first.braille.description(before), ", echo");
    assert_eq!(first.braille.first_visible_cell(), 40);
    assert_eq!(
        first.braille.cells(),
        &braille::preview_cells(", echo")[..20]
    );

    pane.press(0x28); // Activate the focused Close button.
    let after = pane.view();
    assert_eq!(after.focus(), Control::OpenTerminal);
    assert!(after.history().next().is_none());
    assert!(after.output_cursor().is_none());
    assert!(!after.nodes().any(|node| node == Control::Terminal));
    current.set((2, after, event_batch(&mut reader, after, 2)));
    for (c, width) in [(&mut first, 20), (&mut peer, 9)] {
        c.revision = 2;
        let mut text = Vec::new();
        assert_eq!(
            c.refresh_to(&mut text).unwrap(),
            [Announcement::Focus(Control::OpenTerminal, false)]
        );
        assert_eq!(text, b"Keyboard focus: Open terminal button\n");
        assert_eq!(c.view, after);
        assert_eq!(c.braille.first_visible_cell(), 0);
        let label = "Open terminal button focused";
        assert_eq!(c.braille.description(after), &label[..width]);
        assert_eq!(c.braille.cells(), &braille::preview_cells(label)[..width]);
    }

    peer.command("pan next").unwrap();
    let peer_epoch = peer.braille.epoch();
    first.command("pan next").unwrap();
    assert_eq!(first.braille.description(after), " focused");
    first.command("review focus").unwrap();
    assert_eq!(first.braille.first_visible_cell(), 0);
    assert_eq!(first.braille.description(after), "Open terminal button");
    assert_eq!(
        first.braille.cells(),
        &braille::preview_cells("Open terminal button")[..20]
    );
    assert_eq!(peer.braille.first_visible_cell(), 9);
    assert_eq!(peer.braille.description(after), "inal butt");
    assert_eq!(
        peer.braille.cells(),
        &braille::preview_cells("inal butt")[..9]
    );
    assert_eq!(peer.braille.epoch(), peer_epoch);
    for c in [&mut first, &mut peer] {
        let mut quiet = Vec::new();
        assert!(c.refresh_to(&mut quiet).unwrap().is_empty());
        assert!(quiet.is_empty());
        assert_eq!(c.view.focus(), Control::OpenTerminal);
    }
}

#[test]
#[ignore = "opt-in console review across a public history append"]
fn earlier_page_survives_append_while_peer_reads_new_line() {
    let mut pane = Pane::open(0);
    for key in [0x0b, 0x08, 0x0f, 0x13, 0x28] {
        pane.press(key); // Publish help.
    }
    let before = pane.view();
    let mut reader = Reader::default();
    let current = Cell::new((1, before, event_batch(&mut reader, before, 1)));
    let mut review_link = connection(&current);
    let mut live_link = connection(&current);
    let mut review = subscribe(&mut review_link, 16);
    let mut live = subscribe(&mut live_link, 80);
    for c in [&mut review, &mut live] {
        c.refresh_to(Vec::new()).unwrap();
    }
    review.command("pan next").unwrap();
    review.command("pan next").unwrap();
    let earlier = "ds: status, help";
    assert_eq!(review.braille.description(before), earlier);
    assert_eq!(review.braille.first_visible_cell(), 32);

    for key in [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28] {
        pane.press(key); // Publish status.
    }
    let after = pane.view();
    current.set((2, after, event_batch(&mut reader, after, 2)));
    for c in [&mut live, &mut review] {
        c.revision = 2;
        let mut text = Vec::new();
        assert_eq!(
            c.refresh_to(&mut text).unwrap(),
            [Announcement::Line(
                mrml_terminal_probe::PublicLine::Ready
            )]
        );
        assert!(c.refresh_to(&mut text).unwrap().is_empty());
        assert_eq!(text, b"Input submitted | Result ready: Shell ready\n");
        assert_eq!(c.view.focus(), Control::Terminal);
        assert_eq!(c.view.instance(), before.instance());
        assert_eq!(c.view.output_cursor(), Some((2, 11)));
    }
    assert_eq!(review.braille.first_visible_cell(), 32);
    assert_eq!(review.braille.description(after), earlier);
    assert_eq!(
        review.braille.cells(),
        &braille::preview_cells(earlier)[..16]
    );
    let all = "CLISHELL terminal focused Commands: status, help, echo Shell ready";
    assert_eq!(live.braille.description(after), all);
    assert_eq!(live.braille.cells(), &braille::preview_cells(all));
    review.command("pan next").unwrap();
    assert_eq!(review.braille.description(after), ", echo Shell rea");
    review.command("pan next").unwrap();
    assert_eq!(review.braille.description(after), "dy");
}


#[test]
#[ignore = "opt-in unknown local command during public review"]
fn unknown_review_command_preserves_both_readers() {
    let output = captured_session("keyboard_workflow::two_instances::unknown_review_command_session");
    assert_eq!(output, "Unknown command. Use status, tree, history, cells or quit.\n");
    print!("{output}");
}

#[test]
#[ignore = "child of unknown_review_command_preserves_both_readers"]
fn unknown_review_command_session() {
    let mut pane = Pane::open(0);
    for usage in [0x0b, 0x08, 0x0f, 0x13, 0x28, 0x2b] { // help, Enter, Tab
        pane.press(usage);
    }
    let view = pane.view();
    assert_eq!(view.focus(), Control::CloseTerminal);
    let current = Cell::new((1, view, event_batch(&mut Reader::default(), view, 1)));
    let mut link = connection(&current);
    let mut peer_link = connection(&current);
    let mut reader = subscribe(&mut link, 8);
    let mut peer = subscribe(&mut peer_link, 16);
    reader.refresh_to(Vec::new()).unwrap();
    peer.refresh_to(Vec::new()).unwrap();
    reader.command("review latest").unwrap();
    reader.command("pan next").unwrap();
    peer.command("pan next").unwrap();
    assert_eq!(reader.braille.description(view), ": status");
    assert!(reader.braille.review_context().contains("First cell in public row 1: Commands: status, help, echo"));
    assert_ne!(peer.braille.first_visible_cell(), reader.braille.first_visible_cell());

    let position = |c: &Console<'_>| (
        c.braille.review_context(), c.braille.first_visible_cell(), c.braille.cells().to_vec(),
        c.braille.epoch(), c.revision, c.view,
    );
    let before = (position(&reader), position(&peer));
    println!("BEGIN HOSTED TRANSCRIPT");
    assert!(reader.command("review earlier").unwrap());
    println!("END HOSTED TRANSCRIPT");
    assert_eq!((position(&reader), position(&peer)), before);
    for c in [&mut reader, &mut peer] {
        let mut output = Vec::new();
        assert!(c.refresh_to(&mut output).unwrap().is_empty());
        assert!(output.is_empty());
    }
}
