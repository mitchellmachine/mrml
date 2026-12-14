use super::*;
use mrml_terminal_probe::Terminal;

#[derive(Default)]
struct Fixture {
    generation: u64,
    current: Option<(NonZeroU64, Terminal)>,
    unavailable: bool,
}

impl TerminalRoute for Fixture {
    fn launch_terminal(&mut self) -> Result<NonZeroU64, RouteError> {
        if self.unavailable {
            return Err(RouteError::Unavailable);
        }
        assert!(self.current.is_none());
        self.generation += 1;
        let id = NonZeroU64::new(self.generation).unwrap();
        self.current = Some((id, Terminal::new()));
        Ok(id)
    }
    fn send_key(&mut self, route: NonZeroU64, key: Key) -> Result<(), RouteError> {
        let (_, app) = self
            .current
            .as_mut()
            .filter(|(id, _)| *id == route)
            .ok_or(RouteError::Retired)?;
        app.key(key);
        Ok(())
    }
    fn retire_terminal(&mut self, route: NonZeroU64) -> Result<(), RouteError> {
        if self.current.as_ref().is_some_and(|(id, _)| *id == route) {
            self.current = None;
            Ok(())
        } else {
            Err(RouteError::Retired)
        }
    }
}

#[test]
fn keyboard_launches_one_application_and_routes_echo_only_when_focused() {
    let mut shell = Desktop::new(960, 520).unwrap();
    let mut fixture = Fixture::default();
    for event in [
        Event::ActivateFocused,
        Event::SuperEnter,
        Event::TerminalKey(Key::Text('a')),
    ] {
        shell.event(event, &mut fixture).unwrap();
    }
    assert_eq!(fixture.generation, 1);
    assert_eq!(shell.diagnostics().keys_delivered, 1);
    let tile = shell
        .nodes()
        .find(|n| n.control == Control::Terminal)
        .unwrap();
    let monitor = shell
        .nodes()
        .find(|n| n.control == Control::Diagnostics)
        .unwrap();
    assert!(tile.bounds.0 + tile.bounds.2 < monitor.bounds.0);
    assert_eq!(shell.cursor(), None);
    assert_eq!(
        fixture.current.as_ref().unwrap().1.rows().next(),
        Some(&['a'][..])
    );
    shell.event(Event::Tab, &mut fixture).unwrap();
    assert!(
        shell
            .nodes()
            .any(|n| n.control == Control::CloseTerminal && n.focused)
    );
    shell
        .event(Event::TerminalKey(Key::Text('b')), &mut fixture)
        .unwrap();
    assert_eq!(
        fixture.current.as_ref().unwrap().1.rows().next(),
        Some(&['a'][..])
    );
    shell.event(Event::ActivateFocused, &mut fixture).unwrap();
    assert!(fixture.current.is_none());
    assert!(shell.nodes().all(|node| node.control != Control::Terminal));
}

#[test]
fn reverse_tab_returns_input_to_the_same_terminal() {
    let mut shell = Desktop::new(960, 520).unwrap();
    let mut fixture = Fixture::default();
    shell.event(Event::SuperEnter, &mut fixture).unwrap();
    let id = fixture.current.as_ref().unwrap().0;
    for event in [
        Event::TerminalKey(Key::Text('a')),
        Event::Enter,
        Event::Tab,
    ] {
        shell.event(event, &mut fixture).unwrap();
    }
    let focus = |shell: &Desktop| shell.nodes().find(|node| node.focused).unwrap().control;
    assert_eq!(focus(&shell), Control::CloseTerminal);
    let terminal = &fixture.current.as_ref().unwrap().1;
    assert!(terminal.rows().eq([&['a'][..], &[]]));

    shell.event(Event::Previous, &mut fixture).unwrap();
    assert_eq!(focus(&shell), Control::Terminal);
    shell
        .event(Event::TerminalKey(Key::Text('b')), &mut fixture)
        .unwrap();
    let (current_id, terminal) = fixture.current.as_ref().unwrap();
    assert_eq!(*current_id, id);
    assert!(terminal.rows().eq([&['a'][..], &['b'][..]]));
}

#[test]
fn reader_announces_focus_return_without_replaying_a_line() {
    use crate::semantics::{Announcement, Reader, event_batch, read_events};
    use mrml_terminal_probe::{CliShell, PublicLine};

    let mut desktop = Desktop::new(960, 520).unwrap();
    let mut route = Fixture::default();
    let mut shell = CliShell::new();
    let mut reader = Reader::default();
    let mut check = |revision, view, expected: Option<Announcement>| {
        let batch = event_batch(&mut reader, view, revision);
        let mut observed = None;
        let changed = read_events(&batch, revision, |event| {
            assert!(observed.replace(event).is_none(), "extra event at {revision}");
        });
        assert_eq!(changed, Some(expected.is_some()));
        assert_eq!(observed, expected);
    };

    desktop.event(Event::SuperEnter, &mut route).unwrap();
    let terminal = Some(Announcement::Focus(Control::Terminal, false));
    check(1, desktop.public_snapshot(Some(&shell)), terminal);
    for ch in "status".chars() {
        shell.key(Key::Text(ch));
    }
    shell.key(Key::Enter);
    check(
        2,
        desktop.public_snapshot(Some(&shell)),
        Some(Announcement::Line(PublicLine::Ready)),
    );

    desktop.event(Event::Tab, &mut route).unwrap();
    check(
        3,
        desktop.public_snapshot(Some(&shell)),
        Some(Announcement::Focus(Control::CloseTerminal, false)),
    );
    desktop.event(Event::Previous, &mut route).unwrap();
    let returned = desktop.public_snapshot(Some(&shell));
    assert!(returned.history().eq([PublicLine::Ready]));
    check(4, returned, terminal);
    check(5, returned, None);
}

#[test]
fn touch_taps_and_cancellation_never_create_a_mouse_cursor() {
    let mut shell = Desktop::new(480, 280).unwrap();
    let mut fixture = Fixture::default();
    let launcher = Point(150, 15);
    shell
        .event(Event::TouchDown(4, launcher), &mut fixture)
        .unwrap();
    shell
        .event(Event::TouchUp(5, launcher), &mut fixture)
        .unwrap();
    shell.event(Event::TouchCancel(4), &mut fixture).unwrap();
    shell
        .event(Event::TouchUp(4, launcher), &mut fixture)
        .unwrap();
    assert!(fixture.current.is_none());
    shell
        .event(Event::TouchDown(6, launcher), &mut fixture)
        .unwrap();
    shell
        .event(Event::TouchUp(6, Point(5, 120)), &mut fixture)
        .unwrap();
    assert!(fixture.current.is_none());
    shell
        .event(Event::TouchDown(7, launcher), &mut fixture)
        .unwrap();
    shell
        .event(Event::TouchUp(7, launcher), &mut fixture)
        .unwrap();
    assert!(fixture.current.is_some());
    assert_eq!(shell.cursor(), None);
}

#[test]
fn mouse_shows_cursor_only_while_attached_and_click_requires_same_target() {
    let mut shell = Desktop::new(480, 280).unwrap();
    let mut fixture = Fixture::default();
    shell
        .event(Event::MouseMotion(20, 30), &mut fixture)
        .unwrap();
    assert_eq!(shell.cursor(), None);
    shell.event(Event::AttachMouse, &mut fixture).unwrap();
    assert_eq!(shell.cursor(), Some(Point(240, 140)));
    shell
        .event(Event::MouseMotion(-90, -125), &mut fixture)
        .unwrap();
    shell
        .event(Event::MousePrimary(true), &mut fixture)
        .unwrap();
    shell
        .event(Event::MouseMotion(i32::MAX, i32::MIN), &mut fixture)
        .unwrap();
    assert_eq!(shell.cursor(), Some(Point(479, 0)));
    shell
        .event(Event::MousePrimary(false), &mut fixture)
        .unwrap();
    assert!(fixture.current.is_none());
    shell
        .event(Event::MouseMotion(-329, 15), &mut fixture)
        .unwrap();
    shell
        .event(Event::MousePrimary(true), &mut fixture)
        .unwrap();
    shell
        .event(Event::MousePrimary(false), &mut fixture)
        .unwrap();
    assert!(fixture.current.is_some());
    shell.event(Event::DetachMouse, &mut fixture).unwrap();
    assert_eq!(shell.cursor(), None);
}

#[test]
fn launch_failure_and_retired_routes_cannot_send_keys_or_show_a_fake_tile() {
    let mut shell = Desktop::new(960, 520).unwrap();
    let mut fixture = Fixture {
        unavailable: true,
        ..Fixture::default()
    };
    assert_eq!(
        shell.event(Event::SuperEnter, &mut fixture),
        Err(RouteError::Unavailable)
    );
    assert!(shell.nodes().all(|node| node.control != Control::Terminal));
    assert_eq!(shell.diagnostics().launch_failures, 1);
    assert!(!shell.diagnostics().terminal_open);
    fixture.unavailable = false;
    shell.event(Event::SuperEnter, &mut fixture).unwrap();
    let old = fixture.current.take().unwrap().0;
    assert_eq!(
        shell.event(Event::TerminalKey(Key::Text('x')), &mut fixture),
        Err(RouteError::Retired)
    );
    shell.event(Event::SuperEnter, &mut fixture).unwrap();
    shell.withdraw(old);
    assert!(
        shell
            .nodes()
            .any(|node| node.control == Control::Terminal && node.focused)
    );
    shell.activate(Control::Workspace(2), &mut fixture).unwrap();
    assert!(shell.nodes().all(|node| node.control != Control::Terminal));
    shell.event(Event::SuperEnter, &mut fixture).unwrap();
    assert_eq!(fixture.generation, 2);
    assert!(
        shell
            .nodes()
            .any(|node| node.control == Control::Workspace(1) && node.selected)
    );
}

#[test]
fn focused_terminal_retains_submitted_echo_across_layout_breakpoint() {
    for (width, monitor_width) in [(719, 144), (720, 252)] {
        let mut shell = Desktop::new(width, 612).unwrap();
        let mut fixture = Fixture::default();
        assert!(
            shell
                .nodes()
                .any(|n| n.control == Control::OpenTerminal && n.focused)
        );
        shell.event(Event::SuperEnter, &mut fixture).unwrap();
        let terminal = shell
            .nodes()
            .find(|n| n.control == Control::Terminal)
            .unwrap();
        assert!(terminal.focused);
        let diagnostics = shell
            .nodes()
            .find(|n| n.control == Control::Diagnostics)
            .unwrap();
        assert_eq!(diagnostics.bounds.2, monitor_width);
        assert!(terminal.bounds.0 + terminal.bounds.2 < diagnostics.bounds.0);

        let token = ['f', 'e', 'r', 'n'];
        for ch in token {
            shell
                .event(Event::TerminalKey(Key::Text(ch)), &mut fixture)
                .unwrap();
        }
        let terminal = &fixture.current.as_ref().unwrap().1;
        assert!(terminal.rows().eq([token.as_slice()]));
        shell
            .event(Event::TerminalKey(Key::Enter), &mut fixture)
            .unwrap();
        let terminal = &fixture.current.as_ref().unwrap().1;
        assert!(terminal.rows().eq([token.as_slice(), &[]]));
        assert!(
            shell
                .nodes()
                .any(|n| n.control == Control::Terminal && n.focused)
        );
    }
}
