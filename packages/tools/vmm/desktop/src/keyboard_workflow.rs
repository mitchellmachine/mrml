use super::*;
use core::num::NonZeroU64;
use mrml_desktop::semantics::{Reader, event_batch};
use mrml_desktop::{Desktop, Key, RouteError, TerminalRoute, seat};
use mrml_terminal_probe::CliShell;

#[derive(Default)]
pub(super) struct Route {
    shell: Option<CliShell>,
    generation: u64,
}
impl TerminalRoute for Route {
    fn launch_terminal(&mut self) -> std::result::Result<NonZeroU64, RouteError> {
        assert!(self.shell.is_none());
        self.shell = Some(CliShell::new());
        self.generation = self.generation.checked_add(1).unwrap();
        Ok(NonZeroU64::new(self.generation).unwrap())
    }
    fn send_key(&mut self, id: NonZeroU64, key: Key) -> std::result::Result<(), RouteError> {
        assert_eq!(id.get(), self.generation);
        self.shell.as_mut().unwrap().key(key);
        Ok(())
    }
    fn retire_terminal(&mut self, id: NonZeroU64) -> std::result::Result<(), RouteError> {
        assert_eq!(id.get(), self.generation);
        assert!(self.shell.take().is_some());
        Ok(())
    }
}
pub(super) fn with_console(run: impl FnOnce(&mut Console<'_>)) -> Route {
    let mut desktop =
        Desktop::new((raster::WIDTH * 2) as u16, (raster::HEIGHT * 2) as u16).unwrap();
    let mut route = Route::default();
    let mut revision = 1;
    let initial = desktop.public_snapshot(None);
    let mut reader = Reader::default();
    let mut batch = event_batch(&mut reader, initial, revision);
    let mut exchange = |request: [u8; 4], rev, _: usize| -> Result<Vec<u8>> {
        assert_eq!(rev, revision);
        match request {
            [1, 0, 0, 0] => return Ok(desktop.public_snapshot(route.shell.as_ref()).bytes().to_vec()),
            [5, 0, 0, 0] => return Ok(batch.to_vec()),
            [2, 0, 0, 0] => {
                let mut frame = vec![0; raster::FRAME_BYTES];
                checked(raster::render(&desktop, route.shell.as_ref(), &mut frame))?;
                return Ok(frame);
            }
            [3, usage, modifiers, 0] => {
                let event =
                    seat::usb_keyboard(mrml_input_usb_keyboard::KeyPress { usage, modifiers })
                        .unwrap();
                let private_echo = usage == 0x28
                    && modifiers == 0
                    && route.shell.as_ref().is_some_and(|shell| {
                        shell.input().iter().copied().eq("echo ambernote".chars())
                    });
                desktop.event(event, &mut route).unwrap();
                if private_echo {
                    assert!(
                        route
                            .shell
                            .as_ref()
                            .unwrap()
                            .output()
                            .iter()
                            .copied()
                            .eq("ambernote".chars())
                    );
                }
            }
            [4, slot, 0, 0] if slot == Control::Terminal.slot() => {
                assert!(desktop.focus_node(Control::Terminal, route.generation));
            }
            [4, slot, 0, 0] if slot == Control::CloseTerminal.slot() => {
                assert!(desktop.focus_node(Control::CloseTerminal, route.generation));
            }
            [7, slot, 0, 0] if slot == Control::CloseTerminal.slot() => {
                assert!(desktop.nodes().any(|node| node.control == Control::CloseTerminal));
                desktop.activate(Control::CloseTerminal, &mut route).unwrap();
            }
            _ => panic!("unexpected exchange"),
        }
        revision += 1;
        batch = event_batch(&mut reader, desktop.public_snapshot(route.shell.as_ref()), revision);
        Ok(revision.to_le_bytes().to_vec())
    };
    let mut console = Console {
        exchange: &mut exchange,
        revision: 1,
        last_announcement: 0,
        view: initial,
        labeled_events: false,
        braille: Braille::new(40).unwrap(),
        reader: None,
        window: None,
        voice: None,
    };
    run(&mut console);
    route
}

#[test]
#[ignore = "child of keyboard_workflow::public_transcript"]
fn transcript_session() {
    println!("BEGIN HOSTED TRANSCRIPT");
    with_console(walkthrough);
    println!("END HOSTED TRANSCRIPT");
}

fn walkthrough(console: &mut Console<'_>) {
    console.refresh().unwrap();
    for (step, command) in [
        "cells 20",
        "pan next",
        "pan next",
        "status",
        "tree",
        "review focus",
        "review focus",
        "events labeled",
        "open",
        "tree",
        "type echo ambernote",
        "enter",
        "history",
        "type status",
        "enter",
        "history",
        "tree",
        "next",
        "tree",
        "events plain",
        "enter",
        "tree",
        "next",
        "tree",
        "status",
        "quit",
    ]
    .into_iter()
    .enumerate()
    {
        println!("-- step {step} --");
        let epoch = console.braille.epoch();
        let continuing = console.command(command).unwrap();
        assert_eq!(continuing, command != "quit");
        let mut repaint = Vec::new();
        assert!(console.refresh_to(&mut repaint).unwrap().is_empty());
        assert!(repaint.is_empty(), "duplicate public event at step {step}");
        if (2..=6).contains(&step) {
            assert_eq!(console.view.focus(), Control::OpenTerminal);
        }
        match step {
            2..=4 => assert_eq!(
                console.braille.description(console.view),
                "Task manager button"
            ),
            5 | 6 => {
                assert_eq!(
                    console.braille.description(console.view),
                    "Open terminal button"
                );
                if step == 5 {
                    assert!(console.braille.epoch() > epoch);
                } else {
                    assert_eq!(console.braille.epoch(), epoch);
                }
            }
            8 | 9 => {
                if step == 8 {
                    check_output_reselection(console);
                }
                assert_eq!(console.view.focus(), Control::Terminal);
                assert!(console.view.nodes().any(|n| n == Control::CloseTerminal));
            }
            10 => assert_eq!(console.view.sequence(), 0),
            11 | 12 => assert!(
                console
                    .view
                    .history()
                    .map(|l| l.text())
                    .eq(["Private output"])
            ),
            14..=16 => {
                assert_eq!(console.view.sequence(), 2);
                assert_eq!(console.view.value(Control::Terminal), "Shell ready");
                assert!(
                    console
                        .view
                        .history()
                        .map(|l| l.text())
                        .eq(["Private output", "Shell ready"])
                );
            }
            17 | 18 => assert_eq!(console.view.focus(), Control::CloseTerminal),
            20 | 21 => {
                assert_eq!(console.view.focus(), Control::OpenTerminal);
                assert_eq!(console.view.instance(), 0);
                assert!(
                    console
                        .view
                        .nodes()
                        .all(|n| n != Control::Terminal && n != Control::CloseTerminal)
                );
            }
            22..=25 => assert_eq!(console.view.focus(), Control::TaskManagerButton),
            _ => {}
        }
        assert_eq!(console.braille.cells().len(), 20);
    }
}

fn captured_session(selector: &str) -> String {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", selector, "--nocapture"])
        .output()
        .expect("run the current test executable");
    assert!(
        child.status.success(),
        "session failed: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(child.stderr.is_empty());
    let stdout = String::from_utf8(child.stdout)
        .unwrap()
        .replace("\r\n", "\n");
    assert!(
        !stdout.contains("ambernote"),
        "private echo in public output"
    );
    let (_, session) = stdout
        .split_once("BEGIN HOSTED TRANSCRIPT\n")
        .expect("session started");
    let (text, _) = session
        .split_once("END HOSTED TRANSCRIPT\n")
        .expect("session completed");
    text.to_owned()
}

#[test]
#[ignore = "opt-in hosted keyboard walkthrough"]
fn public_transcript() {
    let text = captured_session("keyboard_workflow::transcript_session");
    assert_eq!(
        text,
        include_str!("../tests/keyboard_workflow.stdout").replace("\r\n", "\n")
    );
    print!("{text}");
}

/// Check the open terminal's real raster in two private output layouts between
/// keyboard commands. Diagnostic text has its own sink.
fn check_output_reselection(console: &mut Console<'_>) {
    use mrml_compositor::hosted_readout::{HostedReadout, Selection};
    use mrml_kernel::{CapabilitySpace, DisplayOutputIdentity, FramebufferLayout, Rights};

    let w = raster::WIDTH as u32;
    let h = raster::HEIGHT as u32;
    let source = FramebufferLayout::new(
        raster::FRAME_BYTES as u64,
        w,
        h,
        w,
        PixelFormat::BlueGreenRedReserved,
    )
    .unwrap();
    let padded = FramebufferLayout::new(
        u64::from(w + 1) * u64::from(h) * 4,
        w,
        h,
        w + 1,
        PixelFormat::RedGreenBlueReserved,
    )
    .unwrap();
    let id = DisplayOutputIdentity::new(ObjectId(3), 1).unwrap();
    let first = Selection::new(id, source);
    let second = Selection::new(DisplayOutputIdentity::new(id.object(), 2).unwrap(), padded);
    let mut report = HostedReadout::new(first);
    let mut table = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let spec = IsolationServiceSpec::new(
        ObjectId(1),
        ObjectId(2),
        1,
        1,
        1,
        1,
        TotalMicrovmClass::MicrovmEligible,
        IsolationPlacement::Microvm,
    )
    .unwrap();
    let route = prepare_isolation_service_route(&mut table, spec)
        .unwrap()
        .commit(&mut table, ())
        .unwrap();
    let mut caps = CapabilitySpace::<1>::new();
    let control = caps.insert(id.object(), Rights::CONTROL).unwrap();
    let snapshot = *console.view.bytes();
    let epoch = console.braille.epoch();
    let revision = console.revision;
    let mut diagnostics = Vec::new();
    for (selected, layout) in [(first, source), (second, padded)] {
        report = report.selection_changed(Some(selected));
        let captured = console.frame().unwrap();
        let mut output = vec![0; layout.byte_length() as usize];
        let frame = selected.frame(1);
        let sample = report
            .publish_frame(
                frame,
                selected,
                &table,
                &route,
                spec,
                &caps,
                control,
                source,
                &captured,
                &mut output,
            )
            .unwrap();
        presentation::check_frame(&mut diagnostics, &mut report, frame, sample, &output).unwrap();
    }
    let text = std::str::from_utf8(&diagnostics).unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("selected 3@1") && lines[1].contains("selected 3@2"));
    assert!(
        lines
            .iter()
            .all(|line| line.ends_with("pixels match | installed submission unobserved"))
    );
    assert_eq!(console.view.bytes(), &snapshot);
    assert_eq!(
        (console.revision, console.braille.epoch()),
        (revision, epoch)
    );
}

#[test]
#[ignore = "child of keyboard_workflow::reverse_navigation"]
fn reverse_navigation_session() {
    println!("BEGIN HOSTED TRANSCRIPT");
    let route = with_console(|console| {
        console.refresh().unwrap();
        console.command("events labeled").unwrap();
        console.command("open").unwrap();
        let terminal = (console.view.focus(), console.view.instance());
        assert_eq!(terminal.0, Control::Terminal);
        console.command("type echo amber").unwrap();
        console.command("next").unwrap();
        assert_eq!(console.view.focus(), Control::CloseTerminal);
        console.command("previous").unwrap();
        assert_eq!((console.view.focus(), console.view.instance()), terminal);
        let mut repeated = Vec::new();
        assert!(console.refresh_to(&mut repeated).unwrap().is_empty());
        assert!(repeated.is_empty());
        console.command("type note").unwrap();
        console.command("enter").unwrap();
        assert!(console.view.history().map(|line| line.text()).eq(["Private output"]));
    });
    assert!(route.shell.unwrap().output().iter().copied().eq("ambernote".chars()));
    println!("END HOSTED TRANSCRIPT");
}

#[test]
#[ignore = "opt-in hosted reverse keyboard navigation"]
fn reverse_navigation() {
    let text = captured_session("keyboard_workflow::reverse_navigation_session");
    assert_eq!(text, concat!(
        "Open terminal button\n",
        "Keyboard focus: CLISHELL terminal\n",
        "Keyboard focus: Close terminal button\n",
        "Keyboard focus: CLISHELL terminal\n",
        "Input submitted | Result ready: Private output\n",
    ));
    print!("{text}");
}

#[test]
#[ignore = "child of keyboard_workflow::terminal_replacement"]
fn terminal_replacement_session() {
    println!("BEGIN HOSTED TRANSCRIPT");
    with_console(|console| {
        console.refresh().unwrap();
        console.command("events labeled").unwrap();
        console.command("open").unwrap();
        console.command("type echo ambernote").unwrap();
        console.command("enter").unwrap();
        console.command("type echo olddraft").unwrap();
        let first = console.view.instance();
        assert_eq!(console.view.focus(), Control::Terminal);
        assert!(console.view.history().map(|line| line.text()).eq(["Private output"]));

        // Activate the visible close button directly, leaving input focused until removal.
        let close = Control::CloseTerminal;
        assert!(console.view.nodes().any(|node| node == close));
        console.command(&format!("activate {}.{first}", close.slot())).unwrap();
        assert_eq!(console.view.focus(), Control::OpenTerminal);
        assert!(console.view.nodes().any(|node| node == Control::OpenTerminal));
        assert!(console.view.nodes().all(|node| !matches!(node, Control::Terminal | Control::CloseTerminal)));
        assert_eq!(console.view.instance(), 0);
        let mut repeated = Vec::new();
        assert!(console.refresh_to(&mut repeated).unwrap().is_empty());
        assert!(repeated.is_empty());

        // Activate the fallback using Enter, then check its new terminal before typing.
        console.command("enter").unwrap();
        assert_eq!(console.view.focus(), Control::Terminal);
        assert!(console.view.instance() > first);
        assert_eq!(console.view.sequence(), 0);
        assert_eq!(console.view.history().count(), 0);
        console.command("type status").unwrap();
        console.command("enter").unwrap();
        assert!(console.view.history().map(|line| line.text()).eq(["Shell ready"]));
    });
    println!("END HOSTED TRANSCRIPT");
}

#[test]
#[ignore = "opt-in hosted terminal replacement"]
fn terminal_replacement() {
    let text = captured_session("keyboard_workflow::terminal_replacement_session");
    assert_eq!(text, concat!(
        "Open terminal button\n",
        "Keyboard focus: CLISHELL terminal\n",
        "Input submitted | Result ready: Private output\n",
        "Keyboard focus: Open terminal button\n",
        "Keyboard focus: CLISHELL terminal\n",
        "Input submitted | Result ready: Shell ready\n",
    ));
    print!("{text}");
}

#[test]
#[ignore = "child of keyboard_workflow::workspace_return"]
fn workspace_return_session() {
    println!("BEGIN HOSTED TRANSCRIPT");
    let route = with_console(|console| {
        console.refresh().unwrap();
        console.command("events labeled").unwrap();
        console.command("open").unwrap();
        let terminal = console.view.instance();
        assert_ne!(terminal, 0);
        console.command("type echo amber").unwrap();

        console.command("workspace 2").unwrap();
        assert_eq!(console.view.focus(), Control::Workspace(2));
        assert!(console.view.selected(Control::Workspace(2)));
        assert_eq!(console.view.instance(), 0);
        assert!(console.view.nodes().all(|node| node != Control::Terminal && node != Control::CloseTerminal));
        assert_eq!(console.view.history().count(), 0);

        console.command("open").unwrap();
        assert!(console.view.selected(Control::Workspace(1)));
        assert_eq!(console.view.focus(), Control::Terminal);
        assert_eq!(console.view.instance(), terminal);
        console.command("type note").unwrap();
        console.command("enter").unwrap();
        assert!(console.view.history().map(|line| line.text()).eq(["Private output"]));
    });
    assert_eq!(route.generation, 1);
    assert!(route.shell.unwrap().output().iter().copied().eq("ambernote".chars()));
    println!("END HOSTED TRANSCRIPT");
}

#[test]
#[ignore = "opt-in hosted workspace return"]
fn workspace_return() {
    let text = captured_session("keyboard_workflow::workspace_return_session");
    assert_eq!(text, concat!(
        "Open terminal button\n",
        "Keyboard focus: CLISHELL terminal\n",
        "Keyboard focus: Workspace two tab selected\n",
        "Keyboard focus: CLISHELL terminal\n",
        "Input submitted | Result ready: Private output\n",
    ));
    print!("{text}");
}

#[test]
#[ignore = "opt-in hosted workspace repaint"]
fn workspace_repaint() {
    with_console(|console| {
        console.refresh().unwrap();
        console.command("workspace 2").unwrap();
        let empty = console.frame().unwrap();
        assert_eq!(empty.len(), raster::FRAME_BYTES);

        console.command("workspace 1").unwrap();
        console.command("open").unwrap();
        let before_edit = console.frame().unwrap();
        console.command("type violet").unwrap();
        let edited = console.frame().unwrap();
        assert!(edited != before_edit, "typing must change the visible terminal");
        assert!(edited != empty, "the two visible workspaces must be distinct");

        console.command("workspace 2").unwrap();
        assert!(console.frame().unwrap() == empty, "hidden terminal affected the empty workspace");
        console.command("open").unwrap();
        assert!(console.frame().unwrap() == edited, "returning lost the visible draft");
        let mut repeated = Vec::new();
        assert!(console.refresh_to(&mut repeated).unwrap().is_empty());
        assert!(repeated.is_empty());
        assert!(console.frame().unwrap() == edited, "ordinary readback changed the frame");
    });
}

#[test]
#[ignore = "child of keyboard_workflow::task_panel_projection"]
fn task_panel_projection_session() {
    println!("BEGIN HOSTED TRANSCRIPT");
    let route = with_console(|console| {
        console.refresh().unwrap();
        console.command("events labeled").unwrap();
        console.command("next").unwrap();
        console.command("enter").unwrap();
        let empty_panel = console.frame().unwrap();
        let empty_view = console.view;
        assert_eq!(empty_panel.len(), raster::FRAME_BYTES);
        assert_eq!(empty_view.focus(), Control::TaskManager);
        assert_eq!(empty_view.value(Control::TaskManager), "Task list unavailable");

        console.command("open").unwrap();
        for command in ["type status", "enter", "type echo ambernote", "enter"] {
            console.command(command).unwrap();
        }
        let terminal = console.view;
        assert_eq!(terminal.focus(), Control::Terminal);
        assert_ne!(terminal.instance(), 0);
        assert!(terminal.history().map(|line| line.text()).eq(["Shell ready", "Private output"]));
        let terminal_frame = console.frame().unwrap();
        assert!(terminal_frame != empty_panel);

        console.command("previous").unwrap();
        console.command("enter").unwrap();
        assert_eq!(console.view, empty_view);
        assert!(console.frame().unwrap() == empty_panel);
        console.command("status").unwrap();
        console.command("history").unwrap();

        console.command("open").unwrap();
        assert_eq!(console.view, terminal);
        assert!(console.frame().unwrap() == terminal_frame);
        console.command("history").unwrap();
    });
    assert_eq!(route.generation, 1);
    println!("END HOSTED TRANSCRIPT");
}

#[test]
#[ignore = "opt-in hosted task panel projection"]
fn task_panel_projection() {
    let text = captured_session("keyboard_workflow::task_panel_projection_session");
    assert_eq!(text, concat!(
        "Open terminal button\n",
        "Keyboard focus: Task manager button\n",
        "Keyboard focus: MicroVM task manager region\n",
        "Keyboard focus: CLISHELL terminal\n",
        "Input submitted | Result ready: Shell ready\n",
        "Input submitted | Result ready: Private output\n",
        "Keyboard focus: Task manager button\n",
        "Keyboard focus: MicroVM task manager region\n",
        "Virtual cells=40 | Keyboard focus=MicroVM task manager (region)\n",
        "No public output cursor\n",
        "Keyboard focus: CLISHELL terminal\n",
        "1 Shell ready\n",
        "2 Private output\n",
        "No public output cursor\n",
    ));
    print!("{text}");
}

#[test]
#[ignore = "opt-in hosted task panel review and traversal"]
fn task_panel_review_and_traversal() {
    with_console(|console| {
        console.refresh().unwrap();
        console.command("open").unwrap();
        let instance = console.view.instance();
        console.command("previous").unwrap();
        console.command("enter").unwrap();
        assert_eq!(console.view.focus(), Control::TaskManager);

        // Review the next visible region without sending the desktop a key.
        let revision = console.revision;
        console.command("pan next").unwrap();
        assert_eq!(console.revision, revision);
        assert_eq!(console.view.focus(), Control::TaskManager);
        assert_eq!(console.braille.description(console.view), "Diagnostics region");
        console.command("status").unwrap();

        // Tab follows the visible order past the covered terminal and its Close button.
        console.command("next").unwrap();
        assert_eq!(console.view.focus(), Control::Diagnostics);
        assert_eq!(console.braille.description(console.view), "Diagnostics region focused");
        let mut repeated = Vec::new();
        assert!(console.refresh_to(&mut repeated).unwrap().is_empty());
        assert!(repeated.is_empty());
        console.command("previous").unwrap();
        assert_eq!(console.view.focus(), Control::TaskManager);
        console.command("previous").unwrap();
        assert_eq!(console.view.focus(), Control::TaskManagerButton);
        console.command("enter").unwrap();
        assert_eq!(console.view.focus(), Control::TaskManagerButton);
        assert!(console.view.nodes().all(|node| node != Control::TaskManager));

        console.command("next").unwrap();
        assert_eq!(console.view.focus(), Control::Terminal);
        assert_eq!(console.view.instance(), instance);
        console.command("next").unwrap();
        assert_eq!(console.view.focus(), Control::CloseTerminal);
        assert_eq!(console.braille.description(console.view), "Close terminal button focused");
    });
}

#[test]
#[ignore = "opt-in hosted review of a terminal hidden by a workspace switch"]
fn latest_review_uses_only_the_selected_workspaces_public_history() {
    let text = captured_session("keyboard_workflow::hidden_terminal_review_session");
    assert_eq!(text, "No public terminal output\n");
}

#[test]
#[ignore = "child of latest_review_uses_only_the_selected_workspaces_public_history"]
fn hidden_terminal_review_session() {
    with_console(|c| {
        c.refresh().unwrap();
        for command in ["open", "type status", "enter", "next", "review latest"] {
            c.command(command).unwrap();
        }
        let terminal = c.view.instance();
        assert_ne!(terminal, 0);
        assert_eq!(c.view.focus(), Control::CloseTerminal);
        assert_eq!(c.braille.description(c.view), "Shell ready");
        assert_eq!(c.braille.cells(), &braille::preview_cells("Shell ready")[..40]);

        c.command("workspace 2").unwrap();
        let hidden = c.view;
        assert_eq!(hidden.focus(), Control::Workspace(2));
        assert!(hidden.selected(Control::Workspace(2)));
        assert!(hidden.history().next().is_none());
        let epoch = c.braille.epoch();
        let revision = c.revision;
        println!("BEGIN HOSTED TRANSCRIPT");
        c.command("review latest").unwrap();
        println!("END HOSTED TRANSCRIPT");
        let tab = "Workspace two tab selected focused";
        assert_eq!(c.view, hidden);
        assert_eq!((c.revision, c.braille.epoch()), (revision, epoch));
        assert_eq!(c.braille.description(hidden), tab);
        assert_eq!(c.braille.cells(), &braille::preview_cells(tab)[..40]);

        c.command("workspace 1").unwrap();
        let returned = c.view;
        assert_eq!(returned.focus(), Control::Workspace(1));
        assert!(returned.selected(Control::Workspace(1)));
        assert_eq!(returned.instance(), terminal);
        assert!(returned.history().map(|line| line.text()).eq(["Shell ready"]));
        let revision = c.revision;
        c.command("review latest").unwrap();
        assert_eq!(c.revision, revision);
        assert_eq!(c.view, returned);
        assert_eq!(c.braille.description(returned), "Shell ready");
        assert_eq!(c.braille.cells(), &braille::preview_cells("Shell ready")[..40]);
    });
}

#[test]
#[ignore = "opt-in announcement mode change during off-focus review"]
fn plain_events_preserve_the_off_focus_reviewed_row() {
    let text = captured_session("keyboard_workflow::off_focus_announcement_mode_session");
    assert_eq!(text, "-- previous --\nCLISHELL terminal\n");
}

#[test]
#[ignore = "child of plain_events_preserve_the_off_focus_reviewed_row"]
fn off_focus_announcement_mode_session() {
    with_console(|c| {
        c.refresh().unwrap();
        for command in ["events labeled", "open", "type status", "enter", "next", "review latest"] {
            c.command(command).unwrap();
        }
        let view = c.view;
        assert!(c.labeled_events);
        assert_eq!(view.focus(), Control::CloseTerminal);
        assert!(view.history().map(|row| row.text()).eq(["Shell ready"]));
        let row = "Shell ready";
        let cells = braille::preview_cells(row);
        assert_eq!(c.braille.description(view), row);
        assert_eq!(c.braille.cells(), &cells[..40]);
        let offset = c.braille.first_visible_cell();
        let epoch = c.braille.epoch();
        let revision = c.revision;
        assert!(offset > 0);

        println!("BEGIN HOSTED TRANSCRIPT");
        c.command("events plain").unwrap();
        assert_eq!(c.view, view);
        assert_eq!(c.revision, revision);
        assert_eq!(c.braille.first_visible_cell(), offset);
        assert_eq!(c.braille.epoch(), epoch);
        assert_eq!(c.braille.description(c.view), row);
        assert_eq!(c.braille.cells(), &cells[..40]);

        println!("-- previous --");
        c.command("previous").unwrap();
        assert_eq!(c.view.focus(), Control::Terminal);
        assert_eq!(c.view.instance(), view.instance());
        assert!(c.refresh().unwrap().is_empty());
        println!("END HOSTED TRANSCRIPT");
    });
}

#[test]
#[ignore = "opt-in hosted punctuation in a public review row"]
fn pan_public_help_punctuation() {
    with_console(|console| {
        console.refresh().unwrap();
        for command in ["open", "type help", "enter", "next", "cells 8", "review latest"] {
            console.command(command).unwrap();
        }
        let revision = console.revision;
        // Literal six-dot masks keep the expected punctuation independent of the encoder.
        for (command, page, dots) in [
            ("pan next", ": status", [18, 0, 14, 30, 1, 30, 37, 14]),
            ("pan next", ", help, ", [2, 0, 19, 17, 7, 15, 2, 0]),
            ("pan prev", ": status", [18, 0, 14, 30, 1, 30, 37, 14]),
        ] {
            console.command(command).unwrap();
            console.command("review help").unwrap();
            assert_eq!(console.braille.description(console.view), page);
            assert_eq!(console.braille.cells(), dots);
            assert_eq!(console.revision, revision);
            assert_eq!(console.view.focus(), Control::CloseTerminal);
            assert_eq!(
                console.braille.review_context(),
                format!("Reviewing CLISHELL (terminal) | Keyboard focus=Close terminal (button)\nVisible page: {page}\nFirst cell in public row 1: Commands: status, help, echo")
            );
        }
    });
}

#[test]
#[ignore = "opt-in hosted review help at three widths"]
fn review_help_context() {
    let text = captured_session("keyboard_workflow::review_help_context_session");
    for width in [8, 16, 20] {
        let line = "Commands: status, help, echo";
        let visible = &line[..width];
        let expected = format!(
            "{width} cells\n{REVIEW_HINT}\nReviewing CLISHELL (terminal) | Keyboard focus=Close terminal (button)\nVisible page: {visible}\nFirst cell in public row 2: {line}\n"
        );
        assert!(text.contains(&expected), "{text}");
    }
    assert_eq!(text.matches(REVIEW_HINT).count(), 3);
    print!("{text}");
}

#[test]
#[ignore = "child of review_help_context"]
fn review_help_context_session() {
    with_console(|c| {
        c.refresh().unwrap();
        for cmd in ["open", "type status", "enter", "type help", "enter", "next", "review latest"] {
            c.command(cmd).unwrap();
        }
        assert_eq!(c.view.focus(), Control::CloseTerminal);
        println!("BEGIN HOSTED TRANSCRIPT");
        for width in [8, 16, 20] {
            c.command(&format!("cells {width}")).unwrap();
            let epoch = c.braille.epoch();
            let cells = c.braille.cells().to_vec();
            let revision = c.revision;
            println!("{width} cells");
            c.command("review help").unwrap();
            assert_eq!(c.braille.cells(), cells);
            assert_eq!(c.braille.epoch(), epoch);
            assert_eq!(c.revision, revision);
            let mut quiet = Vec::new();
            assert!(c.refresh_to(&mut quiet).unwrap().is_empty());
            assert!(quiet.is_empty());
        }
        println!("END HOSTED TRANSCRIPT");
        c.command("previous").unwrap();
        assert_eq!(c.view.focus(), Control::Terminal);
        assert_eq!(c.braille.first_visible_cell(), 0);
        assert_eq!(c.braille.review_context(),
            "Reviewing CLISHELL (terminal) | Keyboard focus=CLISHELL (terminal)\nVisible page: CLISHELL terminal fo");
    });
}

#[test]
#[ignore = "opt-in hosted review across a pending terminal edit"]
fn reviewing_close_survives_a_pending_terminal_edit() {
    with_console(|console| {
        console.refresh().unwrap();
        console.command("open").unwrap();
        console.command("type statu").unwrap();
        console.command("pan next").unwrap();

        let terminal = console.view;
        assert_eq!(terminal.focus(), Control::Terminal);
        assert_ne!(terminal.instance(), 0);
        assert_eq!(console.braille.description(terminal), "Close terminal button");
        let mut expected = [0; 40];
        expected[..21].copy_from_slice(&[
            9, 7, 21, 14, 17, 0, 30, 17, 23, 13, 10, 29, 1, 7, 0, 3, 37, 30, 30, 21, 29,
        ]);
        assert_eq!(console.braille.cells(), expected);
        let revision = console.revision;
        let epoch = console.braille.epoch();
        let before = console.frame().unwrap();

        console.command("type s").unwrap();
        assert!(console.frame().unwrap() != before, "the terminal draft must visibly change");
        assert_eq!(console.revision, revision + 1);
        assert_eq!(console.view, terminal);
        assert_eq!(console.braille.cells(), expected);
        let redrawn = console.braille.epoch();
        assert!(redrawn > epoch);
        assert_eq!(
            console.braille.route(console.revision, redrawn, 0).unwrap(),
            [4, Control::CloseTerminal.slot(), 0, 0]
        );

        let mut repeated = Vec::new();
        assert!(console.refresh_to(&mut repeated).unwrap().is_empty());
        assert!(repeated.is_empty());
        assert_eq!(console.braille.epoch(), redrawn);
        console.command("enter").unwrap();
        assert_eq!(console.view.focus(), Control::Terminal);
        assert_eq!(console.view.instance(), terminal.instance());
        assert!(console.view.history().map(|line| line.text()).eq(["Shell ready"]));
    });
}

#[test]
#[ignore = "child of keyboard_workflow::resize_review_with_a_pending_edit"]
fn pending_edit_resize_session() {
    println!("BEGIN HOSTED TRANSCRIPT");
    with_console(|console| {
        console.refresh().unwrap();
        console.command("events labeled").unwrap();
        console.command("open").unwrap();
        console.command("type statu").unwrap();
        let terminal = console.view;
        assert_eq!(terminal.focus(), Control::Terminal);
        assert_ne!(terminal.instance(), 0);
        let revision = console.revision;

        console.command("pan next").unwrap();
        console.command("cells 8").unwrap();
        console.command("pan next").unwrap();
        assert_eq!(console.braille.description(terminal), "rminal b");
        let narrow = console.braille.epoch();

        console.command("cells 13").unwrap();
        assert_eq!(console.view, terminal);
        assert_eq!(console.revision, revision);
        assert_eq!(console.braille.description(terminal), "rminal button");
        assert_eq!(console.braille.cells(), &[23, 13, 10, 29, 1, 7, 0, 3, 37, 30, 30, 21, 29]);
        let wide = console.braille.epoch();
        assert!(wide > narrow);
        assert_eq!(console.braille.route(revision, wide, 0).unwrap(), [4, Control::CloseTerminal.slot(), 0, 0]);
        assert!(console.refresh().unwrap().is_empty());
        assert_eq!(console.braille.epoch(), wide);

        console.command("type s").unwrap();
        console.command("enter").unwrap();
        assert_eq!(console.view.instance(), terminal.instance());
        assert_eq!(console.view.focus(), Control::Terminal);
        assert!(console.view.history().map(|line| line.text()).eq(["Shell ready"]));
    });
    println!("END HOSTED TRANSCRIPT");
}

#[test]
#[ignore = "opt-in hosted resize during terminal editing"]
fn resize_review_with_a_pending_edit() {
    let text = captured_session("keyboard_workflow::pending_edit_resize_session");
    // The four requested virtual display reports are separate from semantic announcements.
    assert_eq!(text.lines().filter(|line| line.starts_with("display ")).count(), 4);
    let announcements: Vec<_> = text.lines().filter(|line| !line.starts_with("display ")).collect();
    assert_eq!(announcements, [
        "Open terminal button",
        "Keyboard focus: CLISHELL terminal",
        "Input submitted | Result ready: Shell ready",
    ]);
    print!("{text}");
}

#[test]
#[ignore = "opt-in hosted review across the last and first visible controls"]
fn review_wrap_keeps_terminal_draft_unsent() {
    let route = with_console(|console| {
        console.refresh().unwrap();
        console.command("open").unwrap();
        console.command("type status").unwrap();
        let terminal = console.view;
        let revision = console.revision;
        assert_eq!(terminal.focus(), Control::Terminal);
        assert!(terminal.history().next().is_none());

        // At 40 cells each label fits. Start the narrower review on the final control.
        console.command("pan next").unwrap();
        console.command("pan next").unwrap();
        assert_eq!(console.braille.description(terminal), "Diagnostics region");
        console.command("cells 16").unwrap();
        for (command, control, expected) in [
            ("pan next", Control::Diagnostics, "on"),
            ("pan next", Control::Workspace(1), "Workspace one ta"),
            ("pan prev", Control::Diagnostics, "on"),
        ] {
            console.command(command).unwrap();
            assert_eq!(console.braille.description(terminal), expected);
            let epoch = console.braille.epoch();
            assert_eq!(console.braille.route(revision, epoch, 0).unwrap(), [4, control.slot(), 0, 0]);
            assert_eq!(console.revision, revision);
            assert_eq!(console.view, terminal);
        }
        let mut announcements = Vec::new();
        assert!(console.refresh_to(&mut announcements).unwrap().is_empty());
        assert!(announcements.is_empty());
    });
    assert_eq!(route.generation, 1);
    let shell = route.shell.unwrap();
    assert!(shell.input().iter().copied().eq("status".chars()));
}

mod two_instances;

#[test]
#[ignore = "child of keyboard_workflow::text_history_rollover_retains_terminal_identity"]
fn text_history_rollover_session() {
    with_console(|console| {
        console.refresh().unwrap();
        console.command("open").unwrap();
        for command in ["help", "status", "help", "status", "help", "echo ambernote"] {
            console.command(&format!("type {command}")).unwrap();
            console.command("enter").unwrap();
        }
        // The sixth result is private. Observe it and the next public result through
        // both ordinary text commands, on the same terminal in the same session.
        println!("BEGIN HOSTED TRANSCRIPT");
        console.command("tree").unwrap();
        console.command("history").unwrap();
        console.command("type status").unwrap();
        console.command("enter").unwrap();
        console.command("tree").unwrap();
        console.command("history").unwrap();
        println!("END HOSTED TRANSCRIPT");
    });
}

#[test]
#[ignore = "opt-in public text history rollover on a focused terminal"]
fn text_history_rollover_retains_terminal_identity() {
    let output = captured_session("keyboard_workflow::text_history_rollover_session");
    // Keep the terminal line from each tree and all history and announcement lines.
    let terminal_history: Vec<_> = output
        .lines()
        .filter_map(|line| match line.split_once(" parent=workspace ") {
            Some((_, node)) => node.contains(" role=terminal ").then_some(node),
            None => Some(line),
        })
        .collect();
    assert_eq!(
        terminal_history,
        [
            "id=7.1 role=terminal name=CLISHELL focused=true selected=false value=Private output",
            "1 Commands: status, help, echo",
            "2 Shell ready",
            "3 Commands: status, help, echo",
            "4 Shell ready",
            "5 Commands: status, help, echo",
            "6 Private output",
            "No public output cursor",
            "Shell ready",
            "id=7.1 role=terminal name=CLISHELL focused=true selected=false value=Shell ready",
            "2 Shell ready",
            "3 Commands: status, help, echo",
            "4 Shell ready",
            "5 Commands: status, help, echo",
            "6 Private output",
            "7 Shell ready",
            "output cursor 7 column 11",
        ]
    );
    print!("{output}");
}

#[test]
#[ignore = "opt-in hosted routing from an older public terminal row"]
fn routing_an_older_public_row_preserves_the_latest_output_cursor() {
    with_console(|console| {
        console.refresh().unwrap();
        for command in [
            "open", "type help", "enter", "type status", "enter",
            "next", "cells 8", "review latest", "pan prev",
        ] {
            console.command(command).unwrap();
        }
        let before = console.view;
        let help = "Commands: status, help, echo";
        assert_eq!(before.focus(), Control::CloseTerminal);
        assert!(before.history().map(|row| row.text()).eq([help, "Shell ready"]));
        assert_eq!(before.output_cursor(), Some((2, 11)));
        assert_eq!(console.braille.description(before), "p, echo ");
        assert_eq!(console.braille.cells(), &[15, 2, 0, 17, 9, 19, 21, 0]);

        // The cell belongs to the terminal. Its public row is not an insertion point.
        console.command("route 1").unwrap();
        let focused = console.view;
        assert_eq!(focused.focus(), Control::Terminal);
        assert_eq!(focused.instance(), before.instance());
        assert_eq!(focused.sequence(), before.sequence());
        assert!(focused.history().eq(before.history()));
        assert_eq!(focused.output_cursor(), Some((2, 11)));

        console.command("review latest").unwrap();
        assert_eq!(console.view, focused);
        assert_eq!(console.braille.description(focused), "Shell re");
        assert_eq!(console.braille.cells(), &[14, 19, 17, 7, 7, 0, 23, 17]);
    });
}

#[test]
#[ignore = "opt-in hosted routing from the right edge of a panned history page"]
fn routing_cell_40_on_a_panned_history_page_keeps_the_latest_cursor() {
    with_console(|console| {
        console.refresh().unwrap();
        console.command("open").unwrap();
        for command in ["help", "status", "help", "status"] {
            console.command(&format!("type {command}")).unwrap();
            console.command("enter").unwrap();
        }
        console.command("next").unwrap();
        let before = console.view;
        assert_eq!(before.focus(), Control::CloseTerminal);
        assert_eq!(before.output_cursor(), Some((4, 11)));

        // From Close, step back onto the terminal's last page, then one full page left.
        console.command("pan prev").unwrap();
        assert_eq!(console.braille.first_visible_cell(), 80);
        console.command("pan prev").unwrap();
        assert_eq!(console.view, before);
        assert_eq!(console.braille.first_visible_cell(), 40);
        let page = ", echo Shell ready Commands: status, hel";
        assert_eq!(console.braille.description(before), page);
        assert_eq!(console.braille.cells(), &braille::preview_cells(page)[..40]);

        // Cell 40 shows the 'l' from row 3. The output cursor belongs to row 4.
        console.command("route 40").unwrap();
        let routed = console.view;
        assert_eq!(routed.focus(), Control::Terminal);
        assert_eq!(routed.instance(), before.instance());
        assert!(routed.history().eq(before.history()));
        assert_eq!(routed.sequence(), before.sequence());
        assert_eq!(routed.output_cursor(), Some((4, 11)));

        console.command("review latest").unwrap();
        assert_eq!(console.view, routed);
        assert_eq!(console.braille.description(routed), "Shell ready");
        assert_eq!(console.braille.cells(), &braille::preview_cells("Shell ready")[..40]);
    });
}

#[test]
#[ignore = "opt-in hosted routing from a later public label segment"]
fn later_page_routes_to_close_without_activating_it() {
    with_console(|peer| {
        peer.refresh().unwrap();
        for command in ["open", "type help", "enter"] {
            peer.command(command).unwrap();
        }
        let peer_state = (peer.revision, peer.view, peer.braille.cells().to_vec());

        let route = with_console(|console| {
            console.refresh().unwrap();
            for command in ["open", "type status", "pan next", "cells 20"] {
                console.command(command).unwrap();
            }
            let terminal = console.view;
            assert_eq!(terminal.focus(), Control::Terminal);
            assert!(matches!(ui::key(78, 0), Some(ui::Input::Next)));
            console.command("pan next").unwrap();
            assert_eq!(console.braille.description(terminal), "n");
            let mut expected = [0; 20];
            expected[0] = 29; // final n in "Close terminal button"
            assert_eq!(ui::sampled_strip_cells(console.braille.cells()), expected);
            assert!(matches!(ui::key(62, 0), Some(ui::Input::Route)));
            console.command("route 1").unwrap();
            assert_eq!(console.view.focus(), Control::CloseTerminal);
            assert_eq!(console.view.instance(), terminal.instance());
            assert!(console.view.nodes().any(|node| node == Control::Terminal));
            assert_eq!(console.view.history().count(), 0);
        });
        assert!(
            route
                .shell
                .unwrap()
                .input()
                .iter()
                .copied()
                .eq("status".chars())
        );
        assert_eq!((peer.revision, peer.view), (peer_state.0, peer_state.1));
        assert_eq!(peer.braille.cells(), peer_state.2);
        assert!(
            peer.view
                .history()
                .map(|line| line.text())
                .eq(["Commands: status, help, echo"])
        );
    });
}

#[test]
#[ignore = "child of keyboard_workflow::workspace_tab_return_preserves_terminal_cursor"]
fn workspace_tab_return_session() {
    workspace_tab_return_with_voice(None);
}

#[test]
#[ignore = "child of keyboard_workflow::unavailable_voice_preserves_workspace_focus_output"]
fn unavailable_voice_workspace_session() {
    workspace_tab_return_with_voice(Some(voice::Voice::unavailable_for_test()));
}

fn workspace_tab_return_with_voice(voice: Option<voice::Voice>) {
    let peer = with_console(|peer| {
        peer.refresh().unwrap();
        for command in [
            "workspace 2",
            "open",
            "type help",
            "enter",
            "type echo ambernotepeer",
        ] {
            peer.command(command).unwrap();
        }
        let peer_state = (peer.revision, peer.view, peer.braille.cells().to_vec());
        let route = with_console(|console| {
            console.voice = voice;
            console.refresh().unwrap();
            for command in [
                "events labeled",
                "open",
                "type status",
                "enter",
                "type echo ambernotehome",
            ] {
                console.command(command).unwrap();
            }
            let terminal = console.view;
            assert_ne!(terminal.instance(), 0);
            assert_eq!(terminal.output_cursor(), Some((1, 11)));

            println!("BEGIN HOSTED TRANSCRIPT");
            for (command, focused, selected, label) in [
                ("workspace 2", 2, 2, "Workspace two tab selected focused"),
                ("previous", 1, 2, "Workspace one tab focused"),
                ("enter", 1, 1, "Workspace one tab selected focused"),
            ] {
                console.command(command).unwrap();
                assert_eq!(console.view.focus(), Control::Workspace(focused));
                assert!(console.view.selected(Control::Workspace(selected)));
                assert_eq!(
                    console.braille.cells(),
                    &braille::preview_cells(label)[..40]
                );
                console.command("status").unwrap();
                console.command("history").unwrap();
                if selected == 2 {
                    assert_eq!(console.view.instance(), 0);
                    assert_eq!(console.view.output_cursor(), None);
                    assert!(console.view.history().next().is_none());
                }
            }
            assert_eq!(console.view.instance(), terminal.instance());
            assert_eq!(console.view.output_cursor(), terminal.output_cursor());
            console.command("open").unwrap();
            assert_eq!(console.view, terminal);
            println!("END HOSTED TRANSCRIPT");
        });
        assert!(
            route
                .shell
                .unwrap()
                .input()
                .iter()
                .copied()
                .eq("echo ambernotehome".chars())
        );
        assert_eq!((peer.revision, peer.view), (peer_state.0, peer_state.1));
        assert_eq!(peer.braille.cells(), peer_state.2);
        assert!(peer.view.selected(Control::Workspace(2)));
        assert_eq!(peer.view.focus(), Control::Terminal);
        assert!(peer.view.output_cursor().is_some());
    });
    assert!(
        peer.shell
            .unwrap()
            .input()
            .iter()
            .copied()
            .eq("echo ambernotepeer".chars())
    );
}

#[test]
#[ignore = "opt-in hosted workspace tab navigation and activation"]
fn workspace_tab_return_preserves_terminal_cursor() {
    check_workspace_tab_transcript("keyboard_workflow::workspace_tab_return_session");
}

#[test]
#[ignore = "opt-in keyboard workspace transcript with local voice unavailable"]
fn unavailable_voice_preserves_workspace_focus_output() {
    check_workspace_tab_transcript("keyboard_workflow::unavailable_voice_workspace_session");
}

fn check_workspace_tab_transcript(selector: &str) {
    let text = captured_session(selector);
    assert_eq!(
        text,
        concat!(
            "Keyboard focus: Workspace two tab selected\n",
            "Virtual cells=40 | Keyboard focus=Workspace two (tab)\n",
            "No public output cursor\n",
            "Keyboard focus: Workspace one tab\n",
            "Virtual cells=40 | Keyboard focus=Workspace one (tab)\n",
            "No public output cursor\n",
            "Keyboard focus: Workspace one tab selected\n",
            "Virtual cells=40 | Keyboard focus=Workspace one (tab)\n",
            "1 Shell ready\n",
            "output cursor 1 column 11\n",
            "Keyboard focus: CLISHELL terminal\n",
        )
    );
    print!("{text}");
}

#[test]
#[ignore = "child of keyboard_workflow::workspace_keyboard_close_and_reopen"]
fn workspace_keyboard_close_session() {
    let peer = with_console(|peer| {
        peer.refresh().unwrap();
        for command in ["open", "type status", "enter", "type echo ambernotepeer"] {
            peer.command(command).unwrap();
        }
        let peer_state = (peer.view, peer.revision, peer.braille.cells().to_vec());
        let route = with_console(|console| {
            console.refresh().unwrap();
            console.command("events labeled").unwrap();
            console.command("workspace 1").unwrap();
            println!("BEGIN HOSTED TRANSCRIPT");
            for (command, selected, label) in [
                ("next", 1, "Workspace two tab focused"),
                ("enter", 2, "Workspace two tab selected focused"),
                ("next", 2, "Workspace three tab focused"),
                ("next", 2, "Open terminal button focused"),
                ("enter", 2, "CLISHELL terminal focused"),
            ] {
                console.command(command).unwrap();
                assert!(console.view.selected(Control::Workspace(selected)));
                assert_eq!(
                    console.braille.cells(),
                    &braille::preview_cells(label)[..40]
                );
            }
            let original = console.view.instance();
            assert_ne!(original, 0);
            for command in [
                "type status",
                "enter",
                "type echo ambernotelocal",
                "history",
            ] {
                console.command(command).unwrap();
            }
            assert_eq!(
                console.braille.cells(),
                &braille::preview_cells("CLISHELL terminal focused Shell ready")[..40]
            );
            console.command("next").unwrap();
            assert_eq!(console.view.focus(), Control::CloseTerminal);
            assert_eq!(console.view.instance(), original);
            assert_eq!(console.view.output_cursor(), Some((1, 11)));
            console.command("enter").unwrap();
            assert_eq!(console.view.focus(), Control::OpenTerminal);
            assert!(console.view.selected(Control::Workspace(2)));
            assert_eq!(console.view.instance(), 0);
            assert_eq!(
                console.braille.cells(),
                &braille::preview_cells("Open terminal button focused")[..40]
            );
            console.command("status").unwrap();
            console.command("history").unwrap();

            let check_redraw = |current: &mut Console<'_>| {
                assert_eq!(current.frame().unwrap().len(), raster::FRAME_BYTES);
                let mut announcements = Vec::new();
                assert!(current.refresh_to(&mut announcements).unwrap().is_empty());
                assert!(announcements.is_empty());
            };
            check_redraw(console);
            check_redraw(peer);
            console.command("enter").unwrap();
            assert!(console.view.instance() > original);
            assert!(console.view.selected(Control::Workspace(2)));
            assert_eq!(console.view.focus(), Control::Terminal);
            assert_eq!(
                console.braille.cells(),
                &braille::preview_cells("CLISHELL terminal focused")[..40]
            );
            console.command("history").unwrap();
            // A new command succeeds only if the retired terminal's edit was discarded.
            for command in ["type status", "enter", "history"] {
                console.command(command).unwrap();
            }
            assert_eq!(console.view.sequence(), 1);
            assert_eq!(console.view.output_cursor(), Some((1, 11)));
            assert_eq!(
                console.braille.cells(),
                &braille::preview_cells("CLISHELL terminal focused Shell ready")[..40]
            );
            println!("END HOSTED TRANSCRIPT");
        });
        assert_eq!(route.generation, 2);
        assert_eq!((peer.view, peer.revision), (peer_state.0, peer_state.1));
        assert_eq!(peer.braille.cells(), peer_state.2);
        assert_eq!(peer.view.output_cursor(), Some((1, 11)));
    });
    assert!(
        peer.shell
            .unwrap()
            .input()
            .iter()
            .copied()
            .eq("echo ambernotepeer".chars())
    );
}

#[test]
#[ignore = "opt-in hosted keyboard workspace terminal lifecycle"]
fn workspace_keyboard_close_and_reopen() {
    let text = captured_session("keyboard_workflow::workspace_keyboard_close_session");
    assert_eq!(
        text,
        concat!(
            "Keyboard focus: Workspace two tab\n",
            "Keyboard focus: Workspace two tab selected\n",
            "Keyboard focus: Workspace three tab\n",
            "Keyboard focus: Open terminal button\n",
            "Keyboard focus: CLISHELL terminal\n",
            "Input submitted | Result ready: Shell ready\n",
            "1 Shell ready\noutput cursor 1 column 11\n",
            "Keyboard focus: Close terminal button\n",
            "Keyboard focus: Open terminal button\n",
            "Virtual cells=40 | Keyboard focus=Open terminal (button)\n",
            "No public output cursor\n",
            "Keyboard focus: CLISHELL terminal\n",
            "No public output cursor\n",
            "Input submitted | Result ready: Shell ready\n",
            "1 Shell ready\noutput cursor 1 column 11\n",
        )
    );
    print!("{text}");
}

#[test]
#[ignore = "opt-in hosted first virtual page after replacing a panned terminal"]
fn replacing_a_panned_terminal_draws_the_new_focus_on_its_first_page() {
    with_console(|c| {
        c.refresh().unwrap();
        c.command("open").unwrap();
        for command in ["help", "status", "help", "status"] {
            c.command(&format!("type {command}")).unwrap();
            c.command("enter").unwrap();
        }
        c.command("next").unwrap();
        c.command("pan prev").unwrap();
        c.command("pan prev").unwrap();
        let original = c.view.instance();
        assert_ne!(original, 0);
        assert_eq!(c.view.focus(), Control::CloseTerminal);
        assert_eq!(c.braille.first_visible_cell(), 40);
        let old_page = ", echo Shell ready Commands: status, hel";
        assert_eq!(c.braille.description(c.view), old_page);
        assert_eq!(c.braille.cells(), &braille::preview_cells(old_page)[..40]);

        // Each Enter refreshes synchronously. Inspect its only draw before any review command.
        for (focus, page) in [
            (Control::OpenTerminal, "Open terminal button focused"),
            (Control::Terminal, "CLISHELL terminal focused"),
        ] {
            let epoch = c.braille.epoch();
            c.command("enter").unwrap();
            assert_eq!(c.braille.epoch(), epoch + 1);
            assert_eq!(c.view.focus(), focus);
            assert_eq!(c.braille.first_visible_cell(), 0);
            assert_eq!(c.braille.description(c.view), page);
            assert_eq!(c.braille.cells(), &braille::preview_cells(page)[..40]);
        }
        assert!(c.view.instance() > original);
        assert!(c.view.history().next().is_none());
        assert_eq!(c.view.output_cursor(), None);
    });
}

#[test]
#[ignore = "opt-in guest-free review across same-workspace terminal replacement"]
fn reopened_terminal_discards_the_previously_reviewed_row() {
    with_console(|c| {
        c.refresh().unwrap();
        for command in ["open", "type status", "enter", "next", "review latest"] {
            c.command(command).unwrap();
        }
        let original = c.view.instance();
        assert_ne!(original, 0);
        assert!(c.view.selected(Control::Workspace(1)));
        assert_eq!(c.view.focus(), Control::CloseTerminal);
        assert_eq!(c.braille.description(c.view), "Shell ready");
        assert_eq!(c.braille.cells(), &braille::preview_cells("Shell ready")[..40]);

        c.command("enter").unwrap();
        assert_eq!(c.view.focus(), Control::OpenTerminal);
        assert_eq!(c.view.instance(), 0);
        c.command("enter").unwrap();
        let fresh = c.view;
        assert!(fresh.instance() > original);
        assert!(fresh.selected(Control::Workspace(1)));
        assert_eq!(fresh.focus(), Control::Terminal);
        assert!(fresh.history().next().is_none());
        assert_eq!(fresh.output_cursor(), None);

        let epoch = c.braille.epoch();
        c.command("review latest").unwrap();
        assert_eq!(c.view, fresh);
        assert_eq!(c.braille.epoch(), epoch);
        assert_eq!(c.braille.first_visible_cell(), 0);
        let heading = "CLISHELL terminal focused";
        assert_eq!(c.braille.description(fresh), heading);
        assert_eq!(c.braille.cells(), &braille::preview_cells(heading)[..40]);
    });
}

#[test]
#[ignore = "opt-in hosted virtual cell routing across terminal replacement"]
fn reopened_terminal_uses_only_its_current_cell_map() {
    with_console(|console| {
        console.refresh().unwrap();
        for command in ["open", "type status", "enter", "pan next"] {
            console.command(command).unwrap();
        }
        assert!(console.view.history().map(|line| line.text()).eq(["Shell ready"]));
        assert_eq!(console.braille.description(console.view), "Close terminal button");
        let first = console.view.instance();
        let previous_press = format!("route 1 {}", console.braille.epoch());

        let close = Control::CloseTerminal.slot();
        console.command(&format!("activate {close}.{first}")).unwrap();
        assert_eq!(console.view.focus(), Control::OpenTerminal);
        console.command("enter").unwrap();
        assert!(console.view.instance() > first);
        assert_eq!(console.view.focus(), Control::Terminal);
        assert_eq!(console.view.history().count(), 0);

        // The same cell now maps to Close on the replacement while input retains focus.
        console.command("pan next").unwrap();
        assert_eq!(console.braille.description(console.view), "Close terminal button");
        let current = format!("route 1 {}", console.braille.epoch());
        assert_ne!(current, previous_press);
        let view = console.view;
        let revision = console.revision;
        let cells = console.braille.cells().to_vec();
        console.command(&previous_press).unwrap();
        assert_eq!(console.revision, revision);
        assert_eq!(console.view, view);
        assert_eq!(console.braille.cells(), cells.as_slice());

        console.command(&current).unwrap();
        assert_eq!(console.view.focus(), Control::CloseTerminal);
        assert_eq!(console.view.instance(), view.instance());
        assert_eq!(console.view.history().count(), 0);
    });
}
