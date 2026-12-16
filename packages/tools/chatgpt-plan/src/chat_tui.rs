//! Full-screen, keyboard-driven entry point for the MRML chat coordinator.
use super::{routes::{self, Model, Route}, screen::{Key, Screen}, tree::{Pending, State, Tree}, LINE};
use crate::{Error, Result};
use std::io;
use std::process::Command;
use std::sync::mpsc;

const HELP: &str = "Up/Down then Enter: open chat. Tab: switch focus. Type a message, then /send or /cancel. \
/spawn ID TASK, /focus ID, /done [RESULT], /results, /model, /api, /plan, /daybreak, /usage. \
Local workers: /queue SESSION PATH REQUEST, /dispatch SESSION STEP, /status [SESSION], \
/inbox [SESSION], /hold SESSION STEP, /allow SESSION STEP, /steer SESSION STEP ATTEMPT NOTE. /quit exits.";

enum UiAction { None, Send, Quit, ChooseModel }

type Finished = (usize, Pending, Result<String>);

fn ui_error(error: io::Error) -> Error {
    eprintln!("Terminal TUI unavailable: {error}. Use mrml agent chat --plain for line mode.");
    Error::LocalConfirmation
}

fn capture_worker(args: &[&str]) -> Result<String> {
    let exe = std::env::current_exe().map_err(|_| Error::LocalPolicy)?
        .with_file_name(format!("mrml{}", std::env::consts::EXE_SUFFIX));
    let output = Command::new(&exe).arg("agent").args(args).output().map_err(|_| Error::LocalPolicy)?;
    if output.stdout.len() > 64 * 1024 || output.stderr.len() > 64 * 1024 {
        return Err(Error::Size);
    }
    let mut result = String::from_utf8_lossy(&output.stdout).into_owned();
    result.push_str(&String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        result.push_str(&format!("\nLocal worker command exited with {}.", output.status));
    }
    Ok(result.trim().to_owned())
}

fn local(tree: &mut Tree, args: &[&str]) {
    match capture_worker(args) {
        Ok(message) if !message.is_empty() => tree.log(message),
        Ok(_) => tree.log("Local command finished.".into()),
        Err(error) => tree.log(format!("Local worker command stopped ({error:?}).")),
    }
}

fn command(tree: &mut Tree, text: String) -> UiAction {
    let trimmed = text.trim();
    if trimmed.is_empty() { return UiAction::None; }
    if !trimmed.starts_with('/') {
        if let Err(reason) = tree.propose(text) { tree.log(reason.into()); }
        return UiAction::None;
    }
    let (verb, rest) = trimmed.split_once(char::is_whitespace).unwrap_or((trimmed, ""));
    let rest = rest.trim();
    let fields: Vec<_> = rest.split_whitespace().collect();
    let result = match (verb, fields.as_slice()) {
        ("/quit", []) if !tree.running() => return UiAction::Quit,
        ("/quit", []) => Err("Requests are still running. Wait for them to finish or interrupt with Ctrl+C."),
        ("/help", []) => { tree.log(HELP.into()); Ok(()) }
        ("/send", []) => return UiAction::Send,
        ("/cancel", []) if tree.cancel() => Ok(()),
        ("/cancel", []) => Err("There is no pending approval to cancel."),
        ("/plan", []) => tree.set_billing(Some(Route::Plan), None),
        ("/api", []) => tree.set_billing(Some(Route::Api), None),
        ("/model", []) => return UiAction::ChooseModel,
        ("/model", _) => Model::parse(rest).ok_or("Choose Sol 6.2, Astra 6.3, or Sol 6.")
            .and_then(|model| tree.set_billing(None, Some(model))),
        ("/daybreak", [] | ["on"]) => tree.set_daybreak(true),
        ("/daybreak", ["off"]) => tree.set_daybreak(false),
        ("/usage", []) => {
            tree.log(format!("{}. Check {}.", routes::WEEKLY_STATUS, routes::USAGE_URL));
            Ok(())
        }
        ("/focus", [id]) if tree.focus(id) => Ok(()),
        ("/focus", [_]) => Err("No chat has that ID."),
        ("/spawn", [id, _, ..]) => tree.spawn(id, rest[id.len()..].trim_start()),
        ("/done", _) => tree.done(rest),
        ("/results" | "/inbox", []) => {
            let reports = tree.results();
            if reports.is_empty() {
                tree.log("No results have come back from child chats.".into());
            } else {
                for note in reports.iter().rev().take(12).rev() {
                    tree.log(note.clone());
                }
            }
            Ok(())
        }
        ("/status", []) => {
            tree.log(format!("{}: {:?}.", tree.name(tree.active), tree.status()));
            Ok(())
        }
        ("/status" | "/inbox", [id]) => { local(tree, &[&verb[1..], id]); Ok(()) }
        ("/dispatch" | "/hold" | "/allow", [id, step]) => {
            local(tree, &[&verb[1..], id, step]); Ok(())
        }
        ("/queue", [id, path, _, ..]) => {
            let note = fields[2..].join(" ");
            local(tree, &["queue", id, path, &note]);
            Ok(())
        }
        ("/steer", [id, step, attempt, _, ..]) => {
            let note = fields[3..].join(" ");
            local(tree, &["steer", id, step, attempt, &note]);
            Ok(())
        }
        _ => Err("Unknown or incomplete command. Try /help."),
    };
    if let Err(reason) = result { tree.log(reason.into()); }
    UiAction::None
}

fn submit(tree: &mut Tree, profile: &str, ready: &mpsc::Sender<Finished>) {
    let result = tree.begin();
    let (id, pending, body) = match result {
        Ok(work) => work,
        Err(reason) => { tree.log(reason.into()); return; }
    };
    let ready = ready.clone();
    let profile = profile.to_owned();
    let fallback = pending.clone();
    if std::thread::Builder::new().spawn(move || {
        let response = routes::request_blocking(pending.route, profile, pending.model, body, pending.daybreak);
        let _ = ready.send((id, pending, response));
    }).is_err() {
        tree.received(id, fallback, Err(Error::Transport));
    }
}

pub(super) fn run(profile: &str, model: Model) -> Result<()> {
    let mut screen = Screen::enter().map_err(ui_error)?;
    let mut tree = Tree::new(model);
    tree.log("Chat sends only typed text and bounded conversation context. No checkout files are sent automatically.".into());
    tree.log("Up/Down and Enter open a chat. /help lists commands.".into());
    let (ready, outcomes) = mpsc::channel::<Finished>();
    let mut tree_focus = false;
    let mut model_choice: Option<usize> = None;
    let mut input = String::new();
    // Keep drafts separate. Moving the selector does not move a pending approval.
    let mut drafts = std::collections::BTreeMap::new();
    let mut redraw = true;
    let mut ticks = 0u8;
    loop {
        while let Ok((id, pending, reply)) = outcomes.try_recv() {
            tree.received(id, pending, reply);
            redraw = true;
        }
        if redraw {
            let (route, model) = tree.billing();
            let access = if tree.daybreak() { " | Daybreak requested" } else { "" };
            let header = format!("MRML | {} | {} | {}{access} | {}", tree.name(tree.active), model.label(),
                route.label(), routes::WEEKLY_STATUS);
            let (mut rows, mut selected) = tree.rows();
            let mut transcript = tree.lines();
            if let Some(cursor) = model_choice {
                rows = Model::ALL.iter().map(|choice| choice.label().into()).collect();
                selected = cursor;
                transcript.push("Pick one model with Up/Down, then Enter. Account availability is checked on send.".into());
            }
            let footer = if model_choice.is_some() {
                "Up/Down: model | Enter: choose | Esc: cancel"
            } else if tree_focus {
                "Up/Down: select chat | Enter: open | Tab: message"
            } else if tree.status() == State::Approval {
                "Approval: /send or /cancel | Up/Down: chats"
            } else {
                "Up/Down: chats | Tab: focus | /help | /quit"
            };
            screen.draw(&header, &rows, selected, &transcript, &input, footer).map_err(ui_error)?;
        }
        let key = screen.read_key().map_err(ui_error)?;
        if key == Key::Tick {
            ticks = ticks.wrapping_add(1);
            // Recapture dimensions periodically without resetting real input.
            redraw = ticks.is_multiple_of(8);
            continue;
        }
        redraw = true;
        if key == Key::Interrupt {
            if tree.running() {
                drop(screen);
                eprintln!("Chat interrupted. An in-flight request may already have reached the provider.");
            }
            return Ok(());
        }
        if let Some(cursor) = &mut model_choice {
            match key {
                Key::Up => *cursor = cursor.saturating_sub(1),
                Key::Down => *cursor = (*cursor + 1).min(Model::ALL.len() - 1),
                Key::Enter => {
                    let model = Model::ALL[*cursor];
                    if let Err(reason) = tree.set_billing(None, Some(model)) { tree.log(reason.into()); }
                    model_choice = None;
                }
                Key::Escape => model_choice = None,
                _ => {}
            }
            continue;
        }
        match key {
            Key::Up => { tree_focus = true; tree.select(-1); }
            Key::Down => { tree_focus = true; tree.select(1); }
            Key::Tab => tree_focus = !tree_focus,
            Key::Escape => { tree.selected = tree.active; tree_focus = !tree_focus; }
            Key::Enter if tree_focus => {
                let old = tree.active;
                tree.active = tree.selected;
                if tree.active != old {
                    drafts.insert(old, std::mem::take(&mut input));
                    input = drafts.remove(&tree.active).unwrap_or_default();
                }
                tree_focus = false;
            }
            Key::Enter => {
                let old = tree.active;
                let action = command(&mut tree, std::mem::take(&mut input));
                if tree.active != old {
                    input = drafts.remove(&tree.active).unwrap_or_default();
                }
                match action {
                    UiAction::None => {}
                    UiAction::Send => submit(&mut tree, profile, &ready),
                    UiAction::Quit => return Ok(()),
                    UiAction::ChooseModel => {
                        let (_, model) = tree.billing();
                        model_choice = Model::ALL.iter().position(|choice| *choice == model);
                    }
                }
            }
            Key::Backspace if !tree_focus => { input.pop(); }
            Key::Char(c) if !super::review::unsafe_terminal_char(c)
                && input.len() + c.len_utf8() <= LINE => {
                tree_focus = false;
                input.push(c);
            }
            _ => {}
        }
    }
}
