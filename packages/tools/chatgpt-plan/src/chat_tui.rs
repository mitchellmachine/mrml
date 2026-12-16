//! Full-screen, keyboard-driven entry point for the MRML chat coordinator.
use super::{routes::{self, Model, Route}, screen::{Key, Screen}, tree::{Pending, State, Tree}, LINE};
use crate::{Error, Result};
use std::io;
use std::process::Command;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Instant;

const HELP: &str = "Up/Down then Enter: open chat. Tab: switch focus. Enter sends your message. \
/spawn ID TASK, /focus ID, /done [RESULT], /results, /model, /api, /plan, /daybreak, /usage. \
Local workers: /queue SESSION PATH REQUEST, /dispatch SESSION STEP, /status [SESSION], \
/inbox [SESSION], /hold SESSION STEP, /allow SESSION STEP, /steer SESSION STEP ATTEMPT NOTE. /cancel stops the current reply locally. /quit exits.";

enum UiAction { None, Quit, ChooseModel }

type Finished = (usize, Pending, Result<String>, Option<crate::plan_usage::Receipt>);
type Progress = BTreeMap<usize, (Instant, Arc<Mutex<super::review::Preview>>)>;

fn ui_error(error: io::Error) -> Error {
    eprintln!("Terminal TUI unavailable: {error}. Use mrml agent chat --plain for line mode.");
    Error::LocalConfirmation
}

fn capture_worker(args: &[&str]) -> Result<String> {
    let exe = std::env::current_exe().map_err(|_| Error::LocalPolicy)?
        .with_file_name(format!("mrml{}", std::env::consts::EXE_SUFFIX));
    let output = Command::new(&exe).env_remove("OPENAI_API_KEY").arg("agent").args(args).output().map_err(|_| Error::LocalPolicy)?;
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
        ("/plan", []) => tree.set_billing(Some(Route::Plan), None),
        ("/api", []) => tree.set_billing(Some(Route::Api), None),
        ("/model", []) => return UiAction::ChooseModel,
        ("/model", _) => Model::parse(rest).ok_or("Choose Sol 6.2, Astra 6.3, or Sol 6.")
            .and_then(|model| tree.set_billing(None, Some(model))),
        ("/daybreak", [] | ["on"]) => tree.set_daybreak(true),
        ("/daybreak", ["off"]) => tree.set_daybreak(false),
        ("/usage", []) => {
            let note = match tree.billing().0 {
                Route::Plan => format!("This header uses metadata supplied with Plan replies when present. For your remaining balance, check ChatGPT Usage at {}.", routes::USAGE_URL),
                Route::Api => "API usage is billed separately from ChatGPT plan limits.".into(),
            };
            tree.log(note);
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

fn submit(
    tree: &mut Tree, profile: &str, ready: &mpsc::Sender<Finished>,
    api: Option<Arc<str>>, progress: &mut Progress, usage: &mut crate::plan_usage::Display,
) {
    let result = tree.begin();
    let (id, pending, body) = match result {
        Ok(work) => work,
        Err(reason) => { tree.log(reason.into()); return; }
    };
    let body = match routes::request_body(pending.route, pending.model, body, pending.daybreak) {
        Ok(body) => body,
        Err(error) => { tree.received(id, pending, Err(error)); return; }
    };
    let ready = ready.clone();
    let profile = profile.to_owned();
    let fallback = pending.clone();
    let preview = Arc::new(Mutex::new(super::review::Preview::default()));
    let target = Arc::downgrade(&preview);
    let started = Instant::now();
    progress.insert(id, (started, preview));
    if pending.route == Route::Plan {
        usage.begin(started);
    }
    if std::thread::Builder::new().spawn(move || {
        let mut observe = |bytes: &[u8]| {
            let preview = target.upgrade().ok_or(Error::ChatCancelled)?;
            preview.lock().map_err(|_| Error::Transport)?.feed(bytes);
            Ok(())
        };
        let mut receipt = None;
        let response = routes::send_prepared(pending.route, &profile, pending.model, &body, api.as_deref(), &mut observe, &mut receipt);
        let _ = ready.send((id, pending, response, receipt));
    }).is_err() {
        progress.remove(&id);
        tree.received(id, fallback, Err(Error::Transport));
    }
}

pub(super) fn run(profile: &str, model: Model) -> Result<()> {
    let mut screen = Screen::enter().map_err(ui_error)?;
    let mut tree = Tree::new(model);
    tree.log("Chat sends only typed text and bounded conversation context. No checkout files are sent automatically.".into());
    tree.log("Up/Down and Enter open a chat. /help lists commands.".into());
    let (ready, outcomes) = mpsc::channel::<Finished>();
    let mut progress = Progress::new();
    let mut usage = crate::plan_usage::Display::default();
    let mut last_usage_draw = Instant::now();
    let mut tree_focus = false;
    let mut model_choice: Option<usize> = None;
    let mut input = String::new();
    let mut secret: Option<String> = None;
    let mut api: Option<std::sync::Arc<str>> = None;
    let mut setup: Option<&'static str> = None;
    // Keep drafts separate. Moving the selector does not move a pending approval.
    let mut drafts = std::collections::BTreeMap::new();
    let mut redraw = true;
    let mut ticks = 0u8;
    loop {
        while let Ok((id, pending, reply, receipt)) = outcomes.try_recv() {
            let reply = if let Some((started, _)) = progress.remove(&id) {
                if pending.route == Route::Plan && reply.is_ok() {
                    usage.finish(started, receipt);
                }
                reply
            } else {
                Err(Error::ChatCancelled)
            };
            tree.received(id, pending, reply);
            redraw = true;
        }
        if redraw {
            let (route, model) = tree.billing();
            let access = if tree.daybreak() { " | Daybreak requested" } else { "" };
            let usage_label = usage.label(route == Route::Plan, crate::now().unwrap_or(0));
            let header = format!("MRML | {usage_label} | {} | {} | {}{access}", tree.name(tree.active), model.label(), route.label());
            last_usage_draw = Instant::now();
            let (mut rows, mut selected) = tree.rows();
            let mut transcript = tree.lines();
            if let Some((started, preview)) = progress.get(&tree.active) {
                if let Ok(preview) = preview.lock() {
                    let phase = if preview.received { "Receiving" } else { "Waiting for response" };
                    transcript.push(format!("{phase} · {}s · /cancel", started.elapsed().as_secs()));
                    if !preview.summary.is_empty() {
                        transcript.push(format!("Provider reasoning summary (provisional)\n{}", preview.summary));
                    }
                    if !preview.reply.is_empty() {
                        transcript.push(format!("Reply (provisional)\n{}", preview.reply));
                    }
                }
            }
            if let Some(cursor) = model_choice {
                rows = Model::ALL.iter().map(|choice| choice.label().into()).collect();
                selected = cursor;
                transcript.push("Pick one model with Up/Down, then Enter. Account availability is checked on send.".into());
            }
            let footer = if model_choice.is_some() {
                "Up/Down: model | Enter: choose | Esc: cancel"
            } else if tree_focus {
                "Up/Down: select chat | Enter: open | Tab: message"
            } else if secret.is_some() {
                "API key (masked)   Enter: save for this session   Esc: cancel"
            } else if let Some(verb) = setup {
                if verb == "login" { "ChatGPT sign-in required   Enter: open account setup   Esc: cancel" }
                else { "Plan permission required   Enter: enable Plan   Esc: cancel" }
            } else if progress.contains_key(&tree.active) {
                "Provisional preview   /cancel: stop   Tab: focus"
            } else {
                "Enter: send   Up/Down: chats   Tab: focus   /help"
            };
            let masked = secret.as_ref().map(|key| "*".repeat(key.len()));
            let composer = if setup.is_some() { "" } else { masked.as_deref().unwrap_or(&input) };
            screen.draw(&header, &rows, selected, &transcript, composer, footer).map_err(ui_error)?;
        }
        let key = screen.read_key().map_err(ui_error)?;
        if key == Key::Tick {
            ticks = ticks.wrapping_add(1);
            // Recapture dimensions periodically without resetting real input.
            redraw = last_usage_draw.elapsed().as_secs() >= 1 || ticks.is_multiple_of(8) || progress.contains_key(&tree.active);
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
        if let Some(verb) = setup {
            match key {
                Key::Escape => setup = None,
                Key::Enter => {
                    setup = None;
                    usage = crate::plan_usage::Display::default();
                    drop(screen);
                    let result = crate::account::command(&[verb.into(), "--profile".into(), profile.into()]);
                    screen = Screen::enter().map_err(ui_error)?;
                    match result {
                        Err(Error::SignInStage(stage, error)) => {
                            tree.log(format!("Sign-in stopped at {stage} ({error:?}). Draft kept. Enter offers setup again."));
                        }
                        Err(error) => tree.log(format!("Account setup stopped ({error:?}). Draft kept.")),
                        Ok(()) => tree.log("Draft kept. Press Enter when ready to send.".into()),
                    }
                }
                _ => {}
            }
            continue;
        }
        if let Some(key_buffer) = &mut secret {
            match key {
                Key::Escape => secret = None,
                Key::Backspace => { key_buffer.pop(); }
                Key::Char(c) if key_buffer.len() < 1024 && (c.is_ascii_alphanumeric() || "-_".contains(c)) => key_buffer.push(c),
                Key::Enter => match routes::api_bearer(std::mem::take(key_buffer)) {
                    Ok(bearer) => {
                        api = Some(bearer.into());
                        secret = None;
                        tree.log("API key ready. Draft kept. Press Enter to send.".into());
                    }
                    Err(_) => tree.log("Enter a valid API key or press Esc.".into()),
                },
                _ => {}
            }
            continue;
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
                if !input.trim().is_empty() && !input.trim_start().starts_with('/') {
                    let (route, _) = tree.billing();
                    if tree.status() != State::Ready {
                        tree.log("This chat is busy or complete. Draft kept.".into());
                        continue;
                    }
                    if route == Route::Plan {
                        if tree.plan_paused {
                            tree.log("Plan paused. Check Settings > Usage. Draft kept.".into());
                            continue;
                        }
                        let readiness = crate::account::chat_readiness(profile);
                        if readiness.is_err() {
                            usage = crate::plan_usage::Display::default();
                        }
                        match readiness {
                            Ok(()) => {}
                            Err(Error::Expired | Error::NoPlanSession) => { setup = Some("login"); continue; }
                            Err(Error::Scope) => { setup = Some("enable-plan"); continue; }
                            Err(error) => { tree.log(format!("Plan unavailable ({error:?}). Draft kept.")); continue; }
                        }
                    } else if api.is_none() {
                        api = std::env::var("OPENAI_API_KEY").ok().and_then(|key| routes::api_bearer(key).ok()).map(Into::into);
                        if api.is_none() { secret = Some(String::new()); continue; }
                    }
                    if let Err(reason) = tree.propose(input.clone()) {
                        tree.log(reason.into());
                        continue;
                    }
                    submit(&mut tree, profile, &ready, if route == Route::Api { api.clone() } else { None }, &mut progress, &mut usage);
                    if tree.status() == State::Running { input.clear(); } else { tree.cancel(); }
                    continue;
                }
                if input.trim() == "/cancel" {
                    input.clear();
                    if progress.remove(&tree.active).is_some() {
                        tree.log("Reply cancelled locally. Waiting for the request to stop.".into());
                    } else {
                        tree.log("No active reply to cancel.".into());
                    }
                    continue;
                }
                let old = tree.active;
                let action = command(&mut tree, std::mem::take(&mut input));
                if tree.active != old {
                    input = drafts.remove(&tree.active).unwrap_or_default();
                }
                match action {
                    UiAction::None => {}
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
