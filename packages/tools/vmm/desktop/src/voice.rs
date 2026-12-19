//! A local reader must not hold up the seat while a voice is speaking.
//! Retain the most recent pending focus and up to seven public utterances.
use super::Result;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

#[derive(Default)]
struct Queue {
    lines: VecDeque<(bool, String)>,
    working: bool,
    closed: bool,
    error: Option<String>,
}
#[derive(Default)]
struct State {
    queue: Mutex<Queue>,
    changed: Condvar,
}
pub struct Voice {
    state: Arc<State>,
    worker: Option<JoinHandle<()>>,
    verify: bool,
}
impl Voice {
    // Model the ordinary worker state after a local speech error. No worker is started.
    #[cfg(test)]
    pub(super) fn unavailable_for_test() -> Self {
        Self {
            state: Arc::new(State {
                queue: Mutex::new(Queue {
                    closed: true,
                    error: Some("fixture voice unavailable".into()),
                    ..Queue::default()
                }),
                ..State::default()
            }),
            worker: None,
            verify: false,
        }
    }

    pub fn new(verify: bool) -> Result<Self> {
        let state = Arc::new(State::default());
        let shared = Arc::clone(&state);
        let worker = std::thread::Builder::new()
            .name("local desktop speech".into())
            .spawn(move || {
                loop {
                    let mut queue = shared.queue.lock().unwrap();
                    queue = shared
                        .changed
                        .wait_while(queue, |q| q.lines.is_empty() && !q.closed)
                        .unwrap();
                    if queue.closed {
                        break;
                    }
                    let (_, line) = queue.lines.pop_front().unwrap();
                    queue.working = true;
                    drop(queue);
                    let result = super::ui::speak(&line);
                    let mut queue = shared.queue.lock().unwrap();
                    queue.working = false;
                    if let Err(error) = result {
                        eprintln!("Local voice unavailable: {error}");
                        queue.error = Some(error);
                        queue.closed = true;
                        queue.lines.clear();
                    }
                    shared.changed.notify_all();
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            state,
            worker: Some(worker),
            verify,
        })
    }
    pub fn say(&self, text: &str, focus: bool) -> Result<()> {
        let mut queue = self.state.queue.lock().unwrap();
        if let Some(error) = &queue.error {
            return if self.verify {
                Err(error.clone())
            } else {
                Ok(())
            };
        }
        if focus {
            queue.lines.retain(|(pending, _)| !*pending);
        }
        if queue.lines.len() >= 7 {
            queue.lines.pop_front();
        }
        queue.lines.push_back((focus, text.to_owned()));
        self.state.changed.notify_one();
        if self.verify {
            queue = self
                .state
                .changed
                .wait_while(queue, |q| !q.closed && (q.working || !q.lines.is_empty()))
                .unwrap();
            if let Some(error) = &queue.error {
                return Err(error.clone());
            }
        }
        Ok(())
    }
}
impl Drop for Voice {
    fn drop(&mut self) {
        let mut queue = self.state.queue.lock().unwrap();
        queue.lines.clear();
        queue.closed = true;
        self.state.changed.notify_one();
        drop(queue);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[test]
#[ignore = "opt-in hosted pending focus announcement and emulated cells"]
fn queued_focus_matches_cells_while_a_peer_reviews_history() {
    use super::{Announcement, Control, braille::preview_cells, keyboard_workflow::with_console};

    with_console(|peer| {
        peer.refresh().unwrap();
        for command in ["workspace 2", "open", "type status", "enter", "next", "review latest"] {
            peer.command(command).unwrap();
        }
        let reviewed = peer.view;
        let offset = peer.braille.first_visible_cell();
        let epoch = peer.braille.epoch();
        assert!(reviewed.selected(Control::Workspace(2)));
        assert_eq!(reviewed.focus(), Control::CloseTerminal);
        assert!(offset > 0);
        assert_eq!(peer.braille.description(reviewed), "Shell ready");
        assert_eq!(peer.braille.cells(), &preview_cells("Shell ready")[..40]);

        with_console(|active| {
            active.refresh().unwrap();
            active.command("open").unwrap();
            assert!(active.view.selected(Control::Workspace(1)));
            assert_eq!(active.view.focus(), Control::Terminal);

            // Use the ordinary queue and say() path, with no worker to drain or play it.
            let state = Arc::new(State::default());
            active.voice = Some(Voice { state: Arc::clone(&state), worker: None, verify: false });
            let events = active.action([3, 0x2b, 0, 0]).unwrap(); // Tab, as in "next".
            assert_eq!(events, [Announcement::Focus(Control::CloseTerminal, false)]);
            assert_eq!(active.view.focus(), Control::CloseTerminal);
            let pending: Vec<_> = state.queue.lock().unwrap().lines.drain(..).collect();
            assert_eq!(pending, [(true, "Close terminal button".to_owned())]);
            let page = format!("{} focused", pending[0].1);
            assert_eq!(active.braille.description(active.view), page);
            assert_eq!(active.braille.cells(), &preview_cells(&page)[..40]);

            assert!(active.refresh_to(Vec::new()).unwrap().is_empty());
            assert!(state.queue.lock().unwrap().lines.is_empty());
        });

        assert!(peer.refresh_to(Vec::new()).unwrap().is_empty());
        assert_eq!(peer.view, reviewed);
        assert_eq!(peer.braille.epoch(), epoch);
        assert_eq!(peer.braille.first_visible_cell(), offset);
        assert_eq!(peer.braille.cells(), &preview_cells("Shell ready")[..40]);
    });
}
