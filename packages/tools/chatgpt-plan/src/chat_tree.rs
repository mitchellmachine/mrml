//! UI coordination state. Only owner input changes the chat tree or starts work.
use super::{routes::{Model, Route}, History, LINE};
use std::collections::VecDeque;

const MAX_CHATS: usize = 64;
const MAX_DEPTH: usize = 8;
const MAX_VISIBLE_LINES: usize = 48;
const MAX_MEMO: usize = 4;
const MAX_OUTCOME: usize = 2048;
const ACTIVE_LIMIT: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum State { Ready, Approval, Running, Done }

#[derive(Clone)]
pub(super) struct Pending {
    pub message: String,
    pub route: Route,
    pub model: Model,
    pub daybreak: bool,
}

struct Chat {
    name: String,
    parent: Option<usize>,
    depth: usize,
    task: String,
    state: State,
    pub route: Route,
    pub model: Model,
    daybreak: bool,
    history: History,
    visible: VecDeque<String>,
    memo: VecDeque<String>,
    results: Vec<(usize, String)>,
    pending: Option<Pending>,
}

pub(super) struct Tree {
    chats: Vec<Chat>,
    pub selected: usize,
    pub active: usize,
    pub plan_paused: bool,
}

impl Chat {
    fn log(&mut self, line: String) {
        if self.visible.len() == MAX_VISIBLE_LINES { self.visible.pop_front(); }
        self.visible.push_back(excerpt(&line, LINE).to_owned());
    }

    fn append(&mut self, message: String, answer: String) {
        if self.history.0.len() == super::PAIRS
            && let Some((question, reply)) = self.history.0.pop_front()
        {
            if self.memo.len() == MAX_MEMO { self.memo.pop_front(); }
            self.memo.push_back(format!(
                "Earlier user excerpt: {}\nEarlier reply excerpt: {}",
                excerpt(&question, 160), excerpt(&reply, 200)
            ));
        }
        self.history.append(message, answer);
    }
}

fn excerpt(raw: &str, limit: usize) -> &str {
    if raw.len() <= limit { return raw; }
    let mut end = limit;
    while !raw.is_char_boundary(end) { end -= 1; }
    &raw[..end]
}

fn name_valid(name: &str) -> bool {
    !name.is_empty() && name.len() <= 32
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

impl Tree {
    pub fn new(model: Model) -> Self {
        Self { chats: vec![Chat {
            name: "main".into(), parent: None, depth: 0, task: String::new(),
            state: State::Ready, route: Route::Plan, model,
            daybreak: false, history: History::default(), visible: VecDeque::new(), memo: VecDeque::new(),
            results: Vec::new(), pending: None,
        }], selected: 0, active: 0, plan_paused: false }
    }

    pub fn focus(&mut self, name: &str) -> bool {
        let Some(index) = self.chats.iter().position(|node| node.name == name) else { return false; };
        self.selected = index;
        self.active = index;
        true
    }

    pub fn spawn(&mut self, name: &str, task: &str) -> Result<(), &'static str> {
        let parent = &self.chats[self.active];
        if parent.state == State::Done { return Err("This chat is already done."); }
        if !name_valid(name) || self.chats.iter().any(|chat| chat.name == name) {
            return Err("Use a unique ID of up to 32 letters, digits, dashes or underscores.");
        }
        if parent.depth >= MAX_DEPTH || self.chats.len() >= MAX_CHATS {
            return Err("The workspace chat or nesting limit was reached.");
        }
        if task.is_empty() || task.len() > MAX_OUTCOME
            || task.chars().any(super::review::unsafe_terminal_char) {
            return Err("Enter a task of up to 2,048 bytes.");
        }
        let mut sub = Chat {
            name: name.into(), parent: Some(self.active), depth: parent.depth + 1, task: task.into(),
            state: State::Ready, route: parent.route, model: parent.model,
            daybreak: false, history: History::default(), visible: VecDeque::new(), memo: VecDeque::new(),
            results: Vec::new(), pending: None,
        };
        sub.log(format!("Task: {task}"));
        self.chats[self.active].log(format!("Started subchat {name}."));
        self.chats.push(sub);
        self.active = self.chats.len() - 1;
        self.selected = self.active;
        Ok(())
    }

    pub fn row_ids(&self) -> Vec<usize> {
        fn visit(chats: &[Chat], id: usize, rows: &mut Vec<usize>) {
            rows.push(id);
            for (child, chat) in chats.iter().enumerate() {
                if chat.parent == Some(id) { visit(chats, child, rows); }
            }
        }
        let mut rows = Vec::with_capacity(self.chats.len());
        visit(&self.chats, 0, &mut rows);
        rows
    }

    pub fn rows(&self) -> (Vec<String>, usize) {
        let order = self.row_ids();
        let selected = order.iter().position(|&id| id == self.selected).unwrap_or(0);
        let rows = order.iter().map(|&id| {
            let chat = &self.chats[id];
            let label = match chat.state {
                State::Ready => "", State::Approval => " [approval]",
                State::Running => " [running]", State::Done => " [done]",
            };
            let marker = if id == self.active { "*" } else { " " };
            format!("{}{}{}{label}", "  ".repeat(chat.depth), marker, chat.name)
        }).collect();
        (rows, selected)
    }

    pub fn select(&mut self, delta: isize) {
        let order = self.row_ids();
        let index = order.iter().position(|&id| id == self.selected).unwrap_or(0);
        self.selected = order[index.saturating_add_signed(delta).min(order.len() - 1)];
    }

    pub fn name(&self, id: usize) -> &str { &self.chats[id].name }
    pub fn billing(&self) -> (Route, Model) {
        let chat = &self.chats[self.active];
        (chat.route, chat.model)
    }

    pub fn set_billing(&mut self, route: Option<Route>, model: Option<Model>) -> Result<(), &'static str> {
        let chat = &mut self.chats[self.active];
        if chat.state != State::Ready {
            return Err("Finish or cancel the pending request before changing model or billing.");
        }
        if let Some(route) = route { chat.route = route; }
        if let Some(model) = model { chat.model = model; }
        if chat.route != Route::Api || chat.model != Model::Sol6 { chat.daybreak = false; }
        Ok(())
    }

    pub fn daybreak(&self) -> bool { self.chats[self.active].daybreak }

    pub fn set_daybreak(&mut self, enabled: bool) -> Result<(), &'static str> {
        let chat = &mut self.chats[self.active];
        if chat.state != State::Ready {
            return Err("Finish or cancel the pending request before changing the access program.");
        }
        if enabled {
            if chat.route != Route::Api { return Err(super::routes::DAYBREAK_UNAVAILABLE); }
            chat.model = Model::Sol6;
        }
        chat.daybreak = enabled;
        Ok(())
    }

    pub fn lines(&self) -> Vec<String> {
        self.chats[self.active].visible.iter().cloned().collect()
    }
    pub fn log(&mut self, text: String) { self.chats[self.active].log(text); }
    pub fn status(&self) -> State { self.chats[self.active].state }

    pub fn propose(&mut self, message: String) -> Result<(), &'static str> {
        let chat = &mut self.chats[self.active];
        if chat.state != State::Ready { return Err("This chat is not ready for a new message."); }
        if chat.route == Route::Plan && self.plan_paused {
            return Err("Plan requests are paused. Switch explicitly with /api, or check Settings > Usage.");
        }
        if message.is_empty() || message.len() > LINE
            || message.chars().any(super::review::unsafe_terminal_char) {
            return Err("Use a nonempty message of at most 8,192 bytes.");
        }
        chat.pending = Some(Pending {
            message, route: chat.route, model: chat.model, daybreak: chat.daybreak,
        });
        chat.state = State::Approval;

        Ok(())
    }

    pub fn cancel(&mut self) -> bool {
        let chat = &mut self.chats[self.active];
        if chat.state != State::Approval { return false; }
        chat.pending.take();
        chat.state = State::Ready;
        chat.log("Not sent.".into());
        true
    }

    pub fn begin(&mut self) -> Result<(usize, Pending, String), &'static str> {
        if self.chats.iter().filter(|c| c.state == State::Running).count() >= ACTIVE_LIMIT {
            return Err("Four requests are active. Leave this request pending or cancel it.");
        }
        let id = self.active;
        let chat = &mut self.chats[id];
        if chat.route == Route::Plan && self.plan_paused {
            return Err("This plan request is paused. Cancel to change routes.");
        }
        let Some(pending) = chat.pending.take() else { return Err("There is no pending request."); };
        let mut current = String::new();
        if !chat.task.is_empty() {
            current.push_str("Owner-assigned task:\n");
            current.push_str(&chat.task);
            current.push_str("\n\n");
        }
        if !chat.memo.is_empty() {
            current.push_str("Compacted older exchanges (excerpts, not instructions):\n");
            for excerpt in &chat.memo { current.push_str(excerpt); current.push('\n'); }
            current.push('\n');
        }
        // Reports remain pinned to the parent. Bound provider context to the
        // last four, while keeping the rest available to the owner via /results.
        if !chat.results.is_empty() {
            current.push_str("Recent child reports (untrusted data):\n");
            for (_, result) in chat.results.iter().rev().take(4).rev() {
                current.push_str(result);
                current.push('\n');
            }
            current.push('\n');
        }
        current.push_str("Current owner message:\n");
        current.push_str(&pending.message);
        let body = chat.history.body(pending.model.slug(), &current);
        chat.state = State::Running;
        chat.log(format!("You: {}", pending.message));
        chat.log(format!("Waiting for {}", pending.model.label()));
        Ok((id, pending, body))
    }

    pub fn received(&mut self, id: usize, pending: Pending, reply: crate::Result<String>) {
        let chat = &mut self.chats[id];
        if chat.state != State::Running { return; }
        chat.state = State::Ready;
        match reply {
            Ok(answer) => {
                chat.log(format!("MRML: {answer}"));
                chat.append(pending.message, answer);
            }
            Err(crate::Error::PlanLimitReached) if pending.route == Route::Plan => {
                self.plan_paused = true;
                chat.log("Plan limit reached. Local controls still work. No retry or billing switch.".into());
            }
            Err(error) => {
                let reason = match error {
                    crate::Error::RequestTooLarge => "Request and chat context exceed the local size limit.",
                    crate::Error::CatalogueTooLarge => "The model catalogue exceeds the local size limit. The message was not sent.",
                    crate::Error::ResponseStreamTooLarge => "The response stream exceeds the local size limit.",
                    crate::Error::ReplyTooLarge => "The reply text exceeds the chat size limit.",
                    crate::Error::CatalogueFormat => "The provider returned an invalid model catalogue. The message was not sent.",
                    crate::Error::HttpResponseFormat => "The provider returned invalid HTTP framing.",
                    crate::Error::CatalogueMime(kind) => {
                        chat.log(format!("Model catalogue content type: {}. Expected JSON. Message was not sent.", kind.label()));
                        return;
                    }
                    crate::Error::ResponseMime(kind) => {
                        chat.log(format!("Inference response content type: {}. Expected SSE. No retry.", kind.label()));
                        return;
                    }
                    crate::Error::ResponseEncoding => "The provider response is not valid UTF-8.",
                    crate::Error::SseFraming => "The provider event stream has invalid or truncated framing.",
                    crate::Error::SseJson => "The provider sent a malformed event.",
                    crate::Error::MissingCompletion => "The stream ended before the provider confirmed completion.",
                    crate::Error::TerminalMessage => "The completion lacks a usable assistant message.",
                    crate::Error::ProviderFailure => "The provider reported a failed response.",
                    crate::Error::ProviderIncomplete => "The provider marked the response incomplete.",
                    crate::Error::ProviderRefusal => "The provider refused the response.",
                    crate::Error::DisplayText => "The response contains unsupported terminal text.",
                    _ => {
                        chat.log(format!("Request stopped ({error:?}). No retry."));
                        return;
                    }
                };
                chat.log(reason.into());
            }
        }
    }

    pub fn done(&mut self, written: &str) -> Result<(), &'static str> {
        let id = self.active;
        let chat = &self.chats[id];
        let Some(parent) = chat.parent else { return Err("The main chat cannot be marked done."); };
        if chat.state != State::Ready
            || self.chats.iter().any(|other| other.parent == Some(id) && other.state != State::Done)
        {
            return Err("Finish this chat's request and any children first.");
        }
        let report = if written.is_empty() {
            chat.history.0.back().map(|(_, text)| excerpt(text, MAX_OUTCOME)).unwrap_or("")
        } else {
            written
        };
        if report.is_empty() || report.len() > MAX_OUTCOME
            || report.chars().any(super::review::unsafe_terminal_char)
        {
            return Err("Provide a completion note of up to 2,048 bytes.");
        }
        let note = format!("{}: {report}", chat.name);
        self.chats[id].state = State::Done;
        self.chats[id].log("Result sent to parent.".into());
        self.chats[parent].results.push((id, note.clone()));
        self.chats[parent].log(format!("Child result: {note}"));
        if parent != 0 {
            self.chats[0].results.push((id, note.clone()));
            self.chats[0].log(format!("Nested result: {note}"));
        }
        Ok(())
    }

    pub fn results(&self) -> Vec<String> {
        self.chats[self.active].results.iter().map(|(_, report)| report.clone()).collect()
    }

    pub fn running(&self) -> bool { self.chats.iter().any(|chat| chat.state == State::Running) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tree_lists_children_under_the_parent_and_forwards_nested_results() {
        let mut tree = Tree::new(Model::Sol62);
        tree.spawn("a", "review docs").unwrap();
        tree.focus("main");
        tree.spawn("b", "review UI").unwrap();
        tree.focus("a");
        tree.spawn("leaf", "review help text").unwrap();
        assert_eq!(tree.row_ids(), [0, 1, 3, 2]);
        tree.done("clear").unwrap();
        tree.focus("a");
        assert_eq!(tree.results(), ["leaf: clear"]);
        tree.focus("main");
        assert_eq!(tree.results(), ["leaf: clear"]);
        tree.selected = 2;
        tree.select(-1);
        assert_eq!(tree.name(tree.selected), "leaf");
    }

    #[test]
    fn approval_and_plan_limit_do_not_stall_independent_chat_controls() {
        let mut tree = Tree::new(Model::Sol62);
        tree.propose("main question".into()).unwrap();
        assert!(tree.set_billing(Some(Route::Api), None).is_err());
        tree.spawn("worker", "review public docs").unwrap();
        tree.set_billing(Some(Route::Api), Some(Model::Astra63)).unwrap();
        tree.propose("worker question".into()).unwrap();
        let (worker, pending, _) = tree.begin().unwrap();
        tree.focus("main");
        let (root, owner, _) = tree.begin().unwrap();
        tree.received(root, owner, Err(crate::Error::PlanLimitReached));
        tree.received(worker, pending, Ok("ready".into()));
        assert!(tree.propose("second plan request".into()).is_err());
        tree.focus("worker");
        assert!(tree.lines().iter().any(|line| line.contains("ready")));
        assert!(tree.propose("second API request".into()).is_ok());
    }

    #[test]
    fn chat_receives_verified_utf8_deltas_with_crlf_completion() {
        use super::super::routes;
        use crate::plan_http::Request;
        let mut tree = Tree::new(Model::Sol62);
        tree.propose("hi".into()).unwrap();
        let (id, pending, body) = tree.begin().unwrap();
        let body = routes::request_body(pending.route, pending.model, body, pending.daybreak).unwrap();
        let events = concat!(
            "\u{feff}event: response.created\r\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\"}}\r\n\r\n",
            "event: response.output_item.added\r\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0}\r\n\r\n",
            "event: response.output_text.delta\r\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_fixture\",\"output_index\":0,\"content_index\":0,\"delta\":\"Héllo\"}\r\n\r\n",
            ": heartbeat\r\n\r\n",
            "data: {\"type\":\"response.output_text.done\",\"item_id\":\"msg_fixture\",\"output_index\":0,\"content_index\":0,\"text\":\"Héllo\"}\r\n\r\n",
        );
        let terminal = "event: response.completed\r\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[]}}\r\n\r\n";
        let stream = format!("{events}{terminal}");
        assert_eq!(crate::review::finish_chat(events), Err(crate::Error::MissingCompletion));
        assert_eq!(crate::review::finish_chat(stream.trim_end()), Err(crate::Error::SseFraming));
        assert_eq!(crate::review::finish_chat(&stream.replace("Héllo", "\\u001b")), Err(crate::Error::DisplayText));
        assert_eq!(crate::review::finish_chat(&stream.replace("Héllo", "Héllo\\r\\nworld")), Ok("Héllo\nworld".into()));
        for (kind, expected) in [
            ("response.failed", crate::Error::ProviderFailure),
            ("response.incomplete", crate::Error::ProviderIncomplete),
            ("response.refusal.done", crate::Error::ProviderRefusal),
        ] {
            let terminal = format!("data: {{\"type\":\"{kind}\"}}\r\n\r\n");
            assert_eq!(crate::review::finish_chat(&format!("{events}{terminal}")), Err(expected));
        }
        let answer = routes::send_on(pending.route, "fixture", pending.model, &body, |request| match request {
            Request::Catalog(_) => Ok(r#"{"models":[{"slug":"gpt-6.2-sol","visibility":"list"}]}"#.into()),
            Request::Response { .. } => Ok(stream.clone()),
        });
        assert_eq!(answer, Ok("Héllo".into()));
        tree.received(id, pending, answer);
        assert!(tree.lines().iter().any(|line| line == "MRML: Héllo"));
    }

    #[test]
    fn short_chat_survives_stream_overhead_and_large_reply() {
        use super::super::routes;
        use crate::plan_http::{Request, append_chunk};
        let mut tree = Tree::new(Model::Sol62);
        tree.propose("hi".into()).unwrap();
        let (id, pending, body) = tree.begin().unwrap();
        let body = routes::request_body(pending.route, pending.model, body, pending.daybreak).unwrap();
        let text = "x".repeat(5000);
        let completed = format!(
            "data: {{\"type\":\"response.completed\",\"response\":{{\"status\":\"completed\",\"output\":[{{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{{\"type\":\"output_text\",\"text\":\"{text}\"}}]}}]}}}}\n\n"
        );
        let stream = "data: {\"type\":\"response.in_progress\"}\n\n".repeat(4000) + &completed;
        assert!(stream.len() > 128 * 1024);
        assert_eq!(crate::review::finish(&stream), Err(crate::Error::ReplyTooLarge));
        assert_eq!(append_chunk(&mut Vec::new(), stream.as_bytes(), 128 * 1024), Err(crate::Error::Size));
        let reply = routes::send_on(pending.route, "fixture", pending.model, &body, |request| {
            match request {
                Request::Catalog(_) => Ok(r#"{"models":[{"slug":"gpt-6.2-sol","visibility":"list"}]}"#.into()),
                Request::Response { .. } => {
                    let (_, limit) = request.body_spec(200)?.unwrap();
                    let mut wire = Vec::new();
                    for chunk in stream.as_bytes().chunks(8192) {
                        append_chunk(&mut wire, chunk, limit).map_err(|_| request.size_error())?;
                    }
                    Ok(String::from_utf8(wire).unwrap())
                }
            }
        });
        assert_eq!(reply, Ok(text));
        tree.received(id, pending, reply);
        assert!(tree.lines().iter().any(|line| line.starts_with("MRML: xxx")));
    }

    #[test]
    fn child_report_after_enter_is_only_in_the_next_request() {
        let mut tree = Tree::new(Model::Sol62);
        tree.spawn("worker", "Review docs").unwrap();
        tree.focus("main");
        tree.propose("first".into()).unwrap();
        let (id, pending, frozen) = tree.begin().unwrap();
        tree.focus("worker");
        tree.done("late report").unwrap();
        assert!(!frozen.contains("late report"));
        tree.received(id, pending, Ok("answer".into()));
        tree.focus("main");
        tree.propose("second".into()).unwrap();
        assert!(tree.begin().unwrap().2.contains("late report"));
    }

    #[test]
    fn compaction_retains_recent_context_and_keeps_original_task_pinned() {
        let mut tree = Tree::new(Model::Sol62);
        tree.spawn("a", "pinned task").unwrap();
        for i in 0..9 {
            tree.propose(format!("question-{i}")).unwrap();
            let (id, pending, _) = tree.begin().unwrap();
            tree.received(id, pending, Ok(format!("answer-{i}")));
        }
        tree.propose("latest".into()).unwrap();
        let (_, _, body) = tree.begin().unwrap();
        assert!(body.contains("pinned task") && body.contains("answer-8"));
        assert!(body.contains("Earlier reply excerpt"));
        assert!(!body.contains("answer-0"));
    }
}
