//! Public ordinary workspace projection. The wire vocabulary has no field
//! for guest text, prompts, identities, command lines or protected values.
use crate::{Control, Desktop};
use mrml_terminal_probe::{CliShell, PublicLine};

pub const MAX_NODES: usize = 9;
pub const SNAPSHOT_BYTES: usize = 40;

impl Control {
    pub fn slot(self) -> u8 {
        match self {
            Self::Workspace(i @ 1..=3) => i,
            Self::Workspace(_) => 0,
            Self::OpenTerminal => 4,
            Self::TaskManagerButton => 5,
            Self::TaskManager => 6,
            Self::Terminal => 7,
            Self::CloseTerminal => 8,
            Self::Diagnostics => 9,
        }
    }

    pub fn from_slot(id: u8) -> Option<Self> {
        Some(match id {
            1..=3 => Self::Workspace(id),
            4 => Self::OpenTerminal,
            5 => Self::TaskManagerButton,
            6 => Self::TaskManager,
            7 => Self::Terminal,
            8 => Self::CloseTerminal,
            9 => Self::Diagnostics,
            _ => return None,
        })
    }

    pub fn accessible_name(self) -> &'static str {
        match self {
            Self::Workspace(1) => "Workspace one",
            Self::Workspace(2) => "Workspace two",
            Self::Workspace(3) => "Workspace three",
            Self::Workspace(_) => "",
            Self::OpenTerminal => "Open terminal",
            Self::TaskManagerButton => "Task manager",
            Self::TaskManager => "MicroVM task manager",
            Self::Terminal => "CLISHELL",
            Self::CloseTerminal => "Close terminal",
            Self::Diagnostics => "Diagnostics",
        }
    }

    pub fn role(self) -> &'static str {
        match self {
            Self::Workspace(_) => "tab",
            Self::OpenTerminal | Self::TaskManagerButton | Self::CloseTerminal => "button",
            Self::Terminal => "terminal",
            Self::TaskManager | Self::Diagnostics => "region",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot([u8; SNAPSHOT_BYTES]);

impl Desktop {
    pub fn public_snapshot(&self, shell: Option<&CliShell>) -> Snapshot {
        let mut bytes = [0; SNAPSHOT_BYTES];
        bytes[0] = 1;
        bytes[2] = self.focus.slot();
        bytes[3] = self.active;
        for node in self.nodes() {
            let index = usize::from(bytes[1]);
            bytes[4 + index] = node.control.slot();
            bytes[1] += 1;
        }
        if let Some(instance) = self.visible_app().filter(|_| !self.task_manager_open) {
            bytes[28..36].copy_from_slice(&instance.get().to_le_bytes());
            if let Some(shell) = shell {
                let (sequence, history) = shell.public_history();
                bytes[19] = history.len() as u8;
                if history
                    .last()
                    .is_some_and(|line| *line != PublicLine::Private)
                {
                    bytes[36] = shell.output().len() as u8;
                }
                bytes[20..28].copy_from_slice(&sequence.to_le_bytes());
                for (to, line) in bytes[13..19].iter_mut().zip(history) {
                    *to = *line as u8;
                }
            }
        }
        Snapshot(bytes)
    }

    /// Focus is deliberately different from activation. A routing key over
    /// Close terminal must never close the terminal.
    pub fn focus_node(&mut self, target: Control, instance: u64) -> bool {
        let expected = match target {
            Control::Terminal | Control::CloseTerminal => self.visible_app().map(|v| v.get()),
            _ => Some(0),
        };
        if expected != Some(instance) || !self.nodes().any(|n| n.control == target) {
            return false;
        }
        self.focus = target;
        true
    }
}

impl Snapshot {
    pub fn bytes(&self) -> &[u8; SNAPSHOT_BYTES] {
        &self.0
    }

    pub fn parse(bytes: [u8; SNAPSHOT_BYTES]) -> Option<Self> {
        let count = usize::from(bytes[1]);
        let len = usize::from(bytes[19]);
        if bytes[0] != 1
            || !(6..=MAX_NODES).contains(&count)
            || len > 6
            || bytes[37..].iter().any(|&b| b != 0)
            || !(1..=3).contains(&bytes[3])
        {
            return None;
        }
        let ids = &bytes[4..4 + count];
        if !ids.starts_with(&[1, 2, 3, 4, 5])
            || ids.last() != Some(&9)
            || !matches!(&ids[5..], [9] | [6, 9] | [7, 8, 9])
            || !ids.contains(&bytes[2])
            || bytes[4 + count..13].iter().any(|&b| b != 0)
            || bytes[13..13 + len].iter().any(|b| !(1..=3).contains(b))
            || bytes[13 + len..19].iter().any(|&b| b != 0)
        {
            return None;
        }
        let view = Self(bytes);
        let public_column = view
            .history()
            .next_back()
            .filter(|line| *line != PublicLine::Private)
            .map_or(0, |line| line.text().len());
        if usize::from(bytes[36]) != public_column
            || ids.contains(&7) != (view.instance() != 0)
            || len != view.sequence().min(6) as usize
            || (len != 0 && view.instance() == 0)
        {
            return None;
        }
        Some(view)
    }

    pub fn nodes(&self) -> impl Iterator<Item = Control> + '_ {
        self.0[4..4 + usize::from(self.0[1])]
            .iter()
            .filter_map(|&id| Control::from_slot(id))
    }
    pub fn focus(&self) -> Control {
        Control::from_slot(self.0[2]).unwrap()
    }
    pub fn selected(&self, control: Control) -> bool {
        control == Control::Workspace(self.0[3])
    }
    pub fn output_cursor(&self) -> Option<(u64, u8)> {
        (self.0[36] != 0).then_some((self.sequence(), self.0[36]))
    }
    pub fn value(&self, control: Control) -> &'static str {
        match control {
            Control::Terminal => self.history().next_back().map_or("Empty", PublicLine::text),
            Control::TaskManager => "Task list unavailable",
            Control::Diagnostics => "Desktop microVM, CPU renderer",
            Control::Workspace(_) if self.selected(control) => "Current workspace",
            _ => "",
        }
    }
    pub fn instance(&self) -> u64 {
        u64::from_le_bytes(self.0[28..36].try_into().unwrap())
    }
    pub fn sequence(&self) -> u64 {
        u64::from_le_bytes(self.0[20..28].try_into().unwrap())
    }
    pub fn history(&self) -> impl DoubleEndedIterator<Item = PublicLine> + '_ {
        self.0[13..13 + usize::from(self.0[19])]
            .iter()
            .map(|&byte| match byte {
                1 => PublicLine::Ready,
                2 => PublicLine::Help,
                _ => PublicLine::Private,
            })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Announcement {
    Focus(Control, bool),
    Line(PublicLine),
}

/// Consume committed revisions. At most one focus change and the six
/// retained public lines can be emitted per update. Resync skips old output.
#[derive(Default)]
pub struct Reader {
    previous: Option<Snapshot>,
}
impl Reader {
    pub fn update(&mut self, now: Snapshot, mut emit: impl FnMut(Announcement)) {
        let old = self.previous.replace(now);
        if old.is_none_or(|v| {
            v.focus() != now.focus()
                || v.selected(now.focus()) != now.selected(now.focus())
                || (now.focus() == Control::Terminal && v.instance() != now.instance())
        }) {
            emit(Announcement::Focus(now.focus(), now.selected(now.focus())));
        }
        if let Some(old) =
            old.filter(|old| old.instance() == now.instance() && now.focus() == Control::Terminal)
        {
            let added = now.sequence().saturating_sub(old.sequence()).min(6) as usize;
            let skip = usize::from(now.0[19]).saturating_sub(added);
            for line in now.history().skip(skip) {
                emit(Announcement::Line(line));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn corrupt_event_batches_publish_no_partial_announcements() {
        let desktop = super::Desktop::new(480, 280).unwrap();
        let mut reader = super::Reader::default();
        let batch = super::event_batch(&mut reader, desktop.public_snapshot(None), 1);
        let mut emitted = 0;
        assert_eq!(super::read_events(&batch, 1, |_| emitted += 1), Some(true));
        assert_eq!(emitted, 1);
        for (i, value) in [(0, 0), (4, 2), (5, 8), (6, 3), (7, 0), (19, 1)] {
            let mut bad = batch;
            bad[i] = value;
            assert_eq!(
                super::read_events(&bad, 1, |_| panic!("partial publication")),
                None
            );
        }
        let mut bad = batch;
        bad[5] = 2;
        bad[8] = 3;
        bad[9] = 255;
        assert_eq!(
            super::read_events(&bad, 1, |_| panic!("partial publication")),
            None
        );
    }

    use super::*;
    use crate::Key;

    #[test]
    fn rejects_noncanonical_snapshots_and_invisible_focus() {
        let desktop = Desktop::new(480, 280).unwrap();
        let good = *desktop.public_snapshot(None).bytes();
        assert!(Snapshot::parse(good).is_some());
        for (i, v) in [
            (0, 2),
            (1, 255),
            (2, 7),
            (3, 0),
            (4, 3),
            (9, 8),
            (10, 7),
            (13, 1),
            (19, 7),
            (28, 1),
            (39, 1),
        ] {
            let mut bad = good;
            bad[i] = v;
            assert!(Snapshot::parse(bad).is_none(), "byte {i}");
        }
    }
    #[test]
    fn reader_tracks_the_visible_incarnation_and_redacts_private_edits() {
        let mut desktop = Desktop::new(480, 280).unwrap();
        desktop.app = Some((1, core::num::NonZeroU64::new(2).unwrap()));
        assert!(!desktop.focus_node(Control::Terminal, 1));
        assert!(desktop.focus_node(Control::Terminal, 2));
        let mut shell = CliShell::new();
        let mut reader = Reader::default();
        let view = desktop.public_snapshot(Some(&shell));
        reader.update(view, |e| {
            assert_eq!(e, Announcement::Focus(Control::Terminal, false))
        });
        for c in "echo sentinel".chars() {
            shell.key(Key::Text(c));
        }
        assert_eq!(view, desktop.public_snapshot(Some(&shell)));
        shell.key(Key::Enter);
        let changed = desktop.public_snapshot(Some(&shell));
        let mut events = 0;
        reader.update(changed, |e| {
            events += 1;
            assert_eq!(e, Announcement::Line(PublicLine::Private));
        });
        assert_eq!(events, 1);
        assert_eq!(changed.output_cursor(), None);
        reader.update(changed, |_| panic!("duplicate event"));
        for _ in 0..8 {
            for c in "status".chars() {
                shell.key(Key::Text(c));
            }
            shell.key(Key::Enter);
        }
        let changed = desktop.public_snapshot(Some(&shell));
        assert_eq!(changed.sequence(), 9);
        assert_eq!(changed.output_cursor(), Some((9, 11)));
        assert_eq!(changed.history().count(), 6);
        reader.update(changed, |e| {
            events += 1;
            assert_eq!(e, Announcement::Line(PublicLine::Ready));
        });
        assert_eq!(events, 7);
        desktop.active = 2;
        assert!(!desktop.focus_node(Control::Terminal, 2));
        assert_eq!(desktop.public_snapshot(Some(&shell)).history().count(), 0);
    }
}

pub const EVENT_BYTES: usize = 20;

/// One immutable batch per committed guest revision. A late subscriber
/// uses the current snapshot to resynchronize. Keep six lines and one focus.
pub fn event_batch(reader: &mut Reader, view: Snapshot, revision: u32) -> [u8; EVENT_BYTES] {
    let mut bytes = [0; EVENT_BYTES];
    bytes[..4].copy_from_slice(&revision.to_le_bytes());
    bytes[4] = u8::from(reader.previous != Some(view));
    reader.update(view, |event| {
        let index = 6 + usize::from(bytes[5]) * 2;
        let pair = match event {
            Announcement::Focus(control, selected) => [1 + u8::from(selected), control.slot()],
            Announcement::Line(line) => [3, line as u8],
        };
        bytes[index..index + 2].copy_from_slice(&pair);
        bytes[5] += 1;
    });
    bytes
}

pub fn read_events(
    bytes: &[u8],
    revision: u32,
    mut emit: impl FnMut(Announcement),
) -> Option<bool> {
    let batch: &[u8; EVENT_BYTES] = bytes.try_into().ok()?;
    if batch[..4] != revision.to_le_bytes()
        || revision == 0
        || batch[4] > 1
        || batch[5] > 7
        || (batch[4] == 0 && batch[5] != 0)
    {
        return None;
    }
    let end = 6 + usize::from(batch[5]) * 2;
    if batch[end..].iter().any(|&b| b != 0) {
        return None;
    }
    let mut events = [None; 7];
    for (i, pair) in batch[6..end].chunks_exact(2).enumerate() {
        events[i] = Some(match (pair[0], pair[1]) {
            (kind @ 1..=2, slot) if i == 0 => {
                let control = Control::from_slot(slot)?;
                if kind == 2 && !matches!(control, Control::Workspace(_)) {
                    return None;
                }
                Announcement::Focus(control, kind == 2)
            }
            (3, code)
                if i < 6 || events[0].is_some_and(|e| matches!(e, Announcement::Focus(..))) =>
            {
                Announcement::Line(match code {
                    1 => PublicLine::Ready,
                    2 => PublicLine::Help,
                    3 => PublicLine::Private,
                    _ => return None,
                })
            }
            _ => return None,
        });
    }
    for event in events.into_iter().flatten() {
        emit(event);
    }
    Some(batch[4] != 0)
}
