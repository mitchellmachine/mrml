//! In-memory experiment; the console still requests the 40-byte v1 snapshot.
use super::*;
use mrml_terminal_probe::PublicLine;

const HEADER: usize = 12;
const ROW_BYTES: usize = 9;
const MAX_ROWS: usize = 10;
const TABLE: usize = HEADER + ROW_BYTES * MAX_ROWS;
const HISTORY_BYTES: usize = 23;
const WIRE_BYTES: usize = TABLE + 2 * HISTORY_BYTES;

type ControlKey = (Control, u64);

#[derive(Clone, Debug, Eq, PartialEq)]
struct History {
    owner: NonZeroU64,
    sequence: u64,
    lines: Vec<PublicLine>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct View {
    revision: u32,
    workspace: u8,
    focus: ControlKey,
    task_manager: bool,
    histories: Vec<History>,
}

impl View {
    fn from_v1(view: Snapshot, revision: u32) -> Self {
        let owner = view.instance();
        let focus = view.focus();
        let app_control = matches!(focus, Control::Terminal | Control::CloseTerminal);
        let histories = NonZeroU64::new(owner).map(|owner| History {
            owner,
            sequence: view.sequence(),
            lines: view.history().collect(),
        });
        Self {
            revision,
            workspace: view.bytes()[3],
            focus: (focus, if app_control { owner } else { 0 }),
            task_manager: view.nodes().any(|role| role == Control::TaskManager),
            histories: histories.into_iter().collect(),
        }
    }

    fn rows(&self) -> Vec<ControlKey> {
        let mut rows = vec![
            (Control::Workspace(1), 0),
            (Control::Workspace(2), 0),
            (Control::Workspace(3), 0),
            (Control::OpenTerminal, 0),
            (Control::TaskManagerButton, 0),
        ];
        if self.task_manager {
            rows.push((Control::TaskManager, 0));
        }
        for h in &self.histories {
            rows.push((Control::Terminal, h.owner.get()));
            rows.push((Control::CloseTerminal, h.owner.get()));
        }
        rows.push((Control::Diagnostics, 0));
        rows
    }

    fn terminal_lines(&self, key: ControlKey) -> Option<&[PublicLine]> {
        self.histories
            .iter()
            .find(|h| key == (Control::Terminal, h.owner.get()))
            .map(|h| h.lines.as_slice())
    }

    fn encode(&self) -> Option<[u8; WIRE_BYTES]> {
        if self.revision == 0
            || !(1..=3).contains(&self.workspace)
            || self.histories.len() > 2
            || (self.task_manager && !self.histories.is_empty())
        {
            return None;
        }
        let mut bytes = [0; WIRE_BYTES];
        for (i, h) in self.histories.iter().enumerate() {
            if self.histories[..i]
                .iter()
                .any(|other| other.owner == h.owner)
                || h.lines.len() != h.sequence.min(6) as usize
            {
                return None;
            }
            let at = TABLE + i * HISTORY_BYTES;
            bytes[at..at + 8].copy_from_slice(&h.owner.get().to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&h.sequence.to_le_bytes());
            bytes[at + 16] = h.lines.len() as u8;
            for (j, line) in h.lines.iter().enumerate() {
                bytes[at + 17 + j] = *line as u8;
            }
        }
        let rows = self.rows();
        bytes[..4].copy_from_slice(&[
            2,
            rows.len() as u8,
            self.workspace,
            self.histories.len() as u8,
        ]);
        bytes[4..8].copy_from_slice(&self.revision.to_le_bytes());
        bytes[8] = rows.iter().position(|key| *key == self.focus)? as u8;
        for (i, (control, owner)) in rows.iter().enumerate() {
            let at = HEADER + i * ROW_BYTES;
            bytes[at] = control.slot();
            bytes[at + 1..at + ROW_BYTES].copy_from_slice(&owner.to_le_bytes());
        }
        Some(bytes)
    }

    fn decode(input: &[u8]) -> Option<Self> {
        let bytes: &[u8; WIRE_BYTES] = input.try_into().ok()?;
        let count = usize::from(bytes[1]);
        let apps = usize::from(bytes[3]);
        let focused_row = usize::from(bytes[8]);
        if bytes[0] != 2 || count > MAX_ROWS || apps > 2 || focused_row >= count {
            return None;
        }
        let at = HEADER + focused_row * ROW_BYTES;
        let focus = (
            Control::from_slot(bytes[at])?,
            u64::from_le_bytes(bytes[at + 1..at + ROW_BYTES].try_into().ok()?),
        );
        let mut histories = Vec::with_capacity(apps);
        for record in bytes[TABLE..].chunks_exact(HISTORY_BYTES).take(apps) {
            let owner = NonZeroU64::new(u64::from_le_bytes(record[..8].try_into().ok()?))?;
            let sequence = u64::from_le_bytes(record[8..16].try_into().ok()?);
            let codes = record[17..].get(..usize::from(record[16]))?;
            let mut lines = Vec::with_capacity(codes.len());
            for code in codes {
                lines.push(match code {
                    1 => PublicLine::Ready,
                    2 => PublicLine::Help,
                    3 => PublicLine::Private,
                    _ => return None,
                });
            }
            histories.push(History {
                owner,
                sequence,
                lines,
            });
        }
        let view = Self {
            revision: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            workspace: bytes[2],
            focus,
            task_manager: bytes[HEADER + 5 * ROW_BYTES] == Control::TaskManager.slot(),
            histories,
        };
        // Also checks exact owner/role order, counts, unused records and padding.
        (view.encode()? == *bytes).then_some(view)
    }
}

#[test]
#[ignore = "opt-in private combined snapshot codec"]
fn public_histories_round_trip_without_pending_drafts() {
    let mut a = Pane::open(0);
    let mut b = Pane::open(a.instance.get());
    for key in [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28] {
        a.press(key);
    } // status
    for key in [0x0b, 0x08, 0x0f, 0x13, 0x28] {
        b.press(key);
    } // help
    let combine = |a: &Pane, b: &Pane| {
        let mut view = View::from_v1(a.view(), 7);
        view.histories.extend(View::from_v1(b.view(), 7).histories);
        view
    };
    let before = combine(&a, &b).encode().unwrap();
    a.press(0x1b);
    b.press(0x1c);
    assert_eq!(a.route.shell.as_ref().unwrap().input(), &['x']);
    assert_eq!(b.route.shell.as_ref().unwrap().input(), &['y']);
    let original = combine(&a, &b);
    let wire = original.encode().unwrap();
    assert_eq!(wire, before); // Same modeled revision; vary only the private drafts.
    assert_eq!(&wire[..12], &[2, 10, 1, 2, 7, 0, 0, 0, 5, 0, 0, 0]);
    assert_eq!((wire[119], wire[142]), (1, 2)); // ready and help in separate records
    let decoded = View::decode(&wire).unwrap();
    assert_eq!(decoded, original);
    let review = (Control::Terminal, b.instance.get()); // local reader choice
    assert_eq!(decoded.focus, (Control::Terminal, a.instance.get()));
    assert_eq!(
        decoded.terminal_lines(decoded.focus),
        Some([PublicLine::Ready].as_slice())
    );
    assert_eq!(
        decoded.terminal_lines(review),
        Some([PublicLine::Help].as_slice())
    );
    assert_eq!(decoded.encode().unwrap(), wire);
}

#[test]
#[ignore = "opt-in private combined snapshot codec"]
fn single_terminal_compatibility_and_canonical_records() {
    let desktop = Desktop::new(960, 520).unwrap();
    let empty = desktop.public_snapshot(None);
    let mut golden = [0; 40];
    golden[..10].copy_from_slice(&[1, 6, 4, 1, 1, 2, 3, 4, 5, 9]);
    assert_eq!(empty.bytes(), &golden);
    let mut pane = Pane::open(18);
    for key in [0x16, 0x17, 0x04, 0x17, 0x18, 0x16, 0x28] {
        pane.press(key);
    } // status
    let mut single = [0; 40];
    single[..12].copy_from_slice(&[1, 8, 7, 1, 1, 2, 3, 4, 5, 7, 8, 9]);
    single[13] = 1; // Ready
    single[19] = 1; // one retained line
    single[20] = 1; // public sequence
    single[28] = 19; // incarnation
    single[36] = 11; // public column after "Shell ready"
    assert_eq!(pane.view().bytes(), &single);
    for old in [empty, pane.view()] {
        let view = View::from_v1(Snapshot::parse(*old.bytes()).unwrap(), 1);
        let encoded = view.encode().unwrap();
        assert_eq!(View::decode(&encoded), Some(view));
        assert!(View::decode(old.bytes()).is_none());
    }
    let encoded = View::from_v1(pane.view(), 1).encode().unwrap();
    // Unknown version, invisible focus, unbound row, missing owner and nonzero padding.
    for (offset, value) in [
        (0, 3),
        (8, 10),
        (HEADER + 5 * ROW_BYTES + 1, 99),
        (TABLE, 0),
        (WIRE_BYTES - 1, 1),
    ] {
        let mut other = encoded;
        other[offset] = value;
        assert!(View::decode(&other).is_none());
    }
    assert!(View::decode(&encoded[..WIRE_BYTES - 1]).is_none());
}

mod adapter;
mod ordering;
mod producer;
