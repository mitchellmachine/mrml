//! MRML-specific disposable 6-dot display. Zero-based cell routing names
//! only the object shown by that cell in this exact desktop revision.
use super::Result;
use mrml_desktop::{Control, semantics::Snapshot};

pub struct Braille {
    revision: u32,
    epoch: u64,
    drawn_view: Option<Snapshot>,
    review: Control,
    offset: usize,
    cells: Vec<u8>,
    mapped: usize,
}
impl Braille {
    fn check_width(width: usize) -> Result<()> {
        if !(1..=80).contains(&width) {
            return Err("cell count must be 1 to 80".into());
        }
        Ok(())
    }

    pub fn new(width: usize) -> Result<Self> {
        Self::check_width(width)?;
        Ok(Self {
            revision: 0,
            epoch: 0,
            drawn_view: None,
            review: Control::OpenTerminal,
            offset: 0,
            cells: vec![0; width],
            mapped: 0,
        })
    }
    pub fn set_width(&mut self, width: usize) -> Result<()> {
        Self::check_width(width)?;
        if self.cells.len() != width {
            self.cells.resize(width, 0);
            if let Some(view) = self.drawn_view {
                self.draw(view, self.revision);
            }
        }
        Ok(())
    }

    /// Returns true when eviction moved this reader to the oldest retained row.
    pub fn update(&mut self, view: Snapshot, revision: u32) -> bool {
        if self.revision.checked_add(1) == Some(revision)
            && let Some(old) = self.drawn_view
            && let Some((offset, evicted)) = self.rolled_history_position(old, view)
        {
            self.offset = offset;
            self.draw(view, revision);
            return evicted;
        }
        let keep_page = self.revision.checked_add(1) == Some(revision)
            && self.drawn_view.is_some_and(|old| {
                old == view || (self.offset != 0 && self.retains_focused_page(old, view))
            });
        if !keep_page {
            self.review = view.focus();
            self.offset = 0;
        }
        self.draw(view, revision);
        false
    }

    fn rolled_history_position(&self, old: Snapshot, current: Snapshot) -> Option<(usize, bool)> {
        if self.offset == 0
            || self.review != Control::Terminal
            || old.instance() == 0
            || old.instance() != current.instance()
            || old.focus() != current.focus()
        {
            return None;
        }
        // Snapshot validation bounds the history and requires count <= sequence.
        let count = old.history().count();
        let old_base = old.sequence() - count as u64;
        let new_base = current.sequence() - current.history().count() as u64;
        if new_base <= old_base || count == 0 {
            return None;
        }
        let first = self.label_prefix(old).len() + 1;
        if self.offset < first {
            return None;
        }
        let dropped = (new_base - old_base).min(count as u64) as usize;
        let removed_cells: usize = old
            .history()
            .take(dropped)
            .map(|row| row.text().len() + 1)
            .sum();
        if self.offset < first + removed_cells {
            return Some((first, true));
        }
        // Carry the character offset only across the same retained public rows.
        if !old
            .history()
            .skip(dropped)
            .eq(current.history().take(count - dropped))
        {
            return None;
        }
        Some((self.offset - removed_cells, false))
    }

    fn retains_focused_page(&self, old: Snapshot, current: Snapshot) -> bool {
        // A parsed snapshot's focus is visible. Terminal controls also carry
        // the application's incarnation; ordinary desktop slots are fixed.
        if old.focus() != self.review
            || current.focus() != self.review
            || (matches!(self.review, Control::Terminal | Control::CloseTerminal)
                && old.instance() != current.instance())
        {
            return false;
        }
        let previous = self.label(old);
        let next = self.label(current);
        if previous == next {
            return true;
        }

        // Keep the first visible character when the retained history grew
        // by every newly published row. A rolling window can reuse the same text.
        let added = current
            .history()
            .count()
            .saturating_sub(old.history().count());
        self.review == Control::Terminal
            && added > 0
            && old.sequence().checked_add(added as u64) == Some(current.sequence())
            && next.starts_with(&previous)
            && self.offset < previous.len()
    }
    fn label_prefix(&self, view: Snapshot) -> String {
        format!(
            "{} {}{}{}",
            self.review.accessible_name(),
            self.review.role(),
            if view.selected(self.review) {
                " selected"
            } else {
                ""
            },
            if view.focus() == self.review {
                " focused"
            } else {
                ""
            }
        )
    }

    fn label(&self, view: Snapshot) -> String {
        let mut label = self.label_prefix(view);
        if self.review == Control::Terminal {
            for line in view.history() {
                label.push(' ');
                label.push_str(line.text());
            }
        }
        label
    }
    fn draw(&mut self, view: Snapshot, revision: u32) {
        let line = self.label(view);
        self.cells.fill(0);
        let visible = &line.as_bytes()[self.offset..];
        self.mapped = visible.len().min(self.cells.len());
        for (cell, byte) in self.cells.iter_mut().zip(visible) {
            *cell = dots(*byte);
        }
        self.revision = revision;
        self.drawn_view = Some(view);
        self.epoch = self.epoch.saturating_add(1);
    }
    pub fn review_focus(&mut self) {
        if let Some(view) = self.drawn_view {
            if self.review != view.focus() || self.offset != 0 {
                self.review = view.focus();
                self.offset = 0;
                self.draw(view, self.revision);
            }
        }
    }

    /// Move this reader to the start of the newest retained public row.
    pub fn review_latest(&mut self) -> bool {
        let Some(view) = self.drawn_view else {
            return false;
        };
        let Some(line) = view.history().next_back() else {
            return false;
        };
        if !view.nodes().any(|node| node == Control::Terminal) {
            return false;
        }

        let previous = self.review;
        self.review = Control::Terminal;
        let start = self.label(view).len() - line.text().len();
        if previous != self.review || self.offset != start {
            self.offset = start;
            self.draw(view, self.revision);
        }
        true
    }

    pub fn pan(&mut self, view: Snapshot, revision: u32, forward: bool) -> Result<()> {
        if revision != self.revision {
            return Err("stale braille display".into());
        }
        let order: Vec<_> = view.nodes().collect();
        let index = order
            .iter()
            .position(|&n| n == self.review)
            .ok_or("retired braille object")?;
        let width = self.cells.len();
        if forward && self.offset + width < self.label(view).len() {
            self.offset += width;
        } else if !forward && self.offset != 0 {
            self.offset = self.offset.saturating_sub(width);
        } else {
            self.review = order[if forward {
                (index + 1) % order.len()
            } else {
                (index + order.len() - 1) % order.len()
            }];
            self.offset = if forward {
                0
            } else {
                (self.label(view).len() - 1) / width * width
            };
        }
        self.draw(view, revision);
        Ok(())
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn route(&self, revision: u32, epoch: u64, cell: usize) -> Result<[u8; 4]> {
        if revision == 0
            || self.revision != revision
            || epoch != self.epoch
            || epoch == u64::MAX
            || cell >= self.mapped
        {
            return Err("unmapped or stale routing cell".into());
        }
        Ok([4, self.review.slot(), 0, 0])
    }
    /// Describe the retained page using the same public snapshot that drew it.
    pub(super) fn review_context(&self) -> String {
        let Some(view) = self.drawn_view else {
            return "No review page yet".into();
        };
        let mut context = format!(
            "Reviewing {} ({}) | Keyboard focus={} ({})\nVisible page: {}",
            self.review.accessible_name(), self.review.role(),
            view.focus().accessible_name(), view.focus().role(), self.description(view)
        );
        if self.review == Control::Terminal {
            let mut start = self.label_prefix(view).len() + 1;
            let base = view.sequence() - view.history().count() as u64;
            for (index, row) in view.history().enumerate() {
                let end = start + row.text().len();
                if (start..end).contains(&self.offset) {
                    context.push_str(&format!("\nFirst cell in public row {}: {}", base + index as u64 + 1, row.text()));
                    break;
                }
                start = end + 1;
            }
        }
        context
    }

    pub fn description(&self, view: Snapshot) -> String {
        let label = self.label(view);
        label[self.offset..(self.offset + self.cells.len()).min(label.len())].into()
    }
    #[cfg(test)]
    pub(super) fn first_visible_cell(&self) -> usize {
        self.offset
    }
    pub fn cells(&self) -> &[u8] {
        &self.cells
    }
}
fn dots(byte: u8) -> u8 {
    const LETTERS: [u8; 26] = [
        1, 3, 9, 25, 17, 11, 27, 19, 10, 26, 5, 7, 13, 29, 21, 15, 31, 23, 14, 30, 37, 39, 58, 45,
        61, 53,
    ];
    match byte.to_ascii_lowercase() {
        b @ b'a'..=b'z' => LETTERS[(b - b'a') as usize],
        b' ' => 0,
        b',' => 2,
        b':' => 18,
        _ => 63,
    }
}

#[cfg(test)]
pub(super) fn preview_cells(label: &str) -> [u8; 80] {
    let mut cells = [0; 80];
    for (cell, byte) in cells.iter_mut().zip(label.bytes()) {
        *cell = dots(byte);
    }
    cells
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selecting_diagnostics_starts_its_label_on_the_first_page() {
        use mrml_desktop::semantics::{Reader, event_batch, read_events};

        let mut desktop = mrml_desktop::Desktop::new(960, 520).unwrap();
        let mut reader = Reader::default();
        let initial = desktop.public_snapshot(None);
        event_batch(&mut reader, initial, 1);
        let mut display = Braille::new(20).unwrap();
        display.update(initial, 1);
        display.pan(initial, 1, true).unwrap();
        assert_eq!(display.description(initial), " focused");

        assert!(desktop.focus_node(Control::Diagnostics, 0));
        let selected = desktop.public_snapshot(None);
        let batch = event_batch(&mut reader, selected, 2);
        assert_eq!(read_events(&batch, 2, |_| {}), Some(true));
        let current = Snapshot::parse(*selected.bytes()).unwrap();
        display.update(current, 2);
        assert_eq!(display.description(current), "Diagnostics region f");
        assert_eq!(
            display.cells(),
            &[25, 10, 1, 27, 29, 21, 14, 30, 10, 9, 14, 0, 23, 17, 27, 10, 21, 29, 0, 11]
        );

        display.pan(current, 2, true).unwrap();
        assert_eq!(display.description(current), "ocused");
        assert_eq!(
            display.cells(),
            &[21, 9, 37, 14, 17, 25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn routing_tracks_review_and_rejects_padding_and_old_revisions() {
        let view = mrml_desktop::Desktop::new(480, 280)
            .unwrap()
            .public_snapshot(None);
        for width in [14, 20, 32, 40, 64, 80] {
            let mut display = Braille::new(width).unwrap();
            display.update(view, 1);
            assert_eq!(display.cells()[..4], [21, 15, 17, 29]);
            assert!(display.route(1, display.epoch(), width).is_err());
            assert!(display.route(2, display.epoch(), 0).is_err());
            let old = display.epoch();
            for _ in 0..3 {
                display.pan(view, 1, true).unwrap();
                if display.review != view.focus() {
                    break;
                }
            }
            assert!(display.route(1, old, 0).is_err());
            assert_eq!(display.route(1, display.epoch(), 0).unwrap(), [4, 5, 0, 0]);
        }
    }
}
