use crate::fse_table::{fill_entries, predefined_probabilities, spread_symbols, Entry, Kind, TableView};
use crate::Result;

/// Scratch borrowed from the caller for the predefined single-block profile.
/// The destination is a separate borrow and is never used to build tables.
pub(super) struct Workspace<'a> {
    entries: &'a mut [Entry; 160],
    symbols: &'a mut [u16; 64],
    counters: &'a mut [u32; 53],
}

impl<'a> Workspace<'a> {
    pub(super) fn new(
        entries: &'a mut [Entry; 160],
        symbols: &'a mut [u16; 64],
        counters: &'a mut [u32; 53],
    ) -> Self {
        Self { entries, symbols, counters }
    }

    /// Views pin the initialized tables until the consumer drops them.
    pub(super) fn predefined(&mut self) -> Result<[TableView<'_>; 3]> {
        let (literal, rest) = self.entries.split_at_mut(64);
        let (offset, lengths) = rest.split_at_mut(32);
        Ok([
            build(Kind::Literals, literal, self.symbols, self.counters)?,
            build(Kind::Offset, offset, self.symbols, self.counters)?,
            build(Kind::Match, lengths, self.symbols, self.counters)?,
        ])
    }
}

fn build<'a>(
    kind: Kind,
    entries: &'a mut [Entry],
    symbols: &mut [u16; 64],
    counters: &mut [u32; 53],
) -> Result<TableView<'a>> {
    let (probabilities, accuracy) = predefined_probabilities(kind);
    let symbols = &mut symbols[..entries.len()];
    symbols.fill(u16::MAX);
    let counters = &mut counters[..probabilities.len()];
    spread_symbols(probabilities, symbols)?;
    fill_entries(probabilities, accuracy, symbols, counters, entries)?;
    Ok(TableView::new(accuracy, entries))
}

#[cfg(test)]
#[test]
fn borrowed_predefined_workspace_can_be_reused() {
    let mut entries = [Entry::default(); 160];
    let mut symbols = [0; 64];
    let mut counters = [0; 53];
    let mut workspace = Workspace::new(&mut entries, &mut symbols, &mut counters);
    for _ in 0..2 {
        let [literal, offset, lengths] = workspace.predefined().unwrap();
        assert_eq!([literal.len(), offset.len(), lengths.len()], [64, 32, 64]);
    }
}
