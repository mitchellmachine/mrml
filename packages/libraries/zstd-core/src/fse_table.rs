use crate::reverse_bits::ReverseBits;
use crate::{Error, Result};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Entry {
    pub(crate) symbol: u16,
    pub(crate) bits: u8,
    pub(crate) baseline: u16,
}

/// Read-only FSE state input. The owner keeps the entries alive.
#[derive(Clone, Copy)]
pub(crate) struct TableView<'a> {
    accuracy: u8,
    entries: &'a [Entry],
}

impl<'a> TableView<'a> {
    /// Borrow entries from an already constructed FSE table.
    pub(crate) fn new(accuracy: u8, entries: &'a [Entry]) -> Self {
        Self { accuracy, entries }
    }

    pub(crate) fn len(self) -> usize {
        self.entries.len()
    }
}

pub(crate) fn spread_symbols(probabilities: &[i16], symbols: &mut [u16]) -> Result<()> {
    let size = symbols.len();
    let mut high = size;
    for (symbol, probability) in probabilities.iter().enumerate() {
        if *probability == -1 {
            high = high.checked_sub(1).ok_or(Error::InvalidFseTable)?;
            symbols[high] = symbol as u16;
        }
    }
    let step = (size >> 1) + (size >> 3) + 3;
    let mut position = 0usize;
    for (symbol, probability) in probabilities.iter().enumerate() {
        if *probability <= 0 {
            continue;
        }
        for _ in 0..*probability as usize {
            while symbols[position] != u16::MAX {
                position = (position + step) & (size - 1);
            }
            symbols[position] = symbol as u16;
            position = (position + step) & (size - 1);
        }
    }
    if symbols.iter().any(|symbol| *symbol == u16::MAX) {
        return Err(Error::InvalidFseTable);
    }
    Ok(())
}

pub(crate) fn fill_entries(
    probabilities: &[i16],
    accuracy: u8,
    symbols: &[u16],
    next: &mut [u32],
    entries: &mut [Entry],
) -> Result<()> {
    let size = 1usize << accuracy;
    if symbols.len() != size || entries.len() != size || next.len() != probabilities.len() {
        return Err(Error::InvalidFseTable);
    }
    for (symbol, probability) in probabilities.iter().enumerate() {
        next[symbol] = if *probability == -1 {
            1
        } else {
            (*probability).max(0) as u32
        };
    }
    for state in 0..size {
        let symbol = symbols[state] as usize;
        if probabilities[symbol] == -1 {
            entries[state] = Entry {
                symbol: symbol as u16,
                bits: accuracy,
                baseline: 0,
            };
            continue;
        }
        let value = next[symbol];
        next[symbol] += 1;
        if value == 0 {
            return Err(Error::InvalidFseTable);
        }
        let bits = accuracy - (31 - value.leading_zeros()) as u8;
        let baseline = (value << bits) as i32 - size as i32;
        if !(0..size as i32).contains(&baseline) {
            return Err(Error::InvalidFseTable);
        }
        entries[state] = Entry {
            symbol: symbol as u16,
            bits,
            baseline: baseline as u16,
        };
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Literals,
    Offset,
    Match,
}

pub(crate) fn predefined_probabilities(kind: Kind) -> (&'static [i16], u8) {
    match kind {
        Kind::Literals => (
            &[
                4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1,
                1, 1, 1, 1, -1, -1, -1, -1,
            ],
            6,
        ),
        Kind::Offset => (
            &[
                1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1,
                -1, -1,
            ],
            5,
        ),
        Kind::Match => (
            &[
                1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
            ],
            6,
        ),
    }
}

pub(crate) struct State {
    value: u16,
}

impl State {
    pub(crate) const fn from_value(value: u16) -> Self {
        Self { value }
    }
    pub(crate) fn new(table: TableView<'_>, bits: &mut ReverseBits<'_>) -> Result<Self> {
        let value = bits.read(table.accuracy)? as u16;
        if value as usize >= table.entries.len() {
            return Err(Error::InvalidFseState);
        }
        Ok(Self { value })
    }
    pub(crate) fn symbol(&self, table: TableView<'_>) -> u16 {
        table.entries[self.value as usize].symbol
    }
    pub(crate) fn entry(&self, table: TableView<'_>) -> Entry {
        table.entries[self.value as usize]
    }
    pub(crate) fn advance(&mut self, table: TableView<'_>, bits: &mut ReverseBits<'_>) -> Result<()> {
        let entry = table.entries[self.value as usize];
        let value = entry.baseline as u32 + bits.read(entry.bits)?;
        if value as usize >= table.entries.len() {
            return Err(Error::InvalidFseState);
        }
        self.value = value as u16;
        Ok(())
    }
}
