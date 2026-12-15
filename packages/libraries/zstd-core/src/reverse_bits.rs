use crate::{Error, Result};

pub(crate) struct ReverseBits<'a> {
    bytes: &'a [u8],
    remaining: usize,
}

impl<'a> ReverseBits<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Result<Self> {
        let last = *bytes.last().ok_or(Error::Truncated)?;
        if last == 0 {
            return Err(Error::InvalidBitstream);
        }
        let marker = 7usize - last.leading_zeros() as usize;
        Ok(Self {
            bytes,
            remaining: (bytes.len() - 1) * 8 + marker,
        })
    }
    pub(crate) fn remaining(&self) -> usize {
        self.remaining
    }
    pub(crate) fn peek_padded(&self, count: u8) -> u32 {
        let available = core::cmp::min(count as usize, self.remaining);
        let mut value = 0u32;
        for bit in 0..available {
            let source = self.remaining - 1 - bit;
            value = (value << 1) | ((self.bytes[source / 8] >> (source & 7)) & 1) as u32;
        }
        value << (count as usize - available)
    }
    pub(crate) fn consume(&mut self, count: u8) -> Result<()> {
        if count as usize > self.remaining {
            return Err(Error::Truncated);
        }
        self.remaining -= count as usize;
        Ok(())
    }
    pub(crate) fn read(&mut self, count: u8) -> Result<u32> {
        let count = count as usize;
        if count > 24 || count > self.remaining {
            return Err(Error::Truncated);
        }
        let value = self.peek_padded(count as u8);
        self.remaining -= count;
        Ok(value)
    }
}
