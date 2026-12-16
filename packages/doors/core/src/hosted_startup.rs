//! Caller-owned Windows environment data for hosted startup fixtures.

use core::cmp::Ordering;

pub const MAX_ENVIRONMENT_UNITS: usize = 4096;
const MAX_ENVIRONMENT_NAME_UNITS: usize = MAX_ENVIRONMENT_UNITS - 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvironmentBlockError {
    TooLong,
    MissingTerminator,
    InvalidEntry,
    UnsupportedName,
    InvalidUtf16,
    NamesNotStrictlySorted,
}

/// Refusal of a caller-supplied, NUL-terminated query name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvironmentNameError {
    TooLong,
    MissingTerminator,
    UnsupportedName,
}

/// Result of copying a value from a hosted environment block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvironmentValueRead {
    /// The name is absent from this block.
    Missing,
    /// Required destination units, including the trailing NUL.
    Required(u32),
    /// Value units written, excluding the trailing NUL.
    Written(u32),
}

/// An immutable, exact UTF-16 environment block for the hosted startup profile.
///
/// Names contain Unicode alphanumeric scalars or underscores. Ordinal
/// comparison uses UTF-16 units after uppercasing scalars whose uppercase
/// mapping has one scalar. Original units are retained, including the values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnvironmentBlock<'a> {
    units: &'a [u16],
    entries: &'a [u16],
}

impl<'a> EnvironmentBlock<'a> {
    /// Validates a complete caller-owned block, including both trailing NUL units.
    pub fn parse(units: &'a [u16]) -> Result<Self, EnvironmentBlockError> {
        if units.len() > MAX_ENVIRONMENT_UNITS {
            return Err(EnvironmentBlockError::TooLong);
        }
        let entries = units
            .strip_suffix(&[0, 0])
            .ok_or(EnvironmentBlockError::MissingTerminator)?;
        if entries.is_empty() {
            return Ok(Self { units, entries });
        }

        let mut previous = None;
        for entry in entries.split(|&unit| unit == 0) {
            let (name, value) = split_entry(entry).ok_or(EnvironmentBlockError::InvalidEntry)?;
            if !supported_name(name) {
                return Err(EnvironmentBlockError::UnsupportedName);
            }
            if previous.is_some_and(|prior| {
                name_key(wide_name(prior)).cmp(name_key(wide_name(name))) != Ordering::Less
            }) {
                return Err(EnvironmentBlockError::NamesNotStrictlySorted);
            }
            if core::char::decode_utf16(value.iter().copied()).any(|unit| unit.is_err()) {
                return Err(EnvironmentBlockError::InvalidUtf16);
            }
            previous = Some(name);
        }

        Ok(Self { units, entries })
    }

    /// Retains the original units and spelling, including both trailing NULs.
    pub fn as_units(&self) -> &'a [u16] {
        self.units
    }

    /// Borrows the exact UTF-16 value. An empty value is distinct from absence.
    pub fn value(&self, name: &str) -> Option<&'a [u16]> {
        if name.is_empty()
            || name
                .encode_utf16()
                .take(MAX_ENVIRONMENT_NAME_UNITS + 1)
                .count()
                > MAX_ENVIRONMENT_NAME_UNITS
            || !name.chars().all(name_character)
        {
            return None;
        }
        self.matching_value(name_key(name.chars()))
    }

    fn matching_value(&self, name: impl Iterator<Item = u16> + Clone) -> Option<&'a [u16]> {
        for entry in self.entries.split(|&unit| unit == 0) {
            let (entry_name, value) = split_entry(entry)?;
            match name_key(wide_name(entry_name)).cmp(name.clone()) {
                Ordering::Less => continue,
                Ordering::Equal => return Some(value),
                Ordering::Greater => break,
            }
        }
        None
    }

    /// Copies the named UTF-16 value and its trailing NUL.
    ///
    /// The lookup uses the block's case-insensitive name rules. If the value
    /// is absent or the destination is short, the destination is unchanged.
    pub fn read_value_into(&self, name: &str, destination: &mut [u16]) -> EnvironmentValueRead {
        copy_value(self.value(name), destination)
    }

    /// Validates a wide name before looking up or copying a value.
    ///
    /// The name uses the same Unicode spelling rules as entries, with one
    /// trailing NUL. A refused name never changes the destination.
    pub fn read_wide_value_into(
        &self,
        terminated_name: &[u16],
        destination: &mut [u16],
    ) -> Result<EnvironmentValueRead, EnvironmentNameError> {
        // The longest possible name in a block leaves room for '=', the
        // entry terminator and the block terminator. This slice includes its own NUL.
        if terminated_name.len() > MAX_ENVIRONMENT_NAME_UNITS + 1 {
            return Err(EnvironmentNameError::TooLong);
        }
        let Some((&0, name)) = terminated_name.split_last() else {
            return Err(EnvironmentNameError::MissingTerminator);
        };
        if !supported_name(name) {
            return Err(EnvironmentNameError::UnsupportedName);
        }
        Ok(copy_value(
            self.matching_value(name_key(wide_name(name))),
            destination,
        ))
    }
}

fn supported_name(name: &[u16]) -> bool {
    !name.is_empty()
        && char::decode_utf16(name.iter().copied()).all(|scalar| scalar.is_ok_and(name_character))
}

fn name_character(scalar: char) -> bool {
    scalar.is_alphanumeric() || scalar == '_'
}

fn wide_name(name: &[u16]) -> impl Iterator<Item = char> + Clone + '_ {
    char::decode_utf16(name.iter().copied())
        .map(|scalar| scalar.expect("validated environment name"))
}

fn name_key(name: impl Iterator<Item = char> + Clone) -> impl Iterator<Item = u16> + Clone {
    name.flat_map(|scalar| {
        let mut uppercase = scalar.to_uppercase();
        let first = uppercase.next().unwrap_or(scalar);
        let folded = if uppercase.next().is_none() {
            first
        } else {
            scalar
        };
        let mut units = [0; 2];
        let length = folded.encode_utf16(&mut units).len();
        units.into_iter().take(length)
    })
}

fn copy_value(value: Option<&[u16]>, destination: &mut [u16]) -> EnvironmentValueRead {
    let Some(value) = value else {
        return EnvironmentValueRead::Missing;
    };
    match crate::copy_terminated_utf16(value, destination) {
        Ok(written) => EnvironmentValueRead::Written(written),
        Err(required) => EnvironmentValueRead::Required(required),
    }
}

fn split_entry(entry: &[u16]) -> Option<(&[u16], &[u16])> {
    let equals = entry.iter().position(|&unit| unit == u16::from(b'='))?;
    Some((&entry[..equals], &entry[equals + 1..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_lookup_keeps_original_values_and_case_insensitive_names() {
        let raw = [65, 61, 0, 66, 61, 120, 61, 0xd83d, 0xde00, 0, 0];
        let environment = EnvironmentBlock::parse(&raw).unwrap();

        assert_eq!(environment.as_units(), &raw);
        assert_eq!(environment.value("a"), Some(&[][..]));
        assert_eq!(environment.value("b"), Some(&[120, 61, 0xd83d, 0xde00][..]));
        assert_eq!(environment.value("other"), None);
        assert_eq!(environment.value("é"), None);
    }

    #[test]
    fn environment_requires_exact_double_termination_and_ordinary_entries() {
        assert_eq!(EnvironmentBlock::parse(&[0, 0]).unwrap().value("A"), None);
        assert_eq!(
            EnvironmentBlock::parse(&[65, 61, 0]),
            Err(EnvironmentBlockError::MissingTerminator)
        );
        assert_eq!(
            EnvironmentBlock::parse(&[65, 61, 0, 0, 0]),
            Err(EnvironmentBlockError::InvalidEntry)
        );
        assert_eq!(
            EnvironmentBlock::parse(&[65, 0, 0]),
            Err(EnvironmentBlockError::InvalidEntry)
        );
        assert_eq!(
            EnvironmentBlock::parse(&[61, 67, 58, 61, 0, 0]),
            Err(EnvironmentBlockError::UnsupportedName)
        );
        assert_eq!(
            EnvironmentBlock::parse(&[65, 61, 0xd800, 0, 0]),
            Err(EnvironmentBlockError::InvalidUtf16)
        );
    }

    #[test]
    fn environment_rejects_unsorted_and_duplicate_names() {
        for raw in [[66, 61, 0, 65, 61, 0, 0], [65, 61, 0, 97, 61, 0, 0]] {
            assert_eq!(
                EnvironmentBlock::parse(&raw),
                Err(EnvironmentBlockError::NamesNotStrictlySorted)
            );
        }
    }

    #[test]
    fn environment_checks_its_code_unit_limit() {
        let mut raw = [u16::from(b'x'); MAX_ENVIRONMENT_UNITS + 1];
        raw[0] = u16::from(b'A');
        raw[1] = u16::from(b'=');
        raw[MAX_ENVIRONMENT_UNITS - 2..].fill(0);
        assert_eq!(
            EnvironmentBlock::parse(&raw[..MAX_ENVIRONMENT_UNITS])
                .unwrap()
                .value("A")
                .unwrap()
                .len(),
            MAX_ENVIRONMENT_UNITS - 4
        );
        assert_eq!(
            EnvironmentBlock::parse(&raw),
            Err(EnvironmentBlockError::TooLong)
        );
    }
}
