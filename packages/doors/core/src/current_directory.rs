//! Caller-owned current-directory metadata for a hosted Windows startup fixture.

const BACKSLASH: u16 = b'\\' as u16;
const COLON: u16 = b':' as u16;

pub const MAX_CURRENT_DIRECTORY_UNITS: usize = 260;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CurrentDirectoryError {
    TooLong,
    MissingTerminator,
    EmbeddedNul,
    InvalidUtf16,
    UnsupportedPath,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectoryRead {
    /// Path units written, excluding the trailing NUL.
    Written(u32),
    /// Required destination units, including the trailing NUL.
    Required(u32),
}

/// A borrowed startup directory in the fixture's fully qualified drive-path profile.
///
/// This is exact textual metadata. It never normalizes or accesses a path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CurrentDirectory<'a> {
    terminated: &'a [u16],
}

impl<'a> CurrentDirectory<'a> {
    pub fn parse(terminated: &'a [u16]) -> Result<Self, CurrentDirectoryError> {
        if terminated.len() > MAX_CURRENT_DIRECTORY_UNITS {
            return Err(CurrentDirectoryError::TooLong);
        }
        let Some((&0, path)) = terminated.split_last() else {
            return Err(CurrentDirectoryError::MissingTerminator);
        };
        if path.contains(&0) {
            return Err(CurrentDirectoryError::EmbeddedNul);
        }
        if core::char::decode_utf16(path.iter().copied()).any(|unit| unit.is_err()) {
            return Err(CurrentDirectoryError::InvalidUtf16);
        }
        let [drive, COLON, BACKSLASH, tail @ ..] = path else {
            return Err(CurrentDirectoryError::UnsupportedPath);
        };
        if !u8::try_from(*drive).is_ok_and(|byte| byte.is_ascii_alphabetic())
            || (!tail.is_empty()
                && !tail
                    .split(|&unit| unit == BACKSLASH)
                    .all(ordinary_component))
        {
            return Err(CurrentDirectoryError::UnsupportedPath);
        }
        Ok(Self { terminated })
    }

    /// Copies the exact NUL-terminated path, or leaves the destination intact.
    pub fn read_into(&self, destination: &mut [u16]) -> DirectoryRead {
        let required = self.terminated.len();
        let Some(prefix) = destination.get_mut(..required) else {
            return DirectoryRead::Required(required as u32);
        };
        prefix.copy_from_slice(self.terminated);
        DirectoryRead::Written((required - 1) as u32)
    }
}

fn ordinary_component(component: &[u16]) -> bool {
    component
        .last()
        .is_some_and(|&unit| unit != u16::from(b'.') && unit != u16::from(b' '))
        && component.iter().all(|&unit| {
            unit >= 32
                && ![b'"', b'*', b'/', b':', b'<', b'>', b'?', b'|']
                    .map(u16::from)
                    .contains(&unit)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_exact_unicode_units_and_terminator() {
        let units = [81, 58, 92, 67, 97, 102, 233, 0xd83c, 0xdf3f, 0];
        let directory = CurrentDirectory::parse(&units).unwrap();
        let mut exact = [0xffff; 10];
        assert_eq!(directory.read_into(&mut exact), DirectoryRead::Written(9));
        assert_eq!(exact, units);

        let mut extra = [0xffff; 11];
        assert_eq!(directory.read_into(&mut extra), DirectoryRead::Written(9));
        assert_eq!(extra[..10], units);
        assert_eq!(extra[10], 0xffff);
    }

    #[test]
    fn short_read_requires_the_terminator_without_touching_output() {
        let directory = CurrentDirectory::parse(&[113, 58, 92, 0]).unwrap();
        let mut short = [0xffff; 3];
        assert_eq!(directory.read_into(&mut []), DirectoryRead::Required(4));
        assert_eq!(directory.read_into(&mut short), DirectoryRead::Required(4));
        assert_eq!(short, [0xffff; 3]);
    }

    #[test]
    fn validates_termination_utf16_and_the_fixture_limit() {
        assert_eq!(
            CurrentDirectory::parse(&[81, 58, 92]),
            Err(CurrentDirectoryError::MissingTerminator)
        );
        assert_eq!(
            CurrentDirectory::parse(&[81, 58, 92, 0, 0]),
            Err(CurrentDirectoryError::EmbeddedNul)
        );
        assert_eq!(
            CurrentDirectory::parse(&[81, 58, 92, 0xd800, 0]),
            Err(CurrentDirectoryError::InvalidUtf16)
        );

        let mut full = [u16::from(b'a'); MAX_CURRENT_DIRECTORY_UNITS + 1];
        full[..3].copy_from_slice(&[81, 58, 92]);
        full[MAX_CURRENT_DIRECTORY_UNITS - 1..].fill(0);
        let directory = CurrentDirectory::parse(&full[..MAX_CURRENT_DIRECTORY_UNITS]).unwrap();
        assert_eq!(directory.read_into(&mut []), DirectoryRead::Required(260));
        assert_eq!(
            CurrentDirectory::parse(&full),
            Err(CurrentDirectoryError::TooLong)
        );
    }

    #[test]
    fn refuses_path_forms_outside_the_drive_profile() {
        let unsupported: &[&[u16]] = &[
            &[0],
            &[70, 111, 111, 0],
            &[81, 58, 70, 0],
            &[92, 92, 115, 92, 120, 0],
            &[81, 58, 92, 46, 46, 92, 120, 0],
            &[81, 58, 92, 97, 92, 0],
            &[81, 58, 92, 97, 47, 98, 0],
        ];
        for units in unsupported {
            assert_eq!(
                CurrentDirectory::parse(units),
                Err(CurrentDirectoryError::UnsupportedPath)
            );
        }
    }
}
