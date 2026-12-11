use crate::{Text, Vector};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StdinError {
    ReadFailed,
    InvalidUtf8,
    TooLarge,
}

fn read_native(buffer: &mut [u8]) -> Option<usize> {
    #[cfg(windows)]
    {
        mrml_windows::read_stdin(buffer)
    }
    #[cfg(unix)]
    {
        mrml_linux::read_stdin(buffer)
    }
}

pub fn read_stdin_line() -> Result<Option<Text>, StdinError> {
    let mut bytes = Vector::new();
    let mut byte = [0u8; 1];
    loop {
        match read_native(&mut byte).ok_or(StdinError::ReadFailed)? {
            0 if bytes.is_empty() => return Ok(None),
            0 => break,
            _ if byte[0] == b'\n' => break,
            _ => bytes.push(byte[0]),
        }
        if bytes.len() > 1024 * 1024 {
            return Err(StdinError::TooLarge);
        }
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    Text::try_from_utf8(bytes)
        .map(Some)
        .map_err(|_| StdinError::InvalidUtf8)
}

pub fn read_stdin_to_end() -> Result<Text, StdinError> {
    let mut bytes = Vector::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = read_native(&mut chunk).ok_or(StdinError::ReadFailed)?;
        if read == 0 {
            break;
        }
        if bytes
            .len()
            .checked_add(read)
            .is_none_or(|length| length > 64 * 1024 * 1024)
        {
            return Err(StdinError::TooLarge);
        }
        bytes
            .try_extend_from_slice(&chunk[..read])
            .map_err(|_| StdinError::ReadFailed)?;
    }
    Text::try_from_utf8(bytes).map_err(|_| StdinError::InvalidUtf8)
}

/// Reads UTF-8 from stdin up to the caller's byte limit.
/// At the limit, one additional byte is read only to distinguish overflow from EOF.
pub fn read_stdin_to_end_bounded(maximum: usize) -> Result<Text, StdinError> {
    read_bounded_text_with(maximum, read_native)
}

fn read_bounded_text_with(
    maximum: usize,
    mut read: impl FnMut(&mut [u8]) -> Option<usize>,
) -> Result<Text, StdinError> {
    let mut bytes = Vector::new();
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = maximum - bytes.len();
        let requested = remaining.min(chunk.len()).max(1);
        let count = read(&mut chunk[..requested])
            .filter(|&count| count <= requested)
            .ok_or(StdinError::ReadFailed)?;
        if count == 0 {
            break;
        }
        if count > remaining {
            return Err(StdinError::TooLarge);
        }
        let length = bytes.len() + count;
        if length > bytes.capacity() {
            let capacity = bytes.capacity().saturating_mul(2).max(length).min(maximum);
            bytes.try_reserve_exact(capacity - bytes.len())
                .map_err(|_| StdinError::ReadFailed)?;
        }
        bytes.try_extend_from_slice(&chunk[..count])
            .map_err(|_| StdinError::ReadFailed)?;
    }
    Text::try_from_utf8(bytes).map_err(|_| StdinError::InvalidUtf8)
}

/// Reads an exact, caller-bounded secret payload without converting it into
/// cloneable text. The caller remains responsible for volatile erasure.
pub fn read_stdin_secret_bounded(maximum: usize) -> Result<Vector<u8>, StdinError> {
    read_secret_with(maximum, read_native)
}

fn read_secret_with(
    maximum: usize,
    mut read_native: impl FnMut(&mut [u8]) -> Option<usize>,
) -> Result<Vector<u8>, StdinError> {
    if maximum == 0 || maximum > 4096 {
        return Err(StdinError::TooLarge);
    }
    // Reserve before reading any bytes, so growing the buffer cannot leave
    // prior copies of received secrets in abandoned heap allocations.
    let mut bytes = Vector::with_capacity(maximum).map_err(|_| StdinError::ReadFailed)?;
    let mut chunk = [0u8; 128];
    let result = loop {
        let Some(read) = read_native(&mut chunk).filter(|&read| read <= chunk.len()) else {
            break Err(StdinError::ReadFailed);
        };
        if read == 0 {
            break Ok(());
        }
        if read > maximum - bytes.len() {
            break Err(StdinError::TooLarge);
        }
        let extended = bytes.try_extend_from_slice(&chunk[..read]);
        crate::zeroize::erase_bytes(&mut chunk);
        if extended.is_err() {
            break Err(StdinError::ReadFailed);
        }
    };
    crate::zeroize::erase_bytes(&mut chunk);
    if let Err(error) = result {
        crate::zeroize::erase_bytes(&mut bytes);
        return Err(error);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_text_accepts_exact_utf8_after_short_reads() {
        let mut input = &b"caf\xc3\xa9"[..];
        let mut requests = [0; 4];
        let mut calls = 0;
        let text = read_bounded_text_with(5, |buffer| {
            requests[calls] = buffer.len();
            calls += 1;
            let count = input.len().min(buffer.len()).min(2);
            buffer[..count].copy_from_slice(&input[..count]);
            input = &input[count..];
            Some(count)
        }).unwrap();
        assert_eq!(text.as_str(), "café");
        assert_eq!(requests, [5, 3, 1, 1]);
        assert_eq!(calls, 4);
    }

    #[test]
    fn bounded_text_reads_only_one_byte_past_the_limit() {
        let mut calls = 0;
        let result = read_bounded_text_with(3, |buffer| {
            calls += 1;
            assert_eq!(buffer.len(), if calls == 1 { 3 } else { 1 });
            buffer.fill(b'a');
            Some(buffer.len())
        });
        assert_eq!(result.err(), Some(StdinError::TooLarge));
        assert_eq!(calls, 2);
    }

    #[test]
    fn bounded_text_preserves_utf8_and_read_errors() {
        let mut first = true;
        let result = read_bounded_text_with(1, |buffer| {
            if !core::mem::replace(&mut first, false) {
                return Some(0);
            }
            buffer[0] = 0xff;
            Some(1)
        });
        assert_eq!(result.err(), Some(StdinError::InvalidUtf8));
        assert_eq!(read_bounded_text_with(8, |_| None).err(), Some(StdinError::ReadFailed));
        assert_eq!(read_bounded_text_with(0, |_| Some(0)).unwrap().as_str(), "");
    }

    #[test]
    fn closed_anonymous_pipe_ends_a_bounded_stdin_read() {
        extern crate std;
        use std::io::Write;
        use std::process::{Command, Stdio};
        const CHILD: &str = "MRML_TEST_BOUNDED_STDIN_CHILD";
        if std::env::var_os(CHILD).is_some() {
            assert_eq!(&read_stdin_secret_bounded(4).unwrap()[..], b"test");
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            // Keep the test on the process that owns the redirected handle.
            .args([
                "-Z",
                "unstable-options",
                "--force-run-in-process",
                "--exact",
                "stdin::tests::closed_anonymous_pipe_ends_a_bounded_stdin_read",
            ])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"test").unwrap();
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn bounded_secret_reads_clear_scratch_between_reads() {
        let mut call = 0;
        let secret = read_secret_with(4, |scratch| {
            assert!(scratch.iter().all(|&byte| byte == 0));
            call += 1;
            match call {
                1 => {
                    scratch[..4].copy_from_slice(b"test");
                    Some(4)
                }
                _ => Some(0),
            }
        })
        .unwrap();
        assert_eq!(&*secret, b"test");
    }

    #[test]
    fn bounded_secret_reads_reject_oversized_and_failed_reads() {
        assert_eq!(
            read_secret_with(1, |scratch| {
                scratch[..2].fill(7);
                Some(2)
            })
            .err(),
            Some(StdinError::TooLarge)
        );
        let mut first = true;
        assert_eq!(
            read_secret_with(2, |scratch| {
                let result = if first { Some(1) } else { None };
                scratch[0] = 7;
                first = false;
                result
            })
            .err(),
            Some(StdinError::ReadFailed)
        );
        assert_eq!(
            read_secret_with(1, |scratch| Some(scratch.len() + 1)).err(),
            Some(StdinError::ReadFailed)
        );
    }
}
