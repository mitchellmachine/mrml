use crate::repository_text::{self, ReadError};
use std::fs;
use std::io::{self, Write};
use std::path::Path;

pub(super) const MAX_BYTES: u64 = 4 * 1024 * 1024;

pub(super) fn reconcile(path: &Path, expected: &str, check: bool) -> Result<(), String> {
    if expected.len() as u64 > MAX_BYTES {
        return Err(format!(
            "WorkspaceLockSizeLimit {{ bytes: {}, limit: {MAX_BYTES} }}",
            expected.len()
        ));
    }
    let current = read_current(path)?;
    if current.as_deref() == Some(expected) {
        return Ok(());
    }
    if check {
        return Err("WorkspaceLockOutOfDate".into());
    }

    let mut options = fs::OpenOptions::new();
    options.write(true);
    if current.is_some() {
        options.truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = options.open(path).map_err(write_error)?;
    file.write_all(expected.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(write_error)
}

fn read_current(path: &Path) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err("WorkspaceLockNotRegularFile".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("WorkspaceLockReadError {{ detail: {error} }}")),
    }
    repository_text::read_regular_utf8(path, 0, MAX_BYTES)
        .map(Some)
        .map_err(|error| match error {
            ReadError::Metadata(error) | ReadError::Read(error) => {
                format!("WorkspaceLockReadError {{ detail: {error} }}")
            }
            ReadError::NotRegular => "WorkspaceLockNotRegularFile".into(),
            ReadError::Size(bytes) => {
                format!("WorkspaceLockSizeLimit {{ bytes: {bytes}, limit: {MAX_BYTES} }}")
            }
        })
}

fn write_error(error: io::Error) -> String {
    format!("WorkspaceLockWriteError {{ detail: {error} }}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fixture_directory() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("mrml-lock-test-{}-{nonce}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        directory
    }

    #[test]
    fn checks_without_writing_and_refreshes_readable_lockfiles() {
        let directory = fixture_directory();
        let path = directory.join("mrml.lock");
        assert_eq!(
            reconcile(&path, "first\n", true),
            Err("WorkspaceLockOutOfDate".into())
        );
        assert!(!path.exists());
        reconcile(&path, "first\n", false).unwrap();
        assert_eq!(reconcile(&path, "first\n", true), Ok(()));
        assert_eq!(
            reconcile(&path, "new\n", true),
            Err("WorkspaceLockOutOfDate".into())
        );
        assert_eq!(fs::read(&path).unwrap(), b"first\n");
        reconcile(&path, "new\n", false).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new\n");
        fs::remove_file(&path).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn leaves_invalid_text_unchanged_when_reading_fails() {
        let directory = fixture_directory();
        let path = directory.join("mrml.lock");
        let original = [0xff];
        fs::write(&path, original).unwrap();
        let result = reconcile(&path, "replacement\n", false);
        let actual = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        fs::remove_dir(directory).unwrap();
        assert!(result.unwrap_err().starts_with("WorkspaceLockReadError"));
        assert_eq!(actual, original);
    }
}
