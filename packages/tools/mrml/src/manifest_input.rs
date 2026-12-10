use crate::manifest::MAX_DOCUMENT_BYTES;
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::Path;

pub(super) fn read_bounded_manifest(path: &Path, label: &str) -> Result<String, String> {
    // Reject ordinary non-file entries before opening them. Check the open file
    // too, and enforce the byte limit on the stream rather than trusting metadata.
    let metadata_error =
        |error| format!("ManifestMetadataError {{ file: {label}, detail: {error} }}");
    check_metadata(fs::metadata(path).map_err(metadata_error)?, label)?;
    let file = File::open(path).map_err(|error| read_error(label, error))?;
    check_metadata(file.metadata().map_err(metadata_error)?, label)?;
    read_manifest_text(file, label)
}

fn check_metadata(metadata: Metadata, label: &str) -> Result<(), String> {
    if !metadata.is_file() {
        return Err(format!("ManifestNotRegularFile {{ file: {label} }}"));
    }
    check_size(metadata.len(), label)
}

fn check_size(bytes: u64, label: &str) -> Result<(), String> {
    if bytes == 0 || bytes > MAX_DOCUMENT_BYTES as u64 {
        return Err(format!(
            "ManifestSizeLimit {{ file: {label}, bytes: {bytes}, limit: {MAX_DOCUMENT_BYTES} }}"
        ));
    }
    Ok(())
}

fn read_error(label: &str, error: impl std::fmt::Display) -> String {
    format!("ManifestReadError {{ file: {label}, detail: {error} }}")
}

fn read_manifest_text(reader: impl Read, label: &str) -> Result<String, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_DOCUMENT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| read_error(label, error))?;
    check_size(bytes.len() as u64, label)?;
    String::from_utf8(bytes).map_err(|error| read_error(label, error.utf8_error()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_valid_utf8_and_accepts_the_exact_limit() {
        let valid = "[manifest]\nformat = \"mrml\"\nversion = 2\n";
        assert_eq!(
            read_manifest_text(valid.as_bytes(), "fixture").unwrap(),
            valid
        );
        let bytes = vec![b' '; MAX_DOCUMENT_BYTES];
        assert_eq!(
            read_manifest_text(bytes.as_slice(), "fixture")
                .unwrap()
                .len(),
            MAX_DOCUMENT_BYTES
        );
    }

    #[test]
    fn reads_only_one_byte_beyond_the_limit() {
        let bytes = vec![b' '; MAX_DOCUMENT_BYTES + 64];
        let mut source = Cursor::new(bytes);
        assert!(
            read_manifest_text(&mut source, "fixture")
                .unwrap_err()
                .starts_with("ManifestSizeLimit")
        );
        assert_eq!(source.position(), MAX_DOCUMENT_BYTES as u64 + 1);
    }

    #[test]
    fn rejects_empty_or_non_utf8_text() {
        assert!(
            read_manifest_text(&b""[..], "fixture")
                .unwrap_err()
                .starts_with("ManifestSizeLimit")
        );
        assert!(
            read_manifest_text(&[0xff][..], "fixture")
                .unwrap_err()
                .starts_with("ManifestReadError")
        );
    }

    #[test]
    fn rejects_a_directory_as_a_manifest() {
        assert!(
            read_bounded_manifest(&std::env::temp_dir(), "fixture")
                .unwrap_err()
                .starts_with("ManifestNotRegularFile")
        );
    }
}
