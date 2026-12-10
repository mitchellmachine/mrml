use crate::manifest::MAX_DOCUMENT_BYTES;
use crate::repository_text::{self, ReadError};
use std::path::Path;

pub(super) fn read_bounded_manifest(path: &Path, label: &str) -> Result<String, String> {
    repository_text::read_regular_utf8(path, 1, MAX_DOCUMENT_BYTES as u64).map_err(|error| {
        match error {
            ReadError::Metadata(error) => {
                format!("ManifestMetadataError {{ file: {label}, detail: {error} }}")
            }
            ReadError::Read(error) => {
                format!("ManifestReadError {{ file: {label}, detail: {error} }}")
            }
            ReadError::NotRegular => format!("ManifestNotRegularFile {{ file: {label} }}"),
            ReadError::Size(bytes) => format!(
                "ManifestSizeLimit {{ file: {label}, bytes: {bytes}, limit: {MAX_DOCUMENT_BYTES} }}"
            ),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_directory_as_a_manifest() {
        assert!(
            read_bounded_manifest(&std::env::temp_dir(), "fixture")
                .unwrap_err()
                .starts_with("ManifestNotRegularFile")
        );
    }
}
