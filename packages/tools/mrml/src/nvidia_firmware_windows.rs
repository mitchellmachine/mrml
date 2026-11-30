use super::invalid;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn GetDriveTypeW(root: *const u16) -> u32;
    fn MoveFileW(existing: *const u16, new: *const u16) -> i32;
}

pub(super) fn system_directory() -> io::Result<PathBuf> {
    let mut buf = [0u16; 512];
    // SAFETY: the caller owns the writable array for the entire call.
    let count = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if count == 0 || count >= buf.len() {
        return Err(io::Error::other("Windows system directory unavailable"));
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..count])))
}

pub(super) fn local_path(path: &Path) -> io::Result<PathBuf> {
    if path.as_os_str().is_empty() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid("use a local file path without parent traversal"));
    }
    let path = std::path::absolute(path)?;
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(invalid("expected local drive"));
    };
    let Prefix::Disk(letter) = prefix.kind() else {
        return Err(invalid("network and device paths are unsupported"));
    };
    if parts.next() != Some(Component::RootDir) || path.file_name().is_none() {
        return Err(invalid("expected a path on a local drive"));
    }
    let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
    // SAFETY: root is a terminated absolute drive-root string.
    if !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3 | 6) {
        return Err(invalid("expected local storage"));
    }
    let mut cursor = PathBuf::from(format!("{}:\\", letter as char));
    for part in parts {
        let Component::Normal(name) = part else {
            return Err(invalid("invalid local path"));
        };
        let text = name.to_string_lossy();
        let stem = text
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_ascii_uppercase();
        if text.ends_with(['.', ' '])
            || text.chars().any(|c| c < ' ' || "<>:\"|?*".contains(c))
            || matches!(
                stem.as_str(),
                "CON" | "CONIN$" | "CONOUT$" | "PRN" | "AUX" | "NUL"
            )
            || ["COM", "LPT"].iter().any(|p| {
                stem.strip_prefix(p).is_some_and(|n| {
                    n.chars().count() == 1
                        && n.chars().any(|c| c.is_ascii_digit() || "¹²³".contains(c))
                })
            })
        {
            return Err(invalid("ambiguous or reserved Windows path"));
        }
        cursor.push(name);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) if meta.file_attributes() & 0x400 != 0 => {
                return Err(invalid("reparse points are unsupported"));
            }
            Ok(_) => (),
            Err(e) if cursor == path && e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    Ok(path)
}

pub(super) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    let from: Vec<u16> = from.as_os_str().encode_wide().chain([0]).collect();
    let to: Vec<u16> = to.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: both paths are terminated, and remain alive for this call. MoveFileW
    // fails if the destination exists. The staging directory is a sibling.
    if unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
