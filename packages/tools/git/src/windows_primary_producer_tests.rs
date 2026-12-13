//! Private primary-repository admission through a retained Windows root.
#[path = "windows_primary_producer_tests/observation.rs"]
mod observation;
#[path = "windows_primary_producer_tests/directory_batch.rs"]
mod directory_batch;

extern crate std;
use std::format;

use std::{
    collections::BTreeMap,
    ffi::c_void,
    fs::{self, File, OpenOptions},
    io::{Error, Read, Result as IoResult, Write},
    os::windows::{fs::{MetadataExt, OpenOptionsExt}, io::{AsRawHandle, FromRawHandle}},
    path::{Component, Prefix},
    ptr::null_mut,
    prelude::v1::*,
};

const FILE_ID_BOTH_DIRECTORY_INFO: i32 = 10;
const ERROR_NO_MORE_FILES: i32 = 18;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const SHARE_READ: u32 = 1;
const BUFFER_BYTES: usize = 512;
const MAX_QUERIES: usize = 32;
const COMPOSED: &str = "Exact Caf\u{e9}.txt";
const CHILD: &str = "Ordinary Subdirectory";

const GIT_DIR: &str = ".git";
const CONFIG: &str = "config";

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandleEx(
        handle: *mut c_void,
        class: i32,
        buffer: *mut c_void,
        bytes: u32,
    ) -> i32;

    fn GetDriveTypeW(root: *const u16) -> u32;
    fn GetFileInformationByHandle(handle: *mut c_void, info: *mut HandleInformation) -> i32;

    fn GetVolumeInformationByHandleW(
        handle: *mut c_void,
        volume_name: *mut u16,
        volume_name_capacity: u32,
        serial: *mut u32,
        maximum_component: *mut u32,
        flags: *mut u32,
        filesystem_name: *mut u16,
        filesystem_name_capacity: u32,
    ) -> i32;
}

#[repr(align(8))]
struct QueryBuffer([u8; BUFFER_BYTES]);

fn query(handle: &File, buffer: &mut QueryBuffer) -> IoResult<()> {
    buffer.0.fill(0);
    // SAFETY: the File retains the handle and the aligned buffer is writable
    // for exactly the byte capacity given to the API.
    let result = unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw_handle(),
            FILE_ID_BOTH_DIRECTORY_INFO,
            buffer.0.as_mut_ptr().cast(),
            BUFFER_BYTES as u32,
        )
    };
    if result == 0 { Err(Error::last_os_error()) } else { Ok(()) }
}

fn ntfs_serial(directory: &File) -> IoResult<u32> {
    let mut serial = 0;
    let mut filesystem = [0u16; 32];
    // SAFETY: the live handle and both requested output buffers outlive
    // the call. Unrequested outputs are null.
    let result = unsafe {
        GetVolumeInformationByHandleW(
            directory.as_raw_handle(),
            null_mut(),
            0,
            &mut serial,
            null_mut(),
            null_mut(),
            filesystem.as_mut_ptr(),
            filesystem.len() as u32,
        )
    };
    if result == 0 {
        return Err(Error::last_os_error());
    }
    let end = filesystem.iter().position(|&unit| unit == 0)
        .ok_or_else(|| Error::other("unterminated filesystem type"))?;
    if !filesystem[..end].iter().copied().eq("NTFS".encode_utf16()) || serial == 0 {
        return Err(Error::other(format!("unsupported filesystem: {}", String::from_utf16_lossy(&filesystem[..end]))));
    }
    Ok(serial)
}

const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_LIST_DIRECTORY: u32 = 0x01;
const FILE_READ_DATA: u32 = 0x01;
const SYNCHRONIZE: u32 = 0x0010_0000;
const OBJ_DONT_REPARSE: u32 = 0x1000;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_DIRECTORY_FILE: u32 = 0x01;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
const DRIVE_FIXED: u32 = 3;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: *mut c_void,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
union IoStatus {
    status: i32,
    pointer: *mut c_void,
}

#[repr(C)]
struct IoStatusBlock {
    result: IoStatus,
    information: usize,
}

#[repr(C)]
#[derive(Default)]
struct HandleInformation {
    attributes: u32,
    creation_time: [u32; 2],
    last_access_time: [u32; 2],
    last_write_time: [u32; 2],
    volume_serial: u32,
    size_high: u32,
    size_low: u32,
    links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtOpenFile(
        file_handle: *mut *mut c_void,
        desired_access: u32,
        object_attributes: *mut ObjectAttributes,
        io_status: *mut IoStatusBlock,
        share_access: u32,
        open_options: u32,
    ) -> i32;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryKind {
    Directory,
    Regular,
}

impl EntryKind {
    fn required_attributes(self) -> u32 {
        match self {
            Self::Directory => FILE_ATTRIBUTE_DIRECTORY,
            Self::Regular => 0,
        }
    }
}

enum LeafObservation {
    File(File),
    Absent,
}

fn open_relative(parent: &File, name: &str, kind: EntryKind) -> IoResult<LeafObservation> {
    // Only the three hard-coded fixture leaves reach the Windows ABI.
    if !matches!((kind, name), (EntryKind::Directory, CHILD | GIT_DIR) | (EntryKind::Regular, COMPOSED | CONFIG)) {
        return Err(Error::other("unrecognized fixture leaf"));
    }
    let name_as_str = name;
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(units.len() * 2).map_err(Error::other)?;
    let mut name = UnicodeString { length, maximum_length: length, buffer: units.as_mut_ptr() };
    let mut attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent.as_raw_handle(),
        object_name: &mut name,
        attributes: OBJ_DONT_REPARSE,
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };
    let mut io_status = IoStatusBlock { result: IoStatus { pointer: null_mut() }, information: 0 };
    let mut handle = null_mut();
    let (access, kind_options) = match (kind, name_as_str) {
        (EntryKind::Directory, _) => (FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY, FILE_DIRECTORY_FILE),
        (EntryKind::Regular, CONFIG) => (FILE_READ_ATTRIBUTES | FILE_READ_DATA, FILE_NON_DIRECTORY_FILE | OPEN_REPARSE_POINT),
        (EntryKind::Regular, _) => (FILE_READ_ATTRIBUTES, FILE_NON_DIRECTORY_FILE | OPEN_REPARSE_POINT),
    };
    // SAFETY: the retained directory and all ABI buffers are live through the
    // synchronous open. The counted name contains one fixed leaf. NtOpenFile
    // can only open an existing object. The directory gets list access and only the fixed config leaf gets data-read access.
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            access | SYNCHRONIZE,
            &mut attributes,
            &mut io_status,
            SHARE_READ,
            kind_options | FILE_SYNCHRONOUS_IO_NONALERT,
        )
    } as u32;
    match status {
        0 if !handle.is_null() && handle as isize != -1 => {
            // SAFETY: successful NtOpenFile returned an owned file handle.
            Ok(LeafObservation::File(unsafe { File::from_raw_handle(handle) }))
        }
        STATUS_OBJECT_NAME_NOT_FOUND if handle.is_null() => Ok(LeafObservation::Absent),
        _ => Err(Error::other(format!("NtOpenFile returned {status:#010x}"))),
    }
}

fn checked_identity(file: &File, parent_serial: u32, kind: EntryKind) -> IoResult<u64> {
    let mut information = HandleInformation::default();
    // SAFETY: the borrowed handle is live and the output uses the Win32 layout.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return Err(Error::last_os_error());
    }
    let id = (u64::from(information.file_index_high) << 32) | u64::from(information.file_index_low);
    if information.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != kind.required_attributes()
        || information.volume_serial != parent_serial
        || matches!(kind, EntryKind::Regular) && information.links != 1
        || id == 0
    {
        return Err(Error::other("regular file identity, link count or volume check failed"));
    }
    Ok(id)
}

use observation::{Observation, Reason, RelativeOpen, Scan};



use super::{ObjectFormat, parse_repository_object_format};

#[derive(Debug, PartialEq, Eq)]
enum Inconclusive {
    Io(Option<i32>),
    Identity,
    Inventory(Reason),
    Config,
}

type Receipt<T> = std::result::Result<T, Inconclusive>;

fn io_error(error: Error) -> Inconclusive {
    Inconclusive::Io(error.raw_os_error())
}

// The exact fixture inventory is a small subset of ordinary primary
// repositories. The limit is both the expected entry count and MAX_QUERIES.
fn inventory(parent: &mut File, expected: &[(&str, EntryKind)]) -> Receipt<BTreeMap<String, u64>> {
    let mut entries = BTreeMap::new();
    let mut buffer = QueryBuffer([0; BUFFER_BYTES]);
    for _ in 0..MAX_QUERIES {
        match query(parent, &mut buffer) {
            Ok(()) => {
                let batch = directory_batch::parse_batch(&buffer.0)
                    .map_err(|_| Inconclusive::Inventory(Reason::InvalidEvidence))?;
                for entry in batch.records() {
                    let units: Vec<u16> = entry.long_name().collect();
                    if units == [46] || units == [46, 46] {
                        continue;
                    }
                    let Some(&(name, kind)) = expected.iter().find(|(name, _)| {
                        units.iter().copied().eq(name.encode_utf16())
                    }) else {
                        return Err(Inconclusive::Inventory(Reason::InvalidEvidence));
                    };
                    if entries.len() == expected.len() {
                        return Err(Inconclusive::Inventory(Reason::Budget));
                    }
                    if entry.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
                        != kind.required_attributes()
                    {
                        return Err(Inconclusive::Identity);
                    }
                    let id = entry.file_id.ok_or(Inconclusive::Identity)?.get();
                    if entries.insert(name.to_owned(), id).is_some() {
                        return Err(Inconclusive::Inventory(Reason::Inconsistent));
                    }
                }
            }
            Err(error) if error.raw_os_error() == Some(ERROR_NO_MORE_FILES) => {
                return if entries.len() == expected.len() {
                    Ok(entries)
                } else {
                    Err(Inconclusive::Inventory(Reason::Incomplete))
                };
            }
            Err(error) => return Err(Inconclusive::Inventory(Reason::ReadError(
                error.raw_os_error().unwrap_or(-1),
            ))),
        }
    }
    Err(Inconclusive::Inventory(Reason::Budget))
}

fn exact_open(
    parent: &File,
    name: &str,
    kind: EntryKind,
    volume: u32,
    entries: &BTreeMap<String, u64>,
) -> Receipt<(File, u64)> {
    let LeafObservation::File(file) = open_relative(parent, name, kind).map_err(io_error)? else {
        return Err(Inconclusive::Identity);
    };
    let id = checked_identity(&file, volume, kind).map_err(io_error)?;
    require_identity(entries.get(name).copied(), id)?;
    Ok((file, id))
}

fn require_identity(enumerated: Option<u64>, held: u64) -> Receipt<()> {
    if enumerated == Some(held) && held != 0 {
        Ok(())
    } else {
        Err(Inconclusive::Identity)
    }
}

mod owner {
    use super::*;

    pub(super) struct ScratchRoot {
        root: File,
        volume: u32,
    }

    pub(super) struct PrimaryOwner {
        directory: File,
        _git: File,
        ancestor: ScratchRoot,
        format: ObjectFormat,
    }

    impl ScratchRoot {
        pub(super) fn admit_primary(mut self) -> Receipt<PrimaryOwner> {
            let root_entries = inventory(&mut self.root, &[
                (GIT_DIR, EntryKind::Directory),
                (CHILD, EntryKind::Directory),
            ])?;
            let (mut git, _) = exact_open(
                &self.root, GIT_DIR, EntryKind::Directory, self.volume, &root_entries,
            )?;
            let git_entries = inventory(&mut git, &[
                (CONFIG, EntryKind::Regular),
                ("HEAD", EntryKind::Regular),
                ("objects", EntryKind::Directory),
                ("refs", EntryKind::Directory),
            ])?;
            let (mut config, _) = exact_open(
                &git, CONFIG, EntryKind::Regular, self.volume, &git_entries,
            )?;

            // Same 1 MiB policy as repository_object_format; use only the
            // guarded config handle. A 1-byte overflow probe bounds input.
            const MAX: usize = 1024 * 1024;
            let mut bytes = Vec::new();
            (&mut config).take((MAX + 1) as u64).read_to_end(&mut bytes).map_err(io_error)?;
            if bytes.len() > MAX {
                return Err(Inconclusive::Config);
            }
            let text = std::str::from_utf8(&bytes).map_err(|_| Inconclusive::Config)?;
            let format = parse_repository_object_format(text).map_err(|_| Inconclusive::Config)?;
            let (directory, _) = exact_open(
                &self.root, CHILD, EntryKind::Directory, self.volume, &root_entries,
            )?;
            Ok(PrimaryOwner { directory, _git: git, ancestor: self, format })
        }
    }

    impl PrimaryOwner {
        pub(super) fn observe(mut self) -> Receipt<(ObjectFormat, Observation)> {
            let entries = inventory(&mut self.directory, &[(COMPOSED, EntryKind::Regular)])?;
            let (held, held_id) = exact_open(
                &self.directory, COMPOSED, EntryKind::Regular, self.ancestor.volume, &entries,
            )?;
            let mut scan = Scan::new(1);
            scan.record(entries.get(COMPOSED).copied());
            let observation = scan.finish(true, RelativeOpen::HeldId(held_id));
            drop(held);
            Ok((self.format, observation))
        }
    }
    pub(super) fn admit_fixture_root() -> IoResult<ScratchRoot> {
        let executable = std::env::current_exe()?;
        let scratch = executable.parent().ok_or_else(|| Error::other("missing fixture parent"))?
            .join(format!("private-primary-root-{}", std::process::id()));
        let drive = match scratch.components().next() {
            Some(Component::Prefix(prefix)) => match prefix.kind() {
                Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive,
                _ => return Err(Error::other("fixture requires a local disk path")),
            },
            _ => return Err(Error::other("fixture requires a local disk path")),
        };
        let root = [u16::from(drive), 58, 92, 0];
        // SAFETY: root is a live, NUL-terminated disk root name.
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
            return Err(Error::other("fixture requires a fixed local disk"));
        }
        for ancestor in scratch.ancestors().skip(1) {
            let attributes = fs::symlink_metadata(ancestor)?.file_attributes();
            if attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != FILE_ATTRIBUTE_DIRECTORY {
                return Err(Error::other("fixture ancestry includes a non-plain directory"));
            }
        }
        fs::create_dir(&scratch)?;
        let child = scratch.join(CHILD);
        let git = scratch.join(GIT_DIR);
        fs::create_dir(&child)?;
        fs::create_dir(&git)?;
        fs::create_dir(git.join("objects"))?;
        fs::create_dir(git.join("refs"))?;
        OpenOptions::new().write(true).create_new(true).open(git.join("HEAD"))?
            .write_all(b"ref: refs/heads/main\n")?;
        OpenOptions::new().write(true).create_new(true).open(git.join(CONFIG))?
            .write_all(b"[core]\n\trepositoryformatversion = 1\n\tbare = false\n[extensions]\n\tobjectformat = sha256\n")?;
        drop(OpenOptions::new().write(true).create_new(true).open(child.join(COMPOSED))?);

        // From here onward the only path open is the owner acquiring the root.
        let root = OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(SHARE_READ)
            .custom_flags(OPEN_REPARSE_POINT | BACKUP_SEMANTICS)
            .open(&scratch)?;
        let volume = ntfs_serial(&root)?;
        checked_identity(&root, volume, EntryKind::Directory)?;
        Ok(ScratchRoot { root, volume })
    }
}

#[test]
fn producer_primary_admission_issues_only_same_root_observation() {
    let root = owner::admit_fixture_root().expect("fixture root");
    let admitted = root.admit_primary().expect("primary admission through retained root");
    let (format, observation) = admitted.observe().expect("private owner observation");
    assert_eq!(format, ObjectFormat::Sha256);
    assert!(matches!(observation, Observation::Exact(_)));
}

#[test]
fn producer_unverified_identity_cannot_authorize_transfer() {
    assert_eq!(require_identity(None, 9), Err(Inconclusive::Identity));
    assert_eq!(require_identity(Some(8), 9), Err(Inconclusive::Identity));
}
