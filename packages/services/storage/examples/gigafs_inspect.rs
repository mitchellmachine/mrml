//! Read-only diagnostics for an explicitly supplied synthetic GigaFS image.

use std::{
    env, ffi::OsStr, fs,
    io::{self, Cursor, Read, Seek, SeekFrom, Write},
    path::Path,
    process::ExitCode,
};
#[cfg(any(target_os = "linux", windows))]
use std::io::IsTerminal;
use mrml_crypto::Sha3_256;
#[cfg(any(test, target_os = "linux", windows))]
use mrml_storage::BOOT_VOLUME_SNAPSHOT_BYTES;
use mrml_storage::{DIRECTORY_METADATA_BYTES, GigaFsImageReader, GigaFsReadAt, GigaFsReadAtError, GigaFsRootEntriesError, MAX_OFFLINE_IMAGE_BYTES, OfflineGigaFsImage, SUPERBLOCK_BYTES};

const MAX_IMAGE_BYTES: u64 = MAX_OFFLINE_IMAGE_BYTES as u64;
const ROOT_ENTRY_LIMIT: usize = 8;
const PAGE_SIZE: usize = 4;
const HELP: &str = "Usage: gigafs_inspect [--memory] [--root-primary|--root-secondary|--entries-primary|--entries-secondary] IMAGE\n       gigafs_inspect --offline-read SHA3_256 OBJECT OFFSET LENGTH IMAGE\n       gigafs_inspect --offline-root SHA3_256 SLOT IMAGE\n       gigafs_inspect --offline-boot-pair [--receipt] SHA3_256 IMAGE\n       gigafs_inspect --offline-boot-volume SHA3_256 BASENAME (Linux only)\n       gigafs_inspect --offline-entries-page SHA3_256 SLOT START_OR_TOKEN IMAGE\n       gigafs_inspect --offline-boot-volume-stdin SHA3_256 [--expect-members KERNEL_SHA3_256 SYSTEM_SHA3_256]\nInspect a synthetic regular file up to 1 MiB. --offline-boot-volume separately accepts an exact 2494464-byte regular image from the current directory on Linux for byte inventory only.\nDefault: report geometry and both superblock copies.\n--root-primary / --root-secondary: inspect the selected root prefix.\n--entries-primary / --entries-secondary: report up to eight immediate entries; no child reads.\n--memory: inspect the same bounded input through a memory cursor.\n--offline-read SHA3_256 OBJECT OFFSET LENGTH IMAGE: read exact bytes from a digest-pinned offline image.\n--offline-root: report the selected root prefix of a digest-pinned image. SLOT is primary or secondary.\n--offline-entries-page: report four stored-order root entries per page. SLOT is primary or secondary. Pass start, then the token printed after next=.\n--offline-boot-pair: report checked bytes for KERNEL.mrp and SYSTEM.mrs in one recovered image; --receipt includes image length and verified digest. No signature or trust check.\n--offline-boot-volume-stdin: accept exactly 2494464 raw image bytes and EOF on stdin for bytes-only inventory on Linux and Windows. Use a binary producer, close stdin, and enforce a timeout in the caller. Interactive stdin is refused. --expect-members compares both recovered member digests to the supplied pins before output. This mode checks byte integrity only.\nA valid zero-length read exits 0 with empty stdout. A refused read exits 1 with empty stdout and a diagnostic on stderr.\n";

#[derive(Clone, Copy)]
enum Inspection {
    Superblocks,
    Root(bool),
    Entries(bool),
    EntriesPage(EntryPage),
    OfflineBootPair { digest: [u8; 32], receipt: bool },
    OfflineRead { digest: [u8; 32], object: u64, offset: u64, length: usize },
}

#[derive(Clone, Copy)]
struct EntryPage {
    digest: [u8; 32],
    secondary: bool,
    start: usize,
}

struct SeekSource<R>(R);

impl<R: Read + Seek> GigaFsReadAt for SeekSource<R> {
    type Error = io::Error;

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> io::Result<usize> {
        self.0.seek(SeekFrom::Start(offset))?;
        self.0.read(output)
    }
}

fn inspect(path: &Path, memory: bool, inspection: Inspection) -> Result<Vec<u8>, &'static str> {
    inspect_with_digest(path, memory, inspection, None)
}

fn inspect_with_digest(
    path: &Path,
    memory: bool,
    inspection: Inspection,
    expected_digest: Option<[u8; 32]>,
) -> Result<Vec<u8>, &'static str> {
    let expected_digest = match inspection {
        Inspection::EntriesPage(page) => Some(page.digest),
        _ => expected_digest,
    };
    let metadata = fs::symlink_metadata(path).map_err(|_| "cannot inspect input file")?;
    if !metadata.is_file() {
        return Err("input must be a regular file");
    }
    if metadata.len() > MAX_IMAGE_BYTES {
        return Err("input exceeds 1 MiB");
    }
    let mut file = fs::File::open(path).map_err(|_| "cannot open input file")?;
    let opened = file.metadata().map_err(|_| "cannot inspect open file")?;
    if !opened.is_file() {
        return Err("input must be a regular file");
    }
    let extent = opened.len();
    if extent > MAX_IMAGE_BYTES {
        return Err("input exceeds 1 MiB");
    }
    let output = if memory || expected_digest.is_some() {
        let bytes = read_bounded_image(&mut file, extent, expected_digest)?;
        if let Inspection::OfflineBootPair { digest, receipt } = inspection {
            report_boot_pair(&bytes, digest, receipt).map_err(BootInventoryError::message)?
        } else if let Inspection::OfflineRead { digest, object, offset, length } = inspection {
            let mut scratch = vec![0; bytes.len()];
            let image = OfflineGigaFsImage::<16, 16>::open::<32, 16>(&bytes, digest, &mut scratch)
                .map_err(boot_pair_open_error)
                .map_err(BootInventoryError::message)?;
            let mut output = vec![0; length];
            image.read_file(object, offset, &mut output).map_err(|error| match error {
                mrml_storage::OfflineFileReadError::FileNotFound => "file is absent from the selected image",
                _ => "offline file read refused",
            })?;
            output
        } else {
            report(&mut SeekSource(Cursor::new(bytes)), extent, inspection)?.into_bytes()
        }
    } else {
        report(&mut SeekSource(&mut file), extent, inspection)?.into_bytes()
    };
    if file.metadata().map_err(|_| "cannot recheck input extent")?.len() != extent {
        return Err("input extent changed during inspection");
    }
    Ok(output)
}

/// Read the exact extent checked by the caller, probing at most one extra byte.
/// Reports verify their pin here. Offline file reads leave pin verification
/// to the recovery opener, which checks these same bytes before decoding.
fn read_bounded_image(
    file: &mut fs::File,
    extent: u64,
    expected_digest: Option<[u8; 32]>,
) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    file.take(extent + 1).read_to_end(&mut bytes)
        .map_err(|_| "cannot read input into memory")?;
    if bytes.len() as u64 != extent {
        return Err("input extent changed during inspection");
    }
    if let Some(digest) = expected_digest {
        let mut sha3 = Sha3_256::new();
        sha3.update(&bytes);
        if sha3.finalize() != digest {
            return Err(BootInventoryError::DigestMismatch.message());
        }
    }
    Ok(bytes)
}

#[cfg(any(test, target_os = "linux"))]
fn read_boot_volume_snapshot(
    source: &mut impl GigaFsReadAt,
    bytes: &mut [u8],
) -> Result<(), &'static str> {
    if bytes.len() != BOOT_VOLUME_SNAPSHOT_BYTES {
        return Err("expected a 2494464-byte boot-volume image");
    }
    const BLOCK: usize = 4096;
    for (index, chunk) in bytes.chunks_mut(BLOCK).enumerate() {
        let count = source.read_at((index * BLOCK) as u64, chunk)
            .map_err(|_| "cannot read boot-volume image")?;
        if count != chunk.len() {
            return Err("short boot-volume image read");
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum BootInventoryError {
    #[cfg(target_os = "linux")]
    CheckedOpenRefused,
    DigestMismatch,
    AbsentRootPair,
    Other(&'static str),
}

impl BootInventoryError {
    fn message(self) -> &'static str {
        match self {
            #[cfg(target_os = "linux")]
            Self::CheckedOpenRefused => "cannot open regular image in directory",
            Self::DigestMismatch => "image SHA3-256 does not match",
            Self::AbsentRootPair => "exact root boot pair is absent",
            Self::Other(message) => message,
        }
    }
}

impl From<&'static str> for BootInventoryError {
    fn from(message: &'static str) -> Self {
        Self::Other(message)
    }
}

#[cfg(target_os = "linux")]
fn inspect_boot_volume(
    directory: &Path,
    name: &OsStr,
    pin: [u8; 32],
) -> Result<Vec<u8>, BootInventoryError> {
    let name = name.to_str().ok_or("expected an ordinary image basename")?;
    if !name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err("expected an ordinary image basename".into());
    }

    let directory = directory.to_str().ok_or("cannot encode image directory")?;
    let root = mrml_runtime::DirectoryCapability::open_root(directory)
        .map_err(|_| "cannot open image directory")?;
    let file = root.open_regular(name).map_err(|_| BootInventoryError::CheckedOpenRefused)?;

    struct CheckedImage(mrml_runtime::File);
    impl GigaFsReadAt for CheckedImage {
        type Error = mrml_runtime::FileError;

        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, Self::Error> {
            self.0.seek(offset)?;
            self.0.read_exact(output)?;
            Ok(output.len())
        }
    }

    let mut input = CheckedImage(file);
    let check_extent = |file: &mrml_runtime::File| {
        let length = file.len().map_err(|_| "cannot inspect open file")?;
        if length != BOOT_VOLUME_SNAPSHOT_BYTES as u64 {
            return Err("expected a 2494464-byte boot-volume image");
        }
        Ok(())
    };
    check_extent(&input.0)?;
    let mut bytes = vec![0; BOOT_VOLUME_SNAPSHOT_BYTES];
    read_boot_volume_snapshot(&mut input, &mut bytes)?;
    check_extent(&input.0)?;
    report_boot_volume_snapshot(&bytes, pin, None)
}

#[cfg(any(test, target_os = "linux", windows))]
fn report_boot_volume_snapshot(bytes: &[u8], pin: [u8; 32], member_pins: Option<[[u8; 32]; 2]>) -> Result<Vec<u8>, BootInventoryError> {
    let image = OfflineGigaFsImage::open_boot_volume_snapshot(bytes, pin, &mut [0; 4096])
        .map_err(boot_pair_open_error)?;
    format_boot_pair(&image, bytes.len(), pin, true, member_pins)
}

#[cfg(any(test, target_os = "linux", windows))]
fn inspect_boot_volume_stream(mut input: impl Read, pin: [u8; 32], member_pins: Option<[[u8; 32]; 2]>) -> Result<Vec<u8>, BootInventoryError> {
    let mut bytes = vec![0; BOOT_VOLUME_SNAPSHOT_BYTES];
    input.read_exact(&mut bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            "short boot-volume image read; expected exactly 2494464 raw bytes on stdin"
        } else {
            "cannot read boot-volume image"
        }
    })?;
    match input.read_exact(&mut [0; 1]) {
        Ok(()) => return Err("trailing bytes after boot-volume image".into()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
        Err(_) => return Err("cannot read boot-volume image".into()),
    }
    report_boot_volume_snapshot(&bytes, pin, member_pins)
}

fn boot_volume_stdin_command(pin: [u8; 32], member_pins: Option<[[u8; 32]; 2]>) -> Result<Vec<u8>, &'static str> {
    #[cfg(any(target_os = "linux", windows))]
    {
        #[cfg(target_os = "linux")]
        use std::os::fd::AsFd;
        #[cfg(windows)]
        use std::os::windows::io::AsHandle;

        let stdin = io::stdin();
        if stdin.is_terminal() {
            return Err("boot-volume stdin must be a binary stream");
        }
        // Duplicate inherited stdin without resolving a path. File reads avoid
        // StdinLock read-ahead beyond the single-byte EOF probe.
        #[cfg(target_os = "linux")]
        let handle = stdin.as_fd().try_clone_to_owned();
        #[cfg(windows)]
        let handle = stdin.as_handle().try_clone_to_owned();
        let input = fs::File::from(handle.map_err(|_| "cannot read boot-volume stdin")?);
        inspect_boot_volume_stream(input, pin, member_pins).map_err(BootInventoryError::message)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (pin, member_pins);
        Err("boot-volume stdin inventory requires Linux or Windows")
    }
}

fn boot_volume_command(operands: &[std::ffi::OsString]) -> Result<Vec<u8>, BootInventoryError> {
    #[cfg(target_os = "linux")]
    {
        let [digest, name] = operands else {
            return Err("expected SHA3_256 BASENAME; see --help".into());
        };
        let pin = digest.to_str().and_then(parse_digest)
            .ok_or("expected SHA3_256 BASENAME; see --help")?;
        let directory = env::current_dir().map_err(|_| "cannot locate image directory")?;
        inspect_boot_volume(&directory, name, pin)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = operands;
        Err("offline boot-volume inventory requires a checked directory-relative file opener".into())
    }
}

fn boot_pair_open_error(error: mrml_storage::OfflineImageError) -> BootInventoryError {
    match error {
        mrml_storage::OfflineImageError::WrongDigest => BootInventoryError::DigestMismatch,
        _ => BootInventoryError::Other("offline image recovery refused"),
    }
}

fn report_boot_pair(bytes: &[u8], digest: [u8; 32], receipt: bool) -> Result<Vec<u8>, BootInventoryError> {
    let mut scratch = vec![0; bytes.len()];
    let image = OfflineGigaFsImage::<16, 16>::open::<32, 16>(bytes, digest, &mut scratch)
        .map_err(boot_pair_open_error)?;
    format_boot_pair(&image, bytes.len(), digest, receipt, None)
}

fn format_boot_pair<const E: usize, const O: usize>(
    image: &OfflineGigaFsImage<'_, E, O>,
    image_bytes: usize,
    digest: [u8; 32],
    receipt: bool,
    member_pins: Option<[[u8; 32]; 2]>,
) -> Result<Vec<u8>, BootInventoryError> {
    use std::fmt::Write as _;

    let files = image.select_boot_files().ok_or(BootInventoryError::AbsentRootPair)?;
    let mut report = String::new();
    if receipt {
        write!(report, "image_bytes={} image_sha3_256=", image_bytes)
            .expect("writing to String cannot fail");
        for byte in digest {
            write!(report, "{byte:02x}").expect("writing to String cannot fail");
        }
        report.push('\n');
    }
    write!(report,
        "boot-pair root_generation={} verification=bytes-only\n",
        files[0].root_generation(),
    ).expect("writing to String cannot fail");
    let mut buffer = [0; 4096];
    for (index, (name, file)) in ["KERNEL.mrp", "SYSTEM.mrs"].into_iter().zip(files).enumerate() {
        let object = file.object().local();
        let length = file.file_state().length();
        if length > image_bytes as u64 {
            return Err("boot file exceeds the offline image byte bound".into());
        }
        let mut hash = Sha3_256::new();
        let mut offset = 0;
        while offset < length {
            let count = (length - offset).min(buffer.len() as u64) as usize;
            let chunk = &mut buffer[..count];
            let read = image.read_file(object, offset, chunk)
                .map_err(|_| "offline boot file read refused")?;
            if read != count {
                return Err("short offline boot file read".into());
            }
            hash.update(chunk);
            offset += count as u64;
        }
        let observed = hash.finalize();
        if member_pins.is_some_and(|pins| pins[index] != observed) {
            return Err([
                "KERNEL.mrp SHA3-256 does not match",
                "SYSTEM.mrs SHA3-256 does not match",
            ][index].into());
        }
        write!(report, "file name={name} object={object} generation={} bytes={length} sha3-256=", file.generation())
            .expect("writing to String cannot fail");
        for byte in observed {
            write!(report, "{byte:02x}").expect("writing to String cannot fail");
        }
        report.push('\n');
    }
    Ok(report.into_bytes())
}

fn report(source: &mut impl GigaFsReadAt, extent: u64, inspection: Inspection) -> Result<String, &'static str> {
    let mut reader = GigaFsImageReader::new(source, extent).map_err(|error| match error {
        GigaFsReadAtError::Source(_) => "cannot read input header",
        GigaFsReadAtError::ShortRead { .. } => "short input header read",
        _ => "unsupported image header or invalid extent",
    })?;
    if let Inspection::Root(secondary) = inspection {
        const SCRATCH: usize = if SUPERBLOCK_BYTES > DIRECTORY_METADATA_BYTES {
            SUPERBLOCK_BYTES
        } else {
            DIRECTORY_METADATA_BYTES
        };
        let root = reader.inspect_root_directory(secondary, &mut [0; SCRATCH])
            .map_err(|error| match error {
                GigaFsReadAtError::Source(_) => "cannot read root metadata",
                GigaFsReadAtError::ShortRead { .. } => "short root metadata read",
                _ => "invalid root directory prefix",
            })?;
        let copy = if secondary { "secondary" } else { "primary" };
        return Ok(format!(
            "root copy={copy} object={} generation={} entries={}\n",
            root.object().local(), root.generation(), root.entry_count()
        ));
    }
    let entries_request = match inspection {
        Inspection::Entries(secondary) => Some((secondary, None)),
        Inspection::EntriesPage(page) => Some((page.secondary, Some(page))),
        _ => None,
    };
    if let Some((secondary, page)) = entries_request {
        // VolumeHeader limits a logical block to 64 KiB.
        let mut scratch = vec![0; reader.header().block_size() as usize];
        let entries = reader.inspect_root_entries::<ROOT_ENTRY_LIMIT>(secondary, &mut scratch).map_err(|error| {
            match error {
                GigaFsRootEntriesError::UnsupportedExtent => "unsupported directory entries extent",
                GigaFsRootEntriesError::EntryLimit => "root directory entry limit exceeded",
                GigaFsRootEntriesError::Directory(mrml_storage::DirectoryImageError::UnsupportedVersion) =>
                    "unsupported directory entries version",
                GigaFsRootEntriesError::Read(GigaFsReadAtError::ShortRead { .. }) => "short directory inspection read",
                GigaFsRootEntriesError::Read(GigaFsReadAtError::Source(_)) => "cannot read directory records",
                _ => "invalid directory entries image",
            }
        })?;
        let state = entries.state();
        let copy = if secondary { "secondary" } else { "primary" };
        let mut output = format!("root copy={copy} entries={}\n", state.len());
        let (start, end) = if let Some(page) = page {
            if page.start != 0 && page.start >= state.len() {
                return Err("continuation is past the final entry");
            }
            (page.start, (page.start + PAGE_SIZE).min(state.len()))
        } else {
            (0, state.len())
        };
        for index in start..end {
            use std::fmt::Write as _;
            let entry = state.entry(index).expect("decoded directory has one entry per slot");
            writeln!(output, "entry={} object={} kind={:?}", index, entry.object().local(), entry.kind())
                .expect("writing to a String cannot fail");
        }
        if let Some(page) = page {
            use std::fmt::Write as _;
            if end < state.len() {
                output.push_str("next=");
                for byte in page.digest {
                    write!(output, "{byte:02x}").expect("writing to a String cannot fail");
                }
                writeln!(output, ":{copy}:{end}").expect("writing to a String cannot fail");
            } else {
                output.push_str("next=none\n");
            }
        }
        return Ok(output);
    }
    let header = reader.header();
    let mut output = format!(
        "block_size={} block_count={} extent_bytes={extent}\n",
        header.block_size(), header.block_count(),
    );
    for (copy, block, secondary) in [
        ("primary", header.primary_superblock(), false),
        ("secondary", header.secondary_superblock(), true),
    ] {
        use std::fmt::Write as _;
        match reader.inspect_superblock(secondary) {
            Ok(record) => writeln!(output, "{copy} block={block} generation={}", record.generation()),
            Err(GigaFsReadAtError::Image(error)) => writeln!(output, "{copy} block={block} error={error:?}"),
            Err(GigaFsReadAtError::ShortRead { expected, actual }) =>
                writeln!(output, "{copy} block={block} error=ShortRead expected={expected} actual={actual}"),
            Err(GigaFsReadAtError::Source(_)) => writeln!(output, "{copy} block={block} error=SourceReadFailed"),
            Err(GigaFsReadAtError::InvalidReadCount) => writeln!(output, "{copy} block={block} error=InvalidReadCount"),
        }
        .expect("writing to a String cannot fail");
    }
    Ok(output)
}

fn parse_digest(digest: &str) -> Option<[u8; 32]> {
    let digest = digest.as_bytes();
    let digest: &[u8; 64] = digest.try_into().ok()?;
    let mut expected = [0; 32];
    for (pair, output) in digest.chunks_exact(2).zip(&mut expected) {
        let pair = std::str::from_utf8(pair).ok()?;
        *output = u8::from_str_radix(pair, 16).ok().filter(|_| pair.bytes().all(|b| b.is_ascii_hexdigit()))?;
    }
    Some(expected)
}

fn offline_inspection(args: &[std::ffi::OsString]) -> Option<Inspection> {
    let [digest, object, offset, length, _] = args else {
        return None;
    };
    let expected = parse_digest(digest.to_str()?)?;
    let object = object.to_str()?.parse::<u64>().ok().filter(|&id| id != 0)?;
    let offset = offset.to_str()?.parse().ok()?;
    let length = length.to_str()?.parse::<usize>().ok().filter(|&size| size <= 65536)?;
    Some(Inspection::OfflineRead { digest: expected, object, offset, length })
}

fn offline_entries_page(args: &[std::ffi::OsString]) -> Result<Inspection, &'static str> {
    const USAGE: &str = "expected SHA3_256 primary|secondary start|TOKEN IMAGE; see --help";
    let [digest, slot, continuation, _] = args else {
        return Err(USAGE);
    };
    let digest = parse_digest(digest.to_str().ok_or(USAGE)?).ok_or(USAGE)?;
    let slot = slot.to_str().ok_or(USAGE)?;
    let secondary = match slot {
        "primary" => false,
        "secondary" => true,
        _ => return Err(USAGE),
    };
    let continuation = continuation.to_str().ok_or(USAGE)?;
    let start = if continuation == "start" {
        0
    } else {
        const INVALID: &str = "invalid root entries continuation";
        let (token_digest, tail) = continuation.split_once(':').ok_or(INVALID)?;
        let (token_slot, position) = tail.split_once(':').ok_or(INVALID)?;
        let token_digest = parse_digest(token_digest).ok_or(INVALID)?;
        if token_digest != digest || token_slot != slot {
            return Err("root entries continuation does not match image digest and slot");
        }
        if position.parse::<usize>().ok() != Some(PAGE_SIZE) {
            return Err(INVALID);
        }
        PAGE_SIZE
    };
    Ok(Inspection::EntriesPage(EntryPage { digest, secondary, start }))
}

fn offline_root(args: &[std::ffi::OsString]) -> Result<Vec<u8>, &'static str> {
    const USAGE: &str = "expected SHA3_256 primary|secondary IMAGE; see --help";
    let [digest, slot, path] = args else {
        return Err(USAGE);
    };
    let digest = parse_digest(digest.to_str().ok_or(USAGE)?).ok_or(USAGE)?;
    let secondary = match slot.to_str() {
        Some("primary") => false,
        Some("secondary") => true,
        _ => return Err(USAGE),
    };
    inspect_with_digest(Path::new(path), true, Inspection::Root(secondary), Some(digest))
}

fn parse_boot_volume_stdin(
    operands: &[std::ffi::OsString],
) -> Result<([u8; 32], Option<[[u8; 32]; 2]>), &'static str> {
    const USAGE: &str =
        "expected SHA3_256 [--expect-members KERNEL_SHA3_256 SYSTEM_SHA3_256]; see --help";
    let parse_pin = |arg: &std::ffi::OsString| arg.to_str().and_then(parse_digest).ok_or(USAGE);
    match operands {
        [digest] => Ok((parse_pin(digest)?, None)),
        [digest, flag, kernel, system] if flag == "--expect-members" => {
            Ok((parse_pin(digest)?, Some([parse_pin(kernel)?, parse_pin(system)?])))
        }
        _ => Err(USAGE),
    }
}

#[test]
fn boot_volume_stdin_parser_explains_malformed_member_options() {
    let image = "11".repeat(32);
    let kernel = "22".repeat(32);
    let system = "33".repeat(32);
    let parse = |args: &[&str]| {
        let operands: Vec<_> = args.iter().map(|&arg| std::ffi::OsString::from(arg)).collect();
        parse_boot_volume_stdin(&operands)
    };
    assert_eq!(parse(&[&image]), Ok(([0x11; 32], None)));
    assert_eq!(
        parse(&[&image, "--expect-members", &kernel, &system]),
        Ok(([0x11; 32], Some([[0x22; 32], [0x33; 32]]))),
    );

    for operands in [
        &[image.as_str(), "--expect-member", &kernel, &system][..],
        &[image.as_str(), "--expect-members", &kernel][..],
        &[image.as_str(), "--expect-members", &kernel, &system, "extra"][..],
        &[image.as_str(), "--expect-members", &kernel, "bad-pin"][..],
    ] {
        assert_eq!(
            parse(operands),
            Err("expected SHA3_256 [--expect-members KERNEL_SHA3_256 SYSTEM_SHA3_256]; see --help"),
        );
    }
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1).peekable();

    if args.next_if(|arg| arg == "--offline-boot-volume-stdin").is_some() {
        let operands: Vec<_> = args.take(5).collect();
        let result = parse_boot_volume_stdin(&operands)
            .and_then(|(pin, member_pins)| boot_volume_stdin_command(pin, member_pins));
        return print_result(result);
    }
    if args.next_if(|arg| arg == "--offline-boot-volume").is_some() {
        let result = boot_volume_command(&args.take(3).collect::<Vec<_>>());
        return print_result(result.map_err(BootInventoryError::message));
    }
    if args.next_if(|arg| arg == "--offline-boot-pair").is_some() {
        let receipt = args.next_if(|arg| arg == "--receipt").is_some();
        let operands: Vec<_> = args.take(3).collect();
        let result = match operands.as_slice() {
            [digest, path] => digest.to_str().and_then(parse_digest)
                .ok_or("expected SHA3_256 IMAGE; see --help")
                .and_then(|digest| inspect(Path::new(path), true, Inspection::OfflineBootPair { digest, receipt })),
            _ => Err("expected SHA3_256 IMAGE; see --help"),
        };
        return print_result(result);
    }
    if args.next_if(|arg| arg == "--offline-root").is_some() {
        return print_result(offline_root(&args.take(4).collect::<Vec<_>>()));
    }
    if args.next_if(|arg| arg == "--offline-entries-page").is_some() {
        let operands: Vec<_> = args.take(5).collect();
        let result = offline_entries_page(&operands)
            .and_then(|mode| inspect(Path::new(&operands[3]), true, mode));
        return print_result(result);
    }
    if args.next_if(|arg| arg == "--offline-read").is_some() {
        // Collect only the supported operands plus one to detect extras.
        let operands: Vec<_> = args.take(6).collect();
        let result = offline_inspection(&operands)
            .ok_or("expected SHA3_256 OBJECT OFFSET LENGTH IMAGE; length limit is 65536 bytes")
            .and_then(|mode| inspect(Path::new(&operands[4]), true, mode));
        return print_result(result);
    }
    let memory = args.next_if(|arg| arg == "--memory").is_some();
    let inspection = args.next_if(|arg| {
        ["--root-primary", "--root-secondary", "--entries-primary", "--entries-secondary"]
            .iter().any(|mode| arg == *mode)
    }).map_or(Inspection::Superblocks, |arg| {
        if arg == "--root-primary" || arg == "--root-secondary" {
            Inspection::Root(arg == "--root-secondary")
        } else {
            Inspection::Entries(arg == "--entries-secondary")
        }
    });
    let result = match (args.next(), args.next()) {
        (Some(arg), None)
            if !memory && matches!(inspection, Inspection::Superblocks) && (arg == OsStr::new("--help") || arg == OsStr::new("-h")) =>
        {
            Ok(HELP.as_bytes().to_vec())
        }
        (Some(path), None) => inspect(Path::new(&path), memory, inspection),
        _ => Err("expected one image path; see --help"),
    };
    print_result(result)
}

fn print_result(result: Result<Vec<u8>, &'static str>) -> ExitCode {
    match result {
        Ok(output) => match io::stdout().lock().write_all(&output) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
        Err(error) => {
            eprintln!("gigafs_inspect: {error}");
            ExitCode::FAILURE
        }
    }
}

#[test]
fn bounded_read_at_distinguishes_short_transfer_from_source_failure() {
    use mrml_storage::{GigaFsImageReadError, VOLUME_HEADER_BYTES, VolumeHeader, VolumeId};

    const SIZE: usize = 4096;
    struct Fixture {
        header: [u8; VOLUME_HEADER_BYTES],
        reads: usize,
    }
    impl GigaFsReadAt for Fixture {
        type Error = u8;

        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, u8> {
            self.reads += 1;
            match offset {
                0 => {
                    output.copy_from_slice(&self.header);
                    Ok(output.len())
                }
                4096 => {
                    output[0] = 0xaa;
                    Ok(1)
                }
                8192 => {
                    output[0] = 0xbb;
                    Err(7)
                }
                12288 => {
                    output.fill(0xcc);
                    Ok(output.len())
                }
                _ => panic!("unexpected source offset"),
            }
        }
    }

    let mut source = Fixture { header: [0; VOLUME_HEADER_BYTES], reads: 0 };
    VolumeHeader::new(VolumeId::new([3; 16]).unwrap(), SIZE as u32, 4, 1, 3)
        .unwrap()
        .encode(&mut source.header);
    let mut reader = GigaFsImageReader::new(&mut source, 4 * SIZE as u64).unwrap();
    let mut scratch = [0; SIZE];
    let mut output = [0x5a; SIZE];
    assert_eq!(
        reader.read_block_exact(4, &mut scratch, &mut output),
        Err(GigaFsReadAtError::Image(GigaFsImageReadError::BlockOutOfRange))
    );
    assert_eq!(
        reader.read_block_exact(1, &mut scratch[..SIZE - 1], &mut output),
        Err(GigaFsReadAtError::Image(GigaFsImageReadError::WrongBufferLength))
    );
    assert_eq!(
        reader.read_block_exact(1, &mut scratch, &mut output),
        Err(GigaFsReadAtError::ShortRead { expected: SIZE, actual: 1 })
    );
    assert_eq!(output, [0x5a; SIZE]);
    assert_eq!(
        reader.read_block_exact(2, &mut scratch, &mut output),
        Err(GigaFsReadAtError::Source(7))
    );
    assert_eq!(output, [0x5a; SIZE]);
    reader.read_block_exact(3, &mut scratch, &mut output).unwrap();
    assert_eq!(output, [0xcc; SIZE]);
    assert_eq!(source.reads, 4);
}

#[cfg(test)]
fn root_fixture(rows: &[mrml_storage::DirectoryEntry]) -> [u8; 6 * 4096] {
    use mrml_storage::{DirectoryMetadata, MetadataPointer, StorageObjectId, Superblock, VolumeHeader, VolumeId, SUPERBLOCK_BYTES, VOLUME_HEADER_BYTES};

    const BLOCK: usize = 4096;
    let volume = VolumeId::new([42; 16]).unwrap();
    let header = VolumeHeader::new(volume, BLOCK as u32, 6, 1, 4).unwrap();
    let root = StorageObjectId::new(volume, 1).unwrap();
    let metadata = MetadataPointer::new(2, 1).unwrap();
    let entries = MetadataPointer::new(3, 1).unwrap();
    let allocation = MetadataPointer::new(5, 1).unwrap();
    let mut image = [0; 6 * BLOCK];

    let mut header_bytes = [0; VOLUME_HEADER_BYTES];
    header.encode(&mut header_bytes);
    image[..VOLUME_HEADER_BYTES].copy_from_slice(&header_bytes);
    for (slot, generation) in [(1, 3), (4, 2)] {
        let mut bytes = [0; SUPERBLOCK_BYTES];
        Superblock::new(header, generation, generation - 1, root, metadata, allocation)
            .unwrap().encode(&mut bytes);
        image[slot * BLOCK..slot * BLOCK + SUPERBLOCK_BYTES].copy_from_slice(&bytes);
    }
    let mut bytes = [0; mrml_storage::DIRECTORY_METADATA_BYTES];
    DirectoryMetadata::new(header, root, 2, None, rows.len() as u32, entries).unwrap().encode(&mut bytes);
    image[2 * BLOCK..2 * BLOCK + bytes.len()].copy_from_slice(&bytes);
    mrml_storage::DirectoryImage::<9>::build(header, root, 2, entries, rows)
        .unwrap().encode(&mut image[3 * BLOCK..4 * BLOCK]).unwrap();
    image
}

#[test]
fn root_prefix_walk_checks_scratch_and_reads_only_explicit_slot_and_root() {
    struct Counted<'a> {
        source: SeekSource<Cursor<&'a [u8]>>,
        calls: [(u64, usize); 3],
        count: usize,
    }
    impl GigaFsReadAt for Counted<'_> {
        type Error = io::Error;

        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> io::Result<usize> {
            self.calls[self.count] = (offset, output.len());
            self.count += 1;
            self.source.read_at(offset, output)
        }
    }

    let image = root_fixture(&[]);
    let mut source = Counted { source: SeekSource(Cursor::new(image.as_slice())), calls: [(0, 0); 3], count: 0 };
    let mut reader = GigaFsImageReader::new(&mut source, image.len() as u64).unwrap();
    let mut short = [0x5a; 1];
    assert!(matches!(reader.inspect_root_directory(true, &mut short),
        Err(GigaFsReadAtError::Image(mrml_storage::GigaFsImageReadError::WrongBufferLength))));
    assert_eq!(short, [0x5a]);
    let root = reader.inspect_root_directory(true, &mut [0; DIRECTORY_METADATA_BYTES]).unwrap();
    assert_eq!(root.object().local(), 1);
    assert_eq!(root.parent(), None);
    assert_eq!(root.entry_count(), 0);
    assert_eq!(source.count, 3);
    assert_eq!(source.calls, [(0, mrml_storage::VOLUME_HEADER_BYTES), (4 * 4096, SUPERBLOCK_BYTES), (2 * 4096, DIRECTORY_METADATA_BYTES)]);
}


#[cfg(test)]
#[path = "gigafs_offline_fixture.rs"]
mod offline_fixture;

#[cfg(test)]
struct HostedImageRead<'a, const N: usize> {
    service: &'a mrml_storage::BlockService<1, 2>,
    image: &'a mrml_storage::OwnedOfflineImage<N>,
    guard: mrml_storage::OwnedOfflineRead<'a, N>,
    original: mrml_storage::BlockSessionHandle,
    owner: mrml_storage::StoragePrincipal,
    device: mrml_storage::BlockDeviceId,
    generation: u64,
    digest: [u8; 32],
}

#[cfg(test)]
struct HostedAdmittedImage<const N: usize> {
    service: mrml_storage::BlockService<1, 2>,
    image: mrml_storage::OwnedOfflineImage<N>,
    device: mrml_storage::BlockDeviceId,
    owner: mrml_storage::StoragePrincipal,
    original: mrml_storage::BlockSessionHandle,
    generation: u64,
    digest: [u8; 32],
    image_reads: std::cell::Cell<usize>,
}

#[cfg(test)]
impl<const N: usize> HostedImageRead<'_, N> {
    fn read_tail(&self, output: &mut [u8]) -> Result<(), ()> {
        self.read_tail_with_injected_error(output, false)
    }

    fn read_tail_with_injected_error(&self, output: &mut [u8], inject_error: bool) -> Result<(), ()> {
        use mrml_storage::{StorageObjectId, VolumeId};

        let result = (|| {
            if output.len() != 5
                || !self.service.session_descriptor(self.original, self.owner)
                    .is_ok_and(|current| current.id() == self.device)
            {
                return Err(());
            }
            let mut scratch = [0; offline_fixture::BLOCK];
            let object = StorageObjectId::new(
                VolumeId::new([7; 16]).unwrap(), offline_fixture::FILE_ID,
            ).unwrap();
            self.guard.with_recovered_file::<16, 16, 32, 16, _>(
                self.image, self.generation, self.digest, object, &mut scratch,
                |selected| {
                    let mut staged = [0; 5];
                    if inject_error {
                        selected.copy_bounded(
                            offline_fixture::LOGICAL_EOF - 5, &mut staged[..2],
                        ).map_err(|_| ())?;
                        return Err(());
                    }
                    selected.copy_bounded(
                        offline_fixture::LOGICAL_EOF - 5, &mut staged,
                    ).map_err(|_| ())?;
                    output.copy_from_slice(&staged);
                    Ok(())
                },
            ).map_err(|_| ())?
        })();
        if result.is_err() {
            output.fill(0);
        }
        result
    }
}

#[cfg(test)]
impl<const N: usize> HostedAdmittedImage<N> {
    fn new(bytes: [u8; N], digest: [u8; 32]) -> Self {
        use mrml_storage::{BlockDeviceDescriptor, BlockDeviceId, BlockRights, BlockService, StoragePrincipal};

        assert!(N.is_multiple_of(offline_fixture::BLOCK));
        let device = BlockDeviceId::new(47).unwrap();
        let owner = StoragePrincipal::new(83).unwrap();
        let descriptor = BlockDeviceDescriptor::new(
            device,
            offline_fixture::BLOCK as u32,
            (N / offline_fixture::BLOCK) as u64,
        ).unwrap();
        let mut service = BlockService::<1, 2>::new();
        service.register_device(descriptor).unwrap();
        let original = service.grant(device, owner, BlockRights::READ).unwrap();
        let image = mrml_storage::OwnedOfflineImage::new(bytes).unwrap_or_else(|_| panic!("bounded image"));
        Self { service, image, device, owner, original, generation: 1, digest, image_reads: std::cell::Cell::new(0) }
    }

    fn acquire(&self, offered: mrml_storage::BlockSessionHandle) -> Result<HostedImageRead<'_, N>, ()> {
        let descriptor = self.service.session_descriptor(offered, self.owner);
        if offered != self.original
            || !descriptor.is_ok_and(|current| current.id() == self.device
                && current.block_count() == (N / offline_fixture::BLOCK) as u64)
        {
            return Err(());
        }
        let guard = self.image.read_guard();
        if guard.generation() != self.generation {
            return Err(());
        }
        Ok(HostedImageRead {
            service: &self.service, image: &self.image, guard,
            original: self.original, owner: self.owner, device: self.device,
            generation: self.generation, digest: self.digest,
        })
    }

    fn read(&self, offered: mrml_storage::BlockSessionHandle, output: &mut [u8]) -> Result<(), ()> {
        let lease = match self.acquire(offered) {
            Ok(lease) => lease,
            Err(()) => {
                output.fill(0);
                return Err(());
            }
        };
        self.image_reads.set(self.image_reads.get() + 1);
        lease.read_tail(output)
    }
}

#[cfg(test)]
#[derive(Debug, Eq, PartialEq)]
enum HostedReadStatus {
    WrongOwnerOrGeneration,
    DestinationRefused,
    ReadFailed,
    Complete,
}

#[cfg(test)]
impl<const N: usize> HostedAdmittedImage<N> {
    // Private diagnostic for this fixture. A status never grants a session or bytes.
    fn describe_read(
        &self,
        offered: mrml_storage::BlockSessionHandle,
        output: &mut [u8],
        inject_read_error: bool,
    ) -> HostedReadStatus {
        let Ok(lease) = self.acquire(offered) else {
            output.fill(0);
            return HostedReadStatus::WrongOwnerOrGeneration;
        };
        if output.len() != 5 {
            let _ = lease.read_tail(output);
            return HostedReadStatus::DestinationRefused;
        }
        match lease.read_tail_with_injected_error(output, inject_read_error) {
            Ok(()) => HostedReadStatus::Complete,
            Err(()) => HostedReadStatus::ReadFailed,
        }
    }
}

#[test]
fn hosted_read_status_keeps_refusal_failure_and_complete_separate() {
    use mrml_storage::BlockRights;
    use offline_fixture::{BLOCK, hex, image};

    const BYTES: usize = 11 * BLOCK;
    let mut bytes = [0; BYTES];
    bytes.copy_from_slice(&image());
    let digest = hex("c8d571d19289a3d3b5117f6824236dc7bd8c61ee8f4c25c37e7c77f54a43f28e");
    let mut fixture = HostedAdmittedImage::new(bytes, digest);
    let peer = fixture.service.grant(fixture.device, fixture.owner, BlockRights::READ).unwrap();
    let mut output = [0xff; 5];
    assert_eq!(fixture.describe_read(peer, &mut output, false), HostedReadStatus::WrongOwnerOrGeneration);
    assert_eq!(output, [0; 5]);
    let mut short = [0xff; 4];
    assert_eq!(fixture.describe_read(fixture.original, &mut short, false), HostedReadStatus::DestinationRefused);
    assert_eq!(short, [0; 4]);
    assert_eq!(fixture.describe_read(fixture.original, &mut output, true), HostedReadStatus::ReadFailed);
    assert_eq!(output, [0; 5]);
    assert_eq!(fixture.describe_read(fixture.original, &mut output, false), HostedReadStatus::Complete);
    assert_eq!(output, [b'B'; 5]);
}

#[test]
fn hosted_original_session_withdrawal_cannot_substitute_equal_generation_peer() {
    use mrml_storage::BlockRights;
    use offline_fixture::{BLOCK, hex, image};

    const BYTES: usize = 11 * BLOCK;
    let mut bytes = [0; BYTES];
    bytes.copy_from_slice(&image());
    let digest = hex("c8d571d19289a3d3b5117f6824236dc7bd8c61ee8f4c25c37e7c77f54a43f28e");
    let mut fixture = HostedAdmittedImage::new(bytes, digest);
    let peer = fixture.service.grant(fixture.device, fixture.owner, BlockRights::READ).unwrap();
    let mut output = [0xff; 5];

    assert_eq!(fixture.read(fixture.original, &mut output), Ok(()));
    assert_eq!(output, [b'B'; 5]);
    assert_eq!(fixture.image_reads.get(), 1);
    fixture.service.revoke(fixture.original, fixture.owner).unwrap();
    assert!(fixture.service.session_descriptor(peer, fixture.owner).is_ok());
    assert_eq!(fixture.image.read_guard().generation(), 1);

    output.fill(0xff);
    assert_eq!(fixture.read(fixture.original, &mut output), Err(()));
    assert_eq!(output, [0; 5]);
    output.fill(0xff);
    assert_eq!(fixture.read(peer, &mut output), Err(()));
    assert_eq!(output, [0; 5]);
    assert_eq!(fixture.image_reads.get(), 1);
}

#[test]
fn hosted_read_error_releases_original_guard_for_fresh_acquisition() {
    use offline_fixture::{BLOCK, hex, image};

    const BYTES: usize = 11 * BLOCK;
    let mut bytes = [0; BYTES];
    bytes.copy_from_slice(&image());
    let digest = hex("c8d571d19289a3d3b5117f6824236dc7bd8c61ee8f4c25c37e7c77f54a43f28e");
    let mut fixture = HostedAdmittedImage::new(bytes, digest);
    let failed = fixture.acquire(fixture.original).unwrap();
    let mut output = [0xff; 5];
    assert_eq!(failed.read_tail_with_injected_error(&mut output, true), Err(()));
    assert_eq!(output, [0; 5]);
    drop(failed);

    let fresh = fixture.acquire(fixture.original).unwrap();
    assert_eq!(fresh.read_tail(&mut output), Ok(()));
    assert_eq!(output, [b'B'; 5]);
    drop(fresh);

    fixture.image.replace(bytes).unwrap();
    assert!(fixture.acquire(fixture.original).is_err());
}

#[test]
fn hosted_read_refuses_incomplete_output_without_consuming_original_lease() {
    use offline_fixture::{BLOCK, hex, image};

    const BYTES: usize = 11 * BLOCK;
    let mut bytes = [0; BYTES];
    bytes.copy_from_slice(&image());
    let digest = hex("c8d571d19289a3d3b5117f6824236dc7bd8c61ee8f4c25c37e7c77f54a43f28e");
    let fixture = HostedAdmittedImage::new(bytes, digest);
    let lease = fixture.acquire(fixture.original).unwrap();

    let mut short = [0xff; 4];
    assert_eq!(lease.read_tail(&mut short), Err(()));
    assert_eq!(short, [0; 4]);
    let mut empty = [];
    assert_eq!(lease.read_tail(&mut empty), Err(()));

    let mut exact = [0; 5];
    assert_eq!(lease.read_tail(&mut exact), Ok(()));
    assert_eq!(exact, [b'B'; 5]);
    drop(lease);

    exact.fill(0);
    assert_eq!(fixture.read(fixture.original, &mut exact), Ok(()));
    assert_eq!(exact, [b'B'; 5]);
}

#[test]
fn independent_hosted_views_keep_original_backing_until_both_end() {
    use offline_fixture::{BLOCK, hex, image};

    const BYTES: usize = 11 * BLOCK;
    let mut bytes = [0; BYTES];
    bytes.copy_from_slice(&image());
    let digest = hex("c8d571d19289a3d3b5117f6824236dc7bd8c61ee8f4c25c37e7c77f54a43f28e");
    let mut fixture = HostedAdmittedImage::new(bytes, digest);
    let first = fixture.acquire(fixture.original).unwrap();
    let second = fixture.acquire(fixture.original).unwrap();
    let mut failed_output = [0xff; 5];
    assert_eq!(first.read_tail_with_injected_error(&mut failed_output, true), Err(()));
    assert_eq!(failed_output, [0; 5]);
    drop(first);
    let mut second_output = [0; 5];
    assert_eq!(second.read_tail(&mut second_output), Ok(()));
    assert_eq!(second_output, [b'B'; 5]);
    drop(second);

    fixture.image.replace(bytes).unwrap();
    let mut stale_output = [0xff; 5];
    assert_eq!(fixture.read(fixture.original, &mut stale_output), Err(()));
    assert_eq!(stale_output, [0; 5]);
    assert_eq!(fixture.image_reads.get(), 0);
}

#[test]
fn admitted_hosted_session_reads_only_its_original_owned_image() {
    use mrml_storage::BlockRights;
    use offline_fixture::{BLOCK, hex, image};

    const BYTES: usize = 11 * BLOCK;
    let mut bytes = [0; BYTES];
    bytes.copy_from_slice(&image());
    let digest = hex("c8d571d19289a3d3b5117f6824236dc7bd8c61ee8f4c25c37e7c77f54a43f28e");
    let mut fixture = HostedAdmittedImage::new(bytes, digest);
    let foreign = fixture.service.grant(fixture.device, fixture.owner, BlockRights::READ).unwrap();
    let mut output = [0xff; 5];

    assert_eq!(fixture.read(foreign, &mut output), Err(()));
    assert_eq!(fixture.image_reads.get(), 0);
    assert_eq!(output, [0; 5]);
    assert_eq!(fixture.read(fixture.original, &mut output), Ok(()));
    assert_eq!(fixture.image_reads.get(), 1);
    assert_eq!(output, [b'B'; 5]);

    // Replacement with identical bytes is still a new retained generation.
    let mut replacement = [0; BYTES];
    replacement.copy_from_slice(&image());
    let lease = fixture.acquire(fixture.original).unwrap();
    let mut held = [0; 5];
    assert_eq!(lease.read_tail(&mut held), Ok(()));
    assert_eq!(held, [b'B'; 5]);
    drop(lease);
    fixture.image.replace(replacement).unwrap();
    output.fill(0xff);
    assert_eq!(fixture.read(fixture.original, &mut output), Err(()));
    assert_eq!(output, [0; 5]);
    assert_eq!(fixture.image_reads.get(), 1);

    // The independently pinned digest is checked before a file copy escapes.
    let original = HostedAdmittedImage::new(bytes, [0; 32]);
    output.fill(0xff);
    assert_eq!(original.read(original.original, &mut output), Err(()));
    assert_eq!(output, [0; 5]);
}

#[test]
fn offline_sparse_read_checks_empty_and_exact_eof_ranges() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use offline_fixture::{BLOCK, FILE_ID, LOGICAL_EOF, hex, image};

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let path = Path::new("target").join(format!("gigafs-offline-{}-{nonce}.img", std::process::id()));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut fixture = fs::OpenOptions::new().write(true).create_new(true).open(&path).unwrap();
    fixture.write_all(&image()).unwrap();
    drop(fixture);

    // SHA3-256 pinned independently over the complete generated fixture.
    let digest = hex("c8d571d19289a3d3b5117f6824236dc7bd8c61ee8f4c25c37e7c77f54a43f28e");
    let read = |offset, length, digest| {
        inspect(&path, true, Inspection::OfflineRead { digest, object: FILE_ID, offset, length })
    };
    let mut expected = vec![0; BLOCK + 7];
    expected[..2].fill(b'A');
    expected[BLOCK + 2..].fill(b'B');
    assert_eq!(read(BLOCK as u64 - 2, expected.len(), digest), Ok(expected));
    assert_eq!(read(BLOCK as u64, 0, digest), Ok(Vec::new()));
    assert_eq!(read(LOGICAL_EOF, 0, digest), Ok(Vec::new()));
    assert_eq!(read(LOGICAL_EOF + 1, 0, digest), Err("offline file read refused"));
    assert_eq!(read(LOGICAL_EOF - 1, 2, digest), Err("offline file read refused"));
    assert_eq!(read(LOGICAL_EOF, 0, [0; 32]), Err("image SHA3-256 does not match"));
}


#[test]
fn offline_read_zero_fills_a_trailing_hole_through_unaligned_eof() {
    use offline_fixture::{BLOCK, FILE_ID, LOGICAL_EOF, hex, trailing_hole_image};

    let bytes = trailing_hole_image();
    let digest = hex("28dfca0ea48d0bf66d095a0381dfd4cb3db7b75ec722c6700c0faf2859a0a305");
    let mut scratch = [0; BLOCK];
    let image = OfflineGigaFsImage::<16, 16>::open::<32, 16>(&bytes, digest, &mut scratch).unwrap();

    let mut boundary = [0xff; 4];
    assert_eq!(image.read_file(FILE_ID, BLOCK as u64 - 2, &mut boundary), Ok(4));
    assert_eq!(boundary, *b"AA\0\0");

    let mut tail = [0xff; 6];
    assert_eq!(image.read_file(FILE_ID, LOGICAL_EOF - 5, &mut tail[..5]), Ok(5));
    assert_eq!(tail, [0, 0, 0, 0, 0, 0xff]);

    tail.fill(0xff);
    assert!(image.read_file(FILE_ID, LOGICAL_EOF - 5, &mut tail).is_err());
    assert_eq!(tail, [0xff; 6]);
}

#[test]
fn offline_read_joins_adjacent_data_extents() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use offline_fixture::{BLOCK, FILE_ID, adjacent_data_image, hex};

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let path = Path::new("target").join(format!("gigafs-adjacent-{}-{nonce}.img", std::process::id()));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut fixture = fs::OpenOptions::new().write(true).create_new(true).open(&path).unwrap();
    fixture.write_all(&adjacent_data_image()).unwrap();
    drop(fixture);

    // Independently pinned with OpenSSL over the complete synthetic image.
    let digest = hex("769784693420685f8e7ed5980aa80b948e7a0a0b2c6eda7b54cd7b9b9878728f");
    let read = |offset, length| {
        inspect(&path, true, Inspection::OfflineRead { digest, object: FILE_ID, offset, length })
    };
    assert_eq!(read(BLOCK as u64 - 2, 4), Ok(b"AABB".to_vec()));
    assert_eq!(read(BLOCK as u64, 2), Ok(b"BB".to_vec()));
}

#[test]
fn offline_read_ends_a_wholly_sparse_range_at_the_next_data_extent() {
    use offline_fixture::{BLOCK, FILE_ID, hex, image};

    let bytes = image();
    let digest = hex("c8d571d19289a3d3b5117f6824236dc7bd8c61ee8f4c25c37e7c77f54a43f28e");
    let mut scratch = [0; BLOCK];
    let image = OfflineGigaFsImage::<16, 16>::open::<32, 16>(&bytes, digest, &mut scratch).unwrap();
    let data_start = 2 * BLOCK as u64;
    let mut output = [0xff; 4];

    assert_eq!(image.read_file(FILE_ID, data_start - 4, &mut output), Ok(4));
    assert_eq!(output, [0; 4]);
    assert_eq!(image.read_file(FILE_ID, data_start, &mut output), Ok(4));
    assert_eq!(output, *b"BBBB");
}

#[test]
fn owned_offline_provider_keeps_one_generation_through_recovery_and_copy() {
    use mrml_storage::{OwnedOfflineImage, OwnedOfflineReadError};
    use offline_fixture::{BLOCK, FILE_ID, LOGICAL_EOF, hex, image, trailing_hole_image};

    const BYTES: usize = 11 * BLOCK;
    let mut original = [0; BYTES];
    original.copy_from_slice(&image());
    let mut provider = OwnedOfflineImage::new(original).unwrap_or_else(|_| panic!("bounded image"));
    let mut identical = [0; BYTES];
    identical.copy_from_slice(&image());
    let other = OwnedOfflineImage::new(identical).unwrap_or_else(|_| panic!("bounded image"));
    let first_digest = hex("c8d571d19289a3d3b5117f6824236dc7bd8c61ee8f4c25c37e7c77f54a43f28e");
    let second_digest = hex("28dfca0ea48d0bf66d095a0381dfd4cb3db7b75ec722c6700c0faf2859a0a305");
    let mut scratch = [0; BLOCK];
    let mut bytes = [0xff; 5];

    {
        let guard = provider.read_guard();
        assert_eq!(guard.generation(), 1);
        assert!(matches!(
            guard.open_recovered::<16, 16, 32, 16>(&other, 1, first_digest, &mut scratch),
            Err(OwnedOfflineReadError::WrongProvider)
        ));
        assert!(matches!(
            guard.open_recovered::<16, 16, 32, 16>(&provider, 2, first_digest, &mut scratch),
            Err(OwnedOfflineReadError::WrongGeneration)
        ));
        let recovered = guard.open_recovered::<16, 16, 32, 16>(
            &provider, 1, first_digest, &mut scratch,
        ).unwrap_or_else(|_| panic!("original owned image must recover"));
        assert_eq!(recovered.read_file(FILE_ID, LOGICAL_EOF - 5, &mut bytes), Ok(5));
        assert_eq!(bytes, [b'B'; 5]);
    }

    let mut replacement = [0; BYTES];
    replacement.copy_from_slice(&trailing_hole_image());
    provider.replace(replacement).unwrap_or_else(|_| panic!("generation advances"));
    let next = provider.read_guard();
    assert_eq!(next.generation(), 2);
    assert!(matches!(
        next.open_recovered::<16, 16, 32, 16>(&provider, 1, first_digest, &mut scratch),
        Err(OwnedOfflineReadError::WrongGeneration)
    ));
    assert!(matches!(
        next.open_recovered::<16, 16, 32, 16>(&provider, 2, first_digest, &mut scratch),
        Err(OwnedOfflineReadError::Image(mrml_storage::OfflineImageError::WrongDigest))
    ));
    let recovered = next.open_recovered::<16, 16, 32, 16>(
        &provider, 2, second_digest, &mut scratch,
    ).unwrap_or_else(|_| panic!("replacement owned image must recover"));
    bytes.fill(0xff);
    assert_eq!(recovered.read_file(FILE_ID, LOGICAL_EOF - 5, &mut bytes), Ok(5));
    assert_eq!(bytes, [0; 5]);
}

#[test]
fn owned_offline_selected_file_keeps_state_and_copy_in_one_borrow() {
    use mrml_storage::{OwnedOfflineImage, OwnedOfflineReadError, StorageObjectId, VolumeId};
    use offline_fixture::{BLOCK, FILE_ID, LOGICAL_EOF, hex, image};

    const BYTES: usize = 11 * BLOCK;
    let mut bytes = [0; BYTES];
    bytes.copy_from_slice(&image());
    let provider = OwnedOfflineImage::new(bytes).unwrap_or_else(|_| panic!("bounded image"));
    let guard = provider.read_guard();
    let digest = hex("c8d571d19289a3d3b5117f6824236dc7bd8c61ee8f4c25c37e7c77f54a43f28e");
    let volume = VolumeId::new([7; 16]).unwrap();
    let object = StorageObjectId::new(volume, FILE_ID).unwrap();
    let mut scratch = [0; BLOCK];
    let observed = guard.with_recovered_file::<16, 16, 32, 16, _>(
        &provider, guard.generation(), digest, object, &mut scratch, |selected| {
            assert_eq!(selected.file_state().object(), object);
            assert_eq!(selected.file_state().generation(), 3);
            assert_eq!(selected.root_generation(), 5);
            let mut output = [0xff; 5];
            assert_eq!(selected.copy_bounded(LOGICAL_EOF - 5, &mut output), Ok(5));
            assert_eq!(output, [b'B'; 5]);
            output.fill(0xff);
            assert!(selected.copy_bounded(LOGICAL_EOF - 4, &mut output).is_err());
            assert_eq!(output, [0; 5]);
        },
    );
    assert_eq!(observed, Ok(()));

    let missing = StorageObjectId::new(volume, FILE_ID + 1).unwrap();
    let mut visited = false;
    assert_eq!(
        guard.with_recovered_file::<16, 16, 32, 16, _>(
            &provider, guard.generation(), digest, missing, &mut scratch,
            |_| visited = true,
        ),
        Err(OwnedOfflineReadError::MissingFile)
    );
    assert!(!visited);
}

#[test]
fn root_entries_report_encoded_order_and_enforce_the_eight_row_limit() {
    use mrml_storage::{DirectoryEntry, StorageName, StorageObjectId, StorageObjectKind, VolumeId};

    let volume = VolumeId::new([42; 16]).unwrap();
    let rows = [
        ("zulu", 9, StorageObjectKind::File),
        ("alpha", 3, StorageObjectKind::Directory),
        ("mike", 7, StorageObjectKind::File),
        ("bravo", 2, StorageObjectKind::File),
        ("hotel", 8, StorageObjectKind::Directory),
        ("echo", 5, StorageObjectKind::File),
        ("delta", 4, StorageObjectKind::File),
        ("foxtrot", 6, StorageObjectKind::File),
        ("golf", 10, StorageObjectKind::File),
    ].map(|(name, id, kind)| {
        DirectoryEntry::new(
            StorageName::new(name).unwrap(), StorageObjectId::new(volume, id).unwrap(), kind, 2,
        ).unwrap()
    });

    let expected = b"root copy=primary entries=8\n\
entry=0 object=9 kind=File\n\
entry=1 object=3 kind=Directory\n\
entry=2 object=7 kind=File\n\
entry=3 object=2 kind=File\n\
entry=4 object=8 kind=Directory\n\
entry=5 object=5 kind=File\n\
entry=6 object=4 kind=File\n\
entry=7 object=6 kind=File\n";
    let dir = Path::new("target").join(format!("gigafs-root-entries-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    for (count, wanted) in [
        (0, Ok(b"root copy=primary entries=0\n".as_slice())),
        (4, Ok(b"root copy=primary entries=4\nentry=0 object=9 kind=File\nentry=1 object=3 kind=Directory\nentry=2 object=7 kind=File\nentry=3 object=2 kind=File\n".as_slice())),
        (8, Ok(expected.as_slice())),
        (9, Err("root directory entry limit exceeded")),
    ] {
        let path = dir.join(format!("{count}.img"));
        fs::write(&path, root_fixture(&rows[..count])).unwrap();
        for memory in [false, true] {
            assert_eq!(
                inspect(&path, memory, Inspection::Entries(false)),
                wanted.map(<[u8]>::to_vec),
            );
        }
        println!("fixture={}", path.display());
    }
}

#[test]
fn root_report_uses_the_explicit_copy_with_its_own_root() {
    use mrml_storage::{DirectoryMetadata, MetadataPointer, StorageObjectId, Superblock, VolumeHeader, VolumeId, VOLUME_HEADER_BYTES};

    const BLOCK: usize = 4096;
    let volume = VolumeId::new([42; 16]).unwrap();
    let header = VolumeHeader::new(volume, BLOCK as u32, 8, 1, 4).unwrap();
    let pointer = |block| MetadataPointer::new(block, 1).unwrap();
    let mut image = [0; 8 * BLOCK];
    header.encode((&mut image[..VOLUME_HEADER_BYTES]).try_into().unwrap());
    for (slot, generation, id, metadata, entries) in [(1, 5, 1, 2, 3), (4, 3, 8, 5, 6)] {
        let root = StorageObjectId::new(volume, id).unwrap();
        Superblock::new(header, generation, generation - 1, root, pointer(metadata), pointer(7))
            .unwrap()
            .encode((&mut image[slot * BLOCK..][..SUPERBLOCK_BYTES]).try_into().unwrap());
        DirectoryMetadata::new(header, root, generation, None, 0, pointer(entries))
            .unwrap()
            .encode((&mut image[metadata as usize * BLOCK..][..DIRECTORY_METADATA_BYTES]).try_into().unwrap());
    }
    let path = Path::new("target").join(format!("gigafs-root-copies-{}.img", std::process::id()));
    fs::write(&path, image).unwrap();
    assert_eq!(inspect(&path, false, Inspection::Root(false)), Ok(b"root copy=primary object=1 generation=5 entries=0\n".to_vec()));
    assert_eq!(inspect(&path, false, Inspection::Root(true)), Ok(b"root copy=secondary object=8 generation=3 entries=0\n".to_vec()));
    println!("fixture={}", path.display());
}

#[test]
fn offline_read_parser_enforces_cap_on_a_long_enough_file() {
    let image = offline_fixture::range_cap_image();
    let path = Path::new("target").join(format!("gigafs-range-cap-{}.img", std::process::id()));
    fs::write(&path, &image).unwrap();
    let mut sha3 = Sha3_256::new();
    sha3.update(&image);
    let digest: String = sha3.finalize().iter().map(|byte| format!("{byte:02x}")).collect();
    let operands = |length: &str| {
        [digest.as_str(), "7", "0", length, "synthetic.img"].map(std::ffi::OsString::from)
    };
    let accepted = offline_inspection(&operands("65536")).unwrap();
    let mut expected = vec![0; 65536];
    expected[..offline_fixture::BLOCK].fill(b'A');
    assert_eq!(inspect(&path, true, accepted), Ok(expected));
    assert!(offline_inspection(&operands("65537")).is_none());
    println!("fixture={}", path.display());
}

#[cfg(test)]
fn read_single_file_fixture_payload(input: impl Read) -> io::Result<Vec<u8>> {
    let mut payload = Vec::new();
    input.take((offline_fixture::BLOCK + 1) as u64).read_to_end(&mut payload)?;
    if payload.is_empty() || payload.len() > offline_fixture::BLOCK {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected one nonempty block or less"));
    }
    Ok(payload)
}

#[test]
fn single_file_fixture_writer_bounds_payload_before_creation() {
    let exact = vec![0x35; offline_fixture::BLOCK];
    let mut oversized = exact.clone();
    oversized.extend_from_slice(&[0x71, 0x72]);
    assert_eq!(read_single_file_fixture_payload(Cursor::new(&exact)).unwrap(), exact);
    let mut input = Cursor::new(oversized);
    assert_eq!(
        read_single_file_fixture_payload(&mut input).unwrap_err().kind(),
        io::ErrorKind::InvalidData,
    );
    assert_eq!(input.position(), (offline_fixture::BLOCK + 1) as u64);
    assert_eq!(
        read_single_file_fixture_payload(io::empty()).unwrap_err().kind(),
        io::ErrorKind::InvalidData,
    );
}

#[test]
#[ignore = "explicit disposable image writer: provide target/gigafs-single-file/payload.bin"]
fn write_single_file_offline_image() {
    let root = env::current_dir().unwrap().canonicalize().unwrap();
    let directory = root.join("target").join("gigafs-single-file");
    assert_eq!(directory.canonicalize().unwrap(), directory);
    let input = directory.join("payload.bin");
    assert!(fs::symlink_metadata(&input).unwrap().is_file());
    let file = fs::File::open(input).unwrap();
    assert!(file.metadata().unwrap().is_file());
    let payload = read_single_file_fixture_payload(file).unwrap();

    let image = offline_fixture::single_file_image(&payload);
    let output = directory.join("candidate.img");
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&output).unwrap();
    file.write_all(&image).unwrap();
    file.sync_all().unwrap();
    println!("{}", output.display());
}

#[test]
fn pinned_root_selects_only_exact_name_and_kind() {
    use mrml_storage::{DirectoryEntry, StorageName, StorageObjectId, StorageObjectKind, VolumeId};

    let volume = VolumeId::new([42; 16]).unwrap();
    let names = ["candidate.bin", "candidate.bak"].map(|name| StorageName::new(name).unwrap());
    let objects = [7, 8].map(|local| StorageObjectId::new(volume, local).unwrap());
    let rows = std::array::from_fn::<_, 2, _>(|index| {
        DirectoryEntry::new(names[index], objects[index], StorageObjectKind::File, 2).unwrap()
    });
    let bytes = root_fixture(&rows);
    let pin = Sha3_256::digest(&bytes);

    assert_eq!(select_pinned_root(&bytes, pin, names[0], StorageObjectKind::File), Ok(objects[0]));
    assert_eq!(select_pinned_root(&bytes, pin, names[1], StorageObjectKind::File), Ok(objects[1]));
    assert_eq!(
        select_pinned_root(&bytes, pin, StorageName::new("Candidate.bin").unwrap(), StorageObjectKind::File),
        Err("exact name absent"),
    );
    assert_eq!(
        select_pinned_root(&bytes, pin, names[0], StorageObjectKind::Directory),
        Err("name is ambiguous or kind differs"),
    );
    assert_eq!(
        select_pinned_root(&bytes, [0; 32], names[0], StorageObjectKind::File),
        Err("snapshot digest differs"),
    );
}

#[cfg(test)]
fn select_pinned_root(
    snapshot: &[u8],
    expected_digest: [u8; 32],
    name: mrml_storage::StorageName,
    kind: mrml_storage::StorageObjectKind,
) -> Result<mrml_storage::StorageObjectId, &'static str> {
    if Sha3_256::digest(snapshot) != expected_digest {
        return Err("snapshot digest differs");
    }
    let mut source = SeekSource(Cursor::new(snapshot));
    let mut reader = GigaFsImageReader::new(&mut source, snapshot.len() as u64)
        .map_err(|_| "invalid snapshot")?;
    let mut scratch = [0; 4096];
    let entries = reader.inspect_root_entries::<2>(false, &mut scratch)
        .map_err(|_| "invalid pinned root")?;
    let state = entries.state();
    let mut matches = (0..state.len()).filter_map(|index| state.entry(index))
        .filter(|entry| entry.name() == name);
    let entry = matches.next().ok_or("exact name absent")?;
    if matches.next().is_some() || entry.kind() != kind {
        return Err("name is ambiguous or kind differs");
    }
    Ok(entry.object())
}

#[test]
fn selected_pinned_name_reads_exact_recovered_file() {
    use mrml_storage::{OfflineGigaFsImage, StorageName, StorageObjectKind};

    let bytes = offline_fixture::two_named_files_image();
    let pin = offline_fixture::hex("bdb626fd0c4015c213b4c3a6fb10f8329b34790415afa39e8aea8f67033bf437");
    let mut scratch = [0; 13 * offline_fixture::BLOCK];
    let image = OfflineGigaFsImage::<16, 16>::open::<32, 16>(&bytes, pin, &mut scratch).unwrap();

    let mut ids = [0; 2];
    let fixtures: [(&str, &[u8; 7]); 2] = [
        ("candidate.bin", b"chosen!"),
        ("candidate.bak", b"sibling"),
    ];
    for (index, (name, expected)) in fixtures.into_iter().enumerate() {
        let selected = select_pinned_root(
            &bytes, pin, StorageName::new(name).unwrap(), StorageObjectKind::File,
        ).unwrap();
        ids[index] = selected.local();
        let mut output = [0; 7];
        assert_eq!(image.read_file(selected.local(), 0, &mut output).unwrap(), output.len());
        assert_eq!(&output, expected);
    }
    assert_ne!(ids[0], ids[1]);
    println!("image bytes={} sha3-256={pin:02x?}; selected={ids:?}; payloads=chosen!,sibling", bytes.len());
}

#[test]
#[ignore = "requires the retained synthetic pair.img and missing-release.img fixtures"]
fn offline_boot_pair_receipt_matches_pinned_image_and_refuses_incomplete_results() {
    let directory = Path::new("target/gigafs-boot-pair-fixtures");
    let pair = directory.join("pair.img");
    let digest = offline_fixture::hex(
        "208ca460558defcf602cd9ab7fe5bfc4549bdf267cb15ccf828e781dfa62faa4",
    );
    let legacy = concat!(
        "boot-pair root_generation=5 verification=bytes-only\n",
        "file name=KERNEL.mrp object=7 generation=3 bytes=15 sha3-256=",
        "97baa70f3bf6605a62361acad7441e5f3256f6529cedf7f894a49ab595cef3dd\n",
        "file name=SYSTEM.mrs object=8 generation=3 bytes=16 sha3-256=",
        "2b4a4d2e80735ef5dc874da1af26fdbe1e6d12880058acf13f30c9d615e359cc\n",
    );
    let receipt = concat!(
        "image_bytes=53248 image_sha3_256=",
        "208ca460558defcf602cd9ab7fe5bfc4549bdf267cb15ccf828e781dfa62faa4\n",
    );
    let run = |path: &Path, digest, receipt| {
        inspect(path, true, Inspection::OfflineBootPair { digest, receipt })
    };
    assert_eq!(run(&pair, digest, false).unwrap().as_slice(), legacy.as_bytes());
    assert_eq!(
        run(&pair, digest, true).unwrap().as_slice(),
        [receipt, legacy].concat().as_bytes(),
    );
    assert_eq!(run(&pair, [0; 32], true), Err("image SHA3-256 does not match"));
    let missing_digest = offline_fixture::hex(
        "310d71be4e885d0356196e8fc20a4c1cb49a0bdba4c8ed24fd273302fd907bca",
    );
    assert_eq!(
        run(&directory.join("missing-release.img"), missing_digest, true),
        Err("exact root boot pair is absent"),
    );
}

#[test]
fn boot_inventory_error_messages_are_stable() {
    #[cfg(target_os = "linux")]
    assert_eq!(
        BootInventoryError::CheckedOpenRefused.message(),
        "cannot open regular image in directory",
    );
    assert_eq!(BootInventoryError::DigestMismatch.message(), "image SHA3-256 does not match");
    assert_eq!(BootInventoryError::AbsentRootPair.message(), "exact root boot pair is absent");
}

// With the Oracle panic-abort harness, run this stdin-fed selector alone:
// -Z unstable-options --force-run-in-process --ignored --exact supplied_boot_volume_snapshots_share_inventory_contract
// Send the raw positive image, then the raw kernel-only image, 2,494,464
// bytes each, then close stdin for EOF. The default test subprocess drops stdin.
#[test]
#[ignore = "supply the retained positive image followed by the kernel-only image on stdin"]
fn supplied_boot_volume_snapshots_share_inventory_contract() {
    let mut input = io::stdin().lock();
    let mut snapshot = vec![0; BOOT_VOLUME_SNAPSHOT_BYTES];
    input.read_exact(&mut snapshot).unwrap();
    let positive_pin = offline_fixture::hex(
        "f7b1885c0685183886bf78fcd0b5237eeea30bcfe225d6c54e424077535f175c",
    );
    assert_eq!(
        report_boot_volume_snapshot(&snapshot, positive_pin, None).unwrap(),
        RETAINED_BOOT_VOLUME_INVENTORY,
    );

    input.read_exact(&mut snapshot).unwrap();
    assert_eq!(input.read(&mut [0]).unwrap(), 0);
    let kernel_only_pin = offline_fixture::hex(
        "51163c19b0b79555a6bf466ad8b09bb4d583ee0ea04e74502cf51843e340cb42",
    );
    assert_eq!(
        report_boot_volume_snapshot(&snapshot, kernel_only_pin, None),
        Err(BootInventoryError::AbsentRootPair),
    );
}

#[cfg(test)]
const RETAINED_BOOT_VOLUME_INVENTORY: &[u8] = concat!(
    "image_bytes=2494464 image_sha3_256=f7b1885c0685183886bf78fcd0b5237eeea30bcfe225d6c54e424077535f175c\n",
    "boot-pair root_generation=5 verification=bytes-only\n",
    "file name=KERNEL.mrp object=7 generation=3 bytes=2346054 sha3-256=df31639fc996ed9782bb6d751bb3dad3dafb2e463a977fb1d39494478767445e\n",
    "file name=SYSTEM.mrs object=8 generation=3 bytes=98816 sha3-256=dae8b462176c55486c85c522fed60a6d0e4c7d94f5e2555d804c0e578d6accb4\n",
).as_bytes();

#[test]
#[ignore = "feed exactly one retained positive rehearsal image on binary stdin"]
fn boot_volume_stream_accepts_fragmented_rehearsal_image() {
    // Use --force-run-in-process for the Windows panic-abort harness.
    // A fragment smaller than a filesystem block makes reads cross block boundaries.
    struct Fragmented<R> {
        input: R,
        bytes: usize,
        eof_reads: usize,
    }

    impl<R: Read> Read for Fragmented<R> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let limit = output.len().min(4093);
            let count = self.input.read(&mut output[..limit])?;
            self.bytes += count;
            if count == 0 && limit != 0 {
                assert_eq!(output.len(), 1);
                self.eof_reads += 1;
            }
            Ok(count)
        }
    }

    let mut stream = Fragmented { input: io::stdin().lock(), bytes: 0, eof_reads: 0 };
    let pin = offline_fixture::hex(
        "f7b1885c0685183886bf78fcd0b5237eeea30bcfe225d6c54e424077535f175c",
    );
    let inventory = inspect_boot_volume_stream(&mut stream, pin, None).unwrap();
    assert_eq!(inventory, RETAINED_BOOT_VOLUME_INVENTORY);
    assert_eq!(stream.bytes, BOOT_VOLUME_SNAPSHOT_BYTES);
    assert_eq!(stream.eof_reads, 1);
}


#[test]
#[ignore = "feed one retained positive rehearsal image on binary stdin"]
fn boot_volume_stream_compares_opt_in_member_pins() {
    // Use --force-run-in-process with the hosted panic-abort harness.
    let mut snapshot = vec![0; BOOT_VOLUME_SNAPSHOT_BYTES];
    let mut input = io::stdin().lock();
    input.read_exact(&mut snapshot).unwrap();
    assert_eq!(input.read(&mut [0]).unwrap(), 0);

    let image_pin = offline_fixture::hex(
        "f7b1885c0685183886bf78fcd0b5237eeea30bcfe225d6c54e424077535f175c",
    );
    let pins = [
        offline_fixture::hex("df31639fc996ed9782bb6d751bb3dad3dafb2e463a977fb1d39494478767445e"),
        offline_fixture::hex("dae8b462176c55486c85c522fed60a6d0e4c7d94f5e2555d804c0e578d6accb4"),
    ];
    for expected in [None, Some(pins)] {
        assert_eq!(
            inspect_boot_volume_stream(Cursor::new(&snapshot), image_pin, expected).unwrap(),
            RETAINED_BOOT_VOLUME_INVENTORY,
        );
    }
    for (index, message) in [
        "KERNEL.mrp SHA3-256 does not match",
        "SYSTEM.mrs SHA3-256 does not match",
    ].into_iter().enumerate() {
        let mut wrong = pins;
        wrong[index][0] ^= 1;
        assert_eq!(
            inspect_boot_volume_stream(Cursor::new(&snapshot), image_pin, Some(wrong)),
            Err(BootInventoryError::Other(message)),
        );
    }
}

#[test]
fn proposed_boot_volume_stream_requires_exact_frame_before_recovery() {
    let mut inert = vec![0; BOOT_VOLUME_SNAPSHOT_BYTES + 2];
    let mut pin = Sha3_256::digest(&inert[..BOOT_VOLUME_SNAPSHOT_BYTES]);
    pin[0] ^= 1;
    assert_eq!(
        inspect_boot_volume_stream(Cursor::new(&inert[..BOOT_VOLUME_SNAPSHOT_BYTES - 1]), pin, None),
        Err(BootInventoryError::Other("short boot-volume image read; expected exactly 2494464 raw bytes on stdin")),
    );
    let mut oversized = Cursor::new(inert.as_slice());
    assert_eq!(
        inspect_boot_volume_stream(&mut oversized, pin, None),
        Err(BootInventoryError::Other("trailing bytes after boot-volume image")),
    );
    assert_eq!(oversized.position(), (BOOT_VOLUME_SNAPSHOT_BYTES + 1) as u64);
    inert.truncate(BOOT_VOLUME_SNAPSHOT_BYTES);
    assert_eq!(
        inspect_boot_volume_stream(Cursor::new(inert), pin, None),
        Err(BootInventoryError::DigestMismatch),
    );
}

#[test]
fn boot_volume_snapshot_stops_on_short_read() {
    struct Short;
    impl GigaFsReadAt for Short {
        type Error = ();

        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, Self::Error> {
            assert_eq!(offset, 0);
            assert_eq!(output.len(), 4096);
            Ok(output.len() - 1)
        }
    }

    let mut bytes = vec![0; BOOT_VOLUME_SNAPSHOT_BYTES];
    assert_eq!(
        read_boot_volume_snapshot(&mut Short, &mut bytes),
        Err("short boot-volume image read"),
    );
}

#[test]
#[cfg(target_os = "linux")]
fn offline_boot_volume_rejects_a_directory_operand_before_inventory() {
    // The repository test runner starts at the workspace root. Use an
    // existing ordinary directory so this case needs no image or device.
    assert!(Path::new("packages").is_dir());
    let operands = [
        std::ffi::OsString::from("0".repeat(64)),
        std::ffi::OsString::from("packages"),
    ];
    assert_eq!(
        boot_volume_command(&operands),
        Err(BootInventoryError::CheckedOpenRefused),
    );
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "requires the retained regular boot-volume image"]
fn offline_boot_volume_reports_only_a_verified_pair() {
    let directory = env::current_dir().unwrap().join("target/gigafs-bounded-extents");
    let path = directory.join("fixture.img");
    let pin = offline_fixture::hex(
        "f7b1885c0685183886bf78fcd0b5237eeea30bcfe225d6c54e424077535f175c",
    );
    assert_eq!(
        inspect_boot_volume(&directory, OsStr::new("fixture.img"), pin).unwrap().as_slice(),
        RETAINED_BOOT_VOLUME_INVENTORY,
    );
    assert_eq!(
        inspect_boot_volume(&directory, OsStr::new("fixture.img"), [0; 32]),
        Err(BootInventoryError::DigestMismatch),
    );
    assert_eq!(
        inspect(&path, true, Inspection::OfflineBootPair { digest: pin, receipt: true }),
        Err("input exceeds 1 MiB"),
    );
}

#[test]
#[cfg(not(target_os = "linux"))]
fn offline_boot_volume_without_scoped_opener_refuses() {
    let operands = [
        std::ffi::OsString::from("0".repeat(64)),
        std::ffi::OsString::from("fixture.img"),
    ];
    assert_eq!(
        boot_volume_command(&operands),
        Err(BootInventoryError::Other("offline boot-volume inventory requires a checked directory-relative file opener")),
    );
}
