//! Private, offline extraction from the single reviewed NVIDIA Linux installer.
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[path = "../../../libraries/crypto/src/sha256.rs"]
mod sha256;
use sha256::Sha256;
#[path = "nvidia_firmware_windows.rs"]
mod windows;

#[path = "nvidia_firmware_input.rs"]
mod input;

pub(super) const USAGE: &str = "mrml firmware extract-nvidia INSTALLER.run NEW_DIRECTORY | mrml firmware check-nvidia-pair rtx-5070-ti DIRECTORY";
const VERSION: &str = "620.73.04";
const SOURCE: &str =
    "https://download.nvidia.com/XFree86/Linux-x86_64/620.73.04/NVIDIA-Linux-x86_64-620.73.04.run";
const ARCHIVE_SHA: &str = "b5f2e2d5da8435b32539304015b89bf7eb22fe0aec8cd6905b7a6e8a9f9b8f1b";

struct Member {
    archive: &'static str,
    output: &'static str,
    size: usize,
    sha256: &'static str,
}
const GA10X_RUNTIME: Member = Member {
    archive: "firmware/gsp_ga10x.bin",
    output: "gsp_ga10x.bin",
    size: 18_278_552,
    sha256: "db14c665049472a75bc2f1f1ba8f96345da76188aa9debc287c694445a3f19f2",
};
const TU10X_RUNTIME: Member = Member {
    archive: "firmware/gsp_tu10x.bin",
    output: "gsp_tu10x.bin",
    size: 16_700_304,
    sha256: "29e794f2826c441390a24d92b65476e18000e256a036b075a98b14002fc4693d",
};
const GA10X_MICROCODE: Member = Member {
    archive: "firmware/ucodes_ga10x.bin",
    output: "ucodes_ga10x.bin",
    size: 56_128_512,
    sha256: "bbd68cb1b51f074e2d91107ed3dd10e813bbeadc6947859690f92331625cf58c",
};
const TU10X_MICROCODE: Member = Member {
    archive: "firmware/ucodes_tu10x.bin",
    output: "ucodes_tu10x.bin",
    size: 12_532_480,
    sha256: "ea49202bbab8edd513d532d6b6c5ca1d88475311fb224e0ac9bdba61035060b5",
};
const LICENSE: Member = Member {
    archive: "LICENSE",
    output: "LICENSE",
    size: 22_653,
    sha256: "c692fb14ad4f499c6aee1b9e144e6905148c420e6225b17cb2937366c1e507ad",
};
const MEMBERS: [Member; 5] = [
    GA10X_RUNTIME,
    TU10X_RUNTIME,
    GA10X_MICROCODE,
    TU10X_MICROCODE,
    LICENSE,
];
// USTAR member headers and padded contents, two end blocks, then optional
// padding to the inbox reader's 10 KiB record boundary.
fn projection_limit() -> usize {
    let entries: usize = MEMBERS
        .iter()
        .map(|m| 512 + m.size.next_multiple_of(512))
        .sum();
    (entries + 1024).next_multiple_of(10 * 1024)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(result, "{byte:02x}").expect("writing to String");
    }
    result
}

pub(super) fn command(args: &[String]) -> Result<(), String> {
    match args {
        [help] if matches!(help.as_str(), "help" | "--help" | "-h") => {
            println!("{USAGE}");
            Ok(())
        }
        [action, input, output] if action == "extract-nvidia" => {
            extract(Path::new(input), Path::new(output))
                .map_err(|e| format!("NVIDIA firmware: {e}"))?;
            println!("Verified NVIDIA {VERSION} firmware and license saved to {output}");
            Ok(())
        }
        [action, target, directory] if action == "check-nvidia-pair" => {
            input::check(target, Path::new(directory))
                .map_err(|e| format!("NVIDIA firmware input: {e}"))
        }
        _ => Err(USAGE.into()),
    }
}

fn extract(input: &Path, output: &Path) -> io::Result<()> {
    let input = windows::local_path(input)?;
    let output = windows::local_path(output)?;
    if !fs::symlink_metadata(&input)?.is_file() {
        return Err(invalid("installer must be a regular local file"));
    }
    match fs::symlink_metadata(&output) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "choose a new output directory",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut file = File::open(input)?;
    const SIZE: usize = 549_727_763;
    if file.metadata()?.len() != SIZE as u64 {
        return Err(invalid("wrong size for the pinned NVIDIA installer"));
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(SIZE).map_err(io::Error::other)?;
    bytes.resize(SIZE, 0);
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0])? != 0 {
        return Err(invalid("installer changed length while reading"));
    }
    // The selected bytes are immutable from this point. Never reopen the input.
    let payload = verified_payload(&bytes, ARCHIVE_SHA, 160_500)?;
    let projection = project(payload)?;
    let selected = members(&projection, &MEMBERS)?;
    publish(&output, &selected, provenance().as_bytes())
}

fn provenance() -> String {
    let mut record = format!(
        "release={VERSION}\ninstaller={SOURCE}\nchecksum_source={SOURCE}.sha256sum\ninstaller_sha256={ARCHIVE_SHA}\nverification=pinned whole-file SHA-256 from NVIDIA HTTPS release listing\n"
    );
    for m in &MEMBERS {
        record.push_str(&format!(
            "{} {} {} {}\n",
            m.sha256, m.size, m.archive, m.output
        ));
    }
    record
}

fn verified_payload<'a>(bytes: &'a [u8], expected: &str, offset: usize) -> io::Result<&'a [u8]> {
    if digest(bytes) != expected {
        return Err(invalid("whole-installer SHA-256 mismatch"));
    }
    let payload = bytes
        .get(offset..)
        .ok_or_else(|| invalid("missing payload"))?;
    // One checksum-bearing RFC 8878 frame, no dictionary/size field, 128 MiB window.
    if !payload.starts_with(&[0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x88]) {
        return Err(invalid("unsupported NVIDIA payload profile"));
    }
    let mut rest = &payload[6..];
    // Each block can expand to at most 128 KiB. Upper bound is 1,966,080,000 bytes.
    for _ in 0..15_000 {
        let h = rest
            .get(..3)
            .ok_or_else(|| invalid("truncated block header"))?;
        let header = u32::from_le_bytes([h[0], h[1], h[2], 0]);
        let size = (header >> 3) as usize;
        let kind = (header >> 1) & 3;
        if kind == 3 || size > 128 * 1024 {
            return Err(invalid("unsupported Zstandard block"));
        }
        let stored = if kind == 1 { 1 } else { size };
        rest = rest
            .get(3 + stored..)
            .ok_or_else(|| invalid("truncated Zstandard block"))?;
        if header & 1 != 0 {
            if rest.len() != 4 {
                return Err(invalid("missing checksum or trailing frame data"));
            }
            return Ok(payload);
        }
    }
    Err(invalid("archive expansion budget exceeded"))
}

// Use Windows' inbox archive reader solely as a pipe-to-pipe format converter.
// It never receives an input or output pathname, or a command from the archive.
fn project(payload: &[u8]) -> io::Result<Vec<u8>> {
    let limit = projection_limit();
    let system = windows::system_directory()?;
    let mut command = Command::new(system.join("tar.exe"));
    command
        .current_dir(&system)
        .env_clear()
        .args(["-cf", "-", "--format", "ustar"]);
    for m in &MEMBERS {
        command.args(["--include", m.archive]);
    }
    let mut child = command
        .arg("@-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    std::thread::scope(|scope| {
        let feed = scope.spawn(move || stdin.write_all(payload));
        let mut bytes = Vec::new();
        let result = stdout.take((limit + 1) as u64).read_to_end(&mut bytes);
        if result.is_err() || bytes.len() > limit {
            let _ = child.kill();
        }
        let status = child.wait()?;
        let written = feed
            .join()
            .map_err(|_| io::Error::other("archive input worker failed"))?;
        result?;
        if bytes.len() > limit {
            return Err(invalid("archive projection exceeds limit"));
        }
        if !status.success() {
            return Err(invalid(
                "Windows tar could not read the pinned Zstandard archive",
            ));
        }
        written?;
        Ok(bytes)
    })
}

fn octal(field: &[u8]) -> io::Result<usize> {
    let field = std::str::from_utf8(field)
        .map_err(|_| invalid("invalid tar number"))?
        .trim_matches(['\0', ' ']);
    usize::from_str_radix(field, 8).map_err(|_| invalid("invalid tar number"))
}

fn members<'a>(
    mut bytes: &'a [u8],
    expected: &[Member; MEMBERS.len()],
) -> io::Result<[&'a [u8]; MEMBERS.len()]> {
    let mut found = [None; MEMBERS.len()];
    loop {
        let h = bytes
            .get(..512)
            .ok_or_else(|| invalid("incomplete tar archive"))?;
        if h.iter().all(|&b| b == 0) {
            if bytes.len() < 1024 || bytes.len() % 512 != 0 || bytes.iter().any(|&b| b != 0) {
                return Err(invalid("invalid tar terminator"));
            }
            break;
        }
        let checksum: usize = h
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    b as usize
                }
            })
            .sum();
        if octal(&h[148..156])? != checksum
            || &h[257..265] != b"ustar\x0000"
            || h[156] != b'0'
            || h[157..257].iter().chain(&h[345..500]).any(|&b| b != 0)
        {
            return Err(invalid(
                "expected regular USTAR file with no link or prefix",
            ));
        }
        let end = h[..100]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| invalid("long tar name"))?;
        if h[end..100].iter().any(|&b| b != 0) {
            return Err(invalid("noncanonical tar name"));
        }
        let i = expected
            .iter()
            .position(|m| m.archive.as_bytes() == &h[..end])
            .ok_or_else(|| invalid("unexpected archive member"))?;
        if found[i].is_some() || octal(&h[124..136])? != expected[i].size {
            return Err(invalid("duplicate member or incorrect size"));
        }
        let size = expected[i].size;
        let data = bytes
            .get(512..512 + size)
            .ok_or_else(|| invalid("truncated firmware member"))?;
        if digest(data) != expected[i].sha256 {
            return Err(invalid("member SHA-256 mismatch"));
        }
        found[i] = Some(data);
        bytes = bytes
            .get(512 + size.next_multiple_of(512)..)
            .ok_or_else(|| invalid("truncated tar padding"))?;
    }
    match found {
        [Some(a), Some(b), Some(c), Some(d), Some(e)] => Ok([a, b, c, d, e]),
        _ => Err(invalid("missing firmware or license")),
    }
}

fn publish(output: &Path, data: &[&[u8]; MEMBERS.len()], record: &[u8]) -> io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = output
        .parent()
        .ok_or_else(|| invalid("output needs a parent directory"))?;
    let mut stage: Option<PathBuf> = None;
    for _ in 0..64 {
        let path = parent.join(format!(
            ".mrml-gsp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        if path == output {
            continue;
        }
        match fs::create_dir(&path) {
            Ok(()) => {
                stage = Some(path);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let stage = stage.ok_or_else(|| io::Error::other("no free staging directory"))?;
    let write = || {
        for (name, bytes) in MEMBERS
            .iter()
            .map(|m| m.output)
            .zip(data.iter().copied())
            .chain([("PROVENANCE.txt", record)])
        {
            let mut file = File::create_new(stage.join(name))?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        windows::rename_new(&stage, output)
    };
    let result = write();
    if result.is_err() {
        for name in MEMBERS.iter().map(|m| m.output).chain(["PROVENANCE.txt"]) {
            let _ = fs::remove_file(stage.join(name));
        }
        let _ = fs::remove_dir(stage);
    }
    result
}

#[cfg(test)]
#[path = "nvidia_firmware_tests.rs"]
mod tests;
