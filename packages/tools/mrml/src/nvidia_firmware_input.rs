//! Offline firmware input for the desktop Blackwell display candidate.
//! No device identity discovery, registration, firmware upload or lease API.
use super::{
    GA10X_MICROCODE, GA10X_RUNTIME, Member, VERSION, digest, invalid, provenance, windows,
};
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[path = "nvidia_firmware_handoff.rs"]
mod handoff;

// Retain the owned snapshots whose bytes passed verification. A path or
// digest receipt alone would permit a consumer to reopen different bytes.
struct FirmwareInput {
    manifest: Vec<u8>,
    runtime: Vec<u8>,
    microcode: Vec<u8>,
}

pub(super) fn check(target: &str, directory: &Path) -> io::Result<()> {
    if target != "rtx-5070-ti" {
        return Err(invalid("supported offline target: rtx-5070-ti"));
    }
    let pair = FirmwareInput::read(
        directory,
        &GA10X_RUNTIME,
        &GA10X_MICROCODE,
        provenance().as_bytes(),
    )?;
    let receipt = handoff::deliver(pair)?;
    println!(
        "Verified offline firmware input for RTX 5070 Ti (10de:2c05, class 030000), release {VERSION}"
    );
    println!("{}: {} bytes", GA10X_RUNTIME.output, receipt.runtime_bytes);
    println!(
        "{}: {} bytes",
        GA10X_MICROCODE.output, receipt.microcode_bytes
    );
    println!("Synthetic driver-service handoff accepted the manifest and both images");
    Ok(())
}

impl FirmwareInput {
    fn read(
        directory: &Path,
        runtime: &Member,
        microcode: &Member,
        record: &[u8],
    ) -> io::Result<Self> {
        let directory = windows::local_path(directory)?;
        let manifest = snapshot(&directory, "PROVENANCE.txt", record.len())?;
        if manifest != record {
            return Err(invalid(
                "PROVENANCE.txt differs from the pinned release record",
            ));
        }
        Ok(Self {
            manifest,
            runtime: verified_member(&directory, runtime)?,
            microcode: verified_member(&directory, microcode)?,
        })
    }
}

fn verified_member(directory: &Path, member: &Member) -> io::Result<Vec<u8>> {
    let bytes = snapshot(directory, member.output, member.size)?;
    if digest(&bytes) != member.sha256 {
        return Err(invalid(&format!("{}: SHA-256 mismatch", member.output)));
    }
    Ok(bytes)
}

fn snapshot(directory: &Path, name: &str, size: usize) -> io::Result<Vec<u8>> {
    // Only pinned basenames reach this function. Open the leaf itself, with
    // read sharing only, and check its metadata using the same open handle.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let read = || {
        let path = windows::local_path(&directory.join(name))?;
        let mut file = File::options()
            .read(true)
            .share_mode(1)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid("expected a regular local file"));
        }
        if meta.len() != size as u64 {
            return Err(invalid("incorrect length for pinned release"));
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(io::Error::other)?;
        bytes.resize(size, 0);
        file.read_exact(&mut bytes)?;
        if file.read(&mut [0])? != 0 {
            return Err(invalid("file grew while reading"));
        }
        Ok(bytes)
    };
    read().map_err(|e| io::Error::new(e.kind(), format!("{name}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn input_requires_the_selected_pair_and_pinned_provenance() {
        let dir = std::env::temp_dir().join(format!(
            "mrml-nvidia-input-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let runtime = Member {
            size: 3,
            sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ..GA10X_RUNTIME
        };
        let microcode = Member {
            size: 3,
            sha256: "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3",
            ..GA10X_MICROCODE
        };
        let record = b"synthetic release and member pins";
        let read = || FirmwareInput::read(&dir, &runtime, &microcode, record);
        let runtime_path = dir.join(runtime.output);
        let microcode_path = dir.join(microcode.output);
        let provenance_path = dir.join("PROVENANCE.txt");
        fs::write(&runtime_path, b"abc").unwrap();
        fs::write(&microcode_path, b"123").unwrap();
        assert!(matches!(read(),Err(e) if e.kind()==io::ErrorKind::NotFound));
        fs::write(&provenance_path, record).unwrap();
        let accepted = read().unwrap();
        assert_eq!(accepted.runtime, b"abc");
        assert_eq!(accepted.microcode, b"123");

        // The alternate family is available on disk. Neither lookup nor
        // renaming a member of that family may satisfy the pinned target.
        let alternate = dir.join(super::super::TU10X_MICROCODE.output);
        fs::write(&alternate, b"456").unwrap();
        fs::remove_file(&microcode_path).unwrap();
        assert!(matches!(read(),Err(e) if e.kind()==io::ErrorKind::NotFound));
        fs::copy(&alternate, &microcode_path).unwrap();
        assert!(
            matches!(read(),Err(e) if e.to_string().contains("ucodes_ga10x.bin: SHA-256 mismatch"))
        );
        fs::write(&microcode_path, b"123").unwrap();
        fs::remove_file(&runtime_path).unwrap();
        assert!(matches!(read(),Err(e) if e.kind()==io::ErrorKind::NotFound));
        fs::write(&runtime_path, b"abd").unwrap();
        assert!(
            matches!(read(),Err(e) if e.to_string().contains("gsp_ga10x.bin: SHA-256 mismatch"))
        );
        fs::write(&runtime_path, b"abc").unwrap();
        let mut changed = *record;
        changed[0] ^= 1;
        fs::write(&provenance_path, changed).unwrap();
        assert!(
            matches!(read(),Err(e) if e.to_string().contains("differs from the pinned release"))
        );
        assert_eq!(accepted.microcode, b"123");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unsupported_target_fails_before_input_lookup() {
        assert!(
            matches!(check("turing",Path::new("")),Err(e) if e.to_string().contains("supported offline target"))
        );
    }
}
