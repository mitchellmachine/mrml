//! Acquire release-locked Arch media and materialize its matched boot payloads.
//! Both vendor signatures were verified against the preinstalled Arch keyring
//! (primary key 3E80CA1A8B89F69CBA57D98A76A5EF9054449A5C) before signing
//! the release pins in 2d8b4959. Runtime verification checks those exact bytes.
use std::{fs::File, io::Read, path::Path};

use crate::sha256::Sha256;

// https://archlinux.org/iso/2026.12.01/sha256sums.txt
const MEDIA: [(&str, u64, &str); 2] = [
    (
        "archlinux-bootstrap-2026.12.01-x86_64.tar.zst",
        127_777_964,
        "9aae9261f3cbbbec396f73ca0173834f0f451e33679ad753f1a80a0dec7eeb0c",
    ),
    (
        "archlinux-2026.12.01-x86_64.iso",
        1_333_084_160,
        "f8afaefe7db7f33017f6b510526f565867b4482977c68e8b2d3b6471f274f468",
    ),
];

const PAYLOADS: [(&str, u64, u64, &str); 2] = [
    (
        "vmlinuz-linux",
        41911u64,
        17445376u64,
        "071e7c01602601f2b04af4a60fa180b103aedbba6e2c921089390b758f33e941",
    ),
    (
        "initramfs-linux.img",
        134,
        85557704,
        "4c41d5e1871133ba54645a05f3c4e8d144dbd9380c0336c409c2f06eb0f8e0d2",
    ),
];
#[path = "arch_guest_preflight.rs"]
mod preflight;
#[path = "arch_guest_provision.rs"]
pub mod provisioning;
pub use preflight::materialize;
pub(super) fn observe_preflight_line(line: &str) -> Result<String, String> {
    preflight::explain_line(line)
}
pub fn command(args: &[String]) -> Result<(), String> {
    if let [verb, line] = args
        && verb == "explain-preflight"
    {
        println!("{}", preflight::explain_line(line)?);
        return Ok(());
    }
    if let [verb, cache, destination] = args
        && verb == "prepare"
    {
        return prepare(Path::new(cache), Path::new(destination));
    }
    if let [verb, cache, prepared] = args
        && verb == "preflight"
    {
        return preflight::command(Path::new(cache), Path::new(prepared));
    }
    let [verb, directory] = args else {
        return Err(USAGE.into());
    };
    if !matches!(verb.as_str(), "fetch" | "check-cache") {
        return Err(USAGE.into());
    }
    let directory = Path::new(directory);
    if verb == "fetch" && !directory.exists() {
        std::fs::create_dir(directory).map_err(|e| e.to_string())?;
    }
    for (name, size, expected) in MEDIA {
        let path = directory.join(name);
        match std::fs::symlink_metadata(&path) {
            Err(e) if verb == "fetch" && e.kind() == std::io::ErrorKind::NotFound => {
                fetch(&path, name, size, expected)?;
            }
            Ok(meta) if meta.is_file() && meta.len() == size => (),
            Ok(_) => return Err(format!("{name}: unexpected type or size")),
            Err(e) => return Err(format!("{name}: {e}")),
        }
        verify(&path, size, expected).map_err(|e| format!("{name}: {e}"))?;
        println!("{expected}  {name}");
    }
    Ok(())
}

fn verify(path: &Path, size: u64, expected: &str) -> Result<(), String> {
    verify_reader(File::open(path).map_err(|e| e.to_string())?, size, expected)
}
fn verify_reader(input: impl Read, size: u64, expected: &str) -> Result<(), String> {
    let mut reader = input.take(size + 1);
    let mut hash = Sha256::new();
    let mut bytes = 0;
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        let n = reader.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        bytes += n as u64;
    }
    let digest = hash.finalize().map(|b| format!("{b:02x}")).concat();
    if bytes != size || digest != expected {
        return Err("pinned digest mismatch".into());
    }
    Ok(())
}

#[cfg(mrml_stage_zero)]
fn fetch(_: &Path, _: &str, _: u64, _: &str) -> Result<(), String> {
    Err("network acquisition requires the graph-built MRML frontend".into())
}

#[cfg(not(mrml_stage_zero))]
fn fetch(path: &Path, name: &str, size: u64, expected: &str) -> Result<(), String> {
    let url = format!("https://fastly.mirror.pkgbuild.com/iso/2026.12.01/{name}");
    let mut response = mrml_http::Client::new()
        .get(&url, &[])
        .map_err(|e| format!("{name}: HTTPS {e:?}"))?;
    if response.status != 200 {
        return Err(format!("{name}: HTTP {}", response.status));
    }
    publish(path, name, size, expected, |buffer| {
        response
            .read(buffer)
            .map_err(|e| format!("{name}: HTTPS body {e:?}"))
    })
}

fn publish(
    path: &Path,
    name: &str,
    size: u64,
    expected: &str,
    mut read: impl FnMut(&mut [u8]) -> Result<usize, String>,
) -> Result<(), String> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut attempt = 0;
    let (temporary, mut output) = loop {
        let temporary =
            path.with_file_name(format!(".{name}.{}.{}.part", std::process::id(), attempt));
        match options.open(&temporary) {
            Ok(output) => break (temporary, output),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 64 => attempt += 1,
            Err(e) => return Err(e.to_string()),
        }
    };
    let result = (|| {
        let mut buffer = [0; 16 * 1024];
        let mut remaining = size;
        loop {
            let limit = buffer.len().min((remaining + 1) as usize);
            let n = read(&mut buffer[..limit])?;
            if n == 0 {
                break;
            }
            remaining = remaining
                .checked_sub(n as u64)
                .ok_or("oversized response")?;
            output.write_all(&buffer[..n]).map_err(|e| e.to_string())?;
        }
        if remaining != 0 {
            return Err("short response".into());
        }
        output.sync_all().map_err(|e| e.to_string())?;
        drop(output);
        verify(&temporary, size, expected)?;
        match std::fs::hard_link(&temporary, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => verify(path, size, expected),
            Err(e) => Err(e.to_string()),
        }
    })();
    let cleanup = std::fs::remove_file(&temporary);
    result.and_then(|()| cleanup.map_err(|e| e.to_string()))
}

fn prepare(cache: &Path, destination: &Path) -> Result<(), String> {
    use std::io::{Seek, SeekFrom};
    // ISO9660 single extents from the exact authenticated release. Keep the ISO
    // intact as the read-only block image containing the matching live rootfs.
    let (iso, iso_size, iso_hash) = MEDIA[1];
    let path = cache.join(iso);
    verify(&path, iso_size, iso_hash)?;
    let mut image = File::open(&path).map_err(|e| e.to_string())?;
    if !destination.exists() {
        std::fs::create_dir(destination).map_err(|e| e.to_string())?;
    }
    for (name, sector, size, hash) in PAYLOADS {
        let output = destination.join(name);
        match std::fs::symlink_metadata(&output) {
            Ok(meta) if meta.is_file() => verify(&output, size, hash)?,
            Ok(_) => return Err(format!("{name}: unexpected file type")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                image
                    .seek(SeekFrom::Start(sector * 2048))
                    .map_err(|e| e.to_string())?;
                let mut extent = (&mut image).take(size);
                publish(&output, name, size, hash, |buffer| {
                    extent.read(buffer).map_err(|e| e.to_string())
                })?;
            }
            Err(e) => return Err(e.to_string()),
        }
        println!("{hash}  {name}");
    }
    Ok(())
}

pub const USAGE: &str = concat!(
    "mrml arch-guest <fetch|check-cache> CACHE | mrml arch-guest <prepare|preflight> CACHE PREPARED | mrml arch-guest explain-preflight RECORD\n",
    "example: mrml arch-guest explain-preflight \"arch_guest_preflight|media=checked_accept initrd=checked_accept kernel=checked_accept layout=checked_accept owner_generation=not_checked native_startup=not_checked\"",
    "\nreport contract: docs/platform/ARCH_GUEST_PREFLIGHT_REPORT.md",
);

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn incomplete_oversized_or_corrupt_inputs_do_not_publish() {
        let dir = std::env::temp_dir().join(format!(
            "mrml-arch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let target = dir.join("media");
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        for bytes in [&b"ab"[..], b"abcd", b"abd"] {
            let mut input = Cursor::new(bytes);
            assert!(
                publish(&target, "media", 3, hash, |b| input
                    .read(b)
                    .map_err(|e| e.to_string()))
                .is_err()
            );
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        }
        std::fs::write(&target, b"owner file").unwrap();
        let mut input = Cursor::new(b"abc");
        assert!(
            publish(&target, "media", 3, hash, |b| input
                .read(b)
                .map_err(|e| e.to_string()))
            .is_err()
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"owner file");
        std::fs::remove_file(target).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
