//! Offline identity check for previously signature-verified Arch guest media.
use std::{fs::File, io::Read, path::Path};

#[path = "../../../libraries/crypto/src/sha256.rs"]
#[allow(dead_code)] // This command uses the streaming interface.
mod sha256;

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

pub fn command(args: &[String]) -> Result<(), String> {
    let [verb, directory] = args else {
        return Err(USAGE.into());
    };
    if verb != "check-cache" {
        return Err(USAGE.into());
    }
    for (name, size, expected) in MEDIA {
        let file =
            File::open(Path::new(directory).join(name)).map_err(|e| format!("{name}: {e}"))?;
        let meta = file.metadata().map_err(|e| format!("{name}: {e}"))?;
        if !meta.is_file() || meta.len() != size {
            return Err(format!("{name}: unexpected type or size"));
        }
        let mut reader = file.take(size + 1);
        let mut hash = sha256::Sha256::new();
        let mut bytes = 0;
        let mut buffer = vec![0; 1024 * 1024];
        loop {
            let n = reader
                .read(&mut buffer)
                .map_err(|e| format!("{name}: {e}"))?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
            bytes += n as u64;
        }
        let digest = hash.finalize().map(|b| format!("{b:02x}")).concat();
        if bytes != size || digest != expected {
            return Err(format!("{name}: pinned digest mismatch"));
        }
        println!("{digest}  {name}");
    }
    Ok(())
}

pub const USAGE: &str = "mrml arch-guest check-cache DIRECTORY";
