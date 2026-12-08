#![deny(unsafe_code)]

use mrml_crypto::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SECRET_KEY_BYTES, Sha256, chacha20_poly1305_open,
    chacha20_poly1305_seal, erase_secret_bytes, hkdf_extract, hmac_sha256, ml_dsa_87_keygen,
};
use std::io::{self, Read, Write};
use std::path::Path;

#[allow(unsafe_code)]
mod prompt;

const PREFIX: &[u8; 12] = b"MRMLKEY\0\x00\x01\x00\x01";
const SALT_OFFSET: usize = PREFIX.len();
const NONCE_OFFSET: usize = SALT_OFFSET + 32;
const PUBLIC_OFFSET: usize = NONCE_OFFSET + 12;
const HEADER_BYTES: usize = PUBLIC_OFFSET + ML_DSA_87_PUBLIC_KEY_BYTES;
const SEED_BYTES: usize = 32;
const TAG_BYTES: usize = 16;
const FILE_BYTES: usize = HEADER_BYTES + SEED_BYTES + TAG_BYTES;

type Result<T> = std::result::Result<T, &'static str>;

struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        erase_secret_bytes(&mut self.0);
    }
}

fn derive_key(recovery: &[u8; 32], salt: &[u8; 32], key: &mut Secret<32>) {
    let prk = Secret(hkdf_extract(salt, recovery));
    // RFC 5869 Expand, exactly one SHA-256 output block, with a fixed
    // format/algorithm-specific info string.
    key.0 = hmac_sha256(
        &prk.0,
        &[
            b"MRML key envelope v1 | ML-DSA-87 seed | ChaCha20-Poly1305",
            &[1],
        ],
    );
}

fn public_from_seed(seed: &[u8; 32], output: &mut [u8]) -> Result<()> {
    let mut expanded = Secret([0; ML_DSA_87_SECRET_KEY_BYTES]);
    ml_dsa_87_keygen(seed, output, &mut expanded.0).map_err(|_| "ML-DSA-87 key generation failed")
}

fn seal(
    recovery: &[u8; 32],
    seed: &[u8; 32],
    entropy: &[u8; 44],
    envelope: &mut Secret<FILE_BYTES>,
) -> Result<()> {
    let (header, body) = envelope.0.split_at_mut(HEADER_BYTES);
    header[..PREFIX.len()].copy_from_slice(PREFIX);
    header[SALT_OFFSET..PUBLIC_OFFSET].copy_from_slice(entropy);
    public_from_seed(seed, &mut header[PUBLIC_OFFSET..])?;
    let salt: &[u8; 32] = header[SALT_OFFSET..NONCE_OFFSET]
        .try_into()
        .map_err(|_| "invalid internal salt size")?;
    let nonce: &[u8; 12] = header[NONCE_OFFSET..PUBLIC_OFFSET]
        .try_into()
        .map_err(|_| "invalid internal nonce size")?;
    let mut key = Secret([0; 32]);
    derive_key(recovery, salt, &mut key);
    let (encrypted_seed, tag_out) = body.split_at_mut(SEED_BYTES);
    encrypted_seed.copy_from_slice(seed);
    let tag = chacha20_poly1305_seal(&key.0, nonce, header, encrypted_seed)
        .ok_or("could not encrypt the private seed")?;
    tag_out.copy_from_slice(&tag);
    Ok(())
}

fn header(envelope: &[u8]) -> Result<(&[u8], &[u8; 32], &[u8; 12])> {
    if envelope.len() != FILE_BYTES || !envelope.starts_with(PREFIX) {
        return Err("not a supported MRML v1 ML-DSA-87 key file");
    }
    let header = &envelope[..HEADER_BYTES];
    let salt = header[SALT_OFFSET..NONCE_OFFSET]
        .try_into()
        .map_err(|_| "invalid salt size")?;
    let nonce = header[NONCE_OFFSET..PUBLIC_OFFSET]
        .try_into()
        .map_err(|_| "invalid nonce size")?;
    Ok((header, salt, nonce))
}

fn authenticate<'a>(recovery: &[u8; 32], envelope: &'a [u8]) -> Result<&'a [u8]> {
    let (header, salt, nonce) = header(envelope)?;
    let mut key = Secret([0; 32]);
    derive_key(recovery, salt, &mut key);
    let mut seed = Secret([0; SEED_BYTES]);
    seed.0
        .copy_from_slice(&envelope[HEADER_BYTES..HEADER_BYTES + SEED_BYTES]);
    let tag: &[u8; TAG_BYTES] = envelope[HEADER_BYTES + SEED_BYTES..]
        .try_into()
        .map_err(|_| "invalid tag size")?;
    if !chacha20_poly1305_open(&key.0, nonce, header, &mut seed.0, tag) {
        return Err("recovery secret or key file authentication failed");
    }
    let mut derived_public = [0; ML_DSA_87_PUBLIC_KEY_BYTES];
    public_from_seed(&seed.0, &mut derived_public)?;
    let public = &header[PUBLIC_OFFSET..];
    if public != derived_public {
        return Err("public key does not match the authenticated private seed");
    }
    Ok(public)
}

fn fingerprint(public: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(b"ML-DSA-87 SHA256(hex): ")
        .map_err(|_| "could not write fingerprint")?;
    write_hex(&mut out, &Sha256::digest(public))
}

fn write_hex(out: &mut impl Write, bytes: &[u8]) -> Result<()> {
    for byte in bytes {
        write!(out, "{byte:02x}").map_err(|_| "could not write public data")?;
    }
    writeln!(out).map_err(|_| "could not write public data")
}

fn generate(path: &str) -> Result<()> {
    let mut recovery = Secret([0; 32]);
    let mut confirmation = Secret([0; 32]);
    let mut terminal = prompt::Terminal::open()?;
    terminal.read(
        "256-bit recovery key (64 hexadecimal characters): ",
        &mut recovery.0,
    )?;
    terminal.read("Confirm recovery key: ", &mut confirmation.0)?;
    terminal.finish()?;
    let mut difference = 0u8;
    for (left, right) in recovery.0.iter().zip(&confirmation.0) {
        difference |= left ^ right;
    }
    if difference != 0 {
        return Err("recovery keys do not match");
    }
    drop(confirmation);

    let mut seed = Secret([0; SEED_BYTES]);
    mrml_runtime::fill_random(&mut seed.0).map_err(|_| "OS random generator failed")?;
    let mut entropy = [0; 44];
    mrml_runtime::fill_random(&mut entropy).map_err(|_| "OS random generator failed")?;
    let mut envelope = Secret([0; FILE_BYTES]);
    seal(&recovery.0, &seed.0, &entropy, &mut envelope)?;
    drop(seed);
    drop(recovery);

    let mut public = [0; ML_DSA_87_PUBLIC_KEY_BYTES];
    public.copy_from_slice(&envelope.0[PUBLIC_OFFSET..HEADER_BYTES]);
    mrml_runtime::write_secret_file(path, &mut envelope.0).map_err(
        |_| "could not create a new owner-only key file; existing files are not replaced",
    )?;
    fingerprint(&public)
}

fn read_envelope(path: &Path, bytes: &mut [u8; FILE_BYTES]) -> Result<()> {
    // Use an owner-controlled directory. Avoid reading device, directory,
    // pipe, or symlink paths; use the open handle for the final length check.
    let meta = std::fs::symlink_metadata(path).map_err(|_| "cannot inspect key file")?;
    if !meta.file_type().is_file() || meta.len() != FILE_BYTES as u64 {
        return Err("not a regular MRML v1 key file of the expected size");
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW | O_NONBLOCK: final symlinks are denied; an intervening
        // replacement with a FIFO cannot block the open.
        options.custom_flags(0x2_0800);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT.
        options.custom_flags(0x0020_0000);
    }
    let mut file = options.open(path).map_err(|_| "cannot open key file")?;
    let meta = file.metadata().map_err(|_| "cannot inspect key file")?;
    if !meta.file_type().is_file() || meta.len() != FILE_BYTES as u64 {
        return Err("not a regular MRML v1 key file of the expected size");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("refusing to read a reparse point as a key file");
        }
    }
    file.read_exact(bytes)
        .map_err(|_| "could not read complete key file")?;
    let mut extra = [0; 1];
    if file
        .read(&mut extra)
        .map_err(|_| "could not check key file length")?
        != 0
    {
        return Err("trailing data in key file");
    }
    Ok(())
}

fn authenticate_file(path: &Path, export_public: bool) -> Result<()> {
    let mut file = [0; FILE_BYTES];
    read_envelope(path, &mut file)?;
    header(&file)?;
    let mut recovery = Secret([0; 32]);
    let mut terminal = prompt::Terminal::open()?;
    terminal.read(
        "256-bit recovery key (64 hexadecimal characters): ",
        &mut recovery.0,
    )?;
    terminal.finish()?;
    let public = authenticate(&recovery.0, &file)?;
    if export_public {
        write_hex(&mut io::stdout().lock(), public)
    } else {
        fingerprint(public)
    }
}

const USAGE: &str = "Usage: mrml-keygen generate NEW_FILE | verify FILE | public FILE\n\
Only enter a uniformly random 256-bit recovery key from a trusted password manager.\n\
Enter its 64 hex characters at the hidden prompt, never in arguments or redirected input.\n\
This is the experimental MRML v1 format, not OpenSSH key storage.\n\
Do not use it for production signing keys yet.";

fn run() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    let command = command.as_deref().and_then(|arg| arg.to_str());
    let path = args.next();
    if command == Some("--help") && path.is_none() {
        println!("{USAGE}");
        return Ok(());
    }
    if args.next().is_some() {
        return Err(USAGE);
    }
    let path = path.as_deref().filter(|p| !p.is_empty()).ok_or(USAGE)?;
    match command {
        Some("generate") => generate(path.to_str().ok_or("output path must be UTF-8")?),
        Some("verify") => authenticate_file(Path::new(path), false),
        Some("public") => authenticate_file(Path::new(path), true),
        _ => Err(USAGE),
    }
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mrml-keygen: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encryption_roundtrip_and_wrong_secret() {
        let mut envelope = Secret([0; FILE_BYTES]);
        seal(&[0x11; 32], &[0x42; 32], &[0x93; 44], &mut envelope).unwrap();
        let mut public = [0; ML_DSA_87_PUBLIC_KEY_BYTES];
        public_from_seed(&[0x42; 32], &mut public).unwrap();
        assert_eq!(authenticate(&[0x11; 32], &envelope.0).unwrap(), public);
        assert_ne!(
            &envelope.0[HEADER_BYTES..HEADER_BYTES + SEED_BYTES],
            &[0x42; SEED_BYTES]
        );
        assert!(authenticate(&[0x12; 32], &envelope.0).is_err());
    }

    #[test]
    fn rejects_every_altered_field_truncation_and_trailing_data() {
        let mut envelope = Secret([0; FILE_BYTES]);
        seal(&[0x11; 32], &[0x42; 32], &[0x93; 44], &mut envelope).unwrap();
        for i in [
            0,
            9,
            11,
            SALT_OFFSET,
            NONCE_OFFSET,
            PUBLIC_OFFSET,
            HEADER_BYTES,
            FILE_BYTES - 1,
        ] {
            envelope.0[i] ^= 1;
            assert!(authenticate(&[0x11; 32], &envelope.0).is_err());
            envelope.0[i] ^= 1;
        }
        assert!(authenticate(&[0x11; 32], &envelope.0[..FILE_BYTES - 1]).is_err());
        let mut trailing = Vec::from(envelope.0);
        trailing.push(0);
        assert!(authenticate(&[0x11; 32], &trailing).is_err());
    }

    #[test]
    fn independent_salts_rekey_aead() {
        let mut left = Secret([0; 32]);
        let mut right = Secret([0; 32]);
        derive_key(&[0x11; 32], &[0x44; 32], &mut left);
        derive_key(&[0x11; 32], &[0x45; 32], &mut right);
        assert_ne!(left.0, right.0);
    }

    #[test]
    fn rejects_an_authenticated_public_key_not_bound_to_the_seed() {
        let mut envelope = Secret([0; FILE_BYTES]);
        seal(&[0x11; 32], &[0x42; 32], &[0x93; 44], &mut envelope).unwrap();
        let (hdr, body) = envelope.0.split_at_mut(HEADER_BYTES);
        hdr[PUBLIC_OFFSET] ^= 1;
        let (seed, out_tag) = body.split_at_mut(SEED_BYTES);
        seed.copy_from_slice(&[0x42; 32]);
        let mut key = Secret([0; 32]);
        derive_key(&[0x11; 32], &[0x93; 32], &mut key);
        let tag = chacha20_poly1305_seal(&key.0, &[0x93; 12], hdr, seed).unwrap();
        out_tag.copy_from_slice(&tag);
        assert_eq!(
            authenticate(&[0x11; 32], &envelope.0),
            Err("public key does not match the authenticated private seed")
        );
    }
}
