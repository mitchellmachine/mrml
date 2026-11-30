use super::*;

fn checksum(h: &mut [u8]) {
    h[148..156].fill(b' ');
    let sum: u32 = h[..512].iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

// Each member holds one ASCII x. No NVIDIA archive or firmware is a test asset.
fn harmless_tar() -> Vec<u8> {
    let mut tar = vec![0; (MEMBERS.len() + 1) * 1024];
    for (i, m) in MEMBERS.iter().enumerate() {
        let h = &mut tar[i * 1024..i * 1024 + 513];
        h[..m.archive.len()].copy_from_slice(m.archive.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[108..115].copy_from_slice(b"0000000");
        h[116..123].copy_from_slice(b"0000000");
        h[124..135].copy_from_slice(b"00000000001");
        h[136..147].copy_from_slice(b"00000000000");
        h[156] = b'0';
        h[257..265].copy_from_slice(b"ustar\x0000");
        checksum(h);
        h[512] = b'x';
    }
    tar
}

fn expected() -> [Member; MEMBERS.len()] {
    MEMBERS.each_ref().map(|m| Member {
        archive: m.archive,
        output: m.output,
        size: 1,
        sha256: "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881",
    })
}

#[test]
fn harmless_frame_uses_windows_reader_and_identical_verified_bytes() {
    let mut wrapper = b"inert header\n".to_vec();
    let offset = wrapper.len();
    wrapper.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 4, 0x88, 1, 0xc0, 0]); // final 6144-byte raw block
    wrapper.extend(harmless_tar());
    wrapper.extend(0xaa2c6557u32.to_le_bytes()); // RFC 8878 checksum of the test tar
    let pin = digest(&wrapper);
    let payload = verified_payload(&wrapper, &pin, offset).unwrap();
    let projection = project(payload).unwrap();
    assert_eq!(
        members(&projection, &expected()).unwrap(),
        [b"x".as_slice(); MEMBERS.len()]
    );
    wrapper[0] ^= 1;
    assert_eq!(
        verified_payload(&wrapper, &pin, offset)
            .unwrap_err()
            .to_string(),
        "whole-installer SHA-256 mismatch"
    );
    assert!(verified_payload(&wrapper, ARCHIVE_SHA, offset).is_err());
}

#[test]
fn malformed_frame_limits_apply_even_with_matching_test_digest() {
    let check = |bytes: &[u8]| assert!(verified_payload(bytes, &digest(bytes), 0).is_err());
    check(b"inert script");
    let header = [0x28, 0xb5, 0x2f, 0xfd, 4, 0x88];
    for body in [
        &[7, 0, 0][..],
        &[1, 0, 0, 0, 0, 0],
        &[1, 0, 0, 0, 0, 0, 0, 0],
        &[9, 0, 0],
        &[0xff, 0xff, 0xff],
    ] {
        check(&[header.as_slice(), body].concat());
    }
    check(&[header.as_slice(), &vec![0; 15_001 * 3]].concat());
}

#[test]
fn only_exact_regular_members_are_accepted() {
    let spec = expected();
    for name in [
        b"../gsp_ga10x.bin".as_slice(),
        b"firmware\\gsp_ga10x.bin",
        b"/firmware/gsp_ga10x.bin",
        b"firmware/gsp_ga10x.bin:extra",
        b"LICENSE",
    ] {
        let mut tar = harmless_tar();
        tar[..100].fill(0);
        tar[..name.len()].copy_from_slice(name);
        checksum(&mut tar);
        assert!(members(&tar, &spec).is_err());
    }
    for (offset, value) in [
        (156, b'1'),
        (156, b'2'),
        (156, b'5'),
        (156, b'x'),
        (157, b'x'),
        (345, b'x'),
        (134, b'7'),
        (512, b'y'),
    ] {
        let mut tar = harmless_tar();
        tar[offset] = value;
        checksum(&mut tar);
        assert!(members(&tar, &spec).is_err());
    }
    let mut tar = harmless_tar();
    tar[2048..].fill(0);
    assert!(members(&tar, &spec).is_err());
    let mut tar = harmless_tar();
    tar[148] ^= 1;
    assert!(members(&tar, &spec).is_err());
    let tar = harmless_tar();
    assert!(members(&tar[..tar.len() - 1], &spec).is_err());
}

#[test]
fn each_microcode_companion_is_required_once_and_digest_checked() {
    let spec = expected();
    for index in [2, 3] {
        assert!(spec[index].archive.starts_with("firmware/ucodes_"));
        let start = index * 1024;
        let mut missing = harmless_tar();
        missing.drain(start..start + 1024);
        assert!(members(&missing, &spec).is_err());
        let mut duplicate = harmless_tar();
        let entry = duplicate[start..start + 1024].to_vec();
        duplicate.splice(start..start, entry);
        assert!(members(&duplicate, &spec).is_err());
        let mut altered = harmless_tar();
        altered[start + 512] ^= 1;
        assert!(members(&altered, &spec).is_err());
    }
}

#[test]
fn publication_never_replaces_an_existing_directory_or_file() {
    let parent = std::env::temp_dir().join(format!(
        "mrml-gsp-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&parent).unwrap();
    let dest = parent.join("verified");
    publish(&dest, &[b"a", b"b", b"ucA", b"ucB", b"license"], b"record").unwrap();
    assert!(publish(&dest, &[b"new"; MEMBERS.len()], b"new").is_err());
    assert_eq!(fs::read(dest.join("gsp_ga10x.bin")).unwrap(), b"a");
    let sentinel = parent.join("sentinel");
    fs::write(&sentinel, b"keep").unwrap();
    assert!(publish(&sentinel, &[b"new"; MEMBERS.len()], b"new").is_err());
    assert_eq!(fs::read(&sentinel).unwrap(), b"keep");
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 2);
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn rejects_windows_device_network_and_traversal_paths() {
    for path in [
        r"\\server\share\file",
        r"\\.\PhysicalDrive0",
        r"C:\NUL",
        r"C:\CONIN$",
        r"C:\a:stream",
        r"C:\a\..\file",
    ] {
        assert!(windows::local_path(Path::new(path)).is_err(), "{path}");
    }
}
