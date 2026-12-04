use super::*;

// Compiled only for the stopped replacement fixture. The three boot signer
// pins in stopped_fixture were selected before signing. The loader and Config
// payload hashes below were recorded before either package was signed.
#[test]
#[ignore = "requires the public stopped replacement chain and an empty issuance directory"]
fn issue_selected_file_read_checkpoint() {
    use mrml_crypto::{Sha256, Sha3_256, Sha3_512};
    use mrml_package_format::{parse, parse_release, BootPackageRole};
    use std::{env, fs, io::Write, path::PathBuf};
    fn hex(data: &[u8]) -> std::string::String {
        data.iter().map(|b| std::format!("{b:02x}")).collect()
    }
    let dir = |name| PathBuf::from(env::var_os(name).unwrap());
    let public = dir("MRML_STOPPED_PING_PONG_FIXTURE");
    let boot = dir("MRML_STOPPED_SIGNED_BOOT");
    let output = dir("MRML_STOPPED_FILE_READ_DIRECTORY");
    assert!(fs::read_dir(&output).unwrap().next().is_none());
    let read = |dir: &std::path::Path, name| fs::read(dir.join(name)).unwrap();
    let manifest = read(&boot, "boot.mrs");
    let release = parse_release(&manifest, true).unwrap();
    let kernel = read(&boot, "kernel.mrp");
    let mut scratch = std::vec![0; 256 * 1024];
    let wrong = read(&boot, "config.mrp");
    assert!(crate::stopped_fixture::StoppedFixtureSupervisor::verify(&manifest, &wrong, &mut scratch).is_err());
    let raw = read(&public, "mrml-stopped-ping-pong-supervisor.efi");
    assert!(crate::stopped_fixture::StoppedFixtureSupervisor::verify(&raw, &kernel, &mut scratch).is_err());
    for (role, file, id, class, purpose, pin, expected) in [
        (BootPackageRole::Bootloader, "loader.mrp", "org.mrml.library.uefi", "bootloader", "uefi-loader",
         "9feb31bb7501940076d5cbd339ed73efbd8e2f5f9d80a1382e33c0d4b46701725e4251eca3c835ced56428b13b796251cbec28d2051b7d0eb83ea33c8cb229a2", "49c2806af35f7141987745bb8aafb683187b9631055f85861cfb7f3e890adc41"),
        (BootPackageRole::Configuration, "config.mrp", "org.mrml.service.config", "configuration", "configuration",
         "565a647bea6272a2622d7b988c7d9a094450754f56038890a0ab6e20607ee5ae4e8a1efb49d98ace7f254ea549e582c8215d9b220fde6e0350c77721136c8daf", "435d055556778cbabe9cb091635f6b0686aec0b1268de4dfe39d11a708cf734e"),
    ] {
        let bytes = read(&boot, file);
        assert!(!release.binds_exact_package(BootPackageRole::Kernel, 1, &bytes));
        assert!(release.binds_exact_package(role, 1, &bytes));
        let pkg = parse(&bytes, true, true).unwrap();
        assert_eq!((pkg.id, pkg.class, pkg.version, pkg.payload_count()), (id, class, 1, 1));
        assert_eq!(hex(&pkg.key_id), pin);
        let payload = pkg.select(purpose, "x86_64").unwrap();
        assert!(payload.raw_len <= 16 * 1024 * 1024);
        let mut decoded = std::vec![0; payload.raw_len];
        payload.decode(&mut decoded).unwrap();
        assert_eq!(hex(&Sha256::digest(&decoded)), expected);
    }
    let verified = crate::stopped_fixture::StoppedFixtureSupervisor::verify(&manifest, &kernel, &mut scratch).unwrap();
    let services = read(&public, "system.mrs");
    let release_key = Sha3_512::digest(&read(&public, "release.public"));
    let [ping, pong] = ["ping.signed","pong.signed"].map(|p| read(&public, p));
    let [a,b] = ["ping.public","pong.public"].map(|p| TrustRoot::new(ArtifactKind::ServiceImage, Sha3_512::digest(&read(&public, p)), 1));
    let (mut po, mut qo) = (std::vec![0;ping.len()], std::vec![0;pong.len()]);
    let inputs = [
        hosted_recovery_probe::HostedInstalledService { signed_bytes: &ping, root: &a, output: &mut po },
        hosted_recovery_probe::HostedInstalledService { signed_bytes: &pong, root: &b, output: &mut qo },
    ];
    let domains = [hosted_recovery_probe::HOSTED_TOTAL_COMPONENT_DOMAIN, hosted_recovery_probe::HOSTED_TOTAL_SECONDARY_DOMAIN];
    let budget = domains.map(|domain| ServiceDomainResources {domain, vcpus: 1, total_pages: 6});
    let (boot_bytes, n) = hosted_handoff_with_override(8, Some([0x51;16]), 14, None);
    let handoff = BootHandoff::decode(&boot_bytes[..n], |_| {}).unwrap();
    let path = output.join("volume.bin");
    let mut disk = fs::OpenOptions::new().create_new(true).read(true).write(true).open(&path).unwrap();
    let authority = hosted_recovery_probe::tests::issue_file_read_volume(
        &handoff, &services, &release_key, inputs, budget, &verified, &mut disk,
    ).unwrap();
    use hosted_recovery_probe::broker_fixture::operation::{AUTHORITY, BINDING, CONFIG, VOLUME_HASH};
    use hosted_recovery_probe::broker_fixture::operation::{FILE_AUTHORITY, FILE_VOLUME, FILE_SELECTION};
    assert_ne!(authority, AUTHORITY);
    assert_eq!(authority, FILE_AUTHORITY);
    drop(disk);
    let mut h = Sha3_256::new();
    h.update(&fs::read(&path).unwrap());
    let volume_hash = h.finalize();
    assert_ne!(volume_hash, VOLUME_HASH);
    assert_eq!(volume_hash, FILE_VOLUME);
    let mut record = fs::File::create_new(output.join("owner-selection.txt")).unwrap();
    writeln!(record,"volume={}\nroot_generation=14\nauthority_epoch=9\nhandle_generation=2\nprincipal=7\nconfig_object_local=9\nservice_read_objects=13,14\nfile_generation=2\nconfig_revision=1\nboot_digest={}\nsetting={}\nconfig_digest={}\nauthority_digest={}\nvolume_sha3_256={}",hex(&[0x51;16]),hex(&release.digest),hex(&BINDING),hex(&CONFIG),hex(&authority),hex(&volume_hash)).unwrap();
    record.sync_all().unwrap();
    drop(record);
    assert_eq!(Sha256::digest(&fs::read(output.join("owner-selection.txt")).unwrap()), FILE_SELECTION);
}
