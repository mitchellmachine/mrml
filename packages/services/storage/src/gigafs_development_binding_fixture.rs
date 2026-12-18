use super::{digest, read_named_with, recover, IMAGE_CAP};
extern crate std;
use mrml_crypto::{ed25519_sign, ed25519_verify, Sha3_512};
use std::{io::{Read, Write}, vec::Vec};

include!("../../../libraries/package-format/src/gigafs_boot_source_fixture.rs");

const DOMAIN: &[u8; 32] = b"MRML-DEV-GIGAFS-BOOT-SOURCE-v1\0\0";

fn message(record: &[u8; BYTES]) -> [u8; 32 + BYTES] {
    let mut message = [0; 32 + BYTES];
    message[..32].copy_from_slice(DOMAIN);
    message[32..].copy_from_slice(record);
    message
}

struct FixturePolicy {
    root: [u8; 32],
}

impl FixturePolicy {
    fn read_pair(
        &self,
        snapshot: &[u8],
        binding: Option<(&[u8; BYTES], &[u8; 64])>,
    ) -> Option<[Vec<u8>; 2]> {
        let (bytes, signature) = binding?;
        if !ed25519_verify(&self.root, &message(bytes), signature) {
            return None;
        }
        let record = UntrustedBootSource::parse(bytes)?;
        if snapshot.len() > IMAGE_CAP
            || snapshot.len() as u64 != record.image_length
            || Sha3_512::digest(snapshot) != record.image_digest
        {
            return None;
        }

        let (backing, recovered) = recover(snapshot, digest(snapshot)).ok()?;
        let root = recovered.selected().superblock();
        let pair = recovered.select_boot_files()?;
        if root.volume().bytes() != record.volume
            || root.generation() != record.generation
            || recovered.selected().block() != record.root_block
            || !pair[0].same_recovered_root(&pair[1])
            || pair.iter().zip(record.files).any(|(selected, bound)| {
                selected.object().local() != bound.object
                    || selected.generation() != bound.metadata_generation
            })
        {
            return None;
        }

        let read = |index: usize, name: &str| {
            let length = usize::try_from(pair[index].file_state().length()).ok()?;
            if length > IMAGE_CAP {
                return None;
            }
            read_named_with(backing, &recovered, name, length, Some(crate::MAX_FILE_READ_BYTES))
        };
        let release = read(1, "SYSTEM.mrs")?;
        if Sha3_512::digest(&release) != record.release_digest {
            return None;
        }
        Some([read(0, "KERNEL.mrp")?, release])
    }
}

fn hex<const N: usize>(value: &str) -> [u8; N] {
    core::array::from_fn(|index| u8::from_str_radix(&value[2 * index..2 * index + 2], 16).unwrap())
}

#[test]
#[ignore = "requires the retained public multi-extent image and fresh scratch outputs"]
fn development_binding_checks_one_owned_snapshot_before_lending_pair() {
    let image = std::fs::File::open("target/gigafs-bounded-extents/fixture.img").unwrap();
    assert!(image.metadata().unwrap().is_file());
    let mut bytes = Vec::new();
    image.take((IMAGE_CAP + 1) as u64).read_to_end(&mut bytes).unwrap();
    assert!(bytes.len() <= IMAGE_CAP);
    let snapshot = bytes.into_boxed_slice();

    let record = UntrustedBootSource {
        release_digest: hex("0e93d916a5a1a48991bff29ef93b8304c7325d592f022f8d9c630c0fa555f0e3fd81383d2be5324dfb3c0b4d2a0ac6b7fc99727d250f8426f50d5c24789d88b9"),
        image_length: 2_494_464,
        image_digest: hex("e52b3de8ac26d677f425f18fbf60d626fe8fa4706d24c0e19a88f55de8b7332c9d3187ad542bfc6eb6ac03694b097282e3048dd5b3c18b42b38dfe654f0f11d6"),
        volume: [7; 16],
        generation: 5,
        root_block: 1,
        files: [
            RootFile { object: 7, metadata_generation: 3 },
            RootFile { object: 8, metadata_generation: 3 },
        ],
    };
    let encoded = record.encode().unwrap();
    // RFC 8032 test vector 1 supplies public demo material. This root is
    // deliberately public and eligible only for this isolated harness.
    let seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let policy = FixturePolicy {
        root: hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    };
    let signature = ed25519_sign(&seed, &message(&encoded));
    let binding = Some((&encoded, &signature));
    assert!(FixturePolicy { root: [0; 32] }.read_pair(&snapshot, binding).is_none());
    assert!(policy.read_pair(&snapshot, None).is_none());
    let other = super::build([("KERNEL.mrp", b"ordinary kernel"), ("SYSTEM.mrs", b"ordinary release")]);
    assert!(policy.read_pair(&other, binding).is_none());
    assert!(!ed25519_verify(&policy.root, &encoded, &signature));

    let mut wrong = record;
    wrong.generation += 1;
    let wrong = wrong.encode().unwrap();
    let wrong_signature = ed25519_sign(&seed, &message(&wrong));
    assert!(policy.read_pair(&snapshot, Some((&wrong, &wrong_signature))).is_none());

    let [kernel, release] = policy.read_pair(&snapshot, binding).unwrap();
    assert_eq!(kernel.len(), 2_346_054);
    assert_eq!(release.len(), 98_816);
    for (name, extracted) in [("kernel.mrp", kernel), ("SYSTEM.mrs", release)] {
        let mut output = std::fs::OpenOptions::new().write(true).create_new(true)
            .open(std::path::Path::new("target/gigafs-development-binding").join(name)).unwrap();
        output.write_all(&extracted).unwrap();
    }
}
