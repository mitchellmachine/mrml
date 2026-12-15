//! Passive, opt-in prototype of a loader/kernel table-custody ABI.
//!
//! These records describe a version and an original root. They never confer
//! page-table write authority. No production entry consumes a custody owner.

use crate::{ArtifactKind, PeImage, VerifiedExecutable};

pub const KERNEL_V5_IMAGE_MARKER: [u8; 32] = *b"MRML-TABLE-CUSTODY-V5-PROTOTYPE!";
pub const CARRIER_V5_BYTES: usize = 40;
const CARRIER_MAGIC: &[u8; 16] = b"MRML-CUSTODY-v5\0";
const CARRIER_VERSION: u16 = 5;
const PREPARED: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PassiveV5Error {
    WrongArtifact,
    MissingMarker,
    DuplicateMarker,
    InvalidImage,
    WrongLength,
    WrongMagic,
    WrongVersion,
    NonCanonical,
    WrongRoot,
    WrongRelease,
    AlreadyTaken,
}

/// An authenticated image's marker is a compatibility declaration only.
/// It does not authenticate a table owner or permit a v5 jump.
pub fn check_authenticated_kernel_v5_marker(
    executable: &VerifiedExecutable<'_>,
) -> Result<(), PassiveV5Error> {
    if executable.artifact().kind() != ArtifactKind::Kernel {
        return Err(PassiveV5Error::WrongArtifact);
    }
    check_image_marker(executable.image())
}

fn check_image_marker(image: &PeImage<'_>) -> Result<(), PassiveV5Error> {
    let mut matches = 0usize;
    for index in 0..image.section_count() {
        let section = image
            .section(index)
            .map_err(|_| PassiveV5Error::InvalidImage)?;
        if !section.readable() || section.writable() || section.executable() {
            continue;
        }
        let data = image
            .section_data(section)
            .map_err(|_| PassiveV5Error::InvalidImage)?;
        for record in data.windows(KERNEL_V5_IMAGE_MARKER.len()) {
            if record == KERNEL_V5_IMAGE_MARKER {
                matches += 1;
                if matches > 1 {
                    return Err(PassiveV5Error::DuplicateMarker);
                }
            }
        }
    }
    if matches == 1 {
        Ok(())
    } else {
        Err(PassiveV5Error::MissingMarker)
    }
}

/// Canonical fixed layout: magic[16], version:u16, length:u16,
/// state:u8, reserved[3], original_root:u64, release:u64; integers are LE.
/// This is metadata, not a Rust owner, pointer, or authorization token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PassiveV5Carrier {
    original_root: u64,
    release: u64,
}

impl PassiveV5Carrier {
    pub const fn original_root(self) -> u64 {
        self.original_root
    }
    pub const fn release(self) -> u64 {
        self.release
    }
}

pub fn check_passive_v5_carrier(
    encoded: &[u8],
    expected_root: u64,
    expected_release: u64,
) -> Result<PassiveV5Carrier, PassiveV5Error> {
    let record: &[u8; CARRIER_V5_BYTES] = encoded
        .try_into()
        .map_err(|_| PassiveV5Error::WrongLength)?;
    if &record[..16] != CARRIER_MAGIC {
        return Err(PassiveV5Error::WrongMagic);
    }
    if u16::from_le_bytes([record[16], record[17]]) != CARRIER_VERSION
        || u16::from_le_bytes([record[18], record[19]]) as usize != CARRIER_V5_BYTES
    {
        return Err(PassiveV5Error::WrongVersion);
    }
    if record[20] != PREPARED || record[21..24] != [0; 3] {
        return Err(PassiveV5Error::NonCanonical);
    }
    let original_root = u64::from_le_bytes(record[24..32].try_into().unwrap());
    let release = u64::from_le_bytes(record[32..40].try_into().unwrap());
    if original_root == 0
        || !original_root.is_multiple_of(4096)
        || original_root >= (1 << 52)
        || release == 0
    {
        return Err(PassiveV5Error::NonCanonical);
    }
    if original_root != expected_root {
        return Err(PassiveV5Error::WrongRoot);
    }
    if release != expected_release {
        return Err(PassiveV5Error::WrongRelease);
    }
    Ok(PassiveV5Carrier {
        original_root,
        release,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(root: u64, release: u64) -> [u8; CARRIER_V5_BYTES] {
        let mut bytes = [0; CARRIER_V5_BYTES];
        bytes[..16].copy_from_slice(CARRIER_MAGIC);
        bytes[16..18].copy_from_slice(&CARRIER_VERSION.to_le_bytes());
        bytes[18..20].copy_from_slice(&(CARRIER_V5_BYTES as u16).to_le_bytes());
        bytes[20] = PREPARED;
        bytes[24..32].copy_from_slice(&root.to_le_bytes());
        bytes[32..40].copy_from_slice(&release.to_le_bytes());
        bytes
    }

    // Hosted ownership model only. No constructor or result from it is
    // available to the loader, kernel entry, or ActivePageTables.
    struct HostedOneUse<T> {
        owner: Option<T>,
        root: u64,
        release: u64,
    }

    impl<T> HostedOneUse<T> {
        fn new(owner: T, root: u64, release: u64) -> Self {
            Self {
                owner: Some(owner),
                root,
                release,
            }
        }

        fn take(&mut self, bytes: &[u8]) -> Result<T, PassiveV5Error> {
            check_passive_v5_carrier(bytes, self.root, self.release)?;
            self.owner.take().ok_or(PassiveV5Error::AlreadyTaken)
        }

        fn take_with_image(
            &mut self,
            image: &PeImage<'_>,
            bytes: &[u8],
        ) -> Result<T, PassiveV5Error> {
            check_image_marker(image)?;
            self.take(bytes)
        }
    }

    #[test]
    fn marker_requires_one_readonly_record_in_the_parsed_image() {
        let legacy = crate::pe::tests::valid_pe();
        assert_eq!(
            check_image_marker(&PeImage::parse(&legacy).unwrap()),
            Err(PassiveV5Error::MissingMarker)
        );
        let mut image = crate::pe::tests::relocatable_pe();
        image[0x420..0x440].copy_from_slice(&KERNEL_V5_IMAGE_MARKER);
        assert_eq!(check_image_marker(&PeImage::parse(&image).unwrap()), Ok(()));
        image[0x440..0x460].copy_from_slice(&KERNEL_V5_IMAGE_MARKER);
        assert_eq!(
            check_image_marker(&PeImage::parse(&image).unwrap()),
            Err(PassiveV5Error::DuplicateMarker)
        );
        image[0x420..0x460].fill(0);
        image[0x220..0x240].copy_from_slice(&KERNEL_V5_IMAGE_MARKER);
        assert_eq!(
            check_image_marker(&PeImage::parse(&image).unwrap()),
            Err(PassiveV5Error::MissingMarker)
        );
    }

    #[test]
    fn exact_version_length_root_and_release_are_passive_checks() {
        let bytes = record(0x2000, 7);
        assert_eq!(
            check_passive_v5_carrier(&bytes, 0x2000, 7),
            Ok(PassiveV5Carrier {
                original_root: 0x2000,
                release: 7
            })
        );
        assert_eq!(
            check_passive_v5_carrier(&bytes[..39], 0x2000, 7),
            Err(PassiveV5Error::WrongLength)
        );
        assert_eq!(
            check_passive_v5_carrier(&[bytes.as_slice(), &[0]].concat(), 0x2000, 7),
            Err(PassiveV5Error::WrongLength)
        );
        let mut wrong = bytes;
        wrong[16] = 4;
        assert_eq!(
            check_passive_v5_carrier(&wrong, 0x2000, 7),
            Err(PassiveV5Error::WrongVersion)
        );
        wrong = bytes;
        wrong[21] = 1;
        assert_eq!(
            check_passive_v5_carrier(&wrong, 0x2000, 7),
            Err(PassiveV5Error::NonCanonical)
        );
        wrong = bytes;
        wrong[..16].copy_from_slice(b"MRML-HANDOFF-v4\0");
        assert_eq!(
            check_passive_v5_carrier(&wrong, 0x2000, 7),
            Err(PassiveV5Error::WrongMagic)
        );
        wrong = bytes;
        wrong[18] = 39;
        assert_eq!(
            check_passive_v5_carrier(&wrong, 0x2000, 7),
            Err(PassiveV5Error::WrongVersion)
        );
        assert_eq!(
            check_passive_v5_carrier(&bytes, 0x3000, 7),
            Err(PassiveV5Error::WrongRoot)
        );
        assert_eq!(
            check_passive_v5_carrier(&bytes, 0x2000, 8),
            Err(PassiveV5Error::WrongRelease)
        );
        assert_eq!(
            check_passive_v5_carrier(&record(0, 7), 0, 7),
            Err(PassiveV5Error::NonCanonical)
        );
        assert_eq!(
            check_passive_v5_carrier(&record(0x2000, 0), 0x2000, 0),
            Err(PassiveV5Error::NonCanonical)
        );
    }

    #[test]
    fn refused_hosted_take_retains_the_same_opaque_owner_and_success_moves_once() {
        struct OriginalOwner {
            serial: u64,
        }
        let mut carrier = HostedOneUse::new(OriginalOwner { serial: 23 }, 0x2000, 7);
        let legacy = crate::pe::tests::valid_pe();
        assert_eq!(
            carrier
                .take_with_image(&PeImage::parse(&legacy).unwrap(), &record(0x2000, 7))
                .err(),
            Some(PassiveV5Error::MissingMarker)
        );
        assert_eq!(carrier.owner.as_ref().map(|owner| owner.serial), Some(23));
        let mut marked = crate::pe::tests::relocatable_pe();
        marked[0x420..0x440].copy_from_slice(&KERNEL_V5_IMAGE_MARKER);
        let image = PeImage::parse(&marked).unwrap();
        assert_eq!(
            carrier.take_with_image(&image, &record(0x3000, 7)).err(),
            Some(PassiveV5Error::WrongRoot)
        );
        assert_eq!(carrier.owner.as_ref().map(|owner| owner.serial), Some(23));
        assert_eq!(
            carrier.take_with_image(&image, &record(0x2000, 8)).err(),
            Some(PassiveV5Error::WrongRelease)
        );
        assert_eq!(carrier.owner.as_ref().map(|owner| owner.serial), Some(23));
        let moved = carrier.take_with_image(&image, &record(0x2000, 7)).unwrap();
        assert_eq!(moved.serial, 23);
        assert!(carrier.owner.is_none());
        assert_eq!(
            carrier.take_with_image(&image, &record(0x2000, 7)).err(),
            Some(PassiveV5Error::AlreadyTaken)
        );
    }
}
