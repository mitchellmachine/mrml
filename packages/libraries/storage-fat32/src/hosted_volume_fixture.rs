//! Sparse disposable FAT32 volume used by the hosted Storage and FAT32 suites.
use super::*;
use core::cell::{Cell, RefCell};
use mrml_kernel::{Capability, CapabilitySpace};

pub const FIRST: u32 = 64;
pub const DATA: u32 = FIRST + ROOT + FILE_CLUSTER - 2;

pub struct Image<'a> {
    pub space: &'a RefCell<CapabilitySpace<2>>,
    pub grant: Capability,
    pub withdraw_at: Option<u8>,
    pub on_write_status: Option<&'a dyn Fn()>,
    pub transfers: Cell<u32>,
    pub revoked_after: Cell<Option<u32>>,
    pub recent: Cell<[u8; 4]>,
    pub staged: Cell<[u8; 512]>,
    pub durable: Cell<[u8; 512]>,
}

pub struct MemoryBulk<'a> {
    pub image: &'a Image<'a>,
    pub tag: [u8; 4],
    pub opcode: u8,
    pub lba: u32,
    pub status: bool,
}

impl MemoryBulk<'_> {
    pub fn bulk_out(&mut self, bytes: &[u8]) -> Result<usize, ()> {
        let image = self.image;
        image.transfers.set(image.transfers.get() + 1);
        if self.opcode == 0x2a {
            assert_eq!(self.lba, DATA);
            assert!(!self.status);
            image.staged.set(bytes.try_into().unwrap());
            self.status = true;
        } else {
            assert_eq!(self.opcode, 0);
            assert_eq!(bytes.len(), 31);
            self.tag.copy_from_slice(&bytes[4..8]);
            self.opcode = bytes[15];
            self.lba = u32::from_be_bytes(bytes[17..21].try_into().unwrap());
            let [_, a, b, c] = image.recent.get();
            image.recent.set([a, b, c, self.opcode]);
            self.status = self.opcode == 0x35;
            if self.status {
                assert_eq!(bytes[16], 0); // Non-IMMED synchronization.
                image.durable.set(image.staged.get());
            }
        }
        Ok(bytes.len())
    }

    pub fn bulk_in(&mut self, bytes: &mut [u8]) -> Result<usize, ()> {
        let image = self.image;
        image.transfers.set(image.transfers.get() + 1);
        bytes.fill(0);
        if self.status {
            bytes[..4].copy_from_slice(b"USBS");
            bytes[4..8].copy_from_slice(&self.tag);
            if image.withdraw_at == Some(self.opcode) && image.recent.get().contains(&0x2a) {
                image.space.borrow_mut().revoke(image.grant).unwrap();
                image.revoked_after.set(Some(image.transfers.get()));
            }
            if self.opcode == 0x2a {
                if let Some(revoke_file) = image.on_write_status {
                    revoke_file();
                    image.revoked_after.set(Some(image.transfers.get()));
                }
            }
            self.opcode = 0;
            self.status = false;
        } else {
            match (self.opcode, self.lba) {
                (0x25, _) => {
                    bytes[..4].copy_from_slice(&(FIRST + VOLUME_SECTORS - 1).to_be_bytes());
                    bytes[4..].copy_from_slice(&512u32.to_be_bytes());
                }
                (0x28, 0) => {
                    bytes[450] = 0x0c;
                    bytes[454..458].copy_from_slice(&FIRST.to_le_bytes());
                    bytes[458..462].copy_from_slice(&VOLUME_SECTORS.to_le_bytes());
                    bytes[510..].copy_from_slice(&[0x55, 0xaa]);
                }
                (0x28, DATA) => bytes.copy_from_slice(&image.durable.get()),
                (0x28, sector) => volume_sector(sector.checked_sub(FIRST).unwrap(), bytes),
                _ => panic!("unexpected SCSI command"),
            }
            self.status = true;
        }
        Ok(bytes.len())
    }
}

pub const VOLUME_SECTORS: u32 = 32 + 2 * 520 + FAT32_MINIMUM_CLUSTERS;
pub const ROOT: u32 = 32 + 2 * 520;
pub const FILE_CLUSTER: u32 = 11;

pub fn volume_sector(n: u32, sector: &mut [u8]) {
    sector.fill(0);
    assert!(n < VOLUME_SECTORS);
    match n {
        0 => {
            let mut boot = [0; 512];
            boot[..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
            boot[11..13].copy_from_slice(&512u16.to_le_bytes());
            boot[14..16].copy_from_slice(&32u16.to_le_bytes());
            boot[16] = 2;
            boot[44..48].copy_from_slice(&2u32.to_le_bytes());
            boot[67..71].copy_from_slice(&123u32.to_le_bytes());
            boot[510..].copy_from_slice(&[0x55, 0xaa]);
            boot[13] = 1;
            boot[32..36].copy_from_slice(&VOLUME_SECTORS.to_le_bytes());
            boot[36..40].copy_from_slice(&520u32.to_le_bytes());
            sector.copy_from_slice(&boot);
        }
        32 | 552 => {
            for slot in [0, 1, 2, FILE_CLUSTER as usize] {
                sector[slot * 4..slot * 4 + 4].copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
            }
        }
        ROOT => {
            sector[..11].copy_from_slice(b"LOGBOOK BIN");
            sector[11] = 0x20;
            sector[26..28].copy_from_slice(&(FILE_CLUSTER as u16).to_le_bytes());
            sector[28..32].copy_from_slice(&37u32.to_le_bytes());
        }
        _ => {}
    }
}

// Create a new provider-local volume on the caller's retained transport.
// Select its actual registration. No external volume selector or projected
// identity is accepted, and no binding or permission is returned.
pub fn with_hosted_test_volume<
    T: BlockProviderReadTransport + mrml_interface_storage_block_provider_v1::BlockProviderTransport,
    R,
>(
    mut transport: T,
    run: impl FnOnce(OpaqueHandle, &mut Fat32MountedProvider<Fat32BlockMountBackend<'_, T>, 1, 2>) -> R,
) -> R {
    let device = open_extent::single_registration(&mut transport).unwrap();
    assert_eq!(device.logical_block_bytes, 512);
    let volume = OpaqueHandle::new(1, 1).unwrap();
    let binding = Fat32BlockBinding {
        volume,
        session: device.session,
        logical_block_bytes: 512,
    };
    let mut scratch = [0; 512];
    let backend = Fat32BlockMountBackend::new(binding, transport, &mut scratch).unwrap();
    let mut provider = Fat32MountedProvider::for_provider_generation(backend, 1).unwrap();
    run(volume, &mut provider)
}
