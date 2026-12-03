use super::*;

#[path = "partition_transaction_tests.rs"]
mod partition_transaction_tests;
use mrml_interface_storage_block_provider_v1 as block;
use mrml_interface_storage_filesystem_v3 as fs;

use crate::hosted_volume_fixture::{FILE_CLUSTER, ROOT, VOLUME_SECTORS, volume_sector};

fn open_logbook<T: BlockProviderReadTransport>(
    provider: &mut Fat32MountedProvider<Fat32BlockMountBackend<'_, T>, 1, 2>,
    volume: OpaqueHandle,
    mounted: MountResponse,
) -> (u64, WriteRequest) {
    let mut name = *b"LOGBOOK.BIN";
    let view = fs::BorrowedReadView::within(0, 11, 11).unwrap();
    let lookup = fs::encode_lookup_request(volume, mounted.generation, mounted.root, view).unwrap();
    let object = fs::decode_lookup_response(
        &provider
            .lookup_with_scratch(&lookup, &mut name, &mut [0; 512])
            .unwrap(),
    )
    .unwrap()
    .unwrap();
    let open = fs::encode_open_request(volume, mounted.generation, mounted.root, object).unwrap();
    let file = fs::decode_open_response(&FilesystemOpenTransport::open(provider, &open).unwrap())
        .unwrap()
        .unwrap();
    let request = WriteRequest {
        volume,
        generation: mounted.generation,
        file,
        offset: 31,
        input: fs::BorrowedReadView::within(2, 6, 8).unwrap(),
    };
    (object, request)
}

// Generate sparse sectors on demand. Only block READ is implemented.
struct Image {
    session: BlockOpaqueHandle,
    defect: Option<(u32, usize, u8)>,
    retired: bool,
    device: block::BlockProviderDevice,
    replace_after_read: bool,
    mirrored_link: bool,
    directory_alias: bool,
}

impl block::BlockProviderTransport for Image {
    fn enumerate(
        &mut self,
        wire: &[u8; block::ENUMERATE_REQUEST_BYTES],
        memory: &mut [u8],
    ) -> Result<[u8; block::ENUMERATE_RESPONSE_BYTES], BlockProtocolError> {
        let query = block::decode_enumerate_request(wire, memory.len() as u64)?;
        let catalog = block::encode_block_device_catalog(&[self.device], query.output, memory)?;
        Ok(block::encode_enumerate_response(Ok(catalog)))
    }
}

impl BlockProviderReadTransport for Image {
    fn read(
        &mut self,
        wire: &[u8; block::READ_REQUEST_BYTES],
        memory: &mut [u8],
    ) -> Result<[u8; block::READ_RESPONSE_BYTES], BlockProtocolError> {
        let request = block::decode_read_request(wire, memory.len() as u64)?;
        if self.retired || request.session != self.session {
            return Ok(block::encode_read_response(Err(
                BlockReadError::StaleObject,
            )));
        }
        assert_eq!((request.sector_count, memory.len()), (1, 4096));
        memory.fill(0);
        for (i, sector) in memory.chunks_exact_mut(512).enumerate() {
            let n = (request.lba * 8 + i as u64) as u32;
            volume_sector(n, sector);
            if n == ROOT && self.directory_alias {
                sector.copy_within(0..32, 32);
                sector[32..43].copy_from_slice(b"ALIAS   BIN");
            }
            if self.mirrored_link && (n == 500 || n == 1020) {
                sector[..4].copy_from_slice(&FILE_CLUSTER.to_le_bytes());
            }
            if self.replace_after_read && n == ROOT {
                self.device.media_generation += 1;
            }
            if let Some((bad, offset, value)) = self.defect {
                if n == bad {
                    sector[offset] = value;
                }
            }
        }
        Ok(block::encode_read_response(Ok(memory.len() as u64)))
    }
}

// Read-only SCSI target for a disposable whole-volume image. The USB library
// handles CBW/CSW framing, session registration and enumeration.
#[derive(Default)]
struct BulkImage {
    tag: [u8; 4],
    opcode: u8,
    lba: u32,
    status_pending: bool,
}

impl mrml_storage_usb::BulkTransport for BulkImage {
    type Error = ();

    fn bulk_out(&mut self, cbw: &[u8]) -> Result<usize, ()> {
        assert_eq!(self.opcode, 0);
        assert_eq!(cbw.len(), 31);
        assert_eq!(&cbw[..4], b"USBC");
        assert_eq!(cbw[12], 0x80);
        self.tag.copy_from_slice(&cbw[4..8]);
        self.opcode = cbw[15];
        assert!(matches!(self.opcode, 0x25 | 0x28));
        self.lba = u32::from_be_bytes(cbw[17..21].try_into().unwrap());
        Ok(31)
    }

    fn bulk_in(&mut self, bytes: &mut [u8]) -> Result<usize, ()> {
        if self.status_pending {
            assert_eq!(bytes.len(), 13);
            bytes.fill(0);
            bytes[..4].copy_from_slice(b"USBS");
            bytes[4..8].copy_from_slice(&self.tag);
            self.status_pending = false;
            self.opcode = 0;
        } else {
            match self.opcode {
                0x25 => {
                    assert_eq!(bytes.len(), 8);
                    bytes[..4].copy_from_slice(&(VOLUME_SECTORS - 1).to_be_bytes());
                    bytes[4..].copy_from_slice(&512u32.to_be_bytes());
                }
                0x28 => {
                    assert_eq!(bytes.len(), 512);
                    volume_sector(self.lba, bytes);
                }
                _ => return Err(()),
            }
            self.status_pending = true;
        }
        Ok(bytes.len())
    }
}

#[test]
fn inspected_file_uses_the_generation_registered_by_the_usb_controller() {
    use mrml_storage_usb::{UsbDisk, block_provider::ControllerWriteMedium};

    let session = BlockOpaqueHandle::new(3, 8).unwrap();
    let generation = NonZeroU64::new(29).unwrap();
    let controller = ControllerWriteMedium::new(
        UsbDisk::probe(BulkImage::default()).unwrap(),
        session,
        generation,
    );
    let volume = OpaqueHandle::new(2, 1).unwrap();
    // This hosted volume consumes the controller's actual read provider.
    let binding = Fat32BlockBinding {
        volume,
        session,
        logical_block_bytes: 512,
    };
    let mut scratch = [0; 512];
    let backend =
        Fat32BlockMountBackend::new(binding, controller.into_read_provider(), &mut scratch)
            .unwrap();
    let mut provider =
        Fat32MountedProvider::<_, 1, 2>::for_provider_generation(backend, 7).unwrap();
    let plain = provider.mount(volume).unwrap();
    let (_, plain_request) = open_logbook(&mut provider, volume, plain);
    assert_eq!(
        provider.inspect_open_extent(&plain_request, generation),
        Err(ExtentInspectionError::Medium)
    );
    provider.unmount(volume, plain.generation).unwrap();

    let mounted = provider
        .mount_for_extent_inspection(volume, generation)
        .unwrap();
    let (object, request) = open_logbook(&mut provider, volume, mounted);
    let extent = provider.inspect_open_extent(&request, generation).unwrap();
    assert_eq!(
        (
            extent.session(),
            extent.media_generation(),
            extent.object(),
            extent.file()
        ),
        (session, 29, object, request.file)
    );
    assert_eq!(
        (extent.partition_sector(), extent.sector_bytes()),
        (ROOT + FILE_CLUSTER - 2, 31..37)
    );
    // Correlate the controller's registered mount without a controller writer.
    // The installed dispatch must never inspect the transferred payload.
    use crate::userspace_syscall_adapter::tests::expect_registered_write_refusal;
    let mut cluster = [0; 512];
    let mut staging = [0; 512];
    let mut service = crate::Fat32DispatchService::new(provider, &mut cluster, &mut staging);
    expect_registered_write_refusal(&mut service, request, fs::WriteError::PermissionDenied);
    expect_registered_write_refusal(
        &mut service,
        WriteRequest {
            offset: 32,
            ..request
        },
        fs::WriteError::InvalidRequest,
    );
    expect_registered_write_refusal(&mut service, plain_request, fs::WriteError::StaleObject);
    let mut provider = service.into_provider();
    provider.backend.transport.invalidate_session();
    assert_eq!(
        provider.inspect_open_extent(&request, generation),
        Err(ExtentInspectionError::Medium)
    );
}

#[test]
fn ordinary_open_inspects_only_the_named_file_on_its_retained_block_session() {
    let volume = OpaqueHandle::new(4, 7).unwrap();
    let session = BlockOpaqueHandle::new(9, 11).unwrap();
    let mut scratch = [0; 4096];
    let backend = Fat32BlockMountBackend::new(
        crate::tests::block_binding(volume, session),
        Image {
            session,
            defect: None,
            retired: false,
            replace_after_read: false,
            mirrored_link: false,
            directory_alias: false,
            device: block::BlockProviderDevice {
                session,
                media_generation: 17,
                logical_block_count: u64::from(VOLUME_SECTORS).div_ceil(8),
                logical_block_bytes: 4096,
                flags: block::BLOCK_DEVICE_FLAG_READ_ONLY,
            },
        },
        &mut scratch,
    )
    .unwrap();
    let mut provider =
        Fat32MountedProvider::<_, 1, 2>::for_provider_generation(backend, 4).unwrap();
    let generation = NonZeroU64::new(17).unwrap();
    assert_eq!(
        provider.mount_for_extent_inspection(volume, generation.checked_add(1).unwrap()),
        Err(ExtentInspectionError::Medium)
    );
    let mounted = provider
        .mount_for_extent_inspection(volume, generation)
        .unwrap();
    let (object, request) = open_logbook(&mut provider, volume, mounted);
    let file = request.file;
    let extent = provider.inspect_open_extent(&request, generation).unwrap();
    assert_eq!(
        (
            extent.volume(),
            extent.mount_generation(),
            extent.object(),
            extent.file()
        ),
        (volume, mounted.generation, object, file)
    );
    assert_eq!(
        (extent.session(), extent.media_generation()),
        (session, generation.get())
    );
    assert_eq!(extent.partition_sector(), ROOT + FILE_CLUSTER - 2);
    assert_eq!(extent.sector_bytes(), 31..37);
    for offset in [32, u64::MAX] {
        assert_eq!(
            provider.inspect_open_extent(&WriteRequest { offset, ..request }, generation),
            Err(ExtentInspectionError::InvalidRange)
        );
    }
    for defect in [
        (0, 67, 0),         // New volume ID.
        (ROOT, 0, b'X'),    // Replacement directory entry.
        (ROOT, 32, b'A'),   // A second reachable entry.
        (ROOT, 11, 0x21),   // File became read-only.
        (32, 44, 0),        // One table no longer ends the file chain.
        (552 + 500, 0, 11), // Late inbound reference in the second copy.
    ] {
        provider.backend.transport.defect = Some(defect);
        assert!(provider.inspect_open_extent(&request, generation).is_err());
    }
    provider.backend.transport.defect = None;
    provider.backend.transport.directory_alias = true;
    assert_eq!(
        provider.inspect_open_extent(&request, generation),
        Err(ExtentInspectionError::Allocation)
    );
    provider.backend.transport.directory_alias = false;
    provider.backend.transport.mirrored_link = true;
    assert_eq!(
        provider.inspect_open_extent(&request, generation),
        Err(ExtentInspectionError::Allocation)
    );
    provider.backend.transport.mirrored_link = false;
    assert_eq!(
        provider.inspect_open_extent(&request, generation.checked_add(1).unwrap()),
        Err(ExtentInspectionError::Medium)
    );
    let capacity = provider.backend.transport.device.logical_block_count;
    provider.backend.transport.device.logical_block_count = capacity - 1;
    assert_eq!(
        provider.inspect_open_extent(&request, generation),
        Err(ExtentInspectionError::Medium)
    );
    provider.backend.transport.device.logical_block_count = capacity;
    provider.backend.transport.replace_after_read = true;
    assert_eq!(
        provider.inspect_open_extent(&request, generation),
        Err(ExtentInspectionError::Medium)
    );
    provider.backend.transport.replace_after_read = false;
    provider.backend.transport.device.media_generation = generation.get();
    provider.backend.transport.retired = true;
    assert!(matches!(
        provider.inspect_open_extent(&request, generation),
        Err(ExtentInspectionError::Read(_))
    ));
    provider.backend.transport.retired = false;
    // Even with matching bytes, a successor cannot adopt the old mount.
    provider.backend.transport.device.media_generation += 1;
    assert_eq!(
        provider.inspect_open_extent(&request, generation.checked_add(1).unwrap()),
        Err(ExtentInspectionError::Medium)
    );
    provider.backend.transport.device.media_generation = generation.get();
    let _ = provider.backend_mut();
    assert_eq!(
        provider.inspect_open_extent(&request, generation),
        Err(ExtentInspectionError::Medium)
    );
    provider.close_open(file).unwrap();
    assert!(matches!(
        provider.inspect_open_extent(&request, generation),
        Err(ExtentInspectionError::Open(_))
    ));
    provider.unmount(volume, mounted.generation).unwrap();
    provider.mount(volume).unwrap();
    assert!(matches!(
        provider.inspect_open_extent(&request, generation),
        Err(ExtentInspectionError::Open(_))
    ));
}
