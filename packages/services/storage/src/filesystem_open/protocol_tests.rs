use super::*;
use crate::file::tests::{Backend as FileBackend, single_extent};
use mrml_interface_storage_filesystem_v3::{
    BorrowedWriteView, READ_REQUEST_BYTES, ReadError, decode_read_response, encode_read_request,
};
use mrml_model_cpu::{joiner, mixed_one};

fn open_fixture(
    object: StorageObjectId,
) -> (
    FilesystemOpenBroker<1>,
    RefCell<StorageAuthorityTable<2>>,
    StorageHandle,
    StoragePrincipal,
) {
    let volume = object.volume();
    let parent = StorageObjectId::new(volume, 1).unwrap();
    let owner = StoragePrincipal::new(17).unwrap();
    let mut table = StorageAuthorityTable::new();
    let directory = table
        .insert(
            parent,
            StorageObjectKind::Directory,
            StorageRights::OPEN_CHILD,
            owner,
        )
        .unwrap();
    let mut broker = FilesystemOpenBroker::new();
    let handle = broker
        .open_child(
            &mut table,
            directory,
            owner,
            lookup(volume, parent, object),
            StorageRights::READ.union(StorageRights::DELEGATE),
        )
        .unwrap();
    (broker, RefCell::new(table), handle, owner)
}

fn request(
    names: ApplicationReadNames,
    offset: u64,
    view: BorrowedWriteView,
) -> [u8; READ_REQUEST_BYTES] {
    encode_read_request(
        names.volume,
        names.mount_generation,
        names.file,
        offset,
        view,
    )
    .unwrap()
}

#[test]
fn one_open_one_recipient_and_private_reply_lifetime() {
    let (snapshot, mut backing) = state();
    let (mut broker, table, handle, owner) = open_fixture(snapshot.object());
    let app = Recipient::new();
    let sibling = Recipient::new();
    let source = *app.route.endpoint();
    let view = BorrowedWriteView::within(3, 8, 15).unwrap();
    let open = broker
        .prepare_application_read(app.target(), &table, handle, owner, &snapshot, &mut backing)
        .unwrap();
    let first = ApplicationFileProtocol::bind(open).unwrap();
    let old = first.names();
    drop(first);
    let open = broker
        .prepare_application_read(app.target(), &table, handle, owner, &snapshot, &mut backing)
        .unwrap();
    let mut protocol = ApplicationFileProtocol::bind(open).unwrap();
    let names = protocol.names();
    assert_eq!(names.mount_generation, 7);
    let mut staging = [0xff; 15];
    for (caller, names, offset, expected) in [
        (source, names, 4092, Ok(8)),
        (source, names, 8290, Err(ReadError::InvalidRequest)),
        (
            *sibling.route.endpoint(),
            names,
            4092,
            Err(ReadError::PermissionDenied),
        ),
        (
            source,
            ApplicationReadNames {
                file: old.file,
                ..names
            },
            4092,
            Err(ReadError::StaleObject),
        ),
        (
            source,
            ApplicationReadNames {
                volume: old.volume,
                ..names
            },
            4092,
            Err(ReadError::StaleObject),
        ),
        (
            source,
            ApplicationReadNames {
                mount_generation: 8,
                ..names
            },
            4092,
            Err(ReadError::StaleObject),
        ),
    ] {
        staging.fill(0xff);
        protocol
            .read(
                caller,
                &request(names, offset, view),
                &mut staging,
                |reply, data| {
                    assert_eq!(decode_read_response(&reply, 8).unwrap(), expected);
                    if expected.is_ok() {
                        assert!(app.backend.try_borrow_mut().is_err());
                        assert!(app.admission.try_borrow_mut().is_err());
                        assert!(table.try_borrow_mut().is_err());
                        assert_eq!(data, b"AAAA\0\0\0\0")
                    } else {
                        assert!(data.is_empty())
                    }
                },
            )
            .unwrap();
        assert_eq!(staging, [0; 15]);
    }
    broker
        .revoke_mount(&mut table.borrow_mut(), snapshot.object().volume(), 7)
        .unwrap();
    protocol
        .read(
            source,
            &request(names, 0, view),
            &mut staging,
            |reply, data| {
                assert_eq!(
                    decode_read_response(&reply, 8).unwrap(),
                    Err(ReadError::PermissionDenied)
                );
                assert!(data.is_empty());
            },
        )
        .unwrap();
    assert_eq!(staging, [0; 15]);
}

type ModelRead<'a> =
    ApplicationFileProtocol<'a, AdmittedApplicationGuestFactory<()>, FileBackend, 1, 2, 1>;

struct ProtocolBacking<'a, 'b> {
    protocol: ModelRead<'a>,
    source: ApplicationMicrovmEndpoint,
    staging: &'b mut [u8; PAGE_BYTES],
    reads: &'b Cell<usize>,
}

impl Backing for ProtocolBacking<'_, '_> {
    fn byte_len(&self) -> Result<u64, Error> {
        self.protocol
            .checked_len(self.source)
            .map_err(|_| Error::Io)
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize, Error> {
        let len = out.len() as u64;
        let view = BorrowedWriteView::within(0, len, PAGE_BYTES as u64).ok_or(Error::Range)?;
        let wire = request(self.protocol.names(), offset, view);
        self.reads.set(self.reads.get() + 1);
        self.protocol
            .read(
                self.source,
                &wire,
                &mut self.staging[..out.len()],
                |reply, bytes| {
                    if decode_read_response(&reply, len) != Ok(Ok(len)) || bytes.len() != out.len()
                    {
                        return Err(Error::Io);
                    }
                    out.copy_from_slice(bytes);
                    Ok(out.len())
                },
            )
            .map_err(|_| Error::Io)?
    }
}

#[test]
#[ignore = "requires the pinned, external original joiner and six-case oracle"]
fn original_mixed_one_through_owner_read_protocol() {
    use std::{fs::File, io::Read};
    fn external(key: &str, len: usize) -> std::vec::Vec<u8> {
        let mut raw = std::vec![0; len];
        let mut file = File::open(std::env::var_os(key).expect(key)).unwrap();
        assert_eq!(file.metadata().unwrap().len(), len as u64);
        file.read_exact(&mut raw).unwrap();
        raw
    }
    let raw = external("MRML_ZIPFORMER_JOINER", joiner::MODEL.bytes as usize);
    let oracle = external("MRML_ZIPFORMER_ORACLE", 6 * 500 * 4);
    assert_eq!(
        mrml_crypto::Sha256::digest(&oracle),
        [
            0xef, 0x25, 0x18, 0xa7, 0xbf, 0x79, 0x07, 0x86, 0xf4, 0x90, 0x07, 0xdc, 0x7a, 0x16,
            0xac, 0x81, 0x82, 0x56, 0x68, 0x29, 0x6d, 0x69, 0x46, 0xb3, 0xaa, 0x2d, 0xdd, 0x98,
            0x07, 0x3f, 0x85, 0x6a,
        ]
    );
    let (snapshot, mut backing) = single_extent(&raw);
    drop(raw);
    let (mut broker, table, handle, owner) = open_fixture(snapshot.object());
    let app = Recipient::new();
    let open = broker
        .prepare_application_read(app.target(), &table, handle, owner, &snapshot, &mut backing)
        .unwrap();
    let protocol = ApplicationFileProtocol::bind(open).unwrap();
    let reads = Cell::new(0);
    let mut staging = [0; PAGE_BYTES];
    let mut adapter = ProtocolBacking {
        protocol,
        source: *app.route.endpoint(),
        staging: &mut staging,
        reads: &reads,
    };
    let mut work = mixed_one::Workspace::zeroed();
    let oracle = oracle[2000..4000].try_into().unwrap();
    let mut inputs = mixed_one::Inputs {
        model: &mut adapter,
        oracle,
    };
    let got = mixed_one::run(Some(&mut inputs), &mut work).unwrap();
    std::println!(
        "freestanding diagnostic (host): READs={} logits=500 max_abs={:.12} rms={:.12} top={}/{} workspace={}",
        reads.get(),
        got.max_abs,
        got.mean_squared_error.sqrt(),
        got.top,
        got.oracle_top,
        core::mem::size_of::<mixed_one::Workspace>()
    );
    assert_eq!(reads.get(), 9);
    assert!(got.max_abs <= 0.0001 && got.mean_squared_error.sqrt() <= 0.00002);
    assert_eq!((got.top, got.oracle_top), (314, 314));

    // The diagnostic closed its reader. Open a new consumer for the independent
    // resident-page revocation check, with the same backing and binding.
    let mut index = [[0; 32]; 4];
    let mut page = [0; PAGE_BYTES];
    let mut reader = Reader::open(&mut adapter, joiner::MODEL, &mut index, &mut page).unwrap();
    let mut row = [0; 4];
    reader.read_exact(822, &mut row).unwrap();
    let before = reads.get();
    assert_eq!(before, 14);
    reader.read_exact(822, &mut row).unwrap();
    assert_eq!(reads.get(), before);
    broker
        .revoke_mount(&mut table.borrow_mut(), snapshot.object().volume(), 7)
        .unwrap();
    assert_eq!(reader.read_exact(822, &mut row), Err(Error::Io));
    assert_eq!(row, [0; 4]);
    assert_eq!(reads.get(), before);
    drop(reader);
    let mut withdrawn = mixed_one::Inputs {
        model: &mut adapter,
        oracle,
    };
    assert_eq!(
        mixed_one::run(Some(&mut withdrawn), &mut work),
        Err(mixed_one::CheckError::ModelRead(Error::Io))
    );
    assert_eq!(reads.get(), before);
    assert!(page.iter().chain(staging.iter()).all(|&v| v == 0));
    assert_eq!(index, [[0; 32]; 4]);
}
