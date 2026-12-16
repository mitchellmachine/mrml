//! Owner-level tests. Admission uses a hosted backend with a unit payload.
#[path = "protocol_tests.rs"]
mod protocol_tests;
use super::{tests::lookup, *};
use crate::file::tests::state;
extern crate std;
use core::cell::{Cell, RefCell};
use mrml_kernel::{
    AdmittedApplicationGuestFactory, ApplicationMicrovmEndpoint, IsolationAdmissionTable,
    IsolationApplicationSpec, IsolationMode, IsolationPlacement, ObjectId,
    PreparedMicrovmApplicationBackend, RoutedIsolationApplication,
    launch_prepared_isolation_application_route, prepare_isolation_application_route,
};
use mrml_model_cpu::extent::{Backing, Error, Identity, PAGE_BYTES, Reader};

type Backend = PreparedMicrovmApplicationBackend<AdmittedApplicationGuestFactory<()>>;
struct Recipient {
    route: RoutedIsolationApplication<ApplicationMicrovmEndpoint>,
    admission: RefCell<IsolationAdmissionTable<1>>,
    backend: RefCell<Backend>,
}
impl Recipient {
    fn new() -> Self {
        let spec = IsolationApplicationSpec::new(
            ObjectId(7),
            ObjectId(8),
            1,
            [9; 64],
            3,
            4,
            IsolationPlacement::Microvm,
        )
        .unwrap();
        let mut admission =
            IsolationAdmissionTable::new(IsolationMode::HostedRegression, 3, 4).unwrap();
        let pending = prepare_isolation_application_route(&mut admission, spec).unwrap();
        let mut backend = Backend::new(AdmittedApplicationGuestFactory::new(spec, ()));
        let route =
            launch_prepared_isolation_application_route(&mut admission, &mut backend, pending)
                .unwrap();
        Self {
            route,
            admission: RefCell::new(admission),
            backend: RefCell::new(backend),
        }
    }
    fn target(&self) -> ApplicationFileRecipient<'_, AdmittedApplicationGuestFactory<()>, 1> {
        ApplicationFileRecipient {
            route: &self.route,
            admission: &self.admission,
            backend: &self.backend,
        }
    }
}

type TestRead<'a, const A: usize> = ApplicationFileRead<
    'a,
    AdmittedApplicationGuestFactory<()>,
    crate::file::tests::Backend,
    1,
    A,
    3,
>;

#[test]
fn checked_prelaunch_snapshot_keeps_original_read_owner_and_version() {
    let (snapshot, mut backing) = state();
    let exact = snapshot.object();
    let volume = exact.volume();
    let parent = StorageObjectId::new(volume, 1).unwrap();
    let owner = StoragePrincipal::new(17).unwrap();
    let mut table = StorageAuthorityTable::<2>::new();
    let directory = table
        .insert(
            parent,
            StorageObjectKind::Directory,
            StorageRights::OPEN_CHILD,
            owner,
        )
        .unwrap();
    let mut broker = FilesystemOpenBroker::<1>::new();
    let opened = broker
        .open_child(
            &mut table,
            directory,
            owner,
            lookup(volume, parent, exact),
            StorageRights::READ,
        )
        .unwrap();
    let table = RefCell::new(table);
    assert!(matches!(
        broker.checked_opened_file(
            &table,
            opened,
            StoragePrincipal::new(19).unwrap(),
            &snapshot,
            &mut backing,
        ),
        Err(ApplicationFileReadError::Denied)
    ));
    let mut checked = broker
        .checked_opened_file(&table, opened, owner, &snapshot, &mut backing)
        .unwrap();
    let version = checked.version().unwrap();
    assert_eq!(version.object(), exact);
    assert_eq!(version.generation(), snapshot.generation());
    assert_eq!(version.length(), snapshot.length());
    let owned = checked.collect_owned::<16384>().unwrap();
    assert_eq!(owned.version(), version);
    assert_eq!(owned.owner(), owner);
    assert_eq!(owned.opened(), opened);
    assert_eq!(owned.bytes().len() as u64, snapshot.length());
    assert_eq!(&owned.bytes()[4092..4100], b"AAAA\0\0\0\0");
    assert!(matches!(
        checked.collect_owned::<64>(),
        Err(ApplicationFileReadError::TooLarge)
    ));
    assert_eq!(checked.version(), Ok(version));
    let mut bytes = [0xff; 8];
    checked.read_at(4092, &mut bytes).unwrap();
    assert_eq!(&bytes, b"AAAA\0\0\0\0");
    table.borrow_mut().revoke(opened, owner).unwrap();
    assert!(matches!(
        checked.collect_owned::<16384>(),
        Err(ApplicationFileReadError::Denied)
    ));
    assert!(matches!(
        checked.version(),
        Err(ApplicationFileReadError::Denied)
    ));
    bytes.fill(0xff);
    assert!(matches!(
        checked.read_at(4092, &mut bytes),
        Err(ApplicationFileReadError::Denied)
    ));
    assert_eq!(bytes, [0; 8]);
}

struct Source<'g, 'a, const A: usize> {
    file: &'g mut TestRead<'a, A>,
    caller: ApplicationMicrovmEndpoint,
    fetches: &'g Cell<usize>,
}
impl<const A: usize> Backing for Source<'_, '_, A> {
    fn byte_len(&self) -> Result<u64, Error> {
        self.file.checked_len(self.caller).map_err(|_| Error::Io)
    }
    fn read_at(&mut self, at: u64, out: &mut [u8]) -> Result<usize, Error> {
        self.fetches.set(self.fetches.get() + 1);
        self.file
            .stage_extent(self.caller, at, out)
            .map_err(|_| Error::Io)?;
        Ok(out.len())
    }
}

/// The first fetch checks the full fixture, the second fills the resident page.
/// Revocation must be visible on the same offset without a third fetch.
fn check_resident_revocation<const A: usize>(
    grant: &mut TestRead<'_, A>,
    source: ApplicationMicrovmEndpoint,
    revoke: impl FnOnce(),
) {
    let mut row = [0xff; 8];
    let mut hash = mrml_crypto::Sha256::new();
    hash.update(&[b'A'; 4096]);
    hash.update(&[0; 4096]);
    hash.update(&[b'B'; 100]);
    let identity = Identity {
        bytes: 8292,
        sha256: hash.finalize(),
    };
    let mut page: std::boxed::Box<[u8; PAGE_BYTES]> = std::vec![0; PAGE_BYTES]
        .into_boxed_slice()
        .try_into()
        .unwrap();
    let mut index = [[0u8; 32]; 1];
    let fetches = Cell::new(0);
    let adapter = Source {
        file: grant,
        caller: source,
        fetches: &fetches,
    };
    let mut reader = Reader::open(adapter, identity, &mut index, &mut page).unwrap();
    reader.read_exact(8192, &mut row).unwrap();
    assert_eq!(row, [b'B'; 8]);
    assert_eq!(fetches.get(), 2);
    reader.read_exact(8192, &mut row).unwrap();
    assert_eq!(fetches.get(), 2);
    revoke();
    assert_eq!(reader.read_exact(8192, &mut row), Err(Error::Io));
    assert_eq!(row, [0; 8]);
    assert_eq!(fetches.get(), 2);
    drop(reader);
    assert!(page.iter().all(|&v| v == 0));
}

#[test]
fn private_reads_require_the_exact_open_snapshot_and_live_recipient() {
    let (snapshot, mut backing) = state();
    let exact = snapshot.object();
    let volume = exact.volume();
    let parent = StorageObjectId::new(volume, 1).unwrap();
    let owner = StoragePrincipal::new(17).unwrap();
    let rights = StorageRights::READ.union(StorageRights::DELEGATE);
    let mut table = StorageAuthorityTable::<8>::new();
    let directory = table
        .insert(
            parent,
            StorageObjectKind::Directory,
            StorageRights::OPEN_CHILD,
            owner,
        )
        .unwrap();
    let mut broker = FilesystemOpenBroker::<4>::new();
    let opened = broker
        .open_child(
            &mut table,
            directory,
            owner,
            lookup(volume, parent, exact),
            rights,
        )
        .unwrap();
    let read_only = broker
        .open_child(
            &mut table,
            directory,
            owner,
            lookup(volume, parent, exact),
            StorageRights::READ,
        )
        .unwrap();
    let other = StorageObjectId::new(volume, 33).unwrap();
    let other_open = broker
        .open_child(
            &mut table,
            directory,
            owner,
            lookup(volume, parent, other),
            rights,
        )
        .unwrap();
    let outside = table
        .insert(exact, StorageObjectKind::File, rights, owner)
        .unwrap();
    let table = RefCell::new(table);
    let app = Recipient::new();
    let sibling = Recipient::new();
    for (open, principal) in [
        (read_only, owner),
        (other_open, owner),
        (outside, owner),
        (opened, StoragePrincipal::new(19).unwrap()),
    ] {
        assert!(matches!(
            broker.prepare_application_read(
                app.target(),
                &table,
                open,
                principal,
                &snapshot,
                &mut backing
            ),
            Err(ApplicationFileReadError::Denied)
        ));
    }

    let mut grant = broker
        .prepare_application_read(app.target(), &table, opened, owner, &snapshot, &mut backing)
        .unwrap();
    let source = *app.route.endpoint();
    let mut row = [0xff; 8];
    grant.stage_extent(source, 4092, &mut row).unwrap();
    assert_eq!(&row, b"AAAA\0\0\0\0");
    grant.stage_extent(source, 8188, &mut row).unwrap();
    assert_eq!(&row, b"\0\0\0\0BBBB");
    assert!(
        grant
            .stage_extent(source, snapshot.length() - 1, &mut row)
            .is_err()
    );
    assert_eq!(row, [0; 8]);
    let mut long = [1u8; MAX_APPLICATION_FILE_READ + 1];
    assert_eq!(
        grant.stage_extent(source, 0, &mut long),
        Err(ApplicationFileReadError::TooLarge)
    );
    assert!(long.iter().all(|&v| v == 1));
    assert_eq!(
        grant.stage_extent(*sibling.route.endpoint(), 0, &mut row),
        Err(ApplicationFileReadError::Denied)
    );
    {
        let _changing = table.borrow_mut();
        assert_eq!(
            grant.stage_extent(source, 0, &mut row),
            Err(ApplicationFileReadError::Busy)
        );
    }
    check_resident_revocation(&mut grant, source, || {
        assert_eq!(
            broker
                .revoke_mount(&mut table.borrow_mut(), volume, 7)
                .unwrap(),
            3
        );
    });
    row.fill(0xff);
    assert!(matches!(
        grant.stage_extent(source, 0, &mut row),
        Err(ApplicationFileReadError::File(
            crate::FileReadError::Authority(_)
        ))
    ));
    assert_eq!(row, [0; 8]);
}

#[test]
fn admission_or_backend_retirement_ends_owner_reads() {
    let (snapshot, mut backing) = state();
    let volume = snapshot.object().volume();
    let parent = StorageObjectId::new(volume, 1).unwrap();
    let owner = StoragePrincipal::new(17).unwrap();
    let mut table = StorageAuthorityTable::<2>::new();
    let directory = table
        .insert(
            parent,
            StorageObjectKind::Directory,
            StorageRights::OPEN_CHILD,
            owner,
        )
        .unwrap();
    let mut broker = FilesystemOpenBroker::<1>::new();
    let opened = broker
        .open_child(
            &mut table,
            directory,
            owner,
            lookup(volume, parent, snapshot.object()),
            StorageRights::READ.union(StorageRights::DELEGATE),
        )
        .unwrap();
    let table = RefCell::new(table);
    for retire_backend in [false, true] {
        let app = Recipient::new();
        let source = *app.route.endpoint();
        {
            let mut grant = broker
                .prepare_application_read(
                    app.target(),
                    &table,
                    opened,
                    owner,
                    &snapshot,
                    &mut backing,
                )
                .unwrap();
            check_resident_revocation(&mut grant, source, || {
                if retire_backend {
                    app.backend.borrow_mut().retire_guest(&source).unwrap();
                } else {
                    app.route
                        .retire_in(&mut app.admission.borrow_mut())
                        .unwrap();
                }
            });
            let mut out = [0xff; 8];
            assert_eq!(
                grant.stage_extent(source, 0, &mut out),
                Err(ApplicationFileReadError::Denied)
            );
            assert_eq!(out, [0; 8]);
        }
        assert!(matches!(
            broker.prepare_application_read(
                app.target(),
                &table,
                opened,
                owner,
                &snapshot,
                &mut backing
            ),
            Err(ApplicationFileReadError::Denied)
        ));
    }
}
