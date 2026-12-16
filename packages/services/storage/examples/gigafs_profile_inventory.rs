//! Synthetic metadata inventory keyed by stable model identity.

use mrml_storage::{
    GigaFsNestedModel, GigaFsPosixProfile, GigaFsProfileLookup, GigaFsProfileMetadata,
    DirectoryError, GigaFsModelError, GigaFsProfilePresence, StorageName, StorageObjectKind,
};

fn display(row: GigaFsProfilePresence) -> &'static str {
    match row {
        GigaFsProfilePresence::Recorded { posix: true, windows_acl: true, selinux_label: true } =>
            "POSIX, Windows-style ACL and SELinux metadata recorded",
        GigaFsProfilePresence::Recorded { .. } => "Partial synthetic metadata record",
        GigaFsProfilePresence::NoRecord => "No synthetic metadata record",
        GigaFsProfilePresence::NoVisibleBinding => "No visible binding",
    }
}

fn synthetic_inventory() -> (&'static str, &'static str) {
    let volume = mrml_storage::VolumeId::new([42; 16]).unwrap();
    let mut model = GigaFsNestedModel::<3, 8>::new(volume).unwrap();
    let root = model.root();
    let directory = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let view = model.create(root, StorageName::new("visible").unwrap(), directory).unwrap();
    let sibling = model.create(root, StorageName::new("elsewhere").unwrap(), directory).unwrap();
    let name = StorageName::new("report").unwrap();
    let selected = model.create(view, name, file).unwrap();
    let outside = model.create(sibling, name, file).unwrap();
    let unrecorded = model.create(view, StorageName::new("notes").unwrap(), file).unwrap();

    let profiles = GigaFsProfileMetadata {
        posix: Some(GigaFsPosixProfile { uid: 1001, gid: 1002, mode: 0o640 }),
        windows_acl: Some(b"\x00fabricated-acl\xff"),
        selinux_label: Some(b"system_u:object_r:gigafs_fixture_t:s0"),
    };
    let records = [
        (selected, profiles),
        (outside, GigaFsProfileMetadata { selinux_label: Some(b"elsewhere"), ..profiles }),
    ];
    let provider = |id| records.iter().find(|(key, _)| *key == id).map(|(_, data)| *data);
    let result = model.lookup_profile_metadata_in_view(view, selected, provider).unwrap();
    assert_eq!(result, GigaFsProfileLookup::Found(profiles));
    assert_eq!(
        model.lookup_profile_metadata_in_view(view, outside, |_| panic!("queried outside the view")),
        Ok(GigaFsProfileLookup::NoVisibleBinding)
    );
    assert_eq!(
        model.lookup_profile_metadata_in_view(view, view, |_| panic!("queried the view root")),
        Ok(GigaFsProfileLookup::NoVisibleBinding)
    );
    assert_eq!(
        model.lookup_profile_metadata_in_view(view, unrecorded, provider),
        Ok(GigaFsProfileLookup::NoRecord)
    );
    let renamed = StorageName::new("renamed").unwrap();
    model.rename(view, name, selected, renamed).unwrap();
    assert_eq!(
        model.lookup_profile_metadata_in_view(view, selected, provider),
        Ok(GigaFsProfileLookup::Found(profiles))
    );
    let targets = [outside, selected, unrecorded, selected];
    let recorded = GigaFsProfilePresence::Recorded {
        posix: true,
        windows_acl: true,
        selinux_label: true,
    };
    let hidden = GigaFsProfilePresence::NoVisibleBinding;
    let absent = GigaFsProfilePresence::NoRecord;
    let mut rows = [recorded; 5];
    assert_eq!(
        model.inventory_profile_presence_in_view(view, &targets, &mut rows[..3], |_| {
            panic!("provider should not be queried during capacity refusal")
        }),
        Err(GigaFsModelError::Directory(DirectoryError::Capacity))
    );
    assert_eq!(rows, [recorded; 5]);

    let expected_calls = [selected, unrecorded, selected];
    let mut next_call = 0;
    model.inventory_profile_presence_in_view(view, &targets, &mut rows, |id| {
        assert_eq!(id, expected_calls[next_call]);
        next_call += 1;
        provider(id)
    }).unwrap();
    assert_eq!(next_call, expected_calls.len());
    assert_eq!(rows, [hidden, recorded, absent, recorded, recorded]);

    let before_move = display(rows[1]);
    let saved = rows;
    assert!(model.inventory_profile_presence_in_view(selected, &targets, &mut rows, |_| {
        panic!("provider should not be queried for an invalid view")
    }).is_err());
    assert_eq!(rows, saved);

    model.move_empty_file(view, renamed, selected, sibling, renamed).unwrap();
    model.inventory_profile_presence_in_view(view, &targets, &mut rows, |id| {
        assert_eq!(id, unrecorded);
        provider(id)
    }).unwrap();
    assert_eq!(rows, [hidden, hidden, absent, hidden, recorded]);

    (before_move, display(rows[1]))
}

fn main() {
    let (before, after) = synthetic_inventory();
    println!("Before move: {before}");
    println!("After move: {after}");
}

#[test]
fn profile_inventory_preserves_order_and_skips_hidden_ids_after_move() {
    assert_eq!(synthetic_inventory(), ("POSIX, Windows-style ACL and SELinux metadata recorded", "No visible binding"));
}


#[test]
fn mixed_profiles_preserve_present_empty_fields_by_stable_id() {
    let mut model = GigaFsNestedModel::<1, 3>::new(mrml_storage::VolumeId::new([43; 16]).unwrap()).unwrap();
    let view = model.root();
    let file = StorageObjectKind::File;
    let windows = model.create(view, StorageName::new("z-windows").unwrap(), file).unwrap();
    let linux = model.create(view, StorageName::new("a-linux").unwrap(), file).unwrap();
    let absent = model.create(view, StorageName::new("m-unrecorded").unwrap(), file).unwrap();
    let acl = [0, 0xff, 0x80];
    let windows_profile = GigaFsProfileMetadata {
        posix: None,
        windows_acl: Some(&acl),
        selinux_label: None,
    };
    let linux_profile = GigaFsProfileMetadata {
        posix: Some(GigaFsPosixProfile { uid: u32::MAX, gid: 7, mode: 0o2750 }),
        windows_acl: None,
        selinux_label: Some(b""),
    };
    let records = [(linux, linux_profile), (windows, windows_profile)];
    let provider = |id| records.iter().find(|(key, _)| *key == id).map(|(_, data)| *data);
    assert_eq!(
        model.lookup_profile_metadata_in_view(view, windows, provider),
        Ok(GigaFsProfileLookup::Found(windows_profile))
    );
    assert_eq!(
        model.lookup_profile_metadata_in_view(view, linux, provider),
        Ok(GigaFsProfileLookup::Found(linux_profile))
    );

    let mut rows = [GigaFsProfilePresence::NoVisibleBinding; 3];
    model.inventory_profile_presence_in_view(view, &[windows, absent, linux], &mut rows, provider).unwrap();
    assert_eq!(rows, [
        GigaFsProfilePresence::Recorded { posix: false, windows_acl: true, selinux_label: false },
        GigaFsProfilePresence::NoRecord,
        GigaFsProfilePresence::Recorded { posix: true, windows_acl: false, selinux_label: true },
    ]);
}

#[test]
fn unsupported_native_rights_are_refused_without_a_handle() {
    use mrml_storage::{StorageAuthorityError, StorageRights};

    let file = StorageObjectKind::File;
    let read = StorageRights::READ.bits();
    assert_eq!(StorageRights::from_bits(file, read), Ok(StorageRights::READ));
    for bits in [read | (1 << 30), read | StorageRights::ENUMERATE.bits()] {
        assert_eq!(StorageRights::from_bits(file, bits), Err(StorageAuthorityError::InvalidRights));
    }
}
