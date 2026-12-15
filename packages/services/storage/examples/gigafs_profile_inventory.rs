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
