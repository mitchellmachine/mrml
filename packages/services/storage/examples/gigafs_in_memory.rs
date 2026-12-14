//! Uses the exported GigaFS namespace model in memory only.

use mrml_storage::{
    GigaFsDepthCounts, GigaFsInventory, GigaFsNestedModel, StorageName, StorageObjectKind, VolumeId,
};

fn main() {
    let volume = VolumeId::new([42; 16]).expect("a synthetic volume ID");
    let mut namespace = GigaFsNestedModel::<3, 2>::new(volume).expect("room for the root");
    let root = namespace.root();
    let inbox = namespace
        .create(root, StorageName::new("inbox").unwrap(), StorageObjectKind::Directory)
        .unwrap();
    let archive = namespace
        .create(root, StorageName::new("archive").unwrap(), StorageObjectKind::Directory)
        .unwrap();
    let label = StorageName::new("draft").unwrap();
    let draft = namespace.create(inbox, label, StorageObjectKind::File).unwrap();

    // Inventory rows count entries by depth below the supplied directory.
    let empty = GigaFsDepthCounts { directories: 0, files: 0 };
    let mut rows = [empty; 1];
    assert_eq!(namespace.inventory(inbox, &mut rows), Ok(GigaFsInventory::Written(1)));
    assert_eq!(rows[0].files, 1);
    assert_eq!(namespace.child_summary(archive).unwrap().remaining_slots, 2);

    namespace.move_empty_file(inbox, label, draft, archive, label).unwrap();

    assert_eq!(namespace.child_summary(inbox).unwrap().remaining_slots, 2);
    assert_eq!(namespace.child_summary(archive).unwrap().remaining_slots, 1);
    assert_eq!(namespace.inventory(archive, &mut rows), Ok(GigaFsInventory::Written(1)));
    assert_eq!(rows[0].files, 1);
    assert_eq!(namespace.lookup(archive, label), Ok(draft));
    // Visit each typed binding while the namespace is immutably borrowed.
    let mut visited = 0;
    namespace
        .visit_children(archive, |native_name, object, kind| {
            assert_eq!((native_name, object, kind), (label, draft, StorageObjectKind::File));
            visited += 1;
        })
        .unwrap();
    assert_eq!(visited, 1);
}
