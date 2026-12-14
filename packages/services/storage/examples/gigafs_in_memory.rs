//! Uses the exported GigaFS namespace model in memory only.

use core::ops::ControlFlow;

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
    // Return the first file ID in name order. Early stop limits callbacks;
    // the model still scans and sorts the directory before the first callback.
    let first_file = namespace
        .visit_children_until(archive, |_, object, kind| match kind {
            StorageObjectKind::File => ControlFlow::Break(object),
            _ => ControlFlow::Continue(()),
        })
        .unwrap();
    assert_eq!(first_file, ControlFlow::Break(draft));

    // Retain IDs from the selected view and inspect at most two levels below it.
    let file_binding = namespace
        .visit_subtree_until(root, 2, |depth, parent, _, child, kind| {
            if child == draft && kind == StorageObjectKind::File {
                ControlFlow::Break((depth, parent, child))
            } else {
                ControlFlow::Continue(())
            }
        })
        .unwrap();
    assert_eq!(file_binding, ControlFlow::Break((2, archive, draft)));
}
