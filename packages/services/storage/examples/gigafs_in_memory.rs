//! Uses the exported GigaFS namespace model in memory only.

use core::ops::ControlFlow;

use mrml_storage::{
    GigaFsDepthCounts, GigaFsInventory, GigaFsModelError, GigaFsNestedModel, StorageName,
    StorageObjectId, StorageObjectKind, VolumeId,
};

type NameMatch = (StorageObjectId, StorageObjectId, StorageObjectKind);

/// Copies the first exact-name matches from the caller's selected subtree.
fn find_name_matches<const D: usize, const N: usize>(
    namespace: &GigaFsNestedModel<D, N>,
    view: StorageObjectId,
    max_depth: usize,
    wanted: StorageName,
    output: &mut [Option<NameMatch>],
) -> Result<usize, GigaFsModelError> {
    if output.is_empty() {
        return Ok(0);
    }

    let mut written = 0;
    let _ = namespace.visit_subtree_until(view, max_depth, |_, parent, name, child, kind| {
        if name == wanted {
            output[written] = Some((parent, child, kind));
            written += 1;
            if written == output.len() {
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    })?;
    Ok(written)
}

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

    let mut matches = [None; 1];
    assert_eq!(find_name_matches(&namespace, root, 2, label, &mut matches), Ok(1));
    assert_eq!(matches, [Some((archive, draft, StorageObjectKind::File))]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> StorageName {
        StorageName::new(value).unwrap()
    }

    #[test]
    fn exact_subtree_matches_preserve_distinct_bindings_and_page_state() {
        let volume = VolumeId::new([73; 16]).unwrap();
        let mut namespace = GigaFsNestedModel::<6, 3>::new(volume).unwrap();
        let root = namespace.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let view = namespace.create(root, name("view"), directory).unwrap();
        let outside = namespace.create(root, name("outside"), directory).unwrap();
        let right = namespace.create(view, name("right"), directory).unwrap();
        let middle = namespace.create(view, name("middle"), directory).unwrap();
        let left = namespace.create(view, name("left"), directory).unwrap();
        let label = name("Draft");
        let first = namespace.create(left, label, file).unwrap();
        let last = namespace.create(right, label, file).unwrap();
        let lower = namespace.create(right, name("draft"), file).unwrap();
        namespace.create(outside, label, file).unwrap();

        let mut page = [(label, root, directory)];
        let (_, continuation) = namespace.enumerate_page_typed(view, None, &mut page).unwrap();
        let sentinel = Some((root, root, directory));
        let mut rows = [sentinel; 3];
        let first_match = Some((left, first, file));
        assert_eq!(find_name_matches(&namespace, view, 1, label, &mut rows), Ok(0));
        assert_eq!(rows, [sentinel; 3]);
        assert_eq!(find_name_matches(&namespace, view, 2, label, &mut rows[..1]), Ok(1));
        assert_eq!(rows, [first_match, sentinel, sentinel]);
        assert_eq!(find_name_matches(&namespace, view, 2, label, &mut rows), Ok(2));
        assert_eq!(rows, [first_match, Some((right, last, file)), sentinel]);

        rows.fill(sentinel);
        assert_eq!(
            find_name_matches(&namespace, view, 2, name("draft"), &mut rows),
            Ok(1)
        );
        assert_eq!(rows, [Some((right, lower, file)), sentinel, sentinel]);
        let (written, _) = namespace.enumerate_page_typed(view, continuation, &mut page).unwrap();
        assert_eq!(written, 1);
        assert_eq!(page, [(name("middle"), middle, directory)]);

        namespace.move_empty_file(right, label, last, middle, label).unwrap();
        rows.fill(sentinel);
        assert_eq!(find_name_matches(&namespace, view, 2, label, &mut rows), Ok(2));
        assert_eq!(rows, [first_match, Some((middle, last, file)), sentinel]);
    }
}
