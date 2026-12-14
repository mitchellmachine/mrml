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
    scan_name_matches(namespace, view, max_depth, wanted, None, output, false)
        .map(|(written, _)| written)
}

/// Copies a bounded prefix and reports whether one more in-view match exists.
fn find_name_matches_with_completion<const D: usize, const N: usize>(
    namespace: &GigaFsNestedModel<D, N>,
    view: StorageObjectId,
    max_depth: usize,
    wanted: StorageName,
    kind_filter: Option<StorageObjectKind>,
    output: &mut [Option<NameMatch>],
) -> Result<(usize, bool), GigaFsModelError> {
    scan_name_matches(namespace, view, max_depth, wanted, kind_filter, output, true)
}

fn scan_name_matches<const D: usize, const N: usize>(
    namespace: &GigaFsNestedModel<D, N>,
    view: StorageObjectId,
    max_depth: usize,
    wanted: StorageName,
    kind_filter: Option<StorageObjectKind>,
    output: &mut [Option<NameMatch>],
    check_for_more: bool,
) -> Result<(usize, bool), GigaFsModelError> {
    if output.is_empty() && !check_for_more {
        return Ok((0, false));
    }

    let mut written = 0;
    let completion = namespace.visit_subtree_until(view, max_depth, |_, parent, name, child, kind| {
        if name != wanted || kind_filter.is_some_and(|required| kind != required) {
            return ControlFlow::Continue(());
        }
        let Some(slot) = output.get_mut(written) else {
            return ControlFlow::Break(true);
        };
        *slot = Some((parent, child, kind));
        written += 1;
        if written == output.len() && !check_for_more {
            return ControlFlow::Break(false);
        }
        ControlFlow::Continue(())
    })?;
    Ok((written, completion == ControlFlow::Break(true)))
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
    let (written, has_more) =
        find_name_matches_with_completion(
            &namespace,
            root,
            2,
            label,
            Some(StorageObjectKind::File),
            &mut matches,
        )
        .unwrap();
    assert_eq!((written, has_more), (1, false));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> StorageName {
        StorageName::new(value).unwrap()
    }

    #[test]
    fn files_only_completion_filters_before_filling_and_checking_the_prefix() {
        let mut namespace = GigaFsNestedModel::<7, 4>::new(VolumeId::new([75; 16]).unwrap()).unwrap();
        let root = namespace.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let label = name("Draft");
        let early = namespace.create(root, name("early"), directory).unwrap();
        let left = namespace.create(root, name("left"), directory).unwrap();
        let right = namespace.create(root, name("right"), directory).unwrap();
        let tail = namespace.create(root, name("tail"), directory).unwrap();
        namespace.create(early, label, directory).unwrap();
        namespace.create(tail, label, directory).unwrap();
        let first = namespace.create(left, label, file).unwrap();

        let query = |namespace: &GigaFsNestedModel<7, 4>, output: &mut [Option<NameMatch>]| {
            find_name_matches_with_completion(namespace, root, 2, label, Some(file), output)
        };
        let mut one = [None];
        assert_eq!(query(&namespace, &mut one), Ok((1, false)));
        assert_eq!(one, [Some((left, first, file))]);

        let second = namespace.create(right, label, file).unwrap();
        assert_eq!(query(&namespace, &mut one), Ok((1, true)));
        assert_eq!(one, [Some((left, first, file))]);
        let mut both = [None; 2];
        assert_eq!(query(&namespace, &mut both), Ok((2, false)));
        assert_eq!(both, [Some((left, first, file)), Some((right, second, file))]);
    }

    #[test]
    fn exact_name_completion_reports_only_an_extra_visible_match() {
        let volume = VolumeId::new([74; 16]).unwrap();
        let mut namespace = GigaFsNestedModel::<5, 2>::new(volume).unwrap();
        let root = namespace.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let wanted = name("Draft");
        let view = namespace.create(root, name("view"), directory).unwrap();
        let outside = namespace.create(root, name("outside"), directory).unwrap();
        let left = namespace.create(view, name("left"), directory).unwrap();
        let right = namespace.create(view, name("right"), directory).unwrap();
        let sentinel = Some((root, root, directory));
        let mut rows = [sentinel];

        namespace.create(left, name("draft"), file).unwrap();
        let query = |namespace: &GigaFsNestedModel<5, 2>, depth, output: &mut [Option<NameMatch>]| {
            find_name_matches_with_completion(namespace, view, depth, wanted, None, output).unwrap()
        };
        assert_eq!(query(&namespace, 2, &mut rows), (0, false));
        assert_eq!(rows, [sentinel]);
        assert_eq!(query(&namespace, 2, &mut []), (0, false));

        let first = namespace.create(left, wanted, file).unwrap();
        assert_eq!(query(&namespace, 2, &mut rows), (1, false));
        assert_eq!(rows, [Some((left, first, file))]);
        namespace.create(outside, wanted, file).unwrap();
        assert_eq!(query(&namespace, 2, &mut rows), (1, false));
        assert_eq!(rows, [Some((left, first, file))]);

        let second = namespace.create(right, wanted, file).unwrap();
        assert_eq!(query(&namespace, 2, &mut rows), (1, true));
        assert_eq!(rows, [Some((left, first, file))]);
        assert_eq!(query(&namespace, 2, &mut []), (0, true));

        let mut exact = [sentinel; 2];
        assert_eq!(query(&namespace, 2, &mut exact), (2, false));
        assert_eq!(exact, [Some((left, first, file)), Some((right, second, file))]);
        rows.fill(sentinel);
        assert_eq!(query(&namespace, 1, &mut rows), (0, false));
        assert_eq!(rows, [sentinel]);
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
