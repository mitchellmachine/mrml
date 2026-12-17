//! Uses the exported GigaFS namespace model in memory only.

use core::ops::ControlFlow;

use mrml_storage::{
    GigaFsChildSummary, GigaFsDepthCounts, GigaFsInventory, GigaFsModelError, GigaFsNestedModel,
    StorageName, StorageObjectId, StorageObjectKind, VolumeId,
};

/// Returns a focus candidate only if the current binding is in the displayed page.
fn focus_in_displayed_page<const D: usize, const N: usize>(
    model: &GigaFsNestedModel<D, N>,
    view: StorageObjectId,
    focus: StorageObjectId,
    displayed: &[(StorageName, StorageObjectId, StorageObjectKind)],
) -> Result<Option<StorageObjectId>, GigaFsModelError> {
    let Some((parent, name, kind)) = model.locate_binding_in_view(view, focus)? else {
        return Ok(None);
    };
    Ok((parent == view && displayed.contains(&(name, focus, kind))).then_some(focus))
}

/// Keeps stable IDs in request order when their current rows are displayed.
/// None lets the caller keep focus on its existing Refresh control.
fn selections_in_displayed_page<const D: usize, const N: usize, const M: usize>(
    model: &GigaFsNestedModel<D, N>,
    view: StorageObjectId,
    requested: &[StorageObjectId; M],
    displayed: &[(StorageName, StorageObjectId, StorageObjectKind)],
) -> Result<Option<[Option<StorageObjectId>; M]>, GigaFsModelError> {
    if displayed.is_empty() {
        return Ok(None);
    }

    let mut bindings = [None; M];
    model.locate_bindings_in_view(view, requested, &mut bindings)?;
    let retained = core::array::from_fn(|index| {
        let (parent, name, kind) = bindings[index]?;
        let id = requested[index];
        (parent == view && displayed.contains(&(name, id, kind))).then_some(id)
    });
    Ok(retained.iter().any(Option::is_some).then_some(retained))
}

type BreadcrumbRow = (StorageName, StorageObjectId, StorageObjectKind);

#[derive(Debug, PartialEq, Eq)]
enum Breadcrumb {
    Unavailable,
    Needed(usize),
    Written(usize),
}

/// Copies native bindings below an already selected in-memory view.
/// Caller scratch can change even when the output is too short.
fn breadcrumb_in_view<const D: usize, const N: usize>(
    model: &GigaFsNestedModel<D, N>,
    view: StorageObjectId,
    target: StorageObjectId,
    scratch: &mut [(StorageName, StorageObjectId); D],
    output: &mut [BreadcrumbRow],
) -> Result<Breadcrumb, GigaFsModelError> {
    let Some((parent, name, kind)) = model.locate_binding_in_view(view, target)? else {
        return Ok(Breadcrumb::Unavailable);
    };
    let count = model.ancestry_path(view, parent, scratch)?;
    let needed = count + 1;
    let Some(rows) = output.get_mut(..needed) else {
        return Ok(Breadcrumb::Needed(needed));
    };

    for (row, &(name, id)) in rows[..count].iter_mut().zip(&scratch[..count]) {
        *row = (name, id, StorageObjectKind::Directory);
    }
    rows[count] = (name, target, kind);
    Ok(Breadcrumb::Written(needed))
}

#[derive(Debug, PartialEq, Eq)]
struct NavigationSummary {
    children: GigaFsChildSummary,
    written: usize,
    selected: Option<(StorageObjectId, BreadcrumbRow)>,
}

#[derive(Debug, PartialEq, Eq)]
enum NavigationRead {
    DirectoryUnavailable,
    Needed(usize),
    Ready(NavigationSummary),
}

/// Reads all immediate rows of an in-view directory and the current binding
/// of one saved selection anywhere below the same view root.
fn navigation_summary<const D: usize, const N: usize>(
    model: &GigaFsNestedModel<D, N>,
    view: StorageObjectId,
    directory: StorageObjectId,
    selected: StorageObjectId,
    output: &mut [BreadcrumbRow],
) -> Result<NavigationRead, GigaFsModelError> {
    if directory != view
        && !matches!(
            model.locate_binding_in_view(view, directory)?,
            Some((_, _, StorageObjectKind::Directory))
        )
    {
        return Ok(NavigationRead::DirectoryUnavailable);
    }

    let children = model.child_summary(directory)?;
    let needed = children.directories + children.files;
    if output.len() < needed {
        return Ok(NavigationRead::Needed(needed));
    }
    let selected = model
        .locate_binding_in_view(view, selected)?
        .map(|(parent, name, kind)| (parent, (name, selected, kind)));
    let written = model.enumerate_typed(directory, output)?;
    Ok(NavigationRead::Ready(NavigationSummary { children, written, selected }))
}

fn refresh_multiple_selections() -> Result<(), GigaFsModelError> {
    let volume = VolumeId::new([86; 16]).expect("a synthetic volume ID");
    let mut model = GigaFsNestedModel::<3, 2>::new(volume)?;
    let root = model.root();
    let directory = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let view = model.create(root, StorageName::new("inbox").unwrap(), directory)?;
    let archive = model.create(root, StorageName::new("archive").unwrap(), directory)?;
    let draft_name = StorageName::new("Draft").unwrap();
    let notes_name = StorageName::new("Notes").unwrap();
    let draft = model.create(view, draft_name, file)?;
    let notes = model.create(view, notes_name, file)?;
    let requested = [notes, draft];
    let mut page = [(draft_name, root, directory); 2];

    let (written, _) = model.enumerate_page_typed(view, None, &mut page)?;
    assert_eq!(
        selections_in_displayed_page(&model, view, &requested, &page[..written])?,
        Some([Some(notes), Some(draft)])
    );
    let (written, _) = model.enumerate_page_typed(view, None, &mut page[..1])?;
    assert_eq!(
        selections_in_displayed_page(&model, view, &requested, &page[..written])?,
        Some([None, Some(draft)])
    );
    assert_eq!(selections_in_displayed_page(&model, view, &requested, &[])?, None);

    // Recreate the old label with a distinct binding, then refresh the page.
    model.move_empty_file(view, draft_name, draft, archive, draft_name)?;
    let replacement = model.create(view, draft_name, file)?;
    assert_ne!(replacement, draft);
    let (written, _) = model.enumerate_page_typed(view, None, &mut page)?;
    assert_eq!(
        selections_in_displayed_page(&model, view, &requested, &page[..written])?,
        Some([Some(notes), None])
    );
    // A single displayed replacement yields no retained selection.
    assert_eq!(
        selections_in_displayed_page(&model, view, &requested, &page[..1])?,
        None
    );
    Ok(())
}


fn inspect_synthetic_image() {
    use mrml_storage::{
        GigaFsImageReadError, GigaFsImageView, MetadataPointer, SUPERBLOCK_BYTES, Superblock,
        VOLUME_HEADER_BYTES, VolumeHeader,
    };

    const BLOCK: usize = 4096;
    let volume = VolumeId::new([42; 16]).unwrap();
    let header = VolumeHeader::new(volume, BLOCK as u32, 4, 1, 3).unwrap();
    let root = StorageObjectId::new(volume, 1).unwrap();
    let metadata = MetadataPointer::new(2, 1).unwrap();
    let record = Superblock::new(header, 1, 0, root, metadata, metadata).unwrap();
    let mut header_bytes = [0; VOLUME_HEADER_BYTES];
    let mut record_bytes = [0; SUPERBLOCK_BYTES];
    header.encode(&mut header_bytes);
    record.encode(&mut record_bytes);

    let mut image = [0; BLOCK * 4];
    image[..header_bytes.len()].copy_from_slice(&header_bytes);
    image[3 * BLOCK..3 * BLOCK + record_bytes.len()].copy_from_slice(&record_bytes);
    assert!(matches!(
        GigaFsImageView::new(&image[..image.len() - 1]),
        Err(GigaFsImageReadError::InvalidExtent)
    ));

    let view = GigaFsImageView::new(&image).unwrap();
    let mut output = [0x5a; BLOCK];
    assert_eq!(
        view.read_block_exact(3, &mut output[..BLOCK - 1]),
        Err(GigaFsImageReadError::WrongBufferLength)
    );
    assert_eq!(
        view.read_block_exact(4, &mut output),
        Err(GigaFsImageReadError::BlockOutOfRange)
    );
    assert_eq!(output, [0x5a; BLOCK]);
    view.read_block_exact(3, &mut output).unwrap();
    assert_eq!(&output[..record_bytes.len()], &record_bytes);
    assert_eq!(view.inspect_superblock(true), Ok(record));
}

fn report_synthetic_superblocks() -> mrml_storage::GigaFsImageMetadataReport {
    use mrml_storage::{
        GigaFsImageReadError, GigaFsImageView, MetadataError, MetadataPointer, SUPERBLOCK_BYTES,
        Superblock, VOLUME_HEADER_BYTES, VolumeHeader,
    };

    const BLOCK: usize = 4096;
    let volume = VolumeId::new([42; 16]).unwrap();
    let header = VolumeHeader::new(volume, BLOCK as u32, 5, 1, 4).unwrap();
    let root = StorageObjectId::new(volume, 1).unwrap();
    let root_metadata = MetadataPointer::new(2, 1).unwrap();
    let allocation_metadata = MetadataPointer::new(3, 1).unwrap();
    let primary = Superblock::new(header, 3, 2, root, root_metadata, allocation_metadata).unwrap();
    let secondary = Superblock::new(header, 2, 1, root, root_metadata, allocation_metadata).unwrap();

    let mut image = [0; BLOCK * 5];
    let mut header_bytes = [0; VOLUME_HEADER_BYTES];
    let mut primary_bytes = [0; SUPERBLOCK_BYTES];
    let mut secondary_bytes = [0; SUPERBLOCK_BYTES];
    header.encode(&mut header_bytes);
    primary.encode(&mut primary_bytes);
    secondary.encode(&mut secondary_bytes);
    image[..VOLUME_HEADER_BYTES].copy_from_slice(&header_bytes);
    image[BLOCK..BLOCK + SUPERBLOCK_BYTES].copy_from_slice(&primary_bytes);
    image[4 * BLOCK..4 * BLOCK + SUPERBLOCK_BYTES].copy_from_slice(&secondary_bytes);

    let report = GigaFsImageView::new(&image).unwrap().inspect_superblocks();
    assert_eq!(report.primary, Ok(primary));
    assert_eq!(report.secondary, Ok(secondary));

    // The existing decoder checks the record version before checking its digest.
    image[BLOCK + 8..BLOCK + 10].copy_from_slice(&u16::MAX.to_le_bytes());
    let view = GigaFsImageView::new(&image).unwrap();
    let metadata = view.metadata_report();
    assert_eq!(metadata.block_size, BLOCK as u32);
    assert_eq!(metadata.block_count, 5);
    assert_eq!(metadata.extent_bytes, image.len());
    assert_eq!((metadata.primary_block, metadata.secondary_block), (1, 4));
    let report = metadata.superblocks;
    assert_eq!(
        report.primary,
        Err(GigaFsImageReadError::Metadata(MetadataError::UnsupportedVersion))
    );
    assert_eq!(report.secondary, Ok(secondary));

    let mut output = [0x5a; BLOCK];
    assert_eq!(
        view.read_block_exact(4, &mut output[..BLOCK - 1]),
        Err(GigaFsImageReadError::WrongBufferLength)
    );
    assert_eq!(output, [0x5a; BLOCK]);
    view.read_block_exact(4, &mut output).unwrap();
    assert_eq!(&output[..SUPERBLOCK_BYTES], &secondary_bytes);
    assert!(output[SUPERBLOCK_BYTES..].iter().all(|&byte| byte == 0));
    metadata
}

fn main() {
    inspect_synthetic_image();
    let report = report_synthetic_superblocks();
    println!(
        "block_size={} block_count={} extent_bytes={}",
        report.block_size, report.block_count, report.extent_bytes
    );
    for (copy, block, result) in [
        ("primary", report.primary_block, report.superblocks.primary),
        ("secondary", report.secondary_block, report.superblocks.secondary),
    ] {
        match result {
            Ok(record) => println!("{copy} block={block} generation={}", record.generation()),
            Err(error) => println!("{copy} block={block} error={error:?}"),
        }
    }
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
    assert_eq!(namespace.find_name_matches(root, 2, label, &mut matches), Ok(1));
    assert_eq!(matches, [Some((archive, draft, StorageObjectKind::File))]);
    let (written, has_more) = namespace
        .find_name_matches_with_completion(
            root,
            2,
            label,
            Some(StorageObjectKind::File),
            &mut matches,
        )
        .unwrap();
    assert_eq!((written, has_more), (1, false));

    // On refresh, start a new typed page for the caller's selected directory.
    let mut page = [(label, root, StorageObjectKind::Directory)];
    let (written, _) = namespace.enumerate_page_typed(archive, None, &mut page).unwrap();
    let displayed = &page[..written];
    assert_eq!(focus_in_displayed_page(&namespace, archive, draft, displayed), Ok(Some(draft)));
    // The selected directory itself has no row in this page. On None, the
    // caller may leave focus on its existing Refresh control.
    assert_eq!(focus_in_displayed_page(&namespace, archive, archive, displayed), Ok(None));
    let mut breadcrumb_scratch = [(label, root); 3];
    let mut breadcrumb_rows = [(label, root, StorageObjectKind::Directory); 3];
    assert_eq!(
        breadcrumb_in_view(&namespace, root, draft, &mut breadcrumb_scratch, &mut breadcrumb_rows),
        Ok(Breadcrumb::Written(2))
    );
    assert_eq!(
        breadcrumb_rows[1],
        (label, draft, StorageObjectKind::File)
    );

    let summary = navigation_summary(&namespace, root, inbox, draft, &mut breadcrumb_rows)
        .unwrap();
    let NavigationRead::Ready(summary) = summary else {
        panic!("expected the in-view directory");
    };
    assert_eq!(summary.written, 0);
    assert_eq!(summary.children.remaining_slots, 2);
    assert_eq!(summary.selected, Some((archive, (label, draft, StorageObjectKind::File))));

    refresh_multiple_selections().unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_view_reads_exact_final_block_and_inspects_superblock() {
        inspect_synthetic_image();
    }

    #[test]
    fn image_view_reports_both_superblocks_independently() {
        report_synthetic_superblocks();
    }

    type NameMatch = (StorageObjectId, StorageObjectId, StorageObjectKind);

    fn name(value: &str) -> StorageName {
        StorageName::new(value).unwrap()
    }

    #[test]
    fn multi_selection_keeps_only_exact_displayed_bindings_in_request_order() {
        let mut model = GigaFsNestedModel::<3, 2>::new(VolumeId::new([87; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let view = model.create(root, name("inbox"), directory).unwrap();
        let other_view = model.create(root, name("archive"), directory).unwrap();
        let draft_name = name("Draft");
        let notes_name = name("Notes");
        let draft = model.create(view, draft_name, file).unwrap();
        let notes = model.create(view, notes_name, file).unwrap();
        let requested = [notes, draft];

        let sentinel = (name("unused"), root, directory);
        let mut page = [sentinel; 2];
        assert_eq!(model.enumerate_page_typed(view, None, &mut page), Ok((2, None)));
        assert_eq!(page, [(draft_name, draft, file), (notes_name, notes, file)]);
        assert_eq!(
            selections_in_displayed_page(&model, view, &requested, &page),
            Ok(Some([Some(notes), Some(draft)]))
        );

        page.fill(sentinel);
        let (written, continuation) = model.enumerate_page_typed(view, None, &mut page[..1]).unwrap();
        assert_eq!(written, 1);
        assert!(continuation.is_some());
        assert_eq!(page, [(draft_name, draft, file), sentinel]);
        assert_eq!(
            selections_in_displayed_page(&model, view, &requested, &page[..written]),
            Ok(Some([None, Some(draft)]))
        );
        assert_eq!(selections_in_displayed_page(&model, view, &requested, &[]), Ok(None));

        model.move_empty_file(view, draft_name, draft, other_view, draft_name).unwrap();
        let replacement = model.create(view, draft_name, file).unwrap();
        assert_ne!(replacement, draft);
        assert_eq!(model.enumerate_page_typed(view, None, &mut page), Ok((2, None)));
        assert_eq!(page, [(draft_name, replacement, file), (notes_name, notes, file)]);
        assert_eq!(
            selections_in_displayed_page(&model, view, &requested, &page),
            Ok(Some([Some(notes), None]))
        );
        assert_eq!(selections_in_displayed_page(&model, view, &requested, &page[..1]), Ok(None));
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum DisplayChange {
        LabelChanged(StorageObjectId),
        LeftDisplay(StorageObjectId),
        EnteredDisplay(StorageObjectId),
    }

    // The caller supplies two displayed lists with unique IDs from the same
    // model lifetime. Rows carry the caller's shown labels, which may coincide.
    // Report changes in old row order, followed by arrivals in new row order.
    fn displayed_changes(
        before: &[(StorageObjectId, &str)],
        after: &[(StorageObjectId, &str)],
        output: &mut [DisplayChange],
    ) -> Result<usize, usize> {
        let changes = before.iter().filter_map(|&(id, label)| {
            match after.iter().find(|row| row.0 == id) {
                Some(row) if row.1 != label => Some(DisplayChange::LabelChanged(id)),
                Some(_) => None,
                None => Some(DisplayChange::LeftDisplay(id)),
            }
        }).chain(after.iter().filter_map(|&(id, _)| {
            (!before.iter().any(|row| row.0 == id)).then_some(DisplayChange::EnteredDisplay(id))
        }));

        let needed = changes.clone().count();
        if output.len() < needed {
            return Err(needed);
        }
        for (slot, change) in output.iter_mut().zip(changes) {
            *slot = change;
        }
        Ok(needed)
    }

    #[test]
    fn displayed_rows_report_changes_by_stable_id() {
        use DisplayChange::{EnteredDisplay, LabelChanged, LeftDisplay};
        let mut model = GigaFsNestedModel::<3, 4>::new(VolumeId::new([89; 16]).unwrap()).unwrap();
        let root = model.root();
        let view = model.create(root, name("View"), StorageObjectKind::Directory).unwrap();
        let other = model.create(root, name("Other"), StorageObjectKind::Directory).unwrap();
        let kind = StorageObjectKind::File;
        let retained = model.create(view, name("Draft"), kind).unwrap();
        let left = model.create(view, name("Notes"), kind).unwrap();
        let unchanged = model.create(view, name("Outline"), kind).unwrap();

        let mut rows = [(name("unused"), root, kind); 4];
        assert_eq!(model.enumerate_page_typed(view, None, &mut rows), Ok((3, None)));
        let before = [(rows[0].1, "Draft"), (rows[1].1, "Notes"), (rows[2].1, "Outline")];

        model.rename(view, name("Draft"), retained, name("Revised")).unwrap();
        model.move_empty_file(view, name("Notes"), left, other, name("Notes")).unwrap();
        let arrival = model.create(view, name("Notes"), kind).unwrap();
        assert_eq!(model.enumerate_page_typed(view, None, &mut rows), Ok((3, None)));
        let after = [(rows[0].1, "Notes"), (rows[1].1, "Outline"), (rows[2].1, "Revised")];
        assert_eq!(after, [(arrival, "Notes"), (unchanged, "Outline"), (retained, "Revised")]);

        let sentinel = EnteredDisplay(root);
        let mut output = [sentinel; 4];
        assert_eq!(displayed_changes(&before, &after, &mut output[..2]), Err(3));
        assert_eq!(output, [sentinel; 4]);
        assert_eq!(displayed_changes(&before, &after, &mut output), Ok(3));
        assert_eq!(output, [LabelChanged(retained), LeftDisplay(left), EnteredDisplay(arrival), sentinel]);
    }

    #[test]
    fn picker_rejects_cached_selection_after_view_retirement() {
        let mut model = GigaFsNestedModel::<2, 1>::new(VolumeId::new([88; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let view_name = name("inbox");
        let child_name = name("Draft");
        let view = model.create(root, view_name, directory).unwrap();
        let selected = model.create(view, child_name, file).unwrap();
        let mut cached = [(view_name, root, directory)];
        assert_eq!(model.enumerate_page_typed(view, None, &mut cached), Ok((1, None)));
        assert_eq!(
            selections_in_displayed_page(&model, view, &[selected], &cached),
            Ok(Some([Some(selected)]))
        );

        model.remove_empty_file(view, child_name, selected).unwrap();
        model.retire_empty_directory(root, view_name, view).unwrap();
        let current_view = model.create(root, view_name, directory).unwrap();
        let replacement = model.create(current_view, child_name, file).unwrap();
        assert_ne!(current_view, view);
        assert_ne!(replacement, selected);
        assert_eq!(
            selections_in_displayed_page(&model, view, &[selected], &cached),
            Err(mrml_storage::DirectoryError::WrongDirectory.into())
        );

        let mut displayed = cached;
        assert_eq!(model.enumerate_page_typed(current_view, None, &mut displayed), Ok((1, None)));
        assert_eq!(displayed, [(child_name, replacement, file)]);
        assert_eq!(
            selections_in_displayed_page(&model, current_view, &[selected, replacement], &displayed),
            Ok(Some([None, Some(replacement)]))
        );
    }

    #[test]
    fn picker_restarts_after_recreating_a_view_with_a_live_old_cursor() {
        let mut model = GigaFsNestedModel::<2, 2>::new(VolumeId::new([98; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let view_name = name("Inbox");
        let draft_name = name("Draft");
        let notes_name = name("Notes");
        let retired = model.create(root, view_name, directory).unwrap();
        let selected = model.create(retired, draft_name, file).unwrap();
        let notes = model.create(retired, notes_name, file).unwrap();
        let sentinel = (name("unused"), root, directory);
        let mut page = [sentinel];
        let (1, Some(old_cursor)) = model.enumerate_page_typed(retired, None, &mut page).unwrap()
        else {
            panic!("expected a first page and continuation");
        };
        assert_eq!(page, [(draft_name, selected, file)]);
        assert_eq!(
            selections_in_displayed_page(&model, retired, &[selected], &page),
            Ok(Some([Some(selected)]))
        );

        model.remove_empty_file(retired, draft_name, selected).unwrap();
        model.remove_empty_file(retired, notes_name, notes).unwrap();
        model.retire_empty_directory(root, view_name, retired).unwrap();
        let current = model.create(root, view_name, directory).unwrap();
        let replacement = model.create(current, draft_name, file).unwrap();
        let next_notes = model.create(current, notes_name, file).unwrap();
        assert_ne!(current, retired);
        assert_ne!(replacement, selected);

        page.fill(sentinel);
        let wrong_view = Err(mrml_storage::DirectoryError::WrongDirectory.into());
        assert_eq!(model.enumerate_page_typed(retired, Some(old_cursor), &mut page), wrong_view);
        assert_eq!(model.enumerate_page_typed(current, Some(old_cursor), &mut page), wrong_view);
        assert_eq!(page, [sentinel]);

        let (1, Some(current_cursor)) = model.enumerate_page_typed(current, None, &mut page).unwrap()
        else {
            panic!("expected a fresh first page and continuation");
        };
        assert_eq!(page, [(draft_name, replacement, file)]);
        assert_eq!(selections_in_displayed_page(&model, current, &[selected], &page), Ok(None));
        assert_eq!(
            selections_in_displayed_page(&model, current, &[replacement], &page),
            Ok(Some([Some(replacement)]))
        );
        assert_eq!(
            model.enumerate_page_typed(current, Some(current_cursor), &mut page),
            Ok((1, None))
        );
        assert_eq!(page, [(notes_name, next_notes, file)]);
    }

    #[test]
    fn picker_refreshes_multiple_bindings_in_request_order_with_one_view_walk() {
        let mut model = GigaFsNestedModel::<5, 2>::new(VolumeId::new([85; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let view = model.create(root, name("view"), directory).unwrap();
        let outside = model.create(root, name("outside"), directory).unwrap();
        let left = model.create(view, name("left"), directory).unwrap();
        let right = model.create(view, name("right"), directory).unwrap();
        let renamed = model.create(left, name("Draft"), file).unwrap();
        let moved = model.create(right, name("Zulu"), file).unwrap();
        let removed = model.create(right, name("Notes"), file).unwrap();

        model.rename(left, name("Draft"), renamed, name("Alpha")).unwrap();
        model.move_empty_file(right, name("Zulu"), moved, left, name("Zulu")).unwrap();
        model.move_empty_file(right, name("Notes"), removed, outside, name("Notes")).unwrap();

        let targets = [moved, removed, renamed];
        let sentinel = Some((root, name("sentinel"), directory));
        let mut output = [sentinel; 3];
        assert!(model.locate_bindings_in_view(view, &targets, &mut output[..2]).is_err());
        assert_eq!(output, [sentinel; 3]);
        assert!(model.locate_bindings_in_view(moved, &targets, &mut output).is_err());
        assert_eq!(output, [sentinel; 3]);
        model.locate_bindings_in_view(view, &targets, &mut output).unwrap();
        assert_eq!(
            output,
            [Some((left, name("Zulu"), file)), None, Some((left, name("Alpha"), file))]
        );

        // Count emitted bindings from the same visitor the two lookup paths
        // use. The batch needs the complete walk because Notes moved outside.
        let mut per_id_rows = 0;
        for (target, expected) in targets.into_iter().zip(output) {
            let found = model
                .visit_subtree_until(view, 5, |_, parent, label, child, kind| {
                    per_id_rows += 1;
                    if child == target {
                        ControlFlow::Break((parent, label, kind))
                    } else {
                        ControlFlow::Continue(())
                    }
                })
                .unwrap();
            assert_eq!(found.break_value(), expected);
            assert_eq!(model.locate_binding_in_view(view, target), Ok(expected));
        }
        let mut full_walk_rows = 0;
        assert_eq!(
            model.visit_subtree_until(view, 5, |_, _, _, _, _| {
                full_walk_rows += 1;
                ControlFlow::<()>::Continue(())
            }),
            Ok(ControlFlow::Continue(()))
        );
        assert_eq!((per_id_rows, full_walk_rows), (11, 4));

        model.locate_bindings_in_view(view, &[renamed, view, renamed], &mut output).unwrap();
        assert_eq!(output, [Some((left, name("Alpha"), file)), None, Some((left, name("Alpha"), file))]);
    }

    #[test]
    fn external_inventory_retry_reports_current_parent_for_same_directory() {
        let mut model = GigaFsNestedModel::<4, 3>::new(VolumeId::new([150; 16]).unwrap()).unwrap();
        let root = model.root();
        let kind = StorageObjectKind::Directory;
        let from = model.create(root, name("from"), kind).unwrap();
        let to = model.create(root, name("to"), kind).unwrap();
        let child = model.create(from, name("before"), kind).unwrap();
        model.create(child, name("leaf"), StorageObjectKind::File).unwrap();
        let initial = model.inventory_with_binding(child, &mut []).unwrap();
        assert_eq!(initial.directory, child);
        assert_eq!(initial.binding, Some((from, name("before"))));
        assert_eq!(initial.inventory, GigaFsInventory::Needed(1));

        model.move_directory(from, name("before"), child, to, name("after")).unwrap();
        let mut rows = [GigaFsDepthCounts::default(); 1];
        let retry = model.inventory_with_binding(child, &mut rows).unwrap();
        assert_eq!(retry.directory, child);
        assert_eq!(retry.binding, Some((to, name("after"))));
        assert_eq!(retry.inventory, GigaFsInventory::Written(1));
        assert_eq!(rows, [GigaFsDepthCounts { directories: 0, files: 1 }]);
        assert_eq!(model.inventory_with_binding(root, &mut []).unwrap().binding, None);
    }

    #[test]
    fn occupied_file_move_preserves_both_parent_cursors() {
        let mut model = GigaFsNestedModel::<3, 2>::new(VolumeId::new([123; 16]).unwrap()).unwrap();
        let root = model.root();
        let file = StorageObjectKind::File;
        let directory = StorageObjectKind::Directory;
        let source = model.create(root, name("source"), directory).unwrap();
        let target = model.create(root, name("target"), directory).unwrap();
        let occupied = name("a");
        let tail = name("z");
        let moving = model.create(source, occupied, file).unwrap();
        let existing = model.create(target, occupied, file).unwrap();
        let source_tail = model.create(source, tail, file).unwrap();
        let target_tail = model.create(target, tail, file).unwrap();

        let mut page = [(name("unused"), root, directory)];
        let (_, source_cursor) = model.enumerate_page_typed(source, None, &mut page).unwrap();
        assert_eq!(page, [(occupied, moving, file)]);
        let (_, target_cursor) = model.enumerate_page_typed(target, None, &mut page).unwrap();
        assert_eq!(page, [(occupied, existing, file)]);

        assert_eq!(
            model.move_empty_file(source, occupied, moving, target, occupied),
            Err(mrml_storage::DirectoryError::AlreadyExists.into()),
        );
        for (parent, id, cursor, last) in [
            (source, moving, source_cursor.unwrap(), source_tail),
            (target, existing, target_cursor.unwrap(), target_tail),
        ] {
            assert_eq!(model.resolve_typed(parent, &[occupied]), Ok((id, file)));
            assert_eq!(model.enumerate_page_typed(parent, Some(cursor), &mut page), Ok((1, None)));
            assert_eq!(page, [(tail, last, file)]);
        }
    }

    #[test]
    fn typed_file_move_invalidates_both_parents_and_preserves_identity() {
        let mut model = GigaFsNestedModel::<4, 3>::new(VolumeId::new([120; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let source = model.create(root, name("source"), directory).unwrap();
        let target = model.create(root, name("target"), directory).unwrap();
        let unrelated = model.create(root, name("unrelated"), directory).unwrap();
        let unrelated_first = model.create(unrelated, name("b"), file).unwrap();
        let unrelated_tail = model.create(unrelated, name("z"), file).unwrap();
        let moved = model.create(source, name("a"), file).unwrap();
        let source_tail = model.create(source, name("z"), file).unwrap();
        let target_first = model.create(target, name("b"), file).unwrap();
        let target_tail = model.create(target, name("z"), file).unwrap();
        let sentinel = (name("unused"), root, directory);
        let mut page = [sentinel];
        let (_, source_cursor) = model.enumerate_page_typed(source, None, &mut page).unwrap();
        assert_eq!(page, [(name("a"), moved, file)]);
        let (_, target_cursor) = model.enumerate_page_typed(target, None, &mut page).unwrap();
        assert_eq!(page, [(name("b"), target_first, file)]);

        let (_, unrelated_cursor) = model.enumerate_page_typed(unrelated, None, &mut page).unwrap();
        assert_eq!(page, [(name("b"), unrelated_first, file)]);

        model.move_empty_file(source, name("a"), moved, target, name("a")).unwrap();
        assert_eq!(model.resolve_typed(source, &[name("a")]), Err(mrml_storage::DirectoryError::NotFound.into()));
        assert_eq!(model.resolve_typed(target, &[name("a")]), Ok((moved, file)));
        for (parent, cursor) in [(source, source_cursor.unwrap()), (target, target_cursor.unwrap())] {
            page = [sentinel];
            assert_eq!(
                model.enumerate_page_typed(parent, Some(cursor), &mut page),
                Err(GigaFsModelError::StaleCursor),
            );
            assert_eq!(page, [sentinel]);
        }

        assert_eq!(model.enumerate_page_typed(unrelated, Some(unrelated_cursor.unwrap()), &mut page), Ok((1, None)));
        assert_eq!(page, [(name("z"), unrelated_tail, file)]);
        assert_eq!(model.enumerate_page_typed(source, None, &mut page), Ok((1, None)));
        assert_eq!(page, [(name("z"), source_tail, file)]);
        let mut rows = [sentinel; 3];
        assert_eq!(model.enumerate_page_typed(target, None, &mut rows), Ok((3, None)));
        assert_eq!(rows, [(name("a"), moved, file), (name("b"), target_first, file), (name("z"), target_tail, file)]);
    }

    #[test]
    fn stable_file_path_follows_two_directory_moves() {
        let mut model = GigaFsNestedModel::<5, 3>::new(VolumeId::new([124; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let parents = [name("left"), name("middle"), name("right")];
        let [left, middle, right] = parents.map(|label| model.create(root, label, directory).unwrap());
        let names = [name("draft"), name("review"), name("final")];
        let branch = model.create(left, names[0], directory).unwrap();
        let leaf_name = name("leaf");
        let leaf = model.create(branch, leaf_name, file).unwrap();

        for (step, parent) in [left, middle, right].into_iter().enumerate() {
            if step > 0 {
                let previous = [left, middle][step - 1];
                model.move_directory(previous, names[step - 1], branch, parent, names[step]).unwrap();
            }
            let mut ancestry = [(name("unused"), root); 2];
            assert_eq!(model.ancestry_path(root, branch, &mut ancestry), Ok(2));
            assert_eq!(ancestry, [(parents[step], parent), (names[step], branch)]);
            assert_eq!(
                model.resolve_typed(root, &[ancestry[0].0, ancestry[1].0, leaf_name]),
                Ok((leaf, file)),
            );
            for abandoned in 0..step {
                assert_eq!(
                    model.resolve_typed(root, &[parents[abandoned], names[abandoned], leaf_name]),
                    Err(mrml_storage::DirectoryError::NotFound.into()),
                );
            }
        }
    }

    #[test]
    fn typed_page_inside_moved_directory_keeps_its_position() {
        let mut model = GigaFsNestedModel::<4, 3>::new(VolumeId::new([149; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let source = model.create(root, name("source"), directory).unwrap();
        let target = model.create(root, name("target"), directory).unwrap();
        let moved = model.create(source, name("branch"), directory).unwrap();
        model.create(source, name("sibling"), file).unwrap();
        model.create(target, name("a"), file).unwrap();
        model.create(target, name("z"), file).unwrap();
        let first = model.create(moved, name("A"), file).unwrap();
        let last = model.create(moved, name("\u{00E9}"), file).unwrap();
        let sentinel = (name("unused"), root, directory);
        let mut page = [sentinel];
        let source_cursor = model.enumerate_page_typed(source, None, &mut page).unwrap().1.unwrap();
        let target_cursor = model.enumerate_page_typed(target, None, &mut page).unwrap().1.unwrap();
        let (written, child_cursor) = model.enumerate_page_typed(moved, None, &mut page).unwrap();
        assert_eq!(written, 1);
        assert_eq!(page, [(name("A"), first, file)]);
        let child_cursor = child_cursor.unwrap();

        model.move_directory(source, name("branch"), moved, target, name("moved")).unwrap();
        assert_eq!(model.lookup(target, name("moved")), Ok(moved));

        for (parent, cursor) in [(source, source_cursor), (target, target_cursor)] {
            page = [sentinel];
            assert_eq!(
                model.enumerate_page_typed(parent, Some(cursor), &mut page),
                Err(GigaFsModelError::StaleCursor)
            );
            assert_eq!(page, [sentinel]);
        }
        assert_eq!(model.enumerate_page_typed(moved, Some(child_cursor), &mut page), Ok((1, None)));
        assert_eq!(page, [(name("\u{00E9}"), last, file)]);
    }

    #[test]
    fn external_move_retains_interior_page_across_inventory_retry() {
        let mut model = GigaFsNestedModel::<4, 3>::new(VolumeId::new([151; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let source = model.create(root, name("source"), directory).unwrap();
        let target = model.create(root, name("target"), directory).unwrap();
        let selected = model.create(source, name("branch"), directory).unwrap();
        model.create(source, name("sibling"), file).unwrap();
        let first = model.create(selected, name("alpha"), file).unwrap();
        let second = model.create(selected, name("omega"), file).unwrap();

        let root_read = model.inventory_with_binding(root, &mut []).unwrap();
        assert_eq!((root_read.directory, root_read.binding), (root, None));
        let read = model.inventory_with_binding(selected, &mut []).unwrap();
        assert_eq!(read.binding, Some((source, name("branch"))));
        assert_eq!(read.inventory, GigaFsInventory::Needed(1));

        let sentinel = (name("unused"), root, directory);
        let mut page = [sentinel];
        let parent_cursor = model.enumerate_page_typed(source, None, &mut page).unwrap().1.unwrap();
        let (written, interior_cursor) = model.enumerate_page_typed(selected, None, &mut page).unwrap();
        assert_eq!(written, 1);
        assert_eq!(page, [(name("alpha"), first, file)]);
        let interior_cursor = interior_cursor.unwrap();

        model.move_directory(source, name("branch"), selected, target, name("moved")).unwrap();
        let mut rows = [GigaFsDepthCounts::default(); 1];
        let retry = model.inventory_with_binding(read.directory, &mut rows).unwrap();
        assert_eq!(retry.directory, selected);
        assert_eq!(retry.binding, Some((target, name("moved"))));
        assert_eq!(retry.inventory, GigaFsInventory::Written(1));
        assert_eq!(rows, [GigaFsDepthCounts { directories: 0, files: 2 }]);

        page = [sentinel];
        assert_eq!(model.enumerate_page_typed(source, Some(parent_cursor), &mut page),
            Err(GigaFsModelError::StaleCursor));
        assert_eq!(page, [sentinel]);
        assert_eq!(model.enumerate_page_typed(selected, Some(interior_cursor), &mut page), Ok((1, None)));
        assert_eq!(page, [(name("omega"), second, file)]);
    }

    #[test]
    fn full_parent_refuses_directory_insertion_without_consuming_a_slot_or_id() {
        let volume = VolumeId::new([125; 16]).unwrap();
        let mut model = GigaFsNestedModel::<3, 2>::new(volume).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let child = model.create(root, name("z"), directory).unwrap();
        let leaf = model.create(root, name("A"), file).unwrap();

        let sentinel = (name("unused"), root, directory);
        let mut page = [sentinel];
        let (count, cursor) = model.enumerate_page_typed(root, None, &mut page).unwrap();
        assert_eq!(count, 1);
        assert_eq!(page, [(name("A"), leaf, file)]);
        assert_eq!(model.remaining_directory_slots(), 1);

        assert_eq!(
            model.create(root, name("overflow"), directory),
            Err(mrml_storage::DirectoryError::Capacity.into()),
        );
        assert_eq!(model.remaining_directory_slots(), 1);
        assert_eq!(model.enumerate_page_typed(root, Some(cursor.unwrap()), &mut page), Ok((1, None)));
        assert_eq!(page, [(name("z"), child, directory)]);
        let mut rows = [sentinel; 2];
        assert_eq!(model.enumerate_typed(root, &mut rows), Ok(2));
        assert_eq!(rows, [(name("A"), leaf, file), (name("z"), child, directory)]);

        let inserted = model.create(child, name("overflow"), directory).unwrap();
        assert_eq!(inserted, StorageObjectId::new(volume, 4).unwrap());
        assert_eq!(model.remaining_directory_slots(), 0);
        assert_eq!(model.enumerate_typed(child, &mut page), Ok(1));
        assert_eq!(page, [(name("overflow"), inserted, directory)]);
    }

    #[test]
    fn retained_pagers_stay_bound_to_their_own_capture() {
        let mut model = GigaFsNestedModel::<3, 2>::new(VolumeId::new([129; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let left = model.create(root, name("left"), directory).unwrap();
        let right = model.create(root, name("right"), directory).unwrap();
        // Both parents have the same creation and insertion history.
        let expected = [left, right].map(|parent| {
            [name("a"), name("z")].map(|label| {
                (label, model.create(parent, label, file).unwrap(), file)
            })
        });
        let sentinel = (name("unused"), root, directory);
        let mut right_rows = [sentinel; 2];
        let right_count = model.enumerate_typed(right, &mut right_rows).unwrap();
        let mut right_pager = right_rows[..right_count].chunks(1);

        {
            let mut left_rows = [sentinel; 2];
            let left_count = model.enumerate_typed(left, &mut left_rows).unwrap();
            let mut left_pager = left_rows[..left_count].chunks(1);
            // Each iterator already borrows its capture. Advancing takes no
            // capture argument, so it cannot switch to the other row array.
            assert_eq!(left_pager.next(), Some(&expected[0][..1]));
            assert_eq!(right_pager.next(), Some(&expected[1][..1]));
            assert_eq!(left_pager.next(), Some(&expected[0][1..]));
            assert_eq!(left_pager.next(), None);
        }

        assert_eq!(right_pager.next(), Some(&expected[1][1..]));
        assert_eq!(right_pager.next(), None);
    }

    #[test]
    fn retained_directory_rows_survive_a_live_rename() {
        let mut model = GigaFsNestedModel::<1, 3>::new(VolumeId::new([128; 16]).unwrap()).unwrap();
        let root = model.root();
        let file = StorageObjectKind::File;
        let original = ["a", "b", "c"].map(|label| {
            let label = name(label);
            (label, model.create(root, label, file).unwrap(), file)
        });
        let sentinel = (name("unused"), root, StorageObjectKind::Directory);

        let mut short = [sentinel; 2];
        assert_eq!(model.enumerate_typed(root, &mut short), Err(mrml_storage::DirectoryError::Capacity.into()));
        assert_eq!(short, [sentinel; 2]);
        // The retained view owns only the bounded typed rows copied here.
        let mut captured = [sentinel; 3];
        let written = model.enumerate_typed(root, &mut captured).unwrap();
        let retained = &captured[..written];
        assert_eq!(retained, original);
        let mut first = retained.chunks(1);
        let mut second = retained.chunks(2);
        assert_eq!(first.next(), Some(&original[..1]));
        assert_eq!(second.next(), Some(&original[..2]));

        let mut live = [sentinel];
        let (_, cursor) = model.enumerate_page_typed(root, None, &mut live).unwrap();
        let renamed = name("aa");
        model.rename(root, original[0].0, original[0].1, renamed).unwrap();

        assert_eq!(first.next(), Some(&original[1..2]));
        assert_eq!(second.next(), Some(&original[2..]));
        assert_eq!(second.next(), None);
        assert_eq!(first.next(), Some(&original[2..]));
        assert_eq!(first.next(), None);
        live.fill(sentinel);
        assert_eq!(
            model.enumerate_page_typed(root, Some(cursor.unwrap()), &mut live),
            Err(GigaFsModelError::StaleCursor),
        );
        assert_eq!(live, [sentinel]);
        let (count, _) = model.enumerate_page_typed(root, None, &mut live).unwrap();
        assert_eq!(count, 1);
        assert_eq!(live, [(renamed, original[0].1, file)]);
        assert_eq!(retained, original);
    }

    #[test]
    fn wide_page_restart_distinguishes_a_reinserted_cursor_name() {
        let mut model = GigaFsNestedModel::<1, 8>::new(VolumeId::new([126; 16]).unwrap()).unwrap();
        let root = model.root();
        let file = StorageObjectKind::File;
        let mut expected = ["a", "b", "c", "d", "e", "f", "g", "h"].map(|label| {
            let label = name(label);
            (label, model.create(root, label, file).unwrap(), file)
        });
        let sentinel = (name("unused"), root, StorageObjectKind::Directory);
        let mut page = [sentinel; 4];
        let (written, cursor) = model.enumerate_page_typed(root, None, &mut page).unwrap();
        assert_eq!(written, 4);
        assert_eq!(page, expected[..4]);
        let (label, removed, _) = page[3];

        model.remove_empty_file(root, label, removed).unwrap();
        let replacement = model.create(root, label, file).unwrap();
        assert_ne!(replacement, removed);
        assert_eq!(model.locate_binding_in_view(root, removed), Ok(None));
        assert_eq!(model.locate_binding_in_view(root, replacement), Ok(Some((root, label, file))));

        page.fill(sentinel);
        assert_eq!(
            model.enumerate_page_typed(root, Some(cursor.unwrap()), &mut page),
            Err(GigaFsModelError::StaleCursor),
        );
        assert_eq!(page, [sentinel; 4]);

        expected[3].1 = replacement;
        let (written, fresh) = model.enumerate_page_typed(root, None, &mut page).unwrap();
        assert_eq!(written, 4);
        assert_eq!(page, expected[..4]);
        assert_eq!(
            model.enumerate_page_typed(root, Some(fresh.unwrap()), &mut page),
            Ok((4, None)),
        );
        assert_eq!(page, expected[4..]);
    }

    #[test]
    fn independent_pagers_share_one_immutable_model_borrow() {
        let mut model = GigaFsNestedModel::<1, 3>::new(VolumeId::new([127; 16]).unwrap()).unwrap();
        let root = model.root();
        let file = StorageObjectKind::File;
        let mut expected = ["a", "b", "c"].map(|label| {
            let label = name(label);
            (label, model.create(root, label, file).unwrap(), file)
        });
        let sentinel = (name("unused"), root, StorageObjectKind::Directory);
        let (first_cursor, second_cursor) = {
            let view = &model;
            let mut first = [sentinel];
            let mut second = [sentinel; 2];
            let (count, first_cursor) = view.enumerate_page_typed(root, None, &mut first).unwrap();
            assert_eq!(count, 1);
            assert_eq!(first, expected[..1]);
            let (count, second_cursor) = view.enumerate_page_typed(root, None, &mut second).unwrap();
            assert_eq!(count, 2);
            assert_eq!(second, expected[..2]);
            assert_eq!(
                view.enumerate_page_typed(root, first_cursor, &mut second),
                Ok((2, None)),
            );
            assert_eq!(second, expected[1..]);
            assert_eq!(
                view.enumerate_page_typed(root, second_cursor, &mut first),
                Ok((1, None)),
            );
            assert_eq!(first, expected[2..]);
            (first_cursor.unwrap(), second_cursor.unwrap())
        };

        let renamed = name("aa");
        model.rename(root, expected[0].0, expected[0].1, renamed).unwrap();
        for cursor in [first_cursor, second_cursor] {
            let mut untouched = [sentinel; 2];
            assert_eq!(
                model.enumerate_page_typed(root, Some(cursor), &mut untouched),
                Err(GigaFsModelError::StaleCursor),
            );
            assert_eq!(untouched, [sentinel; 2]);
        }
        expected[0].0 = renamed;
        let mut fresh = [sentinel; 3];
        assert_eq!(model.enumerate_page_typed(root, None, &mut fresh), Ok((3, None)));
        assert_eq!(fresh, expected);
    }

    #[test]
    fn inventory_walk_budget_is_independent_of_row_capacity() {
        let mut model = GigaFsNestedModel::<3, 2>::new(VolumeId::new([152; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let child = model.create(root, name("branch"), directory).unwrap();
        model.create(child, name("leaf"), StorageObjectKind::File).unwrap();
        let sentinel = GigaFsDepthCounts { directories: 9, files: 9 };
        let mut rows = [sentinel; 3];

        for budget in [0, 1] {
            assert_eq!(
                model.inventory_with_budget(root, budget, &mut rows),
                Err(GigaFsModelError::InventoryBudgetExceeded)
            );
            assert_eq!(rows, [sentinel; 3]);
        }
        assert_eq!(model.inventory_with_budget(root, 2, &mut rows[..1]), Ok(GigaFsInventory::Needed(2)));
        assert_eq!(rows, [sentinel; 3]);
        assert_eq!(model.inventory_with_budget(root, 2, &mut rows), Ok(GigaFsInventory::Written(2)));
        assert_eq!(rows, [
            GigaFsDepthCounts { directories: 1, files: 0 },
            GigaFsDepthCounts { directories: 0, files: 1 },
            sentinel,
        ]);
        let mut original = [sentinel; 3];
        assert_eq!(model.inventory(root, &mut original), Ok(GigaFsInventory::Written(2)));
        assert_eq!(original, rows);
    }

    #[test]
    fn external_binding_budget_retry_after_move() {
        let mut model = GigaFsNestedModel::<4, 2>::new(VolumeId::new([153; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let source = model.create(root, name("source"), directory).unwrap();
        let target = model.create(root, name("target"), directory).unwrap();
        let child = model.create(source, name("child"), directory).unwrap();
        model.create(child, name("leaf"), StorageObjectKind::File).unwrap();

        let probe = model.inventory_with_binding_and_budget(child, 1, &mut []).unwrap();
        assert_eq!(probe.inventory, GigaFsInventory::Needed(1));
        assert_eq!(probe.binding, Some((source, name("child"))));
        model.move_directory(source, name("child"), child, target, name("moved")).unwrap();

        let sentinel = GigaFsDepthCounts { directories: 9, files: 9 };
        let mut rows = [sentinel];
        assert_eq!(
            model.inventory_with_binding_and_budget(probe.directory, 0, &mut rows),
            Err(GigaFsModelError::InventoryBudgetExceeded)
        );
        assert_eq!(rows, [sentinel]);
        let retry = model.inventory_with_binding_and_budget(probe.directory, 1, &mut rows).unwrap();
        assert_eq!(retry.directory, child);
        assert_eq!(retry.binding, Some((target, name("moved"))));
        assert_eq!(retry.inventory, GigaFsInventory::Written(1));
        assert_eq!(rows, [GigaFsDepthCounts { directories: 0, files: 1 }]);
        let mut original = [sentinel];
        assert_eq!(model.inventory(child, &mut original), Ok(GigaFsInventory::Written(1)));
        assert_eq!(original, rows);
    }

    #[test]
    fn picker_refinds_renamed_selection_on_a_later_page() {
        let mut model = GigaFsNestedModel::<2, 2>::new(VolumeId::new([90; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let view = model.create(root, name("view"), directory).unwrap();
        let selected = model.create(view, name("Draft"), file).unwrap();
        let notes = model.create(view, name("Notes"), file).unwrap();
        let mut page = [(name("unused"), root, directory)];

        let (written, _) = model.enumerate_page_typed(view, None, &mut page).unwrap();
        assert_eq!(written, 1);
        assert_eq!(page, [(name("Draft"), selected, file)]);
        assert_eq!(focus_in_displayed_page(&model, view, selected, &page), Ok(Some(selected)));

        model.rename(view, name("Draft"), selected, name("Revised")).unwrap();
        let (written, cursor) = model.enumerate_page_typed(view, None, &mut page).unwrap();
        assert_eq!(written, 1);
        assert_eq!(page, [(name("Notes"), notes, file)]);
        assert_eq!(focus_in_displayed_page(&model, view, selected, &page), Ok(None));
        assert_eq!(
            model.locate_binding_in_view(view, selected),
            Ok(Some((view, name("Revised"), file)))
        );

        let cursor = cursor.unwrap();
        assert_eq!(model.enumerate_page_typed(view, Some(cursor), &mut page), Ok((1, None)));
        assert_eq!(page, [(name("Revised"), selected, file)]);
        assert_eq!(focus_in_displayed_page(&model, view, selected, &page), Ok(Some(selected)));
    }

    #[test]
    fn picker_retains_selected_ids_in_request_order_across_pages() {
        let mut model = GigaFsNestedModel::<3, 3>::new(VolumeId::new([97; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let view = model.create(root, name("Inbox"), directory).unwrap();
        let outside = model.create(root, name("Archive"), directory).unwrap();
        let last = model.create(view, name("C"), file).unwrap();
        let middle = model.create(view, name("B"), file).unwrap();
        let first = model.create(view, name("A"), file).unwrap();
        let outside_same_name = model.create(outside, name("A"), file).unwrap();

        let requested = [last, outside_same_name, first];
        let mut retained = [None; 3];
        let mut cursor = None;
        let mut page = [(name("unused"), root, directory)];
        let expected_pages = [
            (name("A"), first, file),
            (name("B"), middle, file),
            (name("C"), last, file),
        ];
        let expected_page_matches = [
            Some([None, None, Some(first)]),
            None,
            Some([Some(last), None, None]),
        ];
        for (index, (expected_row, expected_matches)) in expected_pages
            .into_iter()
            .zip(expected_page_matches)
            .enumerate()
        {
            let (written, next) = model.enumerate_page_typed(view, cursor, &mut page).unwrap();
            assert_eq!(written, 1);
            assert_eq!(page, [expected_row]);
            assert_eq!(next.is_some(), index < 2);

            let matches = selections_in_displayed_page(&model, view, &requested, &page[..written])
                .unwrap();
            assert_eq!(matches, expected_matches);
            if let Some(matches) = matches {
                for (prior, current) in retained.iter_mut().zip(matches) {
                    if current.is_some() {
                        *prior = current;
                    }
                }
            }
            if index < 2 {
                assert_eq!(retained, [None, None, Some(first)]);
            }
            cursor = next;
        }

        assert_eq!(retained, [Some(last), None, Some(first)]);
    }

    fn assert_inventory_dataset<const D: usize, const N: usize, const F: usize>(
        volume_byte: u8,
        branch_files: usize,
        leaf_files: usize,
        expected: [GigaFsDepthCounts; 3],
    ) {
        const DIR_NAMES: [&str; 8] = ["d00", "d01", "d02", "d03", "d04", "d05", "d06", "d07"];
        const FILE_NAMES: [&str; 12] = [
            "f00", "f01", "f02", "f03", "f04", "f05", "f06", "f07", "f08", "f09", "f10", "f11",
        ];
        let mut model = GigaFsNestedModel::<D, N>::new(VolumeId::new([volume_byte; 16]).unwrap())
            .unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let branches: [StorageObjectId; F] =
            core::array::from_fn(|i| model.create(root, name(DIR_NAMES[i]), directory).unwrap());

        let mut expected_ids = [None, None];
        let mut last_parent = root;
        for label in &FILE_NAMES[..branch_files] {
            let id = model.create(root, name(label), file).unwrap();
            if expected_ids[0].is_none() {
                expected_ids[0] = Some(id);
            }
        }
        for branch in branches {
            for label in &DIR_NAMES[..F] {
                let leaf = model.create(branch, name(label), directory).unwrap();
                for label in &FILE_NAMES[..leaf_files] {
                    expected_ids[1] = Some(model.create(leaf, name(label), file).unwrap());
                }
                last_parent = leaf;
            }
            for label in &FILE_NAMES[..branch_files] {
                model.create(branch, name(label), file).unwrap();
            }
        }

        let mut rows = [GigaFsDepthCounts { directories: 99, files: 99 }; 3];
        assert_eq!(model.inventory(root, &mut rows), Ok(GigaFsInventory::Written(3)));
        assert_eq!(rows, expected);

        let first = expected_ids[0].unwrap();
        let last = expected_ids[1].unwrap();
        assert_ne!(first, last);
        for (id, parent, label) in [
            (first, root, name(FILE_NAMES[0])),
            (last, last_parent, name(FILE_NAMES[leaf_files - 1])),
        ] {
            assert_eq!(model.locate_binding_in_view(root, id), Ok(Some((parent, label, file))));
            assert_eq!(model.lookup(parent, label), Ok(id));
        }
    }

    #[test]
    fn inventory_and_scoped_refind_match_small_and_broad_datasets() {
        assert_inventory_dataset::<4, 4, 1>(
            115,
            1,
            1,
            [
                GigaFsDepthCounts { directories: 1, files: 1 },
                GigaFsDepthCounts { directories: 1, files: 1 },
                GigaFsDepthCounts { directories: 0, files: 1 },
            ],
        );
        assert_inventory_dataset::<96, 16, 8>(
            116,
            4,
            12,
            [
                GigaFsDepthCounts { directories: 8, files: 4 },
                GigaFsDepthCounts { directories: 64, files: 32 },
                GigaFsDepthCounts { directories: 0, files: 768 },
            ],
        );
    }

    #[test]
    fn typed_sibling_pages_keep_equal_names_in_their_own_directory() {
        let mut model = GigaFsNestedModel::<4, 2>::new(VolumeId::new([118; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let left = model.create(root, name("left"), directory).unwrap();
        let right = model.create(root, name("right"), directory).unwrap();
        let left_last = model.create(left, name("z"), file).unwrap();
        let left_first = model.create(left, name("A"), file).unwrap();
        let right_first = model.create(right, name("A"), directory).unwrap();
        let right_last = model.create(right, name("z"), file).unwrap();

        let sentinel = (name("unused"), root, directory);
        let mut row = [sentinel];
        let (count, left_cursor) = model.enumerate_page_typed(left, None, &mut row).unwrap();
        assert_eq!(count, 1);
        assert_eq!(row, [(name("A"), left_first, file)]);

        row.fill(sentinel);
        assert_eq!(
            model.enumerate_page_typed(right, Some(left_cursor.unwrap()), &mut row),
            Err(mrml_storage::DirectoryError::WrongDirectory.into()),
        );
        assert_eq!(row, [sentinel]);

        let (count, right_cursor) = model.enumerate_page_typed(right, None, &mut row).unwrap();
        assert_eq!(count, 1);
        assert_eq!(row, [(name("A"), right_first, directory)]);
        assert_eq!(model.enumerate_page_typed(right, right_cursor, &mut row), Ok((1, None)));
        assert_eq!(row, [(name("z"), right_last, file)]);
        assert_eq!(model.enumerate_page_typed(left, left_cursor, &mut row), Ok((1, None)));
        assert_eq!(row, [(name("z"), left_last, file)]);
    }

    #[test]
    fn typed_resolution_distinguishes_equal_names_of_different_kinds() {
        let mut model = GigaFsNestedModel::<4, 2>::new(VolumeId::new([119; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let left = model.create(root, name("left"), directory).unwrap();
        let right = model.create(root, name("right"), directory).unwrap();
        let flat = model.create(left, name("shared"), file).unwrap();
        let branch = model.create(right, name("shared"), directory).unwrap();
        let leaf = model.create(branch, name("leaf"), file).unwrap();

        let left_path = [name("left"), name("shared")];
        let right_path = [name("right"), name("shared")];
        assert_eq!(model.resolve_typed(root, &left_path), Ok((flat, file)));
        assert_eq!(model.resolve_typed(root, &right_path), Ok((branch, directory)));

        let through_file = [left_path[0], left_path[1], name("leaf")];
        assert_eq!(
            model.resolve_typed(root, &through_file),
            Err(mrml_storage::DirectoryError::WrongDirectory.into()),
        );
        assert_eq!(through_file, [name("left"), name("shared"), name("leaf")]);
        assert_eq!(model.resolve_typed(root, &left_path), Ok((flat, file)));
        let through_directory = [right_path[0], right_path[1], name("leaf")];
        assert_eq!(model.resolve_typed(root, &through_directory), Ok((leaf, file)));
    }

    fn locate_model_file<const D: usize, const N: usize>(
        model: &GigaFsNestedModel<D, N>,
        selected: StorageObjectId,
    ) -> Result<(StorageObjectId, StorageName), GigaFsModelError> {
        match model.locate_binding(selected)? {
            Some((parent, name, StorageObjectKind::File)) => Ok((parent, name)),
            _ => Err(mrml_storage::DirectoryError::InvalidKind.into()),
        }
    }

    #[test]
    fn stable_file_lookup_recovers_current_binding_after_move_and_rename() {
        let mut model = GigaFsNestedModel::<3, 2>::new(VolumeId::new([121; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let source = model.create(root, name("source"), directory).unwrap();
        let target = model.create(root, name("target"), directory).unwrap();
        let selected = model.create(source, name("draft"), file).unwrap();
        model.create(source, name("tail"), file).unwrap();

        let sentinel = (name("unused"), root, directory);
        let mut page = [sentinel];
        let (count, cursor) = model.enumerate_page_typed(source, None, &mut page).unwrap();
        assert_eq!(count, 1);
        assert_eq!(page, [(name("draft"), selected, file)]);
        let selected = page[0].1;

        model.move_empty_file(source, name("draft"), selected, target, name("draft")).unwrap();
        assert_eq!(locate_model_file(&model, selected), Ok((target, name("draft"))));
        model.rename(target, name("draft"), selected, name("final")).unwrap();
        assert_eq!(locate_model_file(&model, selected), Ok((target, name("final"))));

        page.fill(sentinel);
        assert_eq!(
            model.enumerate_page_typed(source, Some(cursor.unwrap()), &mut page),
            Err(GigaFsModelError::StaleCursor),
        );
        assert_eq!(page, [sentinel]);
        assert_eq!(locate_model_file(&model, target), Err(mrml_storage::DirectoryError::InvalidKind.into()));
        assert_eq!(locate_model_file(&model, root), Err(mrml_storage::DirectoryError::InvalidKind.into()));
        model.remove_empty_file(target, name("final"), selected).unwrap();
        assert_eq!(locate_model_file(&model, selected), Err(mrml_storage::DirectoryError::NotFound.into()));
    }

    type ListingRow = (StorageName, StorageObjectId, StorageObjectKind);

    fn page_with_current_binding<const D: usize, const N: usize>(
        model: &GigaFsNestedModel<D, N>,
        parent: StorageObjectId,
        cursor: Option<mrml_storage::GigaFsPageCursor>,
        selected: StorageObjectId,
        rows: &mut [ListingRow],
    ) -> Result<(usize, Option<mrml_storage::GigaFsPageCursor>, Option<ListingRow>), GigaFsModelError> {
        let binding = match model.locate_binding(selected) {
            Ok(Some((owner, name, kind))) if owner == parent => Some((name, selected, kind)),
            Ok(_) | Err(GigaFsModelError::Directory(mrml_storage::DirectoryError::NotFound)) => None,
            Err(error) => return Err(error),
        };
        let (written, continuation) = model.enumerate_page_typed(parent, cursor, rows)?;
        Ok((written, continuation, binding))
    }

    #[test]
    fn hosted_page_and_binding_share_the_parent_view() {
        let mut model = GigaFsNestedModel::<1, 2>::new(VolumeId::new([122; 16]).unwrap()).unwrap();
        let root = model.root();
        let file = StorageObjectKind::File;
        let initial = name("a");
        let selected = model.create(root, initial, file).unwrap();
        let tail = model.create(root, name("z"), file).unwrap();
        let sentinel = (name("unused"), root, StorageObjectKind::Directory);
        let mut rows = [sentinel];
        let (_, cursor, binding) =
            page_with_current_binding(&model, root, None, selected, &mut rows).unwrap();
        assert_eq!(binding, Some((initial, selected, file)));
        assert_eq!(rows, [(initial, selected, file)]);
        assert!(cursor.is_some());
        assert_eq!(
            page_with_current_binding(&model, root, cursor, selected, &mut rows),
            Ok((1, None, binding)),
        );
        assert_eq!(rows, [(name("z"), tail, file)]);

        let updated = name("b");
        model.rename(root, initial, selected, updated).unwrap();
        rows.fill(sentinel);
        assert_eq!(
            page_with_current_binding(&model, root, cursor, selected, &mut rows),
            Err(GigaFsModelError::StaleCursor),
        );
        assert_eq!(rows, [sentinel]);

        let mut fresh = [sentinel; 2];
        assert_eq!(
            page_with_current_binding(&model, root, None, selected, &mut fresh),
            Ok((2, None, Some((updated, selected, file)))),
        );
        assert_eq!(fresh, [(updated, selected, file), (name("z"), tail, file)]);
    }

    #[test]
    fn strict_host_name_projection_preserves_sibling_spelling() {
        // These conversions model inputs already selected by a caller.
        let windows_name = |units: &[u16]| {
            let text = String::from_utf16(units).ok()?;
            StorageName::new(&text).ok()
        };
        let linux_name = |bytes: &[u8]| StorageName::new(core::str::from_utf8(bytes).ok()?).ok();

        let composed = windows_name(&[0x00e9]).unwrap();
        let decomposed = windows_name(&[0x0065, 0x0301]).unwrap();
        assert_eq!(composed.as_str().as_bytes(), &[0xc3, 0xa9]);
        assert_eq!(decomposed.as_str().as_bytes(), &[0x65, 0xcc, 0x81]);
        assert_eq!(linux_name(&[0xc3, 0xa9]), Some(composed));
        assert_eq!(linux_name(&[0x65, 0xcc, 0x81]), Some(decomposed));
        assert_eq!(windows_name(&[0x0065, 0xd800]), None);
        assert_eq!(linux_name(&[0x65, 0xff]), None);

        let mut capped = [0x00e9; 128];
        capped[127] = 0x0065;
        assert_eq!(windows_name(&capped).unwrap().as_str().len(), 255);
        capped[127] = 0x00e9;
        assert_eq!(windows_name(&capped), None);

        let mut model = GigaFsNestedModel::<1, 2>::new(VolumeId::new([118; 16]).unwrap()).unwrap();
        let root = model.root();
        let file = StorageObjectKind::File;
        let composed_id = model.create(root, composed, file).unwrap();
        let decomposed_id = model.create(root, decomposed, file).unwrap();
        assert_ne!(composed_id, decomposed_id);
        let mut rows = [(composed, composed_id, file); 2];
        assert_eq!(model.enumerate_page_typed(root, None, &mut rows), Ok((2, None)));
        assert_eq!(
            rows,
            [(decomposed, decomposed_id, file), (composed, composed_id, file)]
        );
    }


    #[test]
    fn same_display_label_preserves_distinct_native_page_bindings() {
        let mut model = GigaFsNestedModel::<1, 2>::new(VolumeId::new([117; 16]).unwrap()).unwrap();
        let root = model.root();
        let file = StorageObjectKind::File;
        let composed = name("\u{e9}");
        let decomposed = name("e\u{301}");
        let first = model.create(root, decomposed, file).unwrap();
        let second = model.create(root, composed, file).unwrap();
        assert_ne!(first, second);

        let mut page = [(composed, second, file); 2];
        assert_eq!(model.enumerate_page_typed(root, None, &mut page), Ok((2, None)));
        assert_eq!(page, [(decomposed, first, file), (composed, second, file)]);

        // This synthetic adapter assigns an equal label without changing
        // either row. The label is never passed to the namespace as a name.
        let display = page.map(|row| ("draft", row));
        assert_eq!(display[0].0, display[1].0);
        assert_ne!(display[0].1.0, display[1].1.0);
        assert_eq!(model.lookup(root, display[0].1.0), Ok(first));
        assert_eq!(model.lookup(root, display[1].1.0), Ok(second));
        assert_eq!(focus_in_displayed_page(&model, root, first, &page), Ok(Some(first)));
        assert_eq!(focus_in_displayed_page(&model, root, first, &page[1..]), Ok(None));

        let mut counts = [GigaFsDepthCounts { directories: 0, files: 0 }];
        assert_eq!(model.inventory(root, &mut counts), Ok(GigaFsInventory::Written(1)));
        assert_eq!(counts, [GigaFsDepthCounts { directories: 0, files: 2 }]);
    }

    #[test]
    fn inventory_consumer_refinds_moved_subtree_by_stable_id() {
        let mut model = GigaFsNestedModel::<4, 2>::new(VolumeId::new([99; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let destination = model.create(root, name("destination"), directory).unwrap();
        let branch = model.create(root, name("branch"), directory).unwrap();
        let nested = model.create(branch, name("nested"), directory).unwrap();
        let leaf = model.create(nested, name("leaf"), file).unwrap();

        let sentinel = GigaFsDepthCounts { directories: 99, files: 99 };
        let mut rows = [sentinel; 3];
        let read = |model: &GigaFsNestedModel<4, 2>, rows: &mut [GigaFsDepthCounts; 3]| {
            let GigaFsInventory::Written(written) = model.inventory(branch, rows).unwrap() else {
                panic!("the whole subtree must fit in the caller buffer");
            };
            assert_eq!(written, 2);
            assert_eq!(rows[written], sentinel);
            [rows[0], rows[1]]
        };
        assert_eq!(
            model.locate_binding_in_view(root, branch),
            Ok(Some((root, name("branch"), directory)))
        );
        let before = read(&model, &mut rows);
        assert_eq!(
            before,
            [
                GigaFsDepthCounts { directories: 1, files: 0 },
                GigaFsDepthCounts { directories: 0, files: 1 },
            ]
        );

        model.move_directory(root, name("branch"), branch, destination, name("moved")).unwrap();
        assert_eq!(
            model.locate_binding_in_view(root, branch),
            Ok(Some((destination, name("moved"), directory)))
        );
        assert_eq!(model.lookup(nested, name("leaf")), Ok(leaf));
        rows.fill(sentinel);
        assert_eq!(read(&model, &mut rows), before);
    }

    #[test]
    fn inventory_consumer_resizes_after_subtree_deepens() {
        let mut model = GigaFsNestedModel::<2, 2>::new(VolumeId::new([108; 16]).unwrap()).unwrap();
        let root = model.root();
        let folder = model.create(root, name("folder"), StorageObjectKind::Directory).unwrap();
        let file = model.create(root, name("file"), StorageObjectKind::File).unwrap();

        let GigaFsInventory::Needed(first_capacity) = model.inventory(root, &mut []).unwrap() else {
            panic!("the initial subtree needs one depth row");
        };
        assert_eq!(first_capacity, 1);

        // The first borrow ended. Moving the current file adds a depth without
        // changing its identity or the selected directory.
        model.move_empty_file(root, name("file"), file, folder, name("file")).unwrap();

        let sentinel = GigaFsDepthCounts { directories: 81, files: 82 };
        let mut old_rows = [sentinel];
        // Keep this shared borrow through sizing and copying to observe one
        // in-memory state. The borrow carries no access grant or disk lease.
        let view = &model;
        let GigaFsInventory::Needed(new_capacity) = view.inventory(root, &mut old_rows).unwrap()
        else {
            panic!("the deeper subtree needs another depth row");
        };
        assert_eq!(new_capacity, first_capacity + 1);
        assert_eq!(old_rows, [sentinel]);

        let mut exact_rows = [sentinel; 2];
        assert_eq!(new_capacity, exact_rows.len());
        assert_eq!(view.inventory(root, &mut exact_rows), Ok(GigaFsInventory::Written(new_capacity)));
        assert_eq!(
            exact_rows,
            [
                GigaFsDepthCounts { directories: 1, files: 0 },
                GigaFsDepthCounts { directories: 0, files: 1 },
            ]
        );
        assert_eq!(view.root(), root);
        assert_eq!(view.lookup(root, name("folder")), Ok(folder));
        assert_eq!(view.lookup(folder, name("file")), Ok(file));
    }

    #[test]
    fn typed_pages_continue_after_the_output_buffer_shrinks() {
        let mut model = GigaFsNestedModel::<1, 5>::new(VolumeId::new([91; 16]).unwrap()).unwrap();
        let root = model.root();
        let file = StorageObjectKind::File;
        let mut expected = [
            (name("A"), root, file),
            (name("B"), root, file),
            (name("C"), root, file),
            (name("D"), root, file),
            (name("E"), root, file),
        ];
        for (label, id, kind) in expected.iter_mut().rev() {
            *id = model.create(root, *label, *kind).unwrap();
        }

        let sentinel = (name("unused"), root, StorageObjectKind::Directory);
        let mut page = [sentinel; 3];
        let mut observed = [sentinel; 5];
        let mut cursor = None;
        let mut total = 0;
        for (index, width) in [2, 1, 1, 1].into_iter().enumerate() {
            page.fill(sentinel);
            let (written, next) = model.enumerate_page_typed(root, cursor, &mut page[..width]).unwrap();
            assert_eq!(written, width);
            assert_eq!(next.is_some(), index < 3);
            assert!(page[written..].iter().all(|row| *row == sentinel));
            observed[total..total + written].copy_from_slice(&page[..written]);
            total += written;
            cursor = next;
        }
        assert_eq!(total, expected.len());
        assert_eq!(observed, expected);
    }

    #[test]
    fn navigation_summary_refreshes_rows_and_selection_within_the_view() {
        let mut model = GigaFsNestedModel::<5, 2>::new(VolumeId::new([93; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let view = model.create(root, name("View"), directory).unwrap();
        let outside = model.create(root, name("Outside"), directory).unwrap();
        let inbox = model.create(view, name("Inbox"), directory).unwrap();
        let archive = model.create(view, name("Archive"), directory).unwrap();
        let draft = model.create(inbox, name("Draft"), file).unwrap();
        let notes = model.create(inbox, name("Notes"), file).unwrap();
        let archive_draft = model.create(archive, name("Draft"), file).unwrap();
        let sentinel = (name("unused"), root, directory);
        let mut rows = [sentinel; 3];

        assert_eq!(
            navigation_summary(&model, view, inbox, draft, &mut rows[..1]),
            Ok(NavigationRead::Needed(2))
        );
        assert_eq!(rows, [sentinel; 3]);

        let read = navigation_summary(&model, view, inbox, draft, &mut rows).unwrap();
        let NavigationRead::Ready(summary) = read else { panic!("expected a live directory"); };
        assert_eq!(summary.children.files, 2);
        assert_eq!(summary.children.remaining_slots, 0);
        assert_eq!(summary.written, 2);
        assert_eq!(summary.selected, Some((inbox, (name("Draft"), draft, file))));
        assert_eq!(rows, [(name("Draft"), draft, file), (name("Notes"), notes, file), sentinel]);

        // An adapter can announce each Draft with its parent, while keeping
        // the native row ID as the selection and focus key.
        let mut scratch = [(name("unused"), root); 5];
        let mut crumbs = [sentinel; 2];
        for (id, parent_name, parent_id) in [
            (draft, name("Inbox"), inbox),
            (archive_draft, name("Archive"), archive),
        ] {
            assert_eq!(
                breadcrumb_in_view(&model, view, id, &mut scratch, &mut crumbs),
                Ok(Breadcrumb::Written(2))
            );
            assert_eq!(crumbs, [(parent_name, parent_id, directory), (name("Draft"), id, file)]);
        }

        model.rename(inbox, name("Draft"), draft, name("Revised")).unwrap();
        let read = navigation_summary(&model, view, inbox, draft, &mut rows).unwrap();
        let NavigationRead::Ready(summary) = read else { panic!("expected a live directory"); };
        assert_eq!(summary.selected, Some((inbox, (name("Revised"), draft, file))));
        assert_eq!(
            focus_in_displayed_page(&model, inbox, draft, &rows[..summary.written]),
            Ok(Some(draft))
        );
        assert_eq!(
            breadcrumb_in_view(&model, view, draft, &mut scratch, &mut crumbs),
            Ok(Breadcrumb::Written(2))
        );
        assert_eq!(crumbs, [(name("Inbox"), inbox, directory), (name("Revised"), draft, file)]);

        model.move_empty_file(inbox, name("Revised"), draft, archive, name("Revised")).unwrap();
        rows.fill(sentinel);
        let read = navigation_summary(&model, view, inbox, draft, &mut rows).unwrap();
        let NavigationRead::Ready(summary) = read else { panic!("expected a live directory"); };
        assert_eq!((summary.written, summary.children.files, summary.children.remaining_slots), (1, 1, 1));
        assert_eq!(summary.selected, Some((archive, (name("Revised"), draft, file))));
        assert_eq!(rows, [(name("Notes"), notes, file), sentinel, sentinel]);

        model.move_empty_file(archive, name("Revised"), draft, outside, name("Revised")).unwrap();
        let read = navigation_summary(&model, view, inbox, draft, &mut rows).unwrap();
        let NavigationRead::Ready(summary) = read else { panic!("expected a live directory"); };
        assert_eq!(summary.selected, None);
        assert_eq!(
            breadcrumb_in_view(&model, view, draft, &mut scratch, &mut crumbs),
            Ok(Breadcrumb::Unavailable)
        );
        assert_eq!(
            focus_in_displayed_page(&model, inbox, draft, &rows[..summary.written]),
            Ok(None)
        );
        assert_eq!(summary.written, 1);
        assert_eq!(rows, [(name("Notes"), notes, file), sentinel, sentinel]);
        assert_eq!(
            navigation_summary(&model, view, outside, draft, &mut rows),
            Ok(NavigationRead::DirectoryUnavailable)
        );
        assert_eq!(rows, [(name("Notes"), notes, file), sentinel, sentinel]);
    }

    #[test]
    fn breadcrumb_exports_current_view_relative_native_bindings() {
        let mut model = GigaFsNestedModel::<6, 2>::new(VolumeId::new([92; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let view = model.create(root, name("View"), directory).unwrap();
        let outside = model.create(root, name("Outside"), directory).unwrap();
        let inbox = model.create(view, name("Inbox"), directory).unwrap();
        let archive = model.create(view, name("Archive"), directory).unwrap();
        let nested = model.create(archive, name("Current"), directory).unwrap();
        let draft = model.create(inbox, name("Draft"), file).unwrap();
        model.move_empty_file(inbox, name("Draft"), draft, nested, name("Revised")).unwrap();

        let sentinel = (name("unused"), root, directory);
        let mut scratch = [(name("unused"), root); 6];
        let mut rows = [sentinel; 4];
        assert_eq!(
            breadcrumb_in_view(&model, view, draft, &mut scratch, &mut rows[..2]),
            Ok(Breadcrumb::Needed(3))
        );
        assert_eq!(rows, [sentinel; 4]);
        assert_eq!(
            breadcrumb_in_view(&model, view, draft, &mut scratch, &mut rows),
            Ok(Breadcrumb::Written(3))
        );
        assert_eq!(
            rows,
            [(name("Archive"), archive, directory), (name("Current"), nested, directory),
             (name("Revised"), draft, file), sentinel]
        );

        let previous = rows;
        model.move_empty_file(nested, name("Revised"), draft, outside, name("Revised")).unwrap();
        assert_eq!(
            breadcrumb_in_view(&model, view, draft, &mut scratch, &mut rows),
            Ok(Breadcrumb::Unavailable)
        );
        assert_eq!(rows, previous);
    }

    #[test]
    fn picker_focus_requires_a_current_row_in_the_displayed_page() {
        let mut model = GigaFsNestedModel::<2, 2>::new(VolumeId::new([79; 16]).unwrap()).unwrap();
        let root = model.root();
        let view = model.create(root, name("view"), StorageObjectKind::Directory).unwrap();
        let file = StorageObjectKind::File;
        let first = model.create(view, name("Draft"), file).unwrap();
        let second = model.create(view, name("Notes"), file).unwrap();

        let mut page = [(name("unused"), root, file)];
        let (written, cursor) = model.enumerate_page_typed(view, None, &mut page).unwrap();
        let displayed = &page[..written];
        assert_eq!(model.locate_binding_in_view(view, view), Ok(None));
        assert_eq!(focus_in_displayed_page(&model, view, view, displayed), Ok(None));
        assert_eq!(focus_in_displayed_page(&model, view, first, displayed), Ok(Some(first)));
        assert_eq!(focus_in_displayed_page(&model, view, second, displayed), Ok(None));

        // Reading the binding leaves the current page continuation usable.
        let (written, _) = model.enumerate_page_typed(view, cursor, &mut page).unwrap();
        assert_eq!(
            focus_in_displayed_page(&model, view, second, &page[..written]),
            Ok(Some(second))
        );
    }

    #[test]
    fn picker_refresh_tracks_only_the_stable_binding_inside_its_view() {
        let mut model = GigaFsNestedModel::<5, 2>::new(VolumeId::new([77; 16]).unwrap()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let view = model.create(root, name("view"), directory).unwrap();
        let outside = model.create(root, name("outside"), directory).unwrap();
        let inbox = model.create(view, name("inbox"), directory).unwrap();
        let archive = model.create(view, name("archive"), directory).unwrap();
        let draft = name("Draft");
        let revised = name("Revised");
        let focus = model.create(inbox, draft, file).unwrap();
        assert_eq!(model.locate_binding_in_view(view, focus), Ok(Some((inbox, draft, file))));

        model.rename(inbox, draft, focus, revised).unwrap();
        model.move_empty_file(inbox, revised, focus, archive, revised).unwrap();
        assert_eq!(
            model.locate_binding_in_view(view, focus),
            Ok(Some((archive, revised, file)))
        );

        model.move_empty_file(archive, revised, focus, outside, revised).unwrap();
        assert_eq!(model.locate_binding_in_view(view, focus), Ok(None));
        let replacement = model.create(archive, revised, file).unwrap();
        assert_ne!(replacement, focus);
        assert_eq!(model.locate_binding_in_view(view, focus), Ok(None));
        assert_eq!(
            model.locate_binding_in_view(view, replacement),
            Ok(Some((archive, revised, file)))
        );
        assert_eq!(model.locate_binding_in_view(view, view), Ok(None));
        let foreign = StorageObjectId::new(VolumeId::new([78; 16]).unwrap(), 2).unwrap();
        assert_eq!(model.locate_binding_in_view(view, foreign), Ok(None));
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
            namespace.find_name_matches_with_completion(root, 2, label, Some(file), output)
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
            namespace
                .find_name_matches_with_completion(view, depth, wanted, None, output)
                .unwrap()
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
        assert_eq!(namespace.find_name_matches(view, 1, label, &mut rows), Ok(0));
        assert_eq!(rows, [sentinel; 3]);
        assert_eq!(namespace.find_name_matches(view, 2, label, &mut rows[..1]), Ok(1));
        assert_eq!(rows, [first_match, sentinel, sentinel]);
        assert_eq!(namespace.find_name_matches(view, 2, label, &mut rows), Ok(2));
        assert_eq!(rows, [first_match, Some((right, last, file)), sentinel]);

        rows.fill(sentinel);
        assert_eq!(
            namespace.find_name_matches(view, 2, name("draft"), &mut rows),
            Ok(1)
        );
        assert_eq!(rows, [Some((right, lower, file)), sentinel, sentinel]);
        let (written, _) = namespace.enumerate_page_typed(view, continuation, &mut page).unwrap();
        assert_eq!(written, 1);
        assert_eq!(page, [(name("middle"), middle, directory)]);

        namespace.move_empty_file(right, label, last, middle, label).unwrap();
        rows.fill(sentinel);
        assert_eq!(namespace.find_name_matches(view, 2, label, &mut rows), Ok(2));
        assert_eq!(rows, [first_match, Some((middle, last, file)), sentinel]);
    }
}
