//! List immediate children of an explicitly selected synthetic directory.
#![no_std]

use mrml_storage::{
    DirectoryError, GigaFsModelError, GigaFsNestedModel, GigaFsPageCursor, StorageName, StorageObjectId,
    StorageObjectKind, GigaFsProfileLookup, GigaFsProfileMetadata,
};

type Row = (StorageName, StorageObjectId, StorageObjectKind);

#[derive(Debug)]
pub enum SelectionError {
    Unavailable,
    Model(GigaFsModelError),
}

/// Read a page from a selected direct child with an in-memory continuation.
///
/// Keep the selected ID across a rename. A stale continuation requires a
/// fresh listing from the beginning, discarding rows from the old generation.
pub fn selected_children_page<const D: usize, const N: usize>(
    model: &GigaFsNestedModel<D, N>,
    parent: StorageObjectId,
    selected: StorageObjectId,
    cursor: Option<GigaFsPageCursor>,
    output: &mut [Row],
) -> Result<(usize, Option<GigaFsPageCursor>), SelectionError> {
    match model.inspect_by_id(parent, selected) {
        Ok((_, StorageObjectKind::Directory)) => model
            .enumerate_page_typed(selected, cursor, output)
            .map_err(SelectionError::Model),
        Ok(_) | Err(GigaFsModelError::Directory(DirectoryError::NotFound)) => {
            Err(SelectionError::Unavailable)
        }
        Err(error) => Err(SelectionError::Model(error)),
    }
}

/// Read profile metadata for a selected direct child in a view already admitted
/// by the caller. Absence of that view refuses the request before provider use.
pub fn selected_child_profile<'a, const D: usize, const N: usize>(
    model: &GigaFsNestedModel<D, N>,
    parent: StorageObjectId,
    child: StorageObjectId,
    admitted_view: Option<StorageObjectId>,
    provider: impl FnOnce(StorageObjectId) -> Option<GigaFsProfileMetadata<'a>>,
) -> Result<GigaFsProfileLookup<'a>, SelectionError> {
    let view = admitted_view.ok_or(SelectionError::Unavailable)?;
    match model.inspect_by_id(parent, child) {
        Ok(_) => {}
        Err(GigaFsModelError::Directory(DirectoryError::NotFound)) => {
            return Err(SelectionError::Unavailable);
        }
        Err(error) => return Err(SelectionError::Model(error)),
    }

    match model.lookup_profile_metadata_in_view(view, child, provider) {
        Ok(GigaFsProfileLookup::NoVisibleBinding) => Err(SelectionError::Unavailable),
        Ok(result) => Ok(result),
        Err(error) => Err(SelectionError::Model(error)),
    }
}

#[cfg(any(unix, windows, test))]
fn selected_child_identity<const D: usize, const N: usize>(
    model: &GigaFsNestedModel<D, N>,
    parent: StorageObjectId,
    child: StorageObjectId,
) -> Result<(StorageObjectId, StorageObjectKind), GigaFsModelError> {
    let (_, kind) = model.inspect_by_id(parent, child)?;
    Ok((child, kind))
}

#[cfg(any(unix, windows))]
fn ancestry_ids<const D: usize, const N: usize>(
    model: &GigaFsNestedModel<D, N>,
    object: StorageObjectId,
    output: &mut [StorageObjectId],
) -> Result<usize, GigaFsModelError> {
    let root = model.root();
    let mut bindings = [(StorageName::new("unused").unwrap(), root); D];
    let depth = if object == root {
        0
    } else {
        let (parent, _, _) = model
            .locate_binding_in_view(root, object)?
            .ok_or(DirectoryError::NotFound)?;
        model.ancestry_path(root, parent, &mut bindings)? + 1
    };
    let output = output.get_mut(..=depth).ok_or(DirectoryError::Capacity)?;
    output[0] = root;
    if depth != 0 {
        for (slot, (_, id)) in output[1..depth].iter_mut().zip(bindings) {
            *slot = id;
        }
        output[depth] = object;
    }
    Ok(output.len())
}


#[cfg(any(unix, windows))]
extern crate std;

#[cfg(any(unix, windows))]
fn main() -> std::process::ExitCode {
    use mrml_storage::{GigaFsPosixProfile, VolumeId};
    use std::{eprintln, println, process::ExitCode};

    let mut args = std::env::args().skip(1);
    let selection = args.next();
    const HELP: &str = "usage: gigafs_child_inventory --select LOCAL_ID\n       gigafs_child_inventory --navigate-directory [--collision|--walkthrough]\n       gigafs_child_inventory --profile DIRECTORY_ID CHILD_ID\n       gigafs_child_inventory --lookup DIRECTORY_ID CHILD_ID\n       gigafs_child_inventory --lookup-name DIRECTORY_ID NAME\n       gigafs_child_inventory --ancestry OBJECT_ID CAPACITY\n       gigafs_child_inventory --ancestry-after-move OBJECT_ID CAPACITY\n       gigafs_child_inventory --bindings-after-move VIEW_ID OBJECT_ID [OBJECT_ID ...]\n       gigafs_child_inventory --compare-bindings VIEW_ID OBJECT_ID [OBJECT_ID ...]\nCompare reports parent changes for IDs visible both before and after the fixture move.\nBindings accepts one to four IDs and reports results in request order.\nAncestry lists root through object, with capacity 0 through 4. The after-move mode relocates reports/alpha within the fixture.\nIn-memory fixture only. No image input or OS permission checks.\nRoot 1, reports 2, sibling 3, root file 4. Reports and sibling each contain an alpha file.";
    if selection.as_deref() == Some("--help") && args.next().is_none() {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }

    if selection.as_deref() == Some("--navigate-directory") {
        let mode = args.next();
        if mode.as_deref() == Some("--walkthrough") && args.next().is_none() {
            return match inventory_walkthrough() {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("gigafs_child_inventory: walkthrough refused: {error:?}");
                    ExitCode::FAILURE
                }
            };
        }
        let collision = match mode.as_deref() {
            None => false,
            Some("--collision") if args.next().is_none() => true,
            _ => {
                eprintln!("{HELP}");
                return ExitCode::FAILURE;
            }
        };
        return match navigate_directory(collision) {
            Ok(()) => ExitCode::SUCCESS,
            Err(GigaFsModelError::Directory(DirectoryError::AlreadyExists)) => {
                eprintln!("gigafs_child_inventory: directory move refused: AlreadyExists");
                ExitCode::FAILURE
            }
            Err(error) => {
                eprintln!("gigafs_child_inventory: navigation refused: {error:?}");
                ExitCode::FAILURE
            }
        };
    }

    let volume = VolumeId::new([42; 16]).unwrap();
    let parse_id = |arg: Option<std::string::String>| {
        arg
            .and_then(|value| value.parse().ok())
            .and_then(|id| StorageObjectId::new(volume, id).ok())
    };
    let selected = parse_id(args.next());
    let mut requested_name = None;
    let mut capacity = None;
    const MAX_BINDINGS: usize = 4;
    let mut targets = [StorageObjectId::new(volume, 1).unwrap(); MAX_BINDINGS];
    let mut target_count = 0;
    let (mode, child) = match selection.as_deref() {
        Some("--select") => (true, None),
        Some("--bindings-after-move" | "--compare-bindings") => {
            for arg in args.by_ref() {
                let (Some(slot), Some(id)) = (targets.get_mut(target_count), parse_id(Some(arg))) else {
                    eprintln!("{HELP}");
                    return ExitCode::FAILURE;
                };
                *slot = id;
                target_count += 1;
            }
            (target_count != 0, None)
        }
        Some("--ancestry" | "--ancestry-after-move") => {
            capacity = args.next().and_then(|value| value.parse::<usize>().ok());
            (capacity.is_some(), None)
        }
        Some("--lookup-name") => {
            requested_name = args.next().and_then(|value| StorageName::new(&value).ok());
            (requested_name.is_some(), None)
        }
        Some("--profile" | "--lookup") => {
            let child = parse_id(args.next());
            (child.is_some(), child)
        }
        _ => (false, None),
    };
    let Some(selected) = selected.filter(|_| mode && args.next().is_none()) else {
        eprintln!("{HELP}");
        return ExitCode::FAILURE;
    };
    let mut model = GigaFsNestedModel::<4, 3>::new(volume).unwrap();
    let root = model.root();
    let name = |text| StorageName::new(text).unwrap();
    let directory = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let reports = model.create(root, name("reports"), directory).unwrap();
    let sibling = model.create(root, name("sibling"), directory).unwrap();
    model.create(root, name("root-file"), file).unwrap();
    model.create(reports, name("zeta"), file).unwrap();
    let alpha = model.create(reports, name("alpha"), file).unwrap();
    model.create(sibling, name("alpha"), file).unwrap();

    let compare = selection.as_deref() == Some("--compare-bindings");
    let mut before = [None; MAX_BINDINGS];
    if compare && model.locate_bindings_in_view(
        selected, &targets[..target_count], &mut before[..target_count]
    ).is_err() {
        eprintln!("gigafs_child_inventory: binding view unavailable");
        return ExitCode::FAILURE;
    }


    if matches!(selection.as_deref(), Some("--ancestry-after-move" | "--bindings-after-move" | "--compare-bindings")) {
        let archive = model.create(sibling, name("archive"), directory).unwrap();
        model.move_empty_file(reports, name("alpha"), alpha, archive, name("revised")).unwrap();
    }

    if matches!(selection.as_deref(), Some("--bindings-after-move" | "--compare-bindings")) {
        let mut results = [None; MAX_BINDINGS];
        if model.locate_bindings_in_view(selected, &targets[..target_count], &mut results[..target_count]).is_err() {
            eprintln!("gigafs_child_inventory: binding view unavailable");
            return ExitCode::FAILURE;
        }
        for (index, (target, result)) in targets[..target_count].iter().zip(results).enumerate() {
            if compare {
                match (before[index], result) {
                    (Some((old_parent, _, _)), Some((parent, _, _))) => {
                        let status = if old_parent == parent { "unchanged" } else { "relocated" };
                        println!(
                            "request={index} object={} status={status} before_parent={} after_parent={}",
                            target.local(), old_parent.local(), parent.local()
                        );
                    }
                    _ => println!("request={index} object={} status=unavailable", target.local()),
                }
                continue;
            }

            if let Some((parent, _, kind)) = result {
                println!("request={index} object={} parent={} kind={kind:?}", target.local(), parent.local());
            } else {
                println!("request={index} object={} missing", target.local());
            }
        }
        return ExitCode::SUCCESS;
    }


    if matches!(selection.as_deref(), Some("--ancestry" | "--ancestry-after-move")) {
        let Some(capacity) = capacity.filter(|capacity| *capacity <= 4) else {
            eprintln!("{HELP}");
            return ExitCode::FAILURE;
        };
        let mut ids = [root; 4];
        return match ancestry_ids(&model, selected, &mut ids[..capacity]) {
            Ok(count) => {
                for (depth, id) in ids[..count].iter().enumerate() {
                    println!("depth={depth} object={}", id.local());
                }
                ExitCode::SUCCESS
            }
            Err(GigaFsModelError::Directory(DirectoryError::Capacity)) => {
                eprintln!("gigafs_child_inventory: ancestry buffer too short");
                ExitCode::FAILURE
            }
            Err(_) => {
                eprintln!("gigafs_child_inventory: ancestry unavailable");
                ExitCode::FAILURE
            }
        };
    }


    let identity = match (selection.as_deref(), child, requested_name) {
        (Some("--lookup"), Some(child), _) => Some(selected_child_identity(&model, selected, child)),
        (Some("--lookup-name"), _, Some(name)) => Some(
            model.inspect(selected, name, None).map(|(_, kind, object)| (object, kind))
        ),
        _ => None,
    };
    if let Some(identity) = identity {
        return match identity {
            Ok((object, kind)) => {
                println!(
                    "in-memory fixture: parent={} object={} kind={kind:?}",
                    selected.local(),
                    object.local()
                );
                ExitCode::SUCCESS
            }
            Err(GigaFsModelError::Directory(DirectoryError::NotFound))
                if requested_name.is_some() =>
            {
                eprintln!("gigafs_child_inventory: child name not found");
                ExitCode::FAILURE
            }
            Err(_) => {
                eprintln!("gigafs_child_inventory: child lookup unavailable");
                ExitCode::FAILURE
            }
        };
    }

    if let Some(child) = child {
        let provider = |id| (id == alpha).then_some(GigaFsProfileMetadata {
            posix: Some(GigaFsPosixProfile { uid: 1001, gid: 1002, mode: 0o640 }),
            windows_acl: Some(b"synthetic-acl"),
            selinux_label: Some(b"synthetic-label"),
        });
        // This fixture's host admits the reports view only. It supplies the
        // view independently of the CLI's requested directory and child.
        return match selected_child_profile(&model, selected, child, Some(reports), provider) {
            Ok(GigaFsProfileLookup::Found(_)) => {
                println!("in-memory fixture: profile metadata recorded");
                ExitCode::SUCCESS
            }
            Ok(GigaFsProfileLookup::NoRecord) => {
                println!("in-memory fixture: no profile metadata recorded");
                ExitCode::SUCCESS
            }
            _ => {
                eprintln!("gigafs_child_inventory: profile selection unavailable");
                ExitCode::FAILURE
            }
        };
    }

    let mut rows = [(name("unused"), root, file); 2];
    let listing = (|| {
        let mut cursor = None;
        let mut count = 0;
        loop {
            let remaining = &mut rows[count..];
            let width = remaining.len().min(1);
            let (written, next) =
                selected_children_page(&model, root, selected, cursor, &mut remaining[..width])?;
            count += written;
            match next {
                Some(continuation) => cursor = Some(continuation),
                None => return Ok(count),
            }
        }
    })();
    match listing {
        Ok(count) => {
            println!("in-memory fixture: selected={} entries={count}", selected.local());
            for (index, (_, object, kind)) in rows[..count].iter().enumerate() {
                println!("entry={index} object={} kind={kind:?}", object.local());
            }
            ExitCode::SUCCESS
        }
        Err(SelectionError::Unavailable) => {
            eprintln!("gigafs_child_inventory: directory selection unavailable");
            ExitCode::FAILURE
        }
        Err(SelectionError::Model(_)) => {
            eprintln!("gigafs_child_inventory: inventory refused");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[test]
fn child_listing_resumes_after_parent_rename_and_restarts_after_entry_rename() {
    use mrml_storage::VolumeId;

    let name = |text| StorageName::new(text).unwrap();
    let dir = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let mut model = GigaFsNestedModel::<3, 2>::new(VolumeId::new([42; 16]).unwrap()).unwrap();
    let root = model.root();
    let selected = model.create(root, name("reports"), dir).unwrap();
    let sibling = model.create(root, name("sibling"), dir).unwrap();
    let last = model.create(selected, name("zeta"), file).unwrap();
    let first = model.create(selected, name("alpha"), file).unwrap();

    let sentinel = (name("unused"), root, dir);
    let mut page = [sentinel];
    let (written, cursor) = selected_children_page(&model, root, selected, None, &mut page).unwrap();
    assert_eq!((written, page), (1, [(name("alpha"), first, file)]));
    let cursor = cursor.unwrap();

    model.rename(root, name("reports"), selected, name("renamed")).unwrap();
    page.fill(sentinel);
    assert!(matches!(
        selected_children_page(&model, root, sibling, Some(cursor), &mut page),
        Err(SelectionError::Model(GigaFsModelError::Directory(DirectoryError::WrongDirectory)))
    ));
    assert_eq!(page, [sentinel]);
    assert_eq!(
        selected_children_page(&model, root, selected, Some(cursor), &mut page).unwrap(),
        (1, None)
    );
    assert_eq!(page, [(name("zeta"), last, file)]);

    model.rename(selected, name("alpha"), first, name("zulu")).unwrap();
    page.fill(sentinel);
    assert!(matches!(
        selected_children_page(&model, root, selected, Some(cursor), &mut page),
        Err(SelectionError::Model(GigaFsModelError::StaleCursor))
    ));
    assert_eq!(page, [sentinel]);

    let (written, restarted) =
        selected_children_page(&model, root, selected, None, &mut page).unwrap();
    assert_eq!((written, page), (1, [(name("zeta"), last, file)]));
    assert_eq!(
        selected_children_page(&model, root, selected, restarted, &mut page).unwrap(),
        (1, None)
    );
    assert_eq!(page, [(name("zulu"), first, file)]);
}

#[cfg(test)]
#[test]
fn profile_selection_stays_bound_to_id_after_paging_rename_and_label_reuse() {
    use mrml_storage::{GigaFsPosixProfile, VolumeId};

    let name = |text| StorageName::new(text).unwrap();
    let dir = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let mut model = GigaFsNestedModel::<3, 2>::new(VolumeId::new([42; 16]).unwrap()).unwrap();
    let root = model.root();
    let view = model.create(root, name("reports"), dir).unwrap();
    let sibling = model.create(root, name("sibling"), dir).unwrap();
    let original = model.create(view, name("draft"), file).unwrap();
    let replacement = model.create(view, name("notes"), file).unwrap();
    let hidden = model.create(sibling, name("draft"), file).unwrap();
    assert_eq!(selected_child_identity(&model, root, view), Ok((view, dir)));
    assert_eq!(selected_child_identity(&model, view, original), Ok((original, file)));
    assert_eq!(selected_child_identity(&model, sibling, hidden), Ok((hidden, file)));
    assert!(selected_child_identity(&model, view, hidden).is_err());
    let sentinel = (name("unused"), root, dir);
    let mut page = [sentinel];

    let (_, previous) = selected_children_page(&model, root, view, None, &mut page).unwrap();
    assert_eq!(page, [(name("draft"), original, file)]);
    model.rename(view, name("draft"), original, name("zeta")).unwrap();
    assert_eq!(selected_child_identity(&model, view, original), Ok((original, file)));
    model.rename(view, name("notes"), replacement, name("draft")).unwrap();
    assert!(matches!(
        selected_children_page(&model, root, view, previous, &mut page),
        Err(SelectionError::Model(GigaFsModelError::StaleCursor))
    ));
    let (_, cursor) = selected_children_page(&model, root, view, None, &mut page).unwrap();
    assert_eq!(page, [(name("draft"), replacement, file)]);
    let public_before = page;

    assert!(matches!(
        selected_child_profile(&model, view, original, None, |_| panic!("no admitted view")),
        Err(SelectionError::Unavailable)
    ));
    assert!(matches!(
        selected_child_profile(&model, sibling, hidden, Some(view), |_| panic!("hidden child")),
        Err(SelectionError::Unavailable)
    ));
    assert!(matches!(
        selected_child_profile(&model, view, hidden, Some(view), |_| panic!("wrong parent")),
        Err(SelectionError::Unavailable)
    ));
    selected_children_page(&model, root, view, None, &mut page).unwrap();
    assert_eq!(page, public_before);

    let record = GigaFsProfileMetadata {
        posix: Some(GigaFsPosixProfile { uid: 1001, gid: 1002, mode: 0o640 }),
        windows_acl: Some(b"original-acl"),
        selinux_label: Some(b"original-label"),
    };
    let replacement_record = GigaFsProfileMetadata { windows_acl: Some(b"replacement-acl"), ..record };
    let lookup = selected_child_profile(&model, view, original, Some(view), |id| {
        Some(if id == original {
            record
        } else {
            assert_eq!(id, replacement);
            replacement_record
        })
    }).unwrap();
    assert_eq!(lookup, GigaFsProfileLookup::Found(record));
    assert_eq!(
        selected_children_page(&model, root, view, cursor, &mut page).unwrap(),
        (1, None)
    );
    assert_eq!(page, [(name("zeta"), original, file)]);
}

#[cfg(all(test, any(unix, windows)))]
#[test]
#[ignore = "set GIGAFS_CHILD_INVENTORY_BIN to the hosted example executable"]
fn hosted_navigation_recipe() {
    let binary = std::env::var_os("GIGAFS_CHILD_INVENTORY_BIN").expect("set the hosted binary path");
    let run = |args: &[&str]| std::process::Command::new(&binary).args(args).output().unwrap();
    let named = run(&["--lookup-name", "2", "alpha"]);
    assert!(named.status.success());
    assert_eq!(named.stdout, b"in-memory fixture: parent=2 object=6 kind=File\n");
    assert!(named.stderr.is_empty());
    let id = core::str::from_utf8(&named.stdout)
        .unwrap()
        .split_whitespace()
        .find_map(|field| field.strip_prefix("object="))
        .unwrap();

    for (args, expected) in [
        (["--lookup", "2", id], "in-memory fixture: parent=2 object=6 kind=File\n"),
        (["--ancestry", "1", "1"], "depth=0 object=1\n"),
        (["--ancestry", id, "3"], "depth=0 object=1\ndepth=1 object=2\ndepth=2 object=6\n"),
        (["--ancestry-after-move", id, "4"], "depth=0 object=1\ndepth=1 object=3\ndepth=2 object=8\ndepth=3 object=6\n"),
    ] {
        let result = run(&args);
        assert!(result.status.success(), "{args:?}: {:?}", result.stderr);
        assert_eq!(result.stdout, expected.as_bytes(), "{args:?}");
        assert!(result.stderr.is_empty(), "{args:?}");
    }

    let sibling = run(&["--lookup-name", "3", "alpha"]);
    assert!(sibling.status.success());
    assert_eq!(sibling.stdout, b"in-memory fixture: parent=3 object=7 kind=File\n");
    let batch = run(&["--bindings-after-move", "1", id, "7", id, "99"]);
    assert!(batch.status.success());
    assert!(batch.stderr.is_empty());
    assert_eq!(
        batch.stdout,
        b"request=0 object=6 parent=8 kind=File\nrequest=1 object=7 parent=3 kind=File\nrequest=2 object=6 parent=8 kind=File\nrequest=3 object=99 missing\n"
    );
    let scoped = run(&["--bindings-after-move", "2", id, "7"]);
    assert!(scoped.status.success());
    assert_eq!(scoped.stdout, b"request=0 object=6 missing\nrequest=1 object=7 missing\n");


    for (args, diagnostic) in [
        (["--lookup", "3", id], "child lookup unavailable"),
        (["--ancestry", "99", "4"], "ancestry unavailable"),
        (["--ancestry-after-move", id, "3"], "ancestry buffer too short"),
    ] {
        let result = run(&args);
        assert_eq!(result.status.code(), Some(1), "{args:?}");
        assert!(result.stdout.is_empty(), "{args:?}");
        assert_eq!(
            result.stderr,
            std::format!("gigafs_child_inventory: {diagnostic}\n").as_bytes(),
            "{args:?}"
        );
    }
}

#[cfg(all(test, any(unix, windows)))]
#[test]
#[ignore = "set GIGAFS_CHILD_INVENTORY_BIN to the hosted example executable"]
fn hosted_binding_refresh_recipe() {
    let binary = std::env::var_os("GIGAFS_CHILD_INVENTORY_BIN").expect("set the hosted binary path");
    let run = |args: &[&str]| std::process::Command::new(&binary).args(args).output().unwrap();

    let all = run(&["--compare-bindings", "1", "6", "7", "6", "99"]);
    assert!(all.status.success());
    assert!(all.stderr.is_empty());
    assert_eq!(
        all.stdout,
        b"request=0 object=6 status=relocated before_parent=2 after_parent=8\nrequest=1 object=7 status=unchanged before_parent=3 after_parent=3\nrequest=2 object=6 status=relocated before_parent=2 after_parent=8\nrequest=3 object=99 status=unavailable\n"
    );

    for view in ["2", "3"] {
        let scoped = run(&["--compare-bindings", view, "6"]);
        assert!(scoped.status.success());
        assert!(scoped.stderr.is_empty());
        assert_eq!(scoped.stdout, b"request=0 object=6 status=unavailable\n");
    }

    let refused = run(&["--compare-bindings", "99", "6"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(refused.stderr, b"gigafs_child_inventory: binding view unavailable\n");
}

#[cfg(test)]
#[test]
fn fresh_child_pages_match_whole_listing_after_rename() {
    let volume = mrml_storage::VolumeId::new([42; 16]).unwrap();
    let mut model = GigaFsNestedModel::<2, 3>::new(volume).unwrap();
    let root = model.root();
    let name = |text| StorageName::new(text).unwrap();
    let file = StorageObjectKind::File;
    let parent = model.create(root, name("reports"), StorageObjectKind::Directory).unwrap();
    let renamed = model.create(parent, name("alpha"), file).unwrap();
    let first = model.create(parent, name("bravo"), file).unwrap();
    let middle = model.create(parent, name("charlie"), file).unwrap();
    model.rename(parent, name("alpha"), renamed, name("zulu")).unwrap();

    let sentinel = (name("unused"), root, StorageObjectKind::Directory);
    let mut whole = [sentinel; 3];
    assert_eq!(model.enumerate_typed(parent, &mut whole), Ok(3));
    assert_eq!(whole, [(name("bravo"), first, file), (name("charlie"), middle, file), (name("zulu"), renamed, file)]);

    let mut cursor = None;
    for (index, expected) in whole.iter().enumerate() {
        let mut page = [sentinel];
        let (written, next) = selected_children_page(&model, root, parent, cursor, &mut page).unwrap();
        assert_eq!(written, 1);
        assert_eq!(&page[0], expected);
        assert_eq!(next.is_none(), index + 1 == whole.len());
        cursor = next;
    }
}

#[cfg(test)]
#[test]
fn fresh_parent_pages_match_both_listings_after_cross_directory_move() {
    let volume = mrml_storage::VolumeId::new([42; 16]).unwrap();
    let mut model = GigaFsNestedModel::<3, 3>::new(volume).unwrap();
    let root = model.root();
    let name = |text| StorageName::new(text).unwrap();
    let dir = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let source = model.create(root, name("source"), dir).unwrap();
    let destination = model.create(root, name("destination"), dir).unwrap();
    let native = name("\u{00e9}");
    let moved = model.create(source, native, file).unwrap();
    let a = model.create(source, name("a"), file).unwrap();
    let z = model.create(source, name("z"), file).unwrap();
    let b = model.create(destination, name("b"), file).unwrap();
    let omega = model.create(destination, name("\u{03c9}"), file).unwrap();
    model.move_empty_file(source, native, moved, destination, native).unwrap();

    let sentinel = (name("unused"), root, dir);
    for (parent, expected) in [
        (source, &[(name("a"), a, file), (name("z"), z, file)][..]),
        (destination, &[(name("b"), b, file), (native, moved, file), (name("\u{03c9}"), omega, file)][..]),
    ] {
        let mut whole = [sentinel; 3];
        assert_eq!(model.enumerate_typed(parent, &mut whole), Ok(expected.len()));
        assert_eq!(&whole[..expected.len()], expected);
        let mut cursor = None;
        for (index, row) in expected.iter().enumerate() {
            let mut page = [sentinel];
            let (written, next) = selected_children_page(&model, root, parent, cursor, &mut page).unwrap();
            assert_eq!((written, &page[0]), (1, row));
            assert_eq!(next.is_none(), index + 1 == expected.len());
            cursor = next;
        }
    }
}

#[cfg(test)]
#[test]
fn same_name_child_lookup_and_listing_keep_parent_identity() {
    let volume = mrml_storage::VolumeId::new([42; 16]).unwrap();
    let mut model = GigaFsNestedModel::<3, 2>::new(volume).unwrap();
    let root = model.root();
    let name = |text| StorageName::new(text).unwrap();
    let dir = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let left = model.create(root, name("left"), dir).unwrap();
    let right = model.create(root, name("right"), dir).unwrap();
    let shared = name("alpha");
    let left_file = model.create(left, shared, file).unwrap();
    let right_file = model.create(right, shared, file).unwrap();
    assert_ne!(left_file, right_file);

    for (parent, expected, other) in [(left, left_file, right_file), (right, right_file, left_file)] {
        assert_eq!(model.inspect(parent, shared, None), Ok((shared, file, expected)));
        assert_eq!(selected_child_identity(&model, parent, expected), Ok((expected, file)));
        assert!(selected_child_identity(&model, parent, other).is_err());
        let mut page = [(name("unused"), root, dir)];
        assert_eq!(selected_children_page(&model, root, parent, None, &mut page).unwrap(), (1, None));
        assert_eq!(page, [(shared, expected, file)]);
    }
}

#[cfg(test)]
#[test]
fn moved_subdirectory_refreshes_breadcrumbs_and_ordered_children() {
    let volume = mrml_storage::VolumeId::new([42; 16]).unwrap();
    let mut model = GigaFsNestedModel::<5, 3>::new(volume).unwrap();
    let root = model.root();
    let name = |text| StorageName::new(text).unwrap();
    let dir = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let left = model.create(root, name("left"), dir).unwrap();
    let right = model.create(root, name("right"), dir).unwrap();
    let branch = model.create(left, name("branch"), dir).unwrap();
    let untouched = model.create(left, name("untouched"), dir).unwrap();
    let z = model.create(branch, name("z"), file).unwrap();
    let a = model.create(branch, name("a"), file).unwrap();

    let mut sibling_path = [(name("unused"), root); 2];
    assert_eq!(model.ancestry_path(root, untouched, &mut sibling_path), Ok(2));
    let mut fresh = sibling_path;
    model.move_directory(left, name("branch"), branch, right, name("branch")).unwrap();

    assert_eq!(model.inspect(right, name("branch"), None), Ok((name("branch"), dir, branch)));
    assert!(model.inspect(left, name("branch"), None).is_err());
    assert_eq!(model.ancestry_path(root, untouched, &mut fresh), Ok(2));
    assert_eq!(fresh, sibling_path);
    assert_eq!(model.ancestry_path(root, branch, &mut fresh), Ok(2));
    assert_eq!(fresh, [(name("right"), right), (name("branch"), branch)]);
    let mut page = [(name("unused"), root, dir); 2];
    assert_eq!(selected_children_page(&model, right, branch, None, &mut page).unwrap(), (2, None));
    assert_eq!(page, [(name("a"), a, file), (name("z"), z, file)]);
}

#[cfg(test)]
#[test]
fn occupied_directory_move_preserves_fresh_navigation() {
    let volume = mrml_storage::VolumeId::new([42; 16]).unwrap();
    let mut model = GigaFsNestedModel::<5, 2>::new(volume).unwrap();
    let root = model.root();
    let name = |text| StorageName::new(text).unwrap();
    let dir = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let parents = [name("left"), name("right")];
    let [left, right] = parents.map(|label| model.create(root, label, dir).unwrap());
    let shared = name("reports");
    let branches = [left, right].map(|parent| model.create(parent, shared, dir).unwrap());
    let leaves = branches.map(|branch| model.create(branch, name("note"), file).unwrap());
    assert_ne!(branches[0], branches[1]);
    assert_ne!(leaves[0], leaves[1]);

    let check = |model: &GigaFsNestedModel<5, 2>| {
        for (index, parent) in [left, right].into_iter().enumerate() {
            let branch = branches[index];
            assert_eq!(model.inspect(root, parents[index], None), Ok((parents[index], dir, parent)));
            assert_eq!(model.inspect(parent, shared, None), Ok((shared, dir, branch)));
            let mut path = [(name("unused"), root); 2];
            assert_eq!(model.ancestry_path(root, branch, &mut path), Ok(2));
            assert_eq!(path, [(parents[index], parent), (shared, branch)]);
            let mut page = [(name("unused"), root, dir)];
            assert_eq!(selected_children_page(model, parent, branch, None, &mut page).unwrap(), (1, None));
            assert_eq!(page, [(name("note"), leaves[index], file)]);
        }
    };
    check(&model);
    assert_eq!(
        model.move_directory(left, shared, branches[0], right, shared),
        Err(DirectoryError::AlreadyExists.into())
    );
    check(&model);
}

#[cfg(test)]
#[test]
fn authorized_binding_move_preserves_file_generation() {
    use mrml_storage::{DirectoryEntry, DirectoryState, StorageAuthorityTable, StoragePrincipal, StorageRights, VolumeId};

    let volume = VolumeId::new([42; 16]).unwrap();
    let object = |id| StorageObjectId::new(volume, id).unwrap();
    let name = |text| StorageName::new(text).unwrap();
    let dir = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let original = DirectoryEntry::new(name("draft"), object(3), file, 7).unwrap();
    let sibling = DirectoryEntry::new(name("occupied"), object(4), file, 11).unwrap();
    let mut source = DirectoryState::<2>::new(object(1), 4, &[original]).unwrap();
    let mut destination = DirectoryState::<2>::new(object(2), 5, &[sibling]).unwrap();
    let principal = StoragePrincipal::new(1).unwrap();
    let rights = StorageRights::LOOKUP.union(StorageRights::RENAME_CHILD);
    let mut authority = StorageAuthorityTable::<2>::new();
    let left = authority.insert(object(1), dir, rights, principal).unwrap();
    let right = authority.insert(object(2), dir, rights, principal).unwrap();

    assert_eq!(
        source.move_to(left, &mut destination, right, &authority, principal, name("draft"), name("occupied")),
        Err(DirectoryError::AlreadyExists)
    );
    assert_eq!((source.generation(), destination.generation()), (4, 5));
    assert_eq!(source.lookup(&authority, left, principal, name("draft")), Ok(original));
    assert_eq!(destination.lookup(&authority, right, principal, name("occupied")), Ok(sibling));

    source.move_to(left, &mut destination, right, &authority, principal, name("draft"), name("moved")).unwrap();
    let moved = destination.lookup(&authority, right, principal, name("moved")).unwrap();
    assert_eq!((moved.object(), moved.kind(), moved.metadata_generation()), (object(3), file, 7));
    assert_eq!(source.lookup(&authority, left, principal, name("draft")), Err(DirectoryError::NotFound));
    assert_eq!(destination.lookup(&authority, right, principal, name("occupied")), Ok(sibling));
}

#[cfg(any(unix, windows))]
fn navigate_directory(collision: bool) -> Result<(), GigaFsModelError> {
    use mrml_storage::VolumeId;
    use std::println;

    let mut model = GigaFsNestedModel::<5, 2>::new(VolumeId::new([42; 16]).unwrap())?;
    let root = model.root();
    let name = |text| StorageName::new(text).unwrap();
    let dir = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let left = model.create(root, name("left"), dir)?;
    let right = model.create(root, name("right"), dir)?;
    let reports = name("reports");
    let archive = name("archive");
    let branch = model.create(left, reports, dir)?;
    model.create(branch, name("zeta"), file)?;
    model.create(branch, name("alpha"), file)?;
    if collision {
        model.create(right, archive, dir)?;
    }

    let (_, kind, id) = model.inspect(left, reports, None)?;
    model.move_directory(left, reports, id, right, archive)?;
    model.inspect(right, archive, Some(id))?;
    let mut breadcrumbs = [(reports, root); 2];
    let depth = model.ancestry_path(root, id, &mut breadcrumbs)?;

    let mut page = [(reports, root, dir)];
    let (first_count, next) = model.enumerate_page_typed(id, None, &mut page)?;
    let first = page[0];
    let next = next.ok_or(DirectoryError::InvalidState)?;
    let (last_count, end) = model.enumerate_page_typed(id, Some(next), &mut page)?;
    if first_count != 1 || last_count != 1 || end.is_some() {
        return Err(DirectoryError::Capacity.into());
    }

    println!("selected_parent={} object={} kind={kind:?}", left.local(), id.local());
    println!("view_directory={} directory_generation={}", id.local(), next.directory_generation());
    for (index, (_, object)) in breadcrumbs[..depth].iter().enumerate() {
        println!("breadcrumb={} object={}", index + 1, object.local());
    }
    for (index, (name, object, kind)) in [first, page[0]].into_iter().enumerate() {
        println!("page={index} name={} object={} kind={kind:?}", name.as_str(), object.local());
    }
    Ok(())
}

#[cfg(any(unix, windows))]
fn inventory_walkthrough() -> Result<(), GigaFsModelError> {
    use mrml_storage::VolumeId;
    use std::println;

    let mut model = GigaFsNestedModel::<6, 4>::new(VolumeId::new([42; 16]).unwrap())?;
    let root = model.root();
    let name = |text| StorageName::new(text).unwrap();
    let dir = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let parents = ["design", "ops", "support"];
    let design = model.create(root, name(parents[0]), dir)?;
    let ops = model.create(root, name(parents[1]), dir)?;
    let support = model.create(root, name(parents[2]), dir)?;
    for parent in [design, ops, support] {
        model.create(parent, name("index"), file)?;
        model.create(parent, name("notes"), file)?;
    }
    let reports = name("reports");
    let archive = name("archive");
    let relocated = name("relocated");
    let moved = model.create(design, reports, dir)?;
    let occupied = model.create(ops, reports, dir)?;

    let snapshot = |model: &GigaFsNestedModel<6, 4>| {
        let mut views = [(0, 0, [(reports, root, dir); 4]); 3];
        for (view, parent) in views.iter_mut().zip([design, ops, support]) {
            let (_, cursor) = model.enumerate_page_typed(parent, None, &mut view.2[..1])?;
            view.0 = cursor.ok_or(DirectoryError::InvalidState)?.directory_generation();
            view.1 = model.enumerate_typed(parent, &mut view.2)?;
        }
        Ok::<_, GigaFsModelError>(views)
    };
    let before = snapshot(&model)?;
    model.move_directory(design, reports, moved, ops, archive)?;
    let first = snapshot(&model)?;
    model.move_directory(ops, archive, moved, design, relocated)?;
    let second = snapshot(&model)?;
    let refused = model.move_directory(design, relocated, moved, ops, reports);
    let after = snapshot(&model)?;
    if refused != Err(DirectoryError::AlreadyExists.into())
        || after != second
        || model.inspect(design, relocated, Some(moved))?.2 != moved
        || model.inspect(ops, reports, Some(occupied))?.2 != occupied
    {
        return Err(DirectoryError::InvalidState.into());
    }

    for (stage, views) in [("before", before), ("first", first), ("second", second), ("refused", after)] {
        for (parent, (generation, count, rows)) in parents.into_iter().zip(views) {
            println!("stage={stage} parent={parent} generation={generation}");
            for (name, id, kind) in &rows[..count] {
                println!("path={parent}/{} object={} kind={kind:?}", name.as_str(), id.local());
            }
        }
    }
    println!("refusal=AlreadyExists");
    Ok(())
}
#[cfg(test)]
#[test]
fn nested_selection_follows_renamed_directory_without_crossing_parent_scope() {
    let volume = mrml_storage::VolumeId::new([42; 16]).unwrap();
    let mut model = GigaFsNestedModel::<5, 2>::new(volume).unwrap();
    let root = model.root();
    let name = |text| StorageName::new(text).unwrap();
    let dir = StorageObjectKind::Directory;
    let file = StorageObjectKind::File;
    let left = model.create(root, name("left"), dir).unwrap();
    let right = model.create(root, name("right"), dir).unwrap();
    let reports = name("reports");
    let archive = name("archive");
    let index = name("index");
    let selected = model.create(left, reports, dir).unwrap();
    let sibling = model.create(right, reports, dir).unwrap();
    let selected_file = model.create(selected, index, file).unwrap();
    let sibling_file = model.create(sibling, index, file).unwrap();

    assert_eq!(model.resolve_typed(left, &[reports, index]), Ok((selected_file, file)));
    model.rename(left, reports, selected, archive).unwrap();
    assert_eq!(model.resolve_typed(left, &[archive]), Ok((selected, dir)));
    assert_eq!(model.resolve_typed(left, &[archive, index]), Ok((selected_file, file)));
    assert_eq!(model.resolve_typed(right, &[reports, index]), Ok((sibling_file, file)));
    for (parent, missing) in [(left, reports), (right, archive)] {
        assert_eq!(
            model.resolve_typed(parent, &[missing, index]),
            Err(DirectoryError::NotFound.into()),
        );
    }
    let mut rows = [(reports, root, dir)];
    assert_eq!(selected_children_page(&model, left, selected, None, &mut rows).unwrap(), (1, None));
    assert_eq!(rows, [(index, selected_file, file)]);
    assert!(matches!(
        selected_children_page(&model, right, selected, None, &mut rows),
        Err(SelectionError::Unavailable),
    ));
    assert_eq!(rows, [(index, selected_file, file)]);
}