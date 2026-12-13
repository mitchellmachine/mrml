use super::*;
use mrml_runtime::effective_user_id;
#[cfg(test)]
use mrml_runtime::{create_new_directory, process_id, remove_dir_all, temporary_directory};

/// Bounded proof of retained readback for the known six-object fixture.
#[derive(Debug, Eq, PartialEq)]
pub struct InitialFetchReadbackEvidence {
    pub head: ObjectId,
    pub tree: ObjectId,
    pub object_count: u8,
}

#[cfg(all(target_os = "linux", feature = "tor_readback_fixture"))]
#[derive(Debug)]
pub enum InitialFetchReadbackError {
    InputMismatch,
    Stage(RepositoryError),
    WithdrawalUnconfirmed {
        readback: Option<RepositoryError>,
        withdrawal: RepositoryError,
    },
}

/// Verifies and withdraws the known stock fixture under its original private parent.
#[cfg(all(target_os = "linux", feature = "tor_readback_fixture"))]
pub fn verify_initial_fetch_fixture(
    parent: &DirectoryCapability,
    plan: &InitialFetchMetadata<'_>,
) -> Result<InitialFetchReadbackEvidence, InitialFetchReadbackError> {
    const TIP: &str = "20108ae5eacb9a5fe378203f058a1128b4be24b3e23452fc19a8a15d72b8f023";
    const TREE: &str = "dd049fed3989391c3186752b1f2bc4b2c1d8f2f5721f88e73934ffebe1ac0986";
    let format = ObjectFormat::Sha256;
    if plan.object_format() != format
        || plan.objects().len() != 6
        || Some(plan.head()) != ObjectId::parse_for(format, TIP)
        || Some(plan.tree()) != ObjectId::parse_for(format, TREE)
        || plan.head_record() != b"ref: refs/heads/main\n"
        || plan.packed_refs() != mrml_runtime::mrml_format!("{TIP} refs/heads/main\n").as_bytes()
    {
        return Err(InitialFetchReadbackError::InputMismatch);
    }

    let stage = match assemble_fixture(parent, plan) {
        Ok(stage) => stage,
        Err(FixtureFailure::BeforeAssembly(error) | FixtureFailure::Removed(error)) => {
            return Err(InitialFetchReadbackError::Stage(error));
        }
        Err(FixtureFailure::Retained { assembly, withdrawal, stage: _stage }) => {
            return Err(InitialFetchReadbackError::WithdrawalUnconfirmed {
                readback: Some(assembly),
                withdrawal,
            });
        }
    };
    withdraw_fixture(parent, &stage, plan).map_err(|withdrawal| {
        InitialFetchReadbackError::WithdrawalUnconfirmed {
            readback: None,
            withdrawal,
        }
    })?;
    Ok(InitialFetchReadbackEvidence {
        head: plan.head(),
        tree: plan.tree(),
        object_count: 6,
    })
}

fn create_private_child(
    parent: &DirectoryCapability,
    name: &str,
) -> Result<DirectoryCapability, RepositoryError> {
    let parent_metadata = parent.metadata()?;
    if Some(parent_metadata.uid) != effective_user_id()
        || parent_metadata.mode & 0o7777 != 0o700
        || parent_metadata.inode == 0
        || parent_metadata.links == 0
    {
        return Err(RepositoryError::UnsupportedLayout);
    }
    // mkdirat refuses an occupied child. Never interpret an open failure as
    // absence or reuse an existing directory.
    let child = parent.create_directory(name, 0o700)?;
    let metadata = child.metadata()?;
    if metadata.uid != parent_metadata.uid
        || metadata.mode & 0o7777 != 0o700
        || metadata.device != parent_metadata.device
        || metadata.inode == 0
        || metadata.links == 0
    {
        return Err(RepositoryError::UnsupportedLayout);
    }
    Ok(child)
}

fn write_and_reopen(
    directory: &DirectoryCapability,
    name: &str,
    bytes: &[u8],
) -> Result<File, RepositoryError> {
    let mut written = directory.create_new_file(name, 0o600)?;
    written.write_all(bytes)?;
    written.sync()?;
    let metadata = written.metadata()?;
    let opened = directory
        .try_open_regular(name)?
        .ok_or(RepositoryError::CheckpointChanged)?;
    if metadata != opened.metadata()?
        || metadata.device != directory.metadata()?.device
        || Some(metadata.uid) != effective_user_id()
        || metadata.mode & 0o7777 != 0o600
        || metadata.inode == 0
        || metadata.links != 1
    {
        return Err(RepositoryError::CheckpointChanged);
    }
    Ok(opened)
}

// Only this fixture can consume these outcomes. Success is a readback receipt
// and carries no directory or publication capability.
enum FixtureFailure {
    BeforeAssembly(RepositoryError),
    Removed(RepositoryError),
    Retained {
        assembly: RepositoryError,
        withdrawal: RepositoryError,
        stage: DirectoryCapability,
    },
}

fn assemble_fixture(
    parent: &DirectoryCapability,
    plan: &InitialFetchMetadata<'_>,
) -> Result<DirectoryCapability, FixtureFailure> {
    assemble_with_readback(parent, plan, |_, file, maximum| {
        read_open_file_bounded(file, maximum)
    })
}

fn assemble_with_readback(
    parent: &DirectoryCapability,
    plan: &InitialFetchMetadata<'_>,
    read_head: impl FnOnce(&DirectoryCapability, File, usize) -> Result<Vector<u8>, RepositoryError>,
) -> Result<DirectoryCapability, FixtureFailure> {
    if plan.object_format() != ObjectFormat::Sha256 || plan.objects().len() != 6 {
        return Err(FixtureFailure::BeforeAssembly(
            RepositoryError::UnsupportedLayout,
        ));
    }
    let stage =
        create_private_child(parent, "metadata-stage").map_err(FixtureFailure::BeforeAssembly)?;
    if let Err(assembly) = populate_fixture(parent, &stage, plan, read_head) {
        return match withdraw_fixture(parent, &stage, plan) {
            Ok(()) => Err(FixtureFailure::Removed(assembly)),
            Err(withdrawal) => Err(FixtureFailure::Retained {
                assembly,
                withdrawal,
                stage,
            }),
        };
    }
    Ok(stage)
}

// Only the synthetic plan's known entries can be removed. An absent expected
// entry, unexpected entry that prevents rmdir, or sync failure leaves an
// unconfirmed outcome. In particular an open error is never proof of absence.
fn withdraw_fixture(
    parent: &DirectoryCapability,
    stage: &DirectoryCapability,
    plan: &InitialFetchMetadata<'_>,
) -> Result<(), RepositoryError> {
    if parent.open_directory("metadata-stage")?.metadata()? != stage.metadata()? {
        return Err(RepositoryError::CheckpointChanged);
    }
    let git = stage.open_directory(".git")?;
    let objects = git.open_directory("objects")?;
    for group in object_groups(plan) {
        let prefix = group[0].id.to_hex();
        let prefix = &prefix[..2];
        let directory = objects.open_directory(prefix)?;
        for object in group {
            let hex = object.id.to_hex();
            directory.remove_file(&hex[2..])?;
        }
        objects.remove_directory(prefix)?;
    }
    git.remove_directory("objects")?;
    for name in ["config", "packed-refs", "HEAD"] {
        git.remove_file(name)?;
    }
    stage.remove_directory(".git")?;
    parent.remove_directory("metadata-stage")?;
    parent.sync()?;
    Ok(())
}

fn object_groups<'p, 'objects>(
    plan: &'p InitialFetchMetadata<'objects>,
) -> impl Iterator<Item = &'p [&'objects PackObject]> {
    plan.objects()
        .chunk_by(|left, right| left.id.as_bytes().first() == right.id.as_bytes().first())
}

// The test owns a freshly reserved parent for the entire operation. Every
// populated name is an exclusive create beneath that parent.
fn populate_fixture(
    parent: &DirectoryCapability,
    stage: &DirectoryCapability,
    plan: &InitialFetchMetadata<'_>,
    read_head: impl FnOnce(&DirectoryCapability, File, usize) -> Result<Vector<u8>, RepositoryError>,
) -> Result<(), RepositoryError> {
    let git = create_private_child(stage, ".git")?;
    let objects = create_private_child(&git, "objects")?;

    // The plan orders objects by ID. Each two-character prefix is created once.
    for group in object_groups(plan) {
        let hex = group[0].id.to_hex();
        let directory = create_private_child(&objects, &hex[..2])?;
        for object in group {
            let hex = object.id.to_hex();
            let (id, encoded) = encode_loose_object_with_format(
                plan.object_format(),
                object.kind,
                &object.contents,
            );
            if id != object.id {
                return Err(RepositoryError::InvalidReference);
            }
            let reopened = write_and_reopen(&directory, &hex[2..], &encoded)?;
            let decoded = decode_retained_object(reopened, id, plan.object_format())?;
            if decoded.kind != object.kind || decoded.contents != object.contents {
                return Err(RepositoryError::CheckpointChanged);
            }
        }
        directory.sync()?;
    }
    objects.sync()?;

    for (name, expected) in [
        ("config", plan.config()),
        ("packed-refs", plan.packed_refs()),
    ] {
        let reopened = write_and_reopen(&git, name, expected)?;
        if &read_open_file_bounded(reopened, expected.len())?[..] != expected {
            return Err(RepositoryError::CheckpointChanged);
        }
    }
    let expected = plan.head_record();
    let reopened = write_and_reopen(&git, "HEAD", expected)?;
    if &read_head(stage, reopened, expected.len())?[..] != expected {
        return Err(RepositoryError::CheckpointChanged);
    }
    git.sync()?;
    stage.sync()?;
    parent.sync()?;

    // Confirm that the same held directories are still the named scratch tree
    // after readback. No ambient path or source-repository lookup is involved.
    let observed_stage = parent.open_directory("metadata-stage")?;
    if observed_stage.metadata()? != stage.metadata()?
        || observed_stage.open_directory(".git")?.metadata()? != git.metadata()?
        || git.open_directory("objects")?.metadata()? != objects.metadata()?
    {
        return Err(RepositoryError::CheckpointChanged);
    }
    Ok(())
}

#[test]
fn retained_initial_fetch_reads_back_only_the_private_stage() {
    let (refs, objects, tree) = super::tests::fixture();
    let plan = InitialFetchMetadata::prepare(&refs, &objects, tree).unwrap();
    let path = join_path(
        &temporary_directory(),
        &mrml_runtime::mrml_format!("initial-fetch-retained-{}", process_id()),
    );
    create_new_directory(&path).unwrap();
    let parent = DirectoryCapability::open_root(&path).unwrap();

    assert!(assemble_fixture(&parent, &plan).is_ok());
    let before = parent.open_directory("metadata-stage").unwrap();
    let git = before.open_directory(".git").unwrap();
    assert!(matches!(
        assemble_fixture(&parent, &plan),
        Err(FixtureFailure::BeforeAssembly(RepositoryError::File(
            FileError::DirectoryFailed
        )))
    ));
    let after = parent.open_directory("metadata-stage").unwrap();
    assert_eq!(before.metadata().unwrap(), after.metadata().unwrap());
    assert_eq!(
        &read_capability_file(&git, "HEAD", plan.head_record().len()).unwrap()[..],
        plan.head_record()
    );
    drop((parent, before, after, git));
    remove_dir_all(&path).unwrap();
}

#[test]
fn failed_readback_reports_removed_or_returns_custody() {
    let (refs, objects, tree) = super::tests::fixture();
    let plan = InitialFetchMetadata::prepare(&refs, &objects, tree).unwrap();
    let path = join_path(
        &temporary_directory(),
        &mrml_runtime::mrml_format!("initial-fetch-withdrawal-{}", process_id()),
    );
    create_new_directory(&path).unwrap();
    let parent = DirectoryCapability::open_root(&path).unwrap();
    let read_failed = || RepositoryError::File(FileError::ReadFailed);

    let removed = assemble_with_readback(&parent, &plan, |_, _, _| Err(read_failed()));
    assert!(matches!(
        removed,
        Err(FixtureFailure::Removed(RepositoryError::File(
            FileError::ReadFailed
        )))
    ));

    let unconfirmed = assemble_with_readback(&parent, &plan, |stage, _, _| {
        // Successfully reserving this exact name also proves that withdrawal
        // made it available. This unrelated private file blocks the next rmdir.
        write_capability_file(stage, "owner-record", b"held")?;
        Err(read_failed())
    });
    let Err(FixtureFailure::Retained {
        assembly,
        withdrawal,
        stage,
    }) = unconfirmed
    else {
        panic!("failed readback with incomplete withdrawal must return custody");
    };
    assert!(matches!(
        assembly,
        RepositoryError::File(FileError::ReadFailed)
    ));
    assert!(matches!(
        withdrawal,
        RepositoryError::File(FileError::RemoveFailed)
    ));
    assert_eq!(
        stage.metadata().unwrap(),
        parent
            .open_directory("metadata-stage")
            .unwrap()
            .metadata()
            .unwrap(),
    );
    assert_eq!(
        &read_capability_file(&stage, "owner-record", 4).unwrap()[..],
        b"held",
    );

    // The same fixture owner can now explicitly withdraw the retained remainder.
    stage.remove_file("owner-record").unwrap();
    parent.remove_directory("metadata-stage").unwrap();
    parent.sync().unwrap();
    assert!(assemble_fixture(&parent, &plan).is_ok());
    drop((parent, stage));
    remove_dir_all(&path).unwrap();
}

#[cfg(test)]
#[path = "initial_fetch_transfer_tests.rs"]
mod transfer_tests;
