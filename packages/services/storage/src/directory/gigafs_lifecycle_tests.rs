extern crate std;

use super::{DirectoryError, GigaFsDepthCounts, GigaFsInventory, GigaFsModelError, GigaFsNestedModel};
use crate::{StorageName, StorageObjectId, StorageObjectKind, VolumeId};
use std::collections::BTreeMap;
use std::vec::Vec;

use DirectoryError::{
    AlreadyExists, Capacity, InvalidState, NotFound, SameDirectory, WrongDirectory,
};
use StorageObjectKind::{Directory, File};

type Model = GigaFsNestedModel<4, 3>;
type Children = BTreeMap<&'static str, (u64, StorageObjectKind)>;
type Namespace = BTreeMap<u64, Children>;
type Outcome = Result<(), GigaFsModelError>;

#[derive(Clone, Copy, Debug)]
enum Op {
    Create(u64, &'static str, StorageObjectKind),
    Rename(u64, &'static str, u64, &'static str),
    MoveDirectory(u64, &'static str, u64, u64, &'static str),
    Move(u64, &'static str, u64, u64, &'static str),
    Remove(u64, &'static str, u64),
    Retire(u64, &'static str, u64),
}

struct Reference {
    directories: Namespace,
    next_id: u64,
}

impl Reference {
    // Outcomes are specified by the trace. This model describes successful
    // transitions only, independently of the fixed-slot preflight logic.
    fn apply(&mut self, op: Op) {
        match op {
            Op::Create(parent, label, kind) => {
                let id = self.next_id;
                self.next_id += 1;
                self.children(parent).insert(label, (id, kind));
                if kind == Directory {
                    self.directories.insert(id, Children::new());
                }
            }
            Op::Rename(parent, old, _, new) => {
                let value = self.children(parent).remove(old).unwrap();
                self.children(parent).insert(new, value);
            }
            Op::Move(parent, old, _, destination, new)
            | Op::MoveDirectory(parent, old, _, destination, new) => {
                let value = self.children(parent).remove(old).unwrap();
                self.children(destination).insert(new, value);
            }
            Op::Remove(parent, label, _) => {
                self.children(parent).remove(label).unwrap();
            }
            Op::Retire(parent, label, id) => {
                self.children(parent).remove(label).unwrap();
                assert!(self.directories.remove(&id).unwrap().is_empty());
            }
        }
    }

    fn children(&mut self, parent: u64) -> &mut Children {
        self.directories.get_mut(&parent).unwrap()
    }
}

fn id(local: u64) -> StorageObjectId {
    StorageObjectId::new(VolumeId::new([43; 16]).unwrap(), local).unwrap()
}

fn name(label: &str) -> StorageName {
    StorageName::new(label).unwrap()
}

fn execute(model: &mut Model, op: Op, next_id: u64) -> Outcome {
    match op {
        Op::Create(parent, label, kind) => {
            model.create(id(parent), name(label), kind).map(|actual| {
                assert_eq!(actual, id(next_id));
            })
        }
        Op::Rename(parent, old, expected, new) => {
            model.rename(id(parent), name(old), id(expected), name(new))
        }
        Op::MoveDirectory(parent, old, expected, destination, new) => model.move_directory(
            id(parent),
            name(old),
            id(expected),
            id(destination),
            name(new),
        ),
        Op::Move(parent, old, expected, destination, new) => model.move_empty_file(
            id(parent),
            name(old),
            id(expected),
            id(destination),
            name(new),
        ),
        Op::Remove(parent, label, expected) => {
            model.remove_empty_file(id(parent), name(label), id(expected))
        }
        Op::Retire(parent, label, expected) => {
            model.retire_empty_directory(id(parent), name(label), id(expected))
        }
    }
}

fn compare_paths(model: &Model, reference: &Namespace, parent: u64, path: &mut Vec<StorageName>) {
    for (&label, &(local, kind)) in &reference[&parent] {
        path.push(name(label));
        assert_eq!(
            model.resolve_typed(id(1), path),
            Ok((id(local), kind)),
            "{path:?}"
        );
        if kind == Directory {
            compare_paths(model, reference, local, path);
        } else {
            path.push(name("missing"));
            let refusal = if path.len() > 4 {
                Capacity
            } else {
                WrongDirectory
            };
            assert_eq!(
                model.resolve_typed(id(1), path),
                Err(refusal.into()),
                "{path:?}"
            );
            path.pop();
        }
        path.pop();
    }
}

fn compare_inventory_and_ancestry(model: &Model, reference: &Namespace) {
    fn visit(
        model: &Model,
        reference: &Namespace,
        ancestor: u64,
        parent: u64,
        path: &mut Vec<(StorageName, StorageObjectId)>,
        counts: &mut [GigaFsDepthCounts; 4],
    ) {
        for (&label, &(child, kind)) in &reference[&parent] {
            let entry = (name(label), id(child));
            assert_eq!(model.lookup(id(parent), entry.0), Ok(entry.1));
            let row = &mut counts[path.len()];
            match kind {
                File => row.files += 1,
                StorageObjectKind::Volume => panic!("a volume cannot be a child entry"),
                Directory => {
                    row.directories += 1;
                    path.push(entry);
                    let mut actual = [(name("unused"), id(1)); 4];
                    assert_eq!(
                        model.ancestry_path(id(ancestor), entry.1, &mut actual),
                        Ok(path.len())
                    );
                    assert_eq!(&actual[..path.len()], path.as_slice());
                    visit(model, reference, ancestor, child, path, counts);
                    path.pop();
                }
            }
        }
    }

    let empty = GigaFsDepthCounts { directories: 0, files: 0 };
    for &parent in reference.keys() {
        // The same reference drives the whole-list and one-row page checks.
        let mut expected = [empty; 4];
        visit(model, reference, parent, parent, &mut Vec::new(), &mut expected);
        let depth = expected.iter().rposition(|row| *row != empty).map_or(0, |index| index + 1);
        let mut actual = [empty; 4];
        assert_eq!(
            model.inventory(id(parent), &mut actual),
            Ok(GigaFsInventory::Written(depth)),
            "inventory below directory {parent}"
        );
        assert_eq!(actual, expected);
    }
}

fn run(trace: &[(Op, Outcome)]) {
    run_observed(trace, |_, _| {});
}

fn run_observed(trace: &[(Op, Outcome)], observe: impl Fn(&Model, &Namespace)) {
    let mut model = Model::new(id(1).volume()).unwrap();
    let mut reference = Reference {
        directories: [(1, Children::new())].into(),
        next_id: 2,
    };
    assert_eq!(
        model.resolve_typed(id(1), &[name("absent")]),
        Err(NotFound.into())
    );
    assert_eq!(
        model.resolve_typed(id(1), &[name("absent"); 5]),
        Err(Capacity.into())
    );
    let sentinel = (name("unused"), id(1));
    for &(op, expected) in trace {
        let before = reference.directories.clone();
        let cursors: Vec<_> = before
            .keys()
            .filter_map(|&parent| {
                let mut page = [sentinel];
                model
                    .enumerate_page(id(parent), None, &mut page)
                    .unwrap()
                    .1
                    .map(|cursor| (parent, cursor))
            })
            .collect();
        assert_eq!(
            execute(&mut model, op, reference.next_id),
            expected,
            "{op:?}"
        );
        if expected.is_ok() {
            reference.apply(op);
        }
        for (parent, cursor) in cursors {
            let mut page = [sentinel];
            let result = model.enumerate_page(id(parent), Some(cursor), &mut page);
            match reference.directories.get(&parent) {
                None => assert_eq!(result, Err(WrongDirectory.into()), "{op:?}"),
                Some(entries) if entries == &before[&parent] => {
                    assert_eq!(result.unwrap().0, 1, "{op:?}");
                    let (&label, &(local, _)) = entries.iter().nth(1).unwrap();
                    assert_eq!(page, [(name(label), id(local))], "{op:?}");
                    continue;
                }
                Some(_) => assert_eq!(result, Err(GigaFsModelError::StaleCursor), "{op:?}"),
            }
            assert_eq!(page, [sentinel], "{op:?}");
        }
        compare_paths(&model, &reference.directories, 1, &mut Vec::new());
        for parent in 1..reference.next_id {
            let mut listing = [sentinel; 4];
            let Some(entries) = reference.directories.get(&parent) else {
                assert_eq!(
                    model.enumerate(id(parent), &mut listing),
                    Err(WrongDirectory.into()),
                    "{op:?}"
                );
                assert_eq!(listing, [sentinel; 4]);
                assert_eq!(
                    model.resolve_typed(id(parent), &[]),
                    Err(WrongDirectory.into())
                );
                continue;
            };
            assert_eq!(
                model.resolve_typed(id(parent), &[]),
                Ok((id(parent), Directory))
            );
            assert_eq!(
                model.enumerate(id(parent), &mut listing),
                Ok(entries.len()),
                "{op:?}"
            );
            let mut resume = None;
            for (index, (&label, &(local, kind))) in entries.iter().enumerate() {
                let pair = (name(label), id(local));
                assert_eq!(listing[index], pair, "{op:?}");
                assert_eq!(
                    model.inspect(id(parent), name(label), Some(id(local))),
                    Ok((pair.0, kind, pair.1))
                );
                let mut page = [sentinel];
                let (count, next) = model.enumerate_page(id(parent), resume, &mut page).unwrap();
                assert_eq!(count, 1, "{op:?}");
                assert_eq!(page, [pair], "{op:?}");
                assert_eq!(next.is_some(), index + 1 < entries.len());
                resume = next;
            }
            assert!(
                listing[entries.len()..]
                    .iter()
                    .all(|&entry| entry == sentinel)
            );
            if entries.is_empty() {
                assert_eq!(
                    model.enumerate_page(id(parent), None, &mut []),
                    Ok((0, None))
                );
            }
        }
        observe(&model, &reference.directories);
    }
}

use Op::*;

#[test]
fn public_namespace_views_agree_through_moves_and_directory_reuse() {
    run_observed(
        &[
            (Create(1, "left", Directory), Ok(())),
            (Create(1, "right", Directory), Ok(())),
            (Create(2, "branch", Directory), Ok(())),
            (Create(4, "leaf", File), Ok(())),
            (MoveDirectory(2, "branch", 4, 3, "branch"), Ok(())),
            (Move(4, "leaf", 5, 2, "leaf"), Ok(())),
            (Retire(3, "branch", 4), Ok(())),
            (Create(2, "branch", Directory), Ok(())),
            (Move(2, "leaf", 5, 6, "leaf"), Ok(())),
        ],
        compare_inventory_and_ancestry,
    );
}

#[test]
fn moves_exact_names_between_live_parents() {
    run(&[
        (Create(1, "left", Directory), Ok(())),
        (Create(1, "right", Directory), Ok(())),
        (Create(1, "third", Directory), Ok(())),
        (Create(2, "é", File), Ok(())),
        (Create(2, "a", File), Ok(())),
        (Create(3, "e\u{301}", File), Ok(())),
        (Create(3, "A", File), Ok(())),
        (Create(4, "a", File), Ok(())),
        (Create(4, "b", File), Ok(())),
        (Move(2, "e\u{301}", 5, 3, "z"), Err(NotFound.into())),
        (Move(2, "é", 5, 3, "A"), Err(AlreadyExists.into())),
        (Rename(2, "é", 5, "É"), Ok(())),
        (Move(2, "É", 5, 3, "z"), Ok(())),
        (Move(2, "a", 6, 3, "q"), Err(Capacity.into())),
        (Remove(3, "z", 5), Ok(())),
        (Create(3, "z", File), Ok(())),
        (Remove(3, "z", 5), Err(GigaFsModelError::StaleObject)),
    ]);
}

#[test]
fn retires_and_recreates_at_directory_capacity() {
    run(&[
        (Create(1, "top", Directory), Ok(())),
        (Create(1, "other", Directory), Ok(())),
        (Create(2, "child", Directory), Ok(())),
        (Create(2, "spare", Directory), Err(Capacity.into())),
        (Create(4, "file", File), Ok(())),
        (Retire(2, "child", 4), Err(InvalidState.into())),
        (Remove(4, "file", 5), Ok(())),
        (Retire(2, "child", 4), Ok(())),
        (Create(2, "child", Directory), Ok(())),
        (Create(4, "stale", File), Err(WrongDirectory.into())),
        (Retire(2, "child", 4), Err(GigaFsModelError::StaleObject)),
        (Create(6, "file", File), Ok(())),
        (Move(6, "file", 7, 3, "file"), Ok(())),
        (Retire(2, "child", 6), Ok(())),
    ]);
}

#[test]
fn refusal_leaves_room_and_identity_for_the_next_create() {
    run(&[
        (Create(1, "parent", Directory), Ok(())),
        (Create(2, "one", File), Ok(())),
        (Create(2, "two", File), Ok(())),
        (Create(2, "three", File), Ok(())),
        (Create(2, "four", File), Err(Capacity.into())),
        (Move(2, "one", 3, 2, "other"), Err(SameDirectory.into())),
        (
            Rename(2, "one", 4, "other"),
            Err(GigaFsModelError::StaleObject),
        ),
        (Remove(2, "two", 4), Ok(())),
        (Create(2, "four", File), Ok(())),
        (Rename(2, "four", 6, "two"), Ok(())),
        (Remove(2, "two", 4), Err(GigaFsModelError::StaleObject)),
    ]);
}

#[test]
fn directory_moves_preserve_the_subtree_and_refuse_cycles() {
    run(&[
        (Create(1, "branch", Directory), Ok(())),
        (Create(1, "target", Directory), Ok(())),
        (Create(2, "inner", Directory), Ok(())),
        (Create(2, "leaf", File), Ok(())),
        (Create(4, "deep", File), Ok(())),
        (Create(3, "a", File), Ok(())),
        (Create(3, "z", File), Ok(())),
        (
            MoveDirectory(1, "branch", 2, 2, "self"),
            Err(InvalidState.into()),
        ),
        (
            MoveDirectory(1, "branch", 2, 4, "cycle"),
            Err(InvalidState.into()),
        ),
        (
            MoveDirectory(1, "branch", 1, 3, "root"),
            Err(DirectoryError::InvalidKind.into()),
        ),
        (
            MoveDirectory(2, "leaf", 5, 3, "file"),
            Err(DirectoryError::InvalidKind.into()),
        ),
        (
            MoveDirectory(1, "branch", 3, 3, "stale"),
            Err(GigaFsModelError::StaleObject),
        ),
        (
            MoveDirectory(1, "branch", 2, 1, "same"),
            Err(SameDirectory.into()),
        ),
        (
            MoveDirectory(1, "branch", 2, 3, "a"),
            Err(AlreadyExists.into()),
        ),
        (MoveDirectory(1, "branch", 2, 3, "moved"), Ok(())),
        (
            MoveDirectory(2, "inner", 4, 3, "full"),
            Err(Capacity.into()),
        ),
        (
            MoveDirectory(3, "moved", 2, 4, "cycle"),
            Err(InvalidState.into()),
        ),
        (MoveDirectory(3, "moved", 2, 1, "returned"), Ok(())),
    ]);
}
