//! Run against the native release library with an absolute, unused scratch path.
use mrml_git::{ObjectFormat, Repository, RepositoryError};
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
};

fn inventory(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn visit(path: &Path, entries: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            let path = entry.path();
            if kind.is_dir() {
                entries.insert(path.clone(), None);
                visit(&path, entries);
            } else {
                assert!(kind.is_file(), "unexpected fixture entry: {path:?}");
                entries.insert(path.clone(), Some(fs::read(path).unwrap()));
            }
        }
    }
    let mut entries = BTreeMap::new();
    visit(root, &mut entries);
    entries
}

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    assert_eq!(args.len(), 1, "provide an absolute, unused scratch path");
    let root = Path::new(&args[0]);
    assert!(root.is_absolute());
    fs::create_dir(root).unwrap();
    for (name, format) in [("sha1", ObjectFormat::Sha1), ("sha256", ObjectFormat::Sha256)] {
        let path = root.join(name);
        let repo = Repository::init_with_format(path.to_str().unwrap(), format).unwrap();
        let file = path.join("tracked");
        let paths = ["tracked".into()];
        fs::write(&file, b"base\n").unwrap();
        repo.stage(&paths).unwrap();
        let base = repo.commit("base", "Fixture", "fixture@example.invalid", 1).unwrap();
        fs::write(&file, b"staged\n").unwrap();
        repo.stage(&paths).unwrap();
        fs::write(&file, b"working\n").unwrap();
        let checkpoint = repo
            .checkpoint_stash("save", "Fixture", "fixture@example.invalid", 2)
            .unwrap()
            .unwrap();
        repo.store_checkpoint_stash(checkpoint).unwrap();
        fs::write(path.join(".git/index.lock"), b"foreign lock").unwrap();

        let intact = inventory(&path);
        let roots = repo.inspect_checkpoint(checkpoint).unwrap();
        assert_eq!(roots.0, base);
        assert_ne!(roots.1, roots.2);
        assert_eq!(inventory(&path), intact);
        for (label, tree, expected) in [
            ("staged", roots.1, &b"staged\n"[..]),
            ("working", roots.2, &b"working\n"[..]),
        ] {
            let index = repo.tree_index(tree).unwrap();
            let blob = index.entry("tracked").unwrap().id;
            assert_eq!(&repo.read_object(blob).unwrap().contents[..], expected);
            let id = blob.to_hex();
            let loose = path.join(".git/objects").join(&id[..2]).join(&id[2..]);
            let held = root.join("held-blob");
            fs::rename(&loose, &held).unwrap();
            let missing = inventory(&path);
            let reopened = Repository::discover(path.to_str().unwrap()).unwrap();
            let result = reopened.inspect_checkpoint(checkpoint);
            assert_eq!(inventory(&path), missing, "{name}: missing {label} blob");
            fs::rename(&held, &loose).unwrap();
            assert!(
                matches!(result, Err(RepositoryError::ReferenceMissing)),
                "{name}: expected missing {label} blob, got {result:?}",
            );
            assert_eq!(reopened.inspect_checkpoint(checkpoint).unwrap(), roots);
            assert_eq!(inventory(&path), intact);
            println!("PASS {name}: missing {label} blob refused; repository and lock unchanged");
        }
    }
}
