//! Run against the native release library with an absolute, unused scratch path.
use mrml_git::{ObjectFormat, ObjectId, ObjectKind, Repository, RepositoryError};
use std::{env, fs, path::Path};

fn tree(repo: &Repository, entries: &[(&[u8], ObjectId)]) -> ObjectId {
    let mut bytes = Vec::new();
    for (header, id) in entries {
        bytes.extend_from_slice(header);
        bytes.extend_from_slice(id.as_bytes());
    }
    repo.write_object(ObjectKind::Tree, &bytes).unwrap()
}

fn main() {
    let root = env::args_os().nth(1).expect("provide an absolute, unused scratch path");
    let root = Path::new(&root);
    assert!(root.is_absolute());
    fs::create_dir(root).unwrap();
    for (name, format) in [("sha1", ObjectFormat::Sha1), ("sha256", ObjectFormat::Sha256)] {
        for case in ["canonical", "unsorted", "duplicate"] {
            let path = root.join(format!("{name}-{case}"));
            let repo = Repository::init_with_format(path.to_str().unwrap(), format).unwrap();
            fs::create_dir(path.join("topic")).unwrap();
            fs::write(path.join("topic/leaf"), b"leaf\n").unwrap();
            fs::write(path.join("topic.txt"), b"sibling\n").unwrap();
            repo.stage(&["topic/leaf".into(), "topic.txt".into()]).unwrap();
            repo.commit("fixture", "Fixture", "fixture@example.invalid", 1).unwrap();

            let blob = repo.write_object(ObjectKind::Blob, b"sibling\n").unwrap();
            let leaf = repo.write_object(ObjectKind::Blob, b"leaf\n").unwrap();
            let directory = tree(&repo, &[(b"100644 leaf\0", leaf)]);
            let file = (b"100644 topic.txt\0".as_slice(), blob);
            let subdir = (b"40000 topic\0".as_slice(), directory);
            let canonical = tree(&repo, &[file, subdir]);
            assert_eq!(repo.write_tree().unwrap(), canonical);
            let id = match case {
                "canonical" => canonical,
                "unsorted" => tree(&repo, &[subdir, file]),
                // The names with the same spelling are separated in byte order.
                "duplicate" => tree(&repo, &[(b"100644 topic\0", blob), file, subdir]),
                _ => unreachable!(),
            };
            fs::write(path.join(".git/refs/tags/fixture"), format!("{id}\n")).unwrap();

            let result = Repository::check_ref_graph_at(path.to_str().unwrap(), false);
            if case == "canonical" {
                assert!(result.is_ok(), "{name} {case}: {result:?}");
            } else {
                assert!(
                    matches!(result, Err(RepositoryError::InvalidReference)),
                    "{name} {case}: {result:?}",
                );
            }
            println!("PASS {name} {case}");
        }
    }
}
