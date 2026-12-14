use super::snapshot_statement_for_digest;
use crate::parse_snapshot_inventory;
use mrml_git_core::{ObjectFormat, ObjectId};

#[test]
fn canonical_ref_report_and_head_bind_exact_snapshot_scope() {
    const REPOSITORY: &str = "owner/fixture";
    const GENERATION: u64 = 8;
    const PACK_DIGEST: [u8; 32] = [0x44; 32];
    const HEAD: &str = "refs/heads/main\n";
    const ALTERNATE_HEAD: &str = "refs/heads/mainline\n";

    for (format, other_format, expected) in [
        (ObjectFormat::Sha1, ObjectFormat::Sha256, "7cbc28110af0609faa5b3b17ad0ff9663fe9d17b0f44a86cd9c7f6dff74076a9"),
        (ObjectFormat::Sha256, ObjectFormat::Sha1, "eef937f10eb109f0c0ba2c760946fe14c3e0762c5109a4a70c9e9817d21a0bff"),
    ] {
        let id = |byte| ObjectId::from_bytes(format, &[byte; 32][..format.hash_len()]).unwrap();
        let main = id(0x11);
        let mainline = id(0x22);
        let tag_object = id(0x33);
        let branches = format!(
            "refs/heads/main {main}\nrefs/heads/mainline {mainline}\n"
        );
        let rows = format!("{branches}refs/tags/release {tag_object}\n");
        let (head, refs) = parse_snapshot_inventory(format, &rows, HEAD).unwrap();
        assert_eq!(head.as_str(), "refs/heads/main");
        let actual: Vec<_> = refs.iter().map(|(name, id)| (name.as_str(), *id)).collect();
        assert_eq!(
            actual,
            [
                ("refs/heads/main", main),
                ("refs/heads/mainline", mainline),
                ("refs/tags/release", tag_object),
            ]
        );

        let statement = |repository, generation, refs, head| {
            snapshot_statement_for_digest(repository, format, generation, PACK_DIGEST, refs, head)
        };
        let exact = statement(REPOSITORY, GENERATION, &rows, HEAD);
        let digest: String = mrml_crypto::Sha256::digest(exact.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(digest, expected, "signed statement bytes for {}", format.name());

        // A successful parse admits the shape only. These ordinary alternative
        // inventories or HEADs describe a different statement.
        let tag_target_instead = format!("{branches}refs/tags/release {main}\n");
        for (changed, head) in [
            (branches.as_str(), HEAD),
            (tag_target_instead.as_str(), HEAD),
            (rows.as_str(), ALTERNATE_HEAD),
        ] {
            parse_snapshot_inventory(format, changed, head).unwrap();
            assert_ne!(statement(REPOSITORY, GENERATION, changed, head), exact);
        }
        assert_ne!(statement("owner/other", GENERATION, &rows, HEAD), exact);
        assert_ne!(statement(REPOSITORY, GENERATION + 1, &rows, HEAD), exact);
        assert!(parse_snapshot_inventory(other_format, &rows, HEAD).is_err());
        assert!(parse_snapshot_inventory(format, "", HEAD).is_err());
        let filtered_without_head = format!("refs/heads/mainline {mainline}\n");
        assert!(parse_snapshot_inventory(format, &filtered_without_head, HEAD).is_err());
    }
}
