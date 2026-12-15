use std::io::Read;
use std::path::Path;

use mrml_git_core::{ObjectFormat, ObjectId};
use mrml_gitd::load_gitd_config;
use mrml_gitd_edge::RepositoryIdentity;

const MAX_STATEMENT_BYTES: u64 = 1024;
const LIMITS: &str = "statement=unauthenticated generation=unchecked pack=unchecked ref_scope=unchecked \
                     network=disabled origin=unchecked backing=unverified admission=not-assessed";

pub(super) fn compare(path: &Path) -> i32 {
    let Ok(config) = load_gitd_config(path) else {
        return unchecked("configuration-unavailable", 1);
    };
    let Some((configured_repository, _, configured_format)) = config.mirror else {
        return unchecked("no-mirror-declared", 2);
    };

    let mut bytes = Vec::new();
    if std::io::stdin()
        .lock()
        .take(MAX_STATEMENT_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return unchecked("statement-unavailable", 1);
    }
    if bytes.len() as u64 > MAX_STATEMENT_BYTES {
        return unchecked("statement-invalid", 64);
    }
    let Some((repository, format)) = parse_scope(&bytes) else {
        return unchecked("statement-invalid", 64);
    };

    let repository_matches = repository == configured_repository;
    let format_matches = format == configured_format;
    let (result, status) = if repository_matches && format_matches {
        ("match", 0)
    } else {
        ("mismatch", 3)
    };
    let field = |matches| if matches { "match" } else { "mismatch" };
    println!(
        "mirror-config-statement-v1 result={result} repository={} format={} {LIMITS}",
        field(repository_matches),
        field(format_matches),
    );
    status
}

fn unchecked(result: &str, status: i32) -> i32 {
    println!(
        "mirror-config-statement-v1 result={result} repository=unchecked format=unchecked {LIMITS}"
    );
    status
}

fn parse_scope(input: &[u8]) -> Option<(RepositoryIdentity, ObjectFormat)> {
    let text = std::str::from_utf8(input).ok()?;
    let mut lines = text.strip_suffix('\n')?.split('\n');
    let format = match lines.next()? {
        "MRML Gitd SHA-1 snapshot v1" => ObjectFormat::Sha1,
        "MRML Gitd SHA-256 snapshot v1" => ObjectFormat::Sha256,
        _ => return None,
    };
    let repository = RepositoryIdentity::parse(lines.next()?.strip_prefix("repository=")?).ok()?;
    let generation = lines.next()?.strip_prefix("generation=")?;
    let number: u64 = generation.parse().ok()?;
    if number == 0 || number.to_string() != generation {
        return None;
    }
    for prefix in ["pack-sha256=", "refs-sha256=", "head-sha256="] {
        let digest = lines.next()?.strip_prefix(prefix)?;
        let parsed = ObjectId::parse_for(ObjectFormat::Sha256, digest)?;
        if parsed.to_hex().as_str() != digest {
            return None;
        }
    }
    lines.next().is_none().then_some((repository, format))
}
