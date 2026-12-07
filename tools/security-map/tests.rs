use super::*;

const BASIS: &str = "0123456789abcdef0123456789abcdef01234567";

fn options(input: &str) -> Result<TokenOptions> {
    TokenOptions::parse(input.split_whitespace().map(str::to_owned))
}

fn entry(id: &str) -> Entry {
    Entry {
        mode: "100644".to_owned(),
        object: id.to_owned(),
    }
}

#[test]
fn counts_utf8_crlf_and_final_unterminated_line() {
    let count = Count::blob("α\r\n\nz".as_bytes()).unwrap();
    assert_eq!(
        (count.files, count.bytes, count.chars, count.lines),
        (1, 6, 5, 3)
    );
    assert_eq!(Count::blob(b"\n").unwrap().lines, 1);
    assert_eq!(Count::blob(b"").unwrap().lines, 0);
    assert!(Count::blob(&[255]).is_err());
}

#[test]
fn classification_preserves_boundary_and_flags_unmapped() {
    let config = Config::parse(CONFIG).unwrap();
    assert_eq!(
        config.classify("packages/tools/git/src/trust_policy_file.rs"),
        "Signing and release authority"
    );
    assert_eq!(
        config.classify("packages/tools/git/src/model.rs"),
        "Network and repository inputs"
    );
    assert_eq!(
        config.classify("packages/tools/git/tests/windows/fixture_handles.rs"),
        "Test fixtures"
    );
    assert_eq!(
        config.classify("packages/tools/git-unused/tests/helper.rs"),
        "Unmapped"
    );
    assert!(!scope_matches(
        "packages/tools/gitd/src/x.rs",
        "packages/tools/git"
    ));
}

#[test]
fn folders_require_acknowledgement_in_both_directions() {
    let basis = Tree::from([("old/lib.rs".to_owned(), entry("1"))]);
    let current = Tree::from([("new/lib.rs".to_owned(), entry("1"))]);
    let no_ack = format!("basis\t{BASIS}");
    let config = Config::parse(&no_ack).unwrap();
    assert_eq!(
        folder_changes(&config, &basis, &current).unwrap(),
        [("new", "New"), ("old", "Removed")]
    );
    let ack = format!("{no_ack}\nfolder\t-\told\nfolder\t+\tnew");
    let config = Config::parse(&ack).unwrap();
    assert!(folder_changes(&config, &basis, &current)
        .unwrap()
        .is_empty());
}

#[test]
fn freshness_detects_removal_addition_and_change_in_exact_scope() {
    let reviewed = Tree::from([("net/a.rs".to_owned(), entry("1"))]);
    let mut current = Tree::from([
        ("net/a.rs".to_owned(), entry("1")),
        ("network/a.rs".to_owned(), entry("2")),
    ]);
    assert_eq!(freshness(&current, &reviewed, "net"), "Scope unchanged");
    current.insert("net/a.rs".to_owned(), entry("2"));
    assert_eq!(
        freshness(&current, &reviewed, "net"),
        "Stale (scope changed)"
    );
    current.insert("net/b.toml".to_owned(), entry("1"));
    current.insert("net/a.rs".to_owned(), entry("1"));
    assert_eq!(
        freshness(&current, &reviewed, "net"),
        "Stale (scope changed)"
    );
    current.remove("net/a.rs");
    assert_eq!(
        freshness(&current, &reviewed, "net/a.rs"),
        "Stale (scope changed)"
    );
    assert_eq!(
        freshness(&current, &reviewed, "net/b.toml"),
        "Unknown (scope absent at recorded revision)"
    );
}

#[test]
fn calculator_bills_cached_input_once_and_checks_rates() {
    let options = options("--scope packages/tools/git --scope packages/tools --usage 100000 40000 20000 --rates 50 2.5 250").unwrap();
    assert!(options.matches("packages/tools/git/src/lib.rs"));
    assert!(!options.matches("packages/system/kernel/src/lib.rs"));
    assert!(options.usage_report().unwrap().contains("8.100000000"));
    assert!(self::options("--usage 1 2 3").is_err());
    assert!(self::options("--usage 1 0 0 --rates NaN 2.5 250").is_err());
    assert!(self::options("--rates 50 2.5 250").is_err());
}

#[test]
fn evidence_uses_real_calendar_dates() {
    assert!(valid_date("2024-02-29"));
    assert!(!valid_date("2026-02-29"));
    assert!(!valid_date("2026-12-00"));
    assert!(!valid_date("2026-00-01"));
}
