#[test]
fn preview_manual_is_in_the_read_only_release_payload() {
    let recipe = include_str!("../Dockerfile.gitd");
    let manual = include_str!("../../../packages/services/gitd/man/mrml-gitd-mirror-intake-preview.1");
    let (verify, image) = recipe.rsplit_once("\nFROM ").expect("final image stage");
    assert!(verify.lines().any(|line| line == concat!(
        "COPY packages/services/gitd/man/mrml-gitd-mirror-intake-preview.1 ",
        "/payload/mrml-gitd-mirror-intake-preview.1"
    )));
    let install = [
        "install", "-D", "-m", "0644",
        "/payload/mrml-gitd-mirror-intake-preview.1",
        "/payload/rootfs/usr/share/man/man1/mrml-gitd-mirror-intake-preview.1",
        "&&",
    ];
    let words: Vec<_> = verify.split_whitespace().filter(|word| *word != "\\").collect();
    assert!(words.windows(install.len()).any(|command| command == install));
    assert!(image.lines().any(|line| line == "COPY --from=verify /payload/rootfs/ /"));
    assert!(image.lines().any(|line| line == "USER 21001:21001"));
    assert!(image.lines().any(|line| line == r#"ENTRYPOINT ["/usr/bin/mrml-gitd"]"#));
    assert!(manual.starts_with(".TH MRML-GITD-MIRROR-INTAKE-PREVIEW 1 "));
    assert!(manual.contains("admission=not-assessed"));
}
