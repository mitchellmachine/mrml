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


#[test]
fn endpoint_preflight_reports_template_declarations() {
    let config = include_str!("../gitd.example.conf");
    let field = |key| {
        let mut matches = config
            .lines()
            .filter_map(|line| line.split_once('='))
            .filter_map(|(name, value)| (name == key).then_some(value));
        let value = matches.next().expect("declared config field");
        assert!(matches.next().is_none(), "duplicate config field {key}");
        value
    };
    let intended_tls_name = field("server_name");
    let listener_port: u16 = field("listen_port").parse().expect("template listener port");
    assert_eq!(intended_tls_name, "git.example.invalid");

    let compose = include_str!("../compose.git.yaml");
    let mut gitd = compose.lines()
        .skip_while(|line| *line != "  gitd:")
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with("    "));
    let publication = gitd
        .find_map(|line| line.trim().strip_prefix(r#"- "${MRML_GIT_BIND_IP:-0.0.0.0}:"#))
        .and_then(|line| line.strip_suffix(r#"/tcp""#))
        .expect("Gitd TCP publication");
    let (published, container) = publication.split_once(':').expect("host and container ports");
    let published_port: u16 = published.parse().expect("template published port");
    assert_eq!(published_port, 443);
    assert_eq!(container.parse::<u16>().expect("template container port"), listener_port);
    assert!(gitd.any(|line| line.trim().starts_with("command: [serve-h2,")));

    let overlay = include_str!("../compose.git.acceptance.yaml");
    assert!(overlay.lines().map(str::trim).any(|line| line == "ports: !override"));
    let loopback_override = format!(r#"- "127.0.0.1:32443:{listener_port}/tcp""#);
    assert!(overlay.lines().map(str::trim).any(|line| line == loopback_override));

    let record = format!(
        "repository=example/project repository_source=synthetic compose_profile=compose.git.yaml \
         transport=h2 published_port={published_port} listener_port={listener_port} \
         intended_tls_name={intended_tls_name} admission=not-assessed live_status=unknown"
    );
    let guide = include_str!("../../../docs/gitd/edge/LINUX_DEPLOYMENT.md");
    assert!(guide.lines().any(|line| line == record));
    println!("{record}");
}

#[test]
fn pilot_template_requires_exact_upstream_and_stays_stopped_after_rollback() {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Selection {
        Pilot,
        Stopped,
        SavedBackup,
    }

    let config = include_str!("../gitd.example.conf");
    let value = |key| {
        config
            .lines()
            .filter_map(|line| line.split_once('='))
            .find_map(|(name, value)| (name == key).then_some(value))
            .expect("template field")
    };
    let host = value("server_name");
    let listener = value("listen_port").parse::<u16>().expect("listener port");
    let publication = include_str!("../compose.git.yaml")
        .lines()
        .skip_while(|line| *line != "  gitd:")
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with("    "))
        .find_map(|line| line.trim().strip_prefix(r#"- "${MRML_GIT_BIND_IP:-0.0.0.0}:"#))
        .and_then(|line| line.strip_suffix(r#"/tcp""#))
        .expect("base Gitd TCP mapping");
    let (published, upstream) = publication.split_once(':').expect("host and upstream ports");
    let published = published.parse::<u16>().expect("published port");
    let upstream = upstream.parse::<u16>().expect("upstream port");
    assert_ne!(published, upstream);
    assert_eq!(upstream, listener);

    // This models the operator checklist using declarations, without a listener.
    let matches_active_pilot = |selection, observed_host, observed_upstream| {
        selection == Selection::Pilot && observed_host == host && observed_upstream == upstream
    };
    let selected = Selection::Pilot;
    assert!(matches_active_pilot(selected, host, upstream));
    assert!(!matches_active_pilot(selected, host, published));
    assert!(!matches_active_pilot(selected, "other.example.invalid", upstream));

    let stopped = Selection::Stopped;
    assert!(!matches_active_pilot(stopped, host, upstream));

    let saved = "https://gitlab.example.invalid/example/project.git";
    let pilot = format!("https://{host}:{published}/example/project.git");
    let selected_url = |selection| match selection {
        Selection::Pilot => Some(pilot.as_str()),
        Selection::Stopped => None,
        Selection::SavedBackup => Some(saved),
    };
    assert_eq!(selected_url(selected), Some(pilot.as_str()));
    assert_eq!(selected_url(stopped), None);
    let restored = Selection::SavedBackup;
    assert_eq!(selected_url(restored), Some(saved));
    assert!(!matches_active_pilot(restored, host, upstream));
}
