//! Resolution only. No filesystem path, process launcher or manifest constructor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Plan<'a> {
    component: &'a str,
    target: &'a str,
    profile: &'a str,
    edition: u16,
    features: &'a [&'a str],
    // Ordered (extern alias, providing component) pairs.
    providers: &'a [(&'a str, &'a str)],
}

mod custody {
    use super::Plan;

    pub(super) struct Selection {
        plan: Plan<'static>,
        source: &'static [u8],
    }

    impl Selection {
        pub(super) fn plan(&self) -> &Plan<'static> {
            &self.plan
        }

        pub(super) fn source(&self) -> &'static [u8] {
            self.source
        }
    }

    // The fixture is sealed by construction: one fixed immutable Rust source
    // and its reviewed plan. Callers cannot substitute bytes or supply a path.
    pub(super) fn form_fixture() -> Selection {
        Selection {
            plan: Plan {
                component: "org.mrml.library.fixture-form",
                target: "x86_64-unknown-linux-gnu",
                profile: "default",
                edition: 2018,
                features: &["alloc", "std"],
                providers: &[("percent_encoding", "org.mrml.library.fixture-percent")],
            },
            source: b"pub const FIXTURE: u8 = 7;",
        }
    }
}

// Return the issuing selection itself so the resolved source and plan cannot
// come from different calls. Ordinary workspace actions have no selection.
fn resolve<'s>(
    requested: &Plan<'_>,
    selected: Option<&'s custody::Selection>,
) -> Option<&'s custody::Selection> {
    selected.filter(|selection| selection.plan() == requested)
}

#[test]
fn resolves_reviewed_library_with_its_source() {
    let selected = custody::form_fixture();
    let request = Plan {
        component: "org.mrml.library.fixture-form",
        target: "x86_64-unknown-linux-gnu",
        profile: "default",
        edition: 2018,
        features: &["alloc", "std"],
        providers: &[("percent_encoding", "org.mrml.library.fixture-percent")],
    };
    let resolved = resolve(&request, Some(&selected)).unwrap();
    assert!(std::ptr::eq(resolved, &selected));
    assert_eq!(resolved.source(), b"pub const FIXTURE: u8 = 7;");
    assert!(resolve(&request, None).is_none());
}

#[test]
fn refuses_substituted_library_plan() {
    let selected = custody::form_fixture();
    let base = *selected.plan();
    for changed in [
        Plan {
            component: "org.mrml.library.fixture-percent",
            ..base
        },
        Plan {
            target: "x86_64-pc-windows-gnullvm",
            ..base
        },
        Plan {
            profile: "minimal",
            ..base
        },
        Plan {
            edition: 2024,
            ..base
        },
        Plan {
            features: &["std"],
            ..base
        },
        Plan {
            providers: &[("percent_encoding", "org.mrml.library.other")],
            ..base
        },
        Plan {
            providers: &[("other", "org.mrml.library.fixture-percent")],
            ..base
        },
    ] {
        assert!(resolve(&changed, Some(&selected)).is_none());
    }
}
