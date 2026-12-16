use super::*;

struct Fake {
    gate: Option<std::path::PathBuf>,
    authorizations: usize,
    renewals: usize,
    revocations: usize,
    scope: &'static str,
    uncertain: bool,
    terminal: bool,
    temporary: bool,
    wrong_identity: bool,
}
impl Default for Fake {
    fn default() -> Self {
        Self {
            gate: None,
            authorizations: 0,
            renewals: 0,
            revocations: 0,
            scope: "resource.invoke chatgpt.tokens.use.direct offline_access",
            uncertain: false,
            terminal: false,
            temporary: false,
            wrong_identity: false,
        }
    }
}
impl Provider for Fake {
    fn authorize(&mut self, _: &str, saved: Option<&Account>) -> Result<Account> {
        self.authorizations += 1;
        Ok(Account {
            pending: false,
            client: saved.map_or("fixture-client", |a| &a.client).into(),
            subject: if self.wrong_identity { "z" } else { "a" }.repeat(43),
            session: Some(Session {
                access: "fixture-access".into(),
                refresh: Some("fixture-refresh".into()),
                expires: 1100,
                scope: self.scope.into(),
            }),
        })
    }
    fn renew(&mut self, _: &str, _: &Session, refresh: &str) -> Result<Session> {
        self.renewals += 1;
        if let Some(gate) = &self.gate {
            mark(&gate.join("renewals"))?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while !gate.join("release").is_file() {
                if std::time::Instant::now() >= deadline {
                    return Err(Error::Expired);
                }
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
        }
        if self.uncertain {
            return Err(Error::Transport);
        }
        if self.terminal {
            return Err(Error::UnusableGrant);
        }
        if self.temporary {
            return Err(Error::Http(503));
        }
        assert_eq!(refresh, "fixture-refresh");
        Ok(Session {
            access: "replacement-access".into(),
            refresh: Some("replacement-refresh".into()),
            expires: 2100,
            scope: self.scope.into(),
        })
    }
    fn revoke(&mut self, _: &str, refresh: &str) -> Result<()> {
        self.revocations += 1;
        if let Some(gate) = &self.gate {
            if gate.join("unavailable").is_file() {
                return Err(Error::Transport);
            }
            if refresh != "replacement-refresh" {
                return Err(Error::Identity);
            }
            mark(&gate.join("revocations"))?;
        }
        if self.temporary {
            Err(Error::Transport)
        } else {
            Ok(())
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, collections::BTreeMap};
    #[test]
    fn plan_requires_current_scope_and_pauses_the_profile_on_limits() {
        let memory = Memory::default();
        let mut provider = Fake {
            scope: "openid profile email",
            ..Fake::default()
        };
        assert_eq!(
            plan_operation(&memory, "default", 1000, |_, _| panic!()),
            Err::<(), _>(Error::NoPlanSession)
        );
        assert_eq!(
            run(&["login".into()], &memory, &mut provider, 1000),
            Ok(IDENTITY)
        );
        assert_eq!(
            plan_operation(&memory, "default", 1000, |_, _| panic!()),
            Err::<(), _>(Error::Scope)
        );
        provider.scope = "resource.invoke chatgpt.tokens.use.direct";
        assert_eq!(
            run(&["enable-plan".into()], &memory, &mut provider, 1000),
            Ok(READY)
        );
        assert_eq!(
            plan_operation(&memory, "default", 1100, |_, _| panic!()),
            Err::<(), _>(Error::Expired)
        );
        assert_eq!(
            plan_operation(&memory, "default", 1000, |bearer, expiry| {
                assert_eq!(bearer, "Bearer fixture-access");
                assert_eq!(expiry, 1100);
                Err::<(), _>(Error::Http(429))
            }),
            Err(Error::PlanLimitReached)
        );
        assert_eq!(
            plan_operation(&memory, "default", 1000, |_, _| panic!()),
            Err::<(), _>(Error::PlanLimitReached)
        );
        assert_eq!(
            plan_operation(&memory, "other", 1000, |_, _| panic!()),
            Err::<(), _>(Error::NoPlanSession)
        );
        memory.save("pause-default", "clear").unwrap();
        assert_eq!(
            plan_operation(&memory, "default", 1000, |_, _| Ok(())),
            Ok(())
        );
    }

    #[derive(Default)]
    struct Memory(RefCell<BTreeMap<String, String>>);
    impl Store for Memory {
        fn read(&self, k: &str) -> Result<Option<String>> {
            Ok(self.0.borrow().get(k).cloned())
        }
        fn save(&self, k: &str, v: &str) -> Result<()> {
            self.0.borrow_mut().insert(k.into(), v.into());
            Ok(())
        }
    }
    #[test]
    fn saved_login_survives_provider_restart_rotates_and_logs_out() {
        let vault = Memory::default();
        let mut provider = Fake::default();
        let go = |v: &str, t, p: &mut Fake| run(&[v.into()], &vault, p, t);
        assert_eq!(go("status", 1000, &mut provider), Ok(OUT));
        assert_eq!(go("login", 1000, &mut provider), Ok(READY));
        assert_eq!(provider.authorizations, 1);
        let mut restarted = Fake::default();
        assert_eq!(go("login", 1001, &mut restarted), Ok(READY));
        assert_eq!(go("status", 1200, &mut restarted), Ok(EXPIRED));
        assert_eq!(go("login", 1200, &mut restarted), Ok(READY));
        assert_eq!((restarted.authorizations, restarted.renewals), (0, 1));
        assert!(
            !vault
                .read("profile-default")
                .unwrap()
                .unwrap()
                .contains("fixture-refresh")
        );
        assert_eq!(go("logout", 1201, &mut restarted), Ok(REVOKED));
        assert_eq!(restarted.revocations, 1);
        let record = vault.read("profile-default").unwrap().unwrap();
        assert!(!record.contains("refresh") && !record.contains("access"));
        assert_eq!(go("status", 1201, &mut restarted), Ok(OUT));
    }
    #[test]
    fn errors_preserve_transient_sessions_and_do_not_overwrite_identity() {
        let vault = Memory::default();
        let mut fake = Fake::default();
        let go = |v: &str, t, p: &mut Fake| run(&[v.into()], &vault, p, t);
        assert_eq!(go("login", 1000, &mut fake), Ok(READY));
        fake.temporary = true;
        assert_eq!(go("login", 1200, &mut fake), Err(Error::Http(503)));
        assert_eq!(go("status", 1200, &mut fake), Ok(EXPIRED));
        fake.temporary = false;
        fake.terminal = true;
        assert_eq!(go("login", 1200, &mut fake), Ok(REAUTH));
        assert_eq!(go("status", 1200, &mut fake), Ok(OUT));
        fake.wrong_identity = true;
        assert_eq!(
            go("login", 1000, &mut fake),
            Err(Error::RegistrationMismatch)
        );
        fake.wrong_identity = false;
        fake.scope = "openid profile";
        assert_eq!(go("login", 1000, &mut fake), Ok(IDENTITY));
        fake.temporary = true;
        assert_eq!(go("logout", 1000, &mut fake), Ok(LOCAL_OUT));
        assert_eq!(go("status", 1000, &mut fake), Ok(OUT));
    }
    #[test]
    fn interrupted_rotation_is_fenced_after_a_restart() {
        let vault = Memory::default();
        let mut fake = Fake::default();
        let go = |verb: &str, t, p: &mut Fake| run(&[verb.into()], &vault, p, t);
        assert_eq!(go("login", 1000, &mut fake), Ok(READY));
        fake.uncertain = true;
        assert_eq!(go("login", 1200, &mut fake), Ok(PENDING));
        let mut restarted = Fake::default();
        assert_eq!(go("status", 1201, &mut restarted), Ok(PENDING));
        assert_eq!(go("login", 1201, &mut restarted), Ok(PENDING));
        assert_eq!(restarted.renewals, 0);
        assert_eq!(go("logout", 1202, &mut restarted), Ok(LOCAL_OUT));
        assert_eq!(go("status", 1202, &mut restarted), Ok(OUT));
    }
    #[test]
    fn profile_isolation_and_exact_refresh_errors() {
        let vault = Memory::default();
        let mut fake = Fake::default();
        assert_eq!(
            run(
                &["login".into(), "--profile".into(), "work".into()],
                &vault,
                &mut fake,
                1000
            ),
            Ok(READY)
        );
        assert_eq!(run(&["status".into()], &vault, &mut fake, 1000), Ok(OUT));
        assert_eq!(
            run(
                &["login".into(), "--profile".into(), "../other".into()],
                &vault,
                &mut fake,
                1000
            ),
            Err(Error::AccountUsage)
        );
        assert!(unusable_grant(
            &json!({"error":{"code":"invalid_refresh_token"}})
        ));
        assert!(!unusable_grant(&json!({"error":"invalid_client"})));
        let old = Session {
            access: "fixture".into(),
            refresh: Some("old".into()),
            scope: "openid".into(),
            expires: 10,
        };
        let v = json!({"access_token":"new","refresh_token":"rotation","expires_in":3600,"token_type":"Bearer","scope":"openid chatgpt.tokens.use.direct"});
        assert!(matches!(
            Session::from_response(&v, Some(&old), 10),
            Err(Error::Scope)
        ));
    }
}

fn fixture_client(args: &[String], dir: std::path::PathBuf, time: u64) -> Result<&'static str> {
    use std::{fs, path::PathBuf};
    let control = dir.join("control");
    let mut provider = Fake::default();
    if control.is_dir() {
        mark(&control.join("arrivals"))?;
        provider.gate = Some(control);
    }
    let _lock = crate::account_vault::acquire_lock(&dir)?;
    struct FixtureFiles(PathBuf);
    impl Store for FixtureFiles {
        fn read(&self, k: &str) -> Result<Option<String>> {
            match fs::read_to_string(self.0.join(k)) {
                Ok(s) => Ok(Some(s)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(Error::Storage),
            }
        }
        fn save(&self, k: &str, v: &str) -> Result<()> {
            let temp = self.0.join("replacement.tmp");
            fs::write(&temp, v).map_err(|_| Error::Storage)?;
            fs::rename(&temp, self.0.join(k)).map_err(|_| Error::Storage)?;
            if self.0.join("control").is_dir() && k.starts_with("profile-") {
                let a = Account::decode(v)?;
                if !a.pending
                    && a.session
                        .as_ref()
                        .is_some_and(|s| s.access == "replacement-access")
                {
                    mark(&self.0.join("control/replacements"))?;
                }
            }
            Ok(())
        }
    }
    run(args, &FixtureFiles(dir), &mut provider, time)
}
fn mark(path: &std::path::Path) -> Result<()> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(b"1"))
        .map_err(|_| Error::Storage)
}

#[test]
fn two_clients_serialize_rotation_and_logout_waits_for_replacement() {
    use std::{
        fs,
        path::Path,
        thread,
        time::{Duration, Instant},
    };

    fn call(dir: &Path, command: &str, time: u64) -> Result<&'static str> {
        fixture_client(&[command.into()], dir.to_path_buf(), time)
    }

    fn wait_for(path: &Path, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while fs::read(path).unwrap_or_default().len() < count {
            assert!(
                Instant::now() < deadline,
                "fixture did not reach the requested stage"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    for second in ["login", "logout"] {
        let dir = std::env::temp_dir().join(format!(
            "mrml-plan-rotation-{}",
            oauth::b64(&oauth::random::<12>().unwrap())
        ));
        fs::create_dir(&dir).unwrap();
        assert_eq!(call(&dir, "login", 1000), Ok(READY));
        let control = dir.join("control");
        fs::create_dir(&control).unwrap();
        thread::scope(|scope| {
            let renewal = scope.spawn(|| call(&dir, "login", 1200));
            wait_for(&control.join("renewals"), 1);
            let waiting = scope.spawn(|| call(&dir, second, 1200));
            wait_for(&control.join("arrivals"), 2);
            fs::File::create(control.join("release")).unwrap();
            assert_eq!(renewal.join().unwrap(), Ok(READY));
            assert_eq!(
                waiting.join().unwrap(),
                Ok(if second == "login" { READY } else { REVOKED })
            );
        });
        assert_eq!(fs::read(control.join("renewals")).unwrap(), b"1");
        assert_eq!(fs::read(control.join("replacements")).unwrap(), b"1");
        let saved = fs::read_to_string(dir.join("profile-default")).unwrap();
        assert_eq!(
            Account::decode(&saved).unwrap().session.is_some(),
            second == "login"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
