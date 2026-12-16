//! MRML-owned hosted OAuth session. Login, local status and logout never invoke inference.
use crate::{
    Error, Result,
    account_vault::{Store, Vault},
    browser, now,
    oauth::{self, Attempt, field},
    plan_http::{self, AccountRequest},
    public_keys,
};
use mrml_crypto::Sha256;
use mrml_json::{Value, json, parse, stringify};
use std::io::{self, IsTerminal};

const REVOKE: &str = "https://auth.openai.com/api/accounts/oauth/revoke";
const OUT: &str = "Signed out.";
const READY: &str = "Signed in. Plan permission granted. Model access has not been checked.";
const IDENTITY: &str = "Signed in. Plan permission is off.";
const EXPIRED: &str = "Saved session expired. Run login to renew.";
const REAUTH: &str = "Saved credentials expired or were revoked. Run login to sign in again.";
const PENDING: &str = "Previous session change has an uncertain outcome. Run logout, then login.";
const REVOKED: &str = "Signed out. The provider confirmed session revocation.";
const NONRENEWABLE: &str = "Signed out locally. This session had no renewable credential.";
const LOCAL_OUT: &str = "Signed out locally. Remote revocation was not confirmed. The app can be disconnected in ChatGPT settings.";
pub const USAGE: &str = "mrml-chatgpt-plan login|enable-plan|status|logout [--profile LABEL]";

struct Session {
    access: String,
    refresh: Option<String>,
    expires: u64,
    scope: String,
}
struct Account {
    pending: bool,
    client: String,
    subject: String,
    session: Option<Session>,
}
impl Session {
    fn plan(&self) -> bool {
        ["resource.invoke", "chatgpt.tokens.use.direct"]
            .iter()
            .all(|s| self.scope.split_ascii_whitespace().any(|v| v == *s))
    }
    fn token(text: &str) -> bool {
        !text.is_empty()
            && text.len() <= 32768
            && text
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._~+/=".contains(&c))
    }
    fn from_response(v: &Value, previous: Option<&Self>, now: u64) -> Result<Self> {
        if !field(v, "token_type")?.eq_ignore_ascii_case("Bearer") {
            return Err(Error::Identity);
        }
        let access = field(v, "access_token")?;
        let lifetime = v
            .get("expires_in")
            .and_then(Value::as_u64)
            .filter(|n| *n > 0 && *n <= 86400)
            .ok_or(Error::Expired)?;
        let scope = match v.get("scope") {
            Some(s) => s.as_str().ok_or(Error::Scope)?,
            None => previous.map_or("", |p| p.scope.as_str()),
        };
        let refresh = v
            .get("refresh_token")
            .map(|s| s.as_str().ok_or(Error::Identity))
            .transpose()?;
        if !Self::token(access)
            || refresh.is_some_and(|s| !Self::token(s))
            || scope.len() > 2048
            || scope.bytes().any(|b| !(0x20..=0x7e).contains(&b))
            || (previous.is_some() && refresh.is_none())
        {
            return Err(Error::Identity);
        }
        // A refresh grant can narrow the saved authorization. It cannot acquire new scopes.
        if previous.is_some_and(|p| {
            scope
                .split_ascii_whitespace()
                .any(|s| !p.scope.split_ascii_whitespace().any(|v| v == s))
        }) {
            return Err(Error::Scope);
        }
        Ok(Self {
            access: access.into(),
            refresh: refresh.map(str::to_owned),
            expires: now.checked_add(lifetime).ok_or(Error::Expired)?,
            scope: scope.into(),
        })
    }
}
impl Account {
    fn encode(&self) -> String {
        let session = match &self.session {
            Some(s) => {
                json!({"access":(s.access.as_str()),"refresh":(s.refresh.as_deref().unwrap_or("")),"expires":(s.expires),"scope":(s.scope.as_str())})
            }
            None => Value::Null,
        };
        stringify(&json!({"version":1,"client":(self.client.as_str()),"subject":(self.subject.as_str()),"pending":(self.pending),"session":session})).to_string()
    }
    fn decode(raw: &str) -> Result<Self> {
        let v = parse(raw).map_err(|_| Error::Storage)?;
        let client = field(&v, "client")?;
        let subject = field(&v, "subject")?;
        if v.get("version").and_then(Value::as_u64) != Some(1)
            || !oauth::valid_client(client)
            || subject.len() != 43
            || !subject
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
        {
            return Err(Error::Storage);
        }
        let record = v.get("session").ok_or(Error::Storage)?;
        let session = if matches!(record, Value::Null) {
            None
        } else {
            let access = field(record, "access")?;
            let refresh = record
                .get("refresh")
                .and_then(Value::as_str)
                .ok_or(Error::Storage)?;
            let scope = record
                .get("scope")
                .and_then(Value::as_str)
                .filter(|s| s.len() <= 2048 && s.bytes().all(|b| (0x20..=0x7e).contains(&b)))
                .ok_or(Error::Storage)?;
            let expires = record
                .get("expires")
                .and_then(Value::as_u64)
                .ok_or(Error::Storage)?;
            if !Session::token(access) || (!refresh.is_empty() && !Session::token(refresh)) {
                return Err(Error::Storage);
            }
            Some(Session {
                access: access.into(),
                refresh: (!refresh.is_empty()).then(|| refresh.to_owned()),
                scope: scope.into(),
                expires,
            })
        };
        Ok(Self {
            pending: v
                .get("pending")
                .and_then(Value::as_bool)
                .ok_or(Error::Storage)?,
            client: client.into(),
            subject: subject.into(),
            session,
        })
    }
}

trait Provider {
    fn authorize(&mut self, host: &str, saved: Option<&Account>) -> Result<Account>;
    fn renew(&mut self, client: &str, session: &Session, refresh: &str) -> Result<Session>;
    fn revoke(&mut self, client: &str, refresh: &str) -> Result<()>;
}
struct Official {
    reconsent: bool,
}
impl Provider for Official {
    fn authorize(&mut self, host: &str, saved: Option<&Account>) -> Result<Account> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(Error::LocalConfirmation);
        }
        println!("Sign-in: checking public identity keys.");
        let keys = sign_in_stage("public identity keys", public_keys())?;
        println!("Sign-in: preparing the loopback callback.");
        let listener = sign_in_stage("loopback callback", browser::bind())?;
        let attempt = sign_in_stage(
            "callback preparation",
            Attempt::new(
                listener.local_addr().map_err(|_| Error::Listener)?.port(),
                saved.map(|a| a.client.as_str()),
            ),
        )?;
        println!("Sign-in: opening the browser.");
        sign_in_stage(
            "browser launch",
            browser::open(&attempt.authorization_url(host, self.reconsent)),
        )?;
        println!("Continue in your host system browser. The callback expires in 15 minutes.");
        let grant = sign_in_stage("browser callback", browser::wait(listener, &attempt))?;
        let exchange = attempt.exchange(&grant);
        let (status, raw) = sign_in_stage(
            "token exchange",
            plan_http::account(AccountRequest::Token(&exchange)),
        )?;
        if status != 200 {
            return sign_in_stage("token exchange", Err(Error::Http(status)));
        }
        let tokens = parse(&raw).map_err(|_| Error::Identity)?;
        let time = now()?;
        let sub = oauth::verified_subject(
            field(&tokens, "id_token")?,
            &keys,
            &grant.client,
            &attempt.nonce,
            time,
        )?;
        let subject = oauth::b64(&Sha256::digest(sub.as_bytes()));
        Ok(Account {
            pending: false,
            client: grant.client,
            subject,
            session: Some(Session::from_response(&tokens, None, time)?),
        })
    }
    fn renew(&mut self, client: &str, session: &Session, refresh: &str) -> Result<Session> {
        let form = oauth::form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client),
            ("refresh_token", refresh),
            ("resource", oauth::RESOURCE),
        ]);
        let (status, raw) = plan_http::account(AccountRequest::Token(&form))?;
        if matches!(status, 400 | 401) {
            if parse(&raw).ok().is_some_and(|v| unusable_grant(&v)) {
                return Err(Error::UnusableGrant);
            }
            return Err(Error::Http(status));
        }
        Session::from_response(
            &parse(&raw).map_err(|_| Error::Identity)?,
            Some(session),
            now()?,
        )
    }
    fn revoke(&mut self, client: &str, refresh: &str) -> Result<()> {
        let metadata = discovery()?;
        let metadata = parse(&metadata).map_err(|_| Error::InvalidResponse)?;
        if field(&metadata, "issuer")? != oauth::ISSUER
            || field(&metadata, "revocation_endpoint")? != REVOKE
        {
            return Err(Error::InvalidResponse);
        }
        let form = oauth::form(&[
            ("client_id", client),
            ("token_type_hint", "refresh_token"),
            ("token", refresh),
        ]);
        let (_, raw) = plan_http::account(AccountRequest::Revoke(&form))?;
        if !raw.is_empty() {
            return Err(Error::InvalidResponse);
        }
        Ok(())
    }
}
fn sign_in_stage<T>(stage: &'static str, result: Result<T>) -> Result<T> {
    result.map_err(|error| Error::SignInStage(stage, Box::new(error)))
}

fn discovery() -> Result<String> {
    let (_, raw) = plan_http::account(AccountRequest::Discovery)?;
    let metadata = parse(&raw).map_err(|_| Error::InvalidResponse)?;
    if field(&metadata, "issuer")? != oauth::ISSUER
        || field(&metadata, "authorization_endpoint")?
            != format!("{}/api/accounts/authorize", oauth::ISSUER)
        || field(&metadata, "token_endpoint")? != format!("{}{}", oauth::ISSUER, oauth::TOKEN_PATH)
        || field(&metadata, "jwks_uri")? != format!("{}{}", oauth::ISSUER, oauth::JWKS_PATH)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(raw)
}

pub(super) fn preflight() -> Result<()> {
    let keys = public_keys().map(|_| ());
    let metadata = discovery().map(|_| ());
    let callback = browser::bind().map(|_| ());
    println!("Identity keys: {keys:?}");
    println!("Registration metadata: {metadata:?}");
    println!("Loopback callback: {callback:?}");
    keys.and(metadata).and(callback)
}

fn unusable_grant(v: &Value) -> bool {
    let err = v.get("error");
    matches!(
        err.and_then(Value::as_str)
            .or_else(|| err?.get("code")?.as_str()),
        Some(
            "invalid_grant"
                | "invalid_refresh_token"
                | "token_expired"
                | "refresh_token_expired"
                | "refresh_token_invalidated"
                | "refresh_token_reused"
        )
    )
}
fn registration_host(vault: &impl Store) -> Result<String> {
    if let Some(host) = vault.read("host")? {
        if host.len() != 45
            || !host.starts_with("urn:uuid:")
            || !host[9..].bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
        {
            return Err(Error::Storage);
        }
        return Ok(host);
    }
    let host = crate::new_host_id()?;
    vault.save("host", &host)?;
    Ok(host)
}
fn run(
    args: &[String],
    vault: &impl Store,
    provider: &mut impl Provider,
    time: u64,
) -> Result<&'static str> {
    let (verb, profile) = match args {
        [v] => (v.as_str(), "default"),
        [v, flag, p]
            if flag == "--profile"
                && !p.is_empty()
                && p.len() <= 32
                && crate::account_vault::valid_key(p) =>
        {
            (v.as_str(), p.as_str())
        }
        _ => return Err(Error::AccountUsage),
    };
    if !matches!(verb, "login" | "enable-plan" | "status" | "logout") {
        return Err(Error::AccountUsage);
    }
    let key = format!("profile-{profile}");
    let mut saved = vault.read(&key)?.map(|s| Account::decode(&s)).transpose()?;
    let describe = |s: &Session| {
        if s.expires <= time {
            EXPIRED
        } else if s.plan() {
            READY
        } else {
            IDENTITY
        }
    };
    if verb != "logout" && saved.as_ref().is_some_and(|a| a.pending) {
        return Ok(PENDING);
    }
    match verb {
        "status" => Ok(saved
            .as_ref()
            .and_then(|a| a.session.as_ref())
            .map_or(OUT, describe)),
        "logout" => {
            let Some(mut a) = saved else { return Ok(OUT) };
            let Some(s) = a.session.as_ref() else {
                return Ok(OUT);
            };
            let previous_uncertain = a.pending;
            a.pending = true;
            // Fence local use before contacting the issuer. The old refresh token stays
            // available for revocation until the final atomic vault replacement.
            vault.save(&key, &a.encode())?;
            let result = match &s.refresh {
                Some(refresh) => {
                    if provider.revoke(&a.client, refresh).is_ok() && !previous_uncertain {
                        REVOKED
                    } else {
                        LOCAL_OUT
                    }
                }
                None => NONRENEWABLE,
            };
            a.session = None;
            a.pending = false;
            vault.save(&key, &a.encode())?;
            Ok(result)
        }
        "enable-plan" => {
            let old = saved.as_ref().ok_or(Error::NoPlanSession)?;
            let host = registration_host(vault)?;
            let fresh = provider.authorize(&host, Some(old))?;
            if old.client != fresh.client || old.subject != fresh.subject {
                return Err(Error::RegistrationMismatch);
            }
            let message = describe(fresh.session.as_ref().ok_or(Error::Identity)?);
            vault.save(&key, &fresh.encode())?;
            Ok(message)
        }
        "login" => {
            if let Some(a) = saved.as_mut()
                && let Some(s) = a.session.as_ref()
            {
                if s.expires > time {
                    return Ok(describe(s));
                }
                if let Some(refresh) = s.refresh.as_deref() {
                    // Persist the reservation before a possibly rotating exchange.
                    // After a crash or uncertain delivery, never reuse the old refresh token.
                    a.pending = true;
                    vault.save(&key, &a.encode())?;
                    let replacement = match provider.renew(&a.client, s, refresh) {
                        Ok(s) => Some(s),
                        Err(Error::UnusableGrant) => None,
                        Err(e @ Error::Http(_)) => {
                            a.pending = false;
                            vault.save(&key, &a.encode())?;
                            return Err(e);
                        }
                        Err(_) => return Ok(PENDING),
                    };
                    a.pending = false;
                    let message = replacement.as_ref().map_or(REAUTH, describe);
                    a.session = replacement;
                    vault.save(&key, &a.encode())?;
                    return Ok(message);
                }
            }
            let host = registration_host(vault)?;
            let fresh = provider.authorize(&host, saved.as_ref())?;
            if saved.is_some_and(|old| old.client != fresh.client || old.subject != fresh.subject) {
                return Err(Error::RegistrationMismatch);
            }
            let message = describe(fresh.session.as_ref().ok_or(Error::Identity)?);
            vault.save(&key, &fresh.encode())?;
            Ok(message)
        }
        _ => Err(Error::AccountUsage),
    }
}
pub fn command(args: &[String]) -> Result<()> {
    if args
        .first()
        .is_none_or(|v| !matches!(v.as_str(), "login" | "enable-plan" | "status" | "logout"))
    {
        println!("{USAGE}");
        return Err(Error::AccountUsage);
    }
    if std::env::var_os("MRML_CA_BUNDLE").is_some() {
        return Err(Error::LocalPolicy);
    }
    let result = run(
        args,
        &Vault::open()?,
        &mut Official {
            reconsent: args[0] == "enable-plan",
        },
        now()?,
    );
    println!("{}", result?);
    Ok(())
}

#[cfg(test)]
#[path = "account_tests.rs"]
mod fixture;

fn saved_plan(vault: &impl Store, profile: &str, time: u64) -> Result<Session> {
    let key = format!("profile-{profile}");
    let account = vault
        .read(&key)?
        .map(|record| Account::decode(&record))
        .transpose()?
        .ok_or(Error::NoPlanSession)?;
    if account.pending {
        return Err(Error::NoPlanSession);
    }
    let session = account.session.ok_or(Error::NoPlanSession)?;
    if session.expires <= time {
        return Err(Error::Expired);
    }
    if !session.plan() {
        return Err(Error::Scope);
    }
    Ok(session)
}

pub(super) fn chat_readiness(profile: &str) -> Result<()> {
    with_plan(profile, |_, _| Ok(()))
}

pub(super) fn with_plan<T>(
    profile: &str,
    operation: impl FnOnce(&str, u64) -> Result<T>,
) -> Result<T> {
    if std::env::var_os("MRML_CA_BUNDLE").is_some() || !crate::account_vault::valid_key(profile) {
        return Err(Error::LocalPolicy);
    }
    let vault = Vault::open()?;
    plan_operation(&vault, profile, now()?, operation)
}

fn plan_operation<T>(
    vault: &impl Store,
    profile: &str,
    time: u64,
    operation: impl FnOnce(&str, u64) -> Result<T>,
) -> Result<T> {
    let pause_key = format!("pause-{profile}");
    if vault
        .read(&pause_key)?
        .is_some_and(|value| value != "clear")
    {
        return Err(Error::PlanLimitReached);
    }
    let session = saved_plan(vault, profile, time)?;
    let result = operation(&format!("Bearer {}", session.access), session.expires);
    if matches!(result, Err(Error::PlanLimitReached | Error::Http(429))) {
        vault.save(&pause_key, "paused")?;
        return Err(Error::PlanLimitReached);
    }
    result
}

pub(super) fn clear_pause(profile: &str) -> Result<()> {
    Vault::open()?.save(&format!("pause-{profile}"), "clear")
}
