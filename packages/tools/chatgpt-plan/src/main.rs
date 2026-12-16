//! Host-only first-party OpenAI OAuth and direct plan Responses client.
mod account;
mod account_vault;
mod browser;
mod chat;
#[path = "../../../libraries/agent/src/worker_policy.rs"]
mod coding_policy;
#[path = "../../../libraries/agent/src/edit_batch.rs"]
mod edit_batch;
mod edit_batch_fixture;
#[cfg(test)]
mod identity_test;
mod oauth;
mod plan_http;
mod plan_usage;
mod review;

#[cfg(not(windows))]
use mrml_http::Response;
use mrml_json::{Value, parse};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, PartialEq, Eq)]
enum Error {
    AccountUsage,
    SignInStage(&'static str, Box<Error>),
    UnusableGrant,
    Random,
    Storage,
    RegistrationMismatch,
    LocalPolicy,
    Active,
    Listener,
    Browser,
    Expired,
    Callback,
    State,
    Consent,
    Identity,
    Scope,
    Transport,
    ChatCancelled,
    #[cfg(windows)]
    Dns,
    Connect,
    #[cfg(windows)]
    Proxy,
    Tls,
    Size,
    RequestTooLarge,
    CatalogueTooLarge,
    ResponseStreamTooLarge,
    ReplyTooLarge,
    NetworkTimeout,
    Http(u16),
    InvalidResponse,
    CatalogueFormat,
    HttpResponseFormat,
    CatalogueMime(MimeKind),
    ResponseMime(MimeKind),
    ResponseEncoding,
    SseFraming,
    SseJson,
    MissingCompletion,
    TerminalMessage,
    ProviderFailure,
    ProviderIncomplete,
    ProviderRefusal,
    DisplayText,
    LocalConfirmation,
    NoPlanSession,
    PlanLimitReached,
    PlanUnavailable,
    ModelUnavailable,
    ReviewInput,
    ReviewReserved,
    ReviewOutput,
}

type Result<T> = std::result::Result<T, Error>;

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Expired)?
        .as_secs())
}

#[cfg(not(windows))]
fn http_error(error: mrml_http::HttpError) -> Error {
    use mrml_http::HttpError as H;
    match error {
        H::TlsRecord | H::TlsAuthentication | H::TlsHandshake | H::TlsCertificate => Error::Tls,
        H::TlsTransport | H::Io => Error::Connect,
        H::HeaderTooLarge | H::BodyTooLarge => Error::Size,
        H::InvalidResponse | H::RedirectLimit => Error::InvalidResponse,
        _ => Error::Transport,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MimeKind {
    EventStream,
    Json,
    Html,
    Other,
    Missing,
    Malformed,
    Combined,
    #[cfg(windows)]
    Oversize,
    #[cfg(windows)]
    QueryFailed,
}

impl MimeKind {
    fn label(self) -> &'static str {
        match self {
            Self::EventStream => "SSE",
            Self::Json => "JSON",
            Self::Html => "HTML",
            Self::Other => "other",
            Self::Missing => "missing",
            Self::Malformed => "malformed",
            Self::Combined => "combined values",
            #[cfg(windows)]
            Self::Oversize => "too large",
            #[cfg(windows)]
            Self::QueryFailed => "header query failed",
        }
    }
}

fn mime_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn mime_parameter(value: &str) -> bool {
    let Some((name, value)) = value.trim().split_once('=') else {
        return false;
    };
    if !mime_token(name) {
        return false;
    }
    let Some(quoted) = value
        .strip_prefix('"')
        .and_then(|tail| tail.strip_suffix('"'))
    else {
        return mime_token(value);
    };
    let mut escaped = false;
    for ch in quoted.chars() {
        match ch {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => return false,
            _ => {}
        }
    }
    !escaped
}

fn media_type(field: &str) -> std::result::Result<&str, MimeKind> {
    if !field
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
    {
        return Err(MimeKind::Malformed);
    }
    let mut media = None;
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, byte) in field.bytes().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b',' if !quoted => return Err(MimeKind::Combined),
            b';' if !quoted => {
                let part = &field[start..index];
                if media.is_none() {
                    media = Some(part.trim());
                } else if !part.trim().is_empty() && !mime_parameter(part) {
                    return Err(MimeKind::Malformed);
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    if quoted || escaped {
        return Err(MimeKind::Malformed);
    }
    let tail = field[start..].trim();
    let media = match media {
        Some(media) if tail.is_empty() || mime_parameter(tail) => media,
        Some(_) => return Err(MimeKind::Malformed),
        None => tail,
    };
    if !media
        .split_once('/')
        .is_some_and(|(kind, subtype)| mime_token(kind) && mime_token(subtype))
    {
        return Err(MimeKind::Malformed);
    }
    Ok(media)
}

fn check_mime(field: Option<&str>, expected: &str) -> Result<()> {
    let media = media_type(field.ok_or(Error::ResponseMime(MimeKind::Missing))?)
        .map_err(Error::ResponseMime)?;
    if media.eq_ignore_ascii_case(expected) {
        return Ok(());
    }
    let actual = if media.eq_ignore_ascii_case("text/event-stream") {
        MimeKind::EventStream
    } else if media.eq_ignore_ascii_case("application/json") {
        MimeKind::Json
    } else if media.eq_ignore_ascii_case("text/html") {
        MimeKind::Html
    } else {
        MimeKind::Other
    };
    Err(Error::ResponseMime(actual))
}

#[cfg(not(windows))]
fn limited(
    mut response: Response,
    limit: usize,
    kind: &str,
    observe: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<String> {
    if response.status != 200 {
        return Err(Error::Http(response.status));
    }
    check_mime(response.header("content-type"), kind)?;
    let mut raw = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        let read = response.read(&mut buffer).map_err(http_error)?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        plan_http::append_chunk(&mut raw, chunk, limit)?;
        observe(chunk)?;
    }
    String::from_utf8(raw).map_err(|_| Error::ResponseEncoding)
}

fn public_keys() -> Result<Value> {
    let (_, raw) = plan_http::account(plan_http::AccountRequest::Keys)?;
    let catalogue = parse(&raw).map_err(|_| Error::Identity)?;
    if !catalogue
        .get("keys")
        .and_then(Value::as_array)
        .is_some_and(|keys| {
            keys.iter()
                .any(|key| key.get("kty").and_then(Value::as_str) == Some("RSA"))
        })
    {
        return Err(Error::Identity);
    }
    Ok(catalogue)
}

fn new_host_id() -> Result<String> {
    let mut raw = oauth::random::<16>()?;
    raw[6] = (raw[6] & 15) | 64;
    raw[8] = (raw[8] & 63) | 128;
    let hex = raw
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

const USAGE: &str = "mrml-chatgpt-plan login|enable-plan|status|logout|models|resume-plan [--profile LABEL]\n\
mrml-chatgpt-plan preflight\n\
mrml-chatgpt-plan chat [--plain] [--model SLUG] [--profile LABEL]\n\
mrml-chatgpt-plan review HANDOFF REPORT --model SLUG [--profile LABEL]\n\
mrml-chatgpt-plan batch-view DIRECTORY DIGEST\n\
mrml-chatgpt-plan batch-fixture DIRECTORY DIGEST REPORT";

fn command(args: &[String]) -> Result<()> {
    match args {
        [] => println!("{USAGE}"),
        [verb] if matches!(verb.as_str(), "help" | "--help" | "-h") => println!("{USAGE}"),
        [verb, ..] if matches!(verb.as_str(), "login" | "enable-plan" | "status" | "logout") => {
            return account::command(args);
        }
        [verb] if verb == "preflight" => {
            return account::preflight();
        }
        [verb, rest @ ..] if verb == "models" => return review::models(rest),
        [verb, rest @ ..] if verb == "chat" => return chat::command(rest),
        [verb, rest @ ..] if verb == "review" => return review::command(rest),
        [verb, rest @ ..] if verb == "batch-view" => return edit_batch_fixture::view(rest),
        [verb, rest @ ..] if verb == "batch-fixture" => return edit_batch_fixture::fixture(rest),
        [verb, rest @ ..] if verb == "resume-plan" => return review::resume_plan(rest),
        _ => return Err(Error::AccountUsage),
    }
    Ok(())
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let Err(error) = command(&args) {
        eprintln!("ChatGPT plan operation stopped ({error:?}).");
        if matches!(args.first().map(String::as_str), Some("batch-fixture")) {
            eprintln!("Offline fixture did not produce a complete receipt.");
        } else if error == Error::PlanLimitReached {
            eprintln!(
                "This profile is paused. Check https://chatgpt.com/settings/usage, then use resume-plan when eligible."
            );
        }
        if error == Error::AccountUsage {
            eprintln!("{USAGE}");
        }
        std::process::exit(1);
    }
}
