//! Fixed-origin requests for the hosted plan check. HTTP errors never expose a body.
use crate::{Error, Result};

pub(super) const HOST: &str = "api.openai.com";
pub(super) enum Request<'a> {
    Catalog(&'a str),
    Response { bearer: &'a str, body: &'a str },
}
impl Request<'_> {
    pub(super) fn size_error(&self) -> Error {
        match self {
            Self::Catalog(_) => Error::CatalogueTooLarge,
            Self::Response { .. } => Error::ResponseStreamTooLarge,
        }
    }

    pub(super) fn check_request(&self) -> Result<()> {
        if matches!(self, Self::Response { body, .. } if body.len() > 256 * 1024) {
            return Err(Error::RequestTooLarge);
        }
        Ok(())
    }

    fn path(&self) -> &'static str {
        match self {
            Self::Catalog(_) => "/v1/models",
            Self::Response { .. } => "/v1/responses",
        }
    }
    fn headers(&self) -> Vec<(&'static str, &str)> {
        match self {
            Self::Catalog(bearer) => {
                vec![("Authorization", bearer), ("Accept", "application/json")]
            }
            Self::Response { bearer, .. } => vec![
                ("Authorization", bearer),
                ("Content-Type", "application/json"),
                ("Accept", "text/event-stream"),
            ],
        }
    }
    // Decide whether to read a bounded success body. A reachability check
    // consumes neither a credential nor any response body.
    pub(super) fn body_spec(&self, status: u16) -> Result<Option<(&'static str, usize)>> {
        match (self, status) {
            (Self::Catalog(_), 200) => Ok(Some(("application/json", 2 * 1024 * 1024))),
            (Self::Response { .. }, 200) => Ok(Some(("text/event-stream", 2 * 1024 * 1024))),
            (_, status) => Err(Error::Http(status)),
        }
    }
}

#[cfg(windows)]
#[path = "plan_winhttp.rs"]
mod windows;

pub(super) fn append_chunk(body: &mut Vec<u8>, chunk: &[u8], limit: usize) -> Result<()> {
    if chunk.len() > limit.saturating_sub(body.len()) {
        return Err(Error::Size);
    }
    body.extend_from_slice(chunk);
    Ok(())
}

pub(super) fn send(request: Request<'_>) -> Result<String> {
    send_with_policy(request, false, &mut |_| Ok(()), None)
}

// Only the Plan chat route calls this after authorization and model admission.
pub(super) fn send_plan_chat(request: Request<'_>) -> Result<String> {
    send_with_policy(request, true, &mut |_| Ok(()), None)
}

pub(super) fn send_with_policy(
    request: Request<'_>,
    allow_missing_stream_mime: bool,
    chunk: &mut dyn FnMut(&[u8]) -> Result<()>,
    usage: crate::plan_usage::Capture<'_>,
) -> Result<String> {
    let size_error = request.size_error();
    let catalogue = matches!(request, Request::Catalog(_));
    send_inner(request, allow_missing_stream_mime, chunk, usage).map_err(|error| response_error(catalogue, size_error, error))
}

fn response_error(catalogue: bool, size_error: Error, error: Error) -> Error {
    match (catalogue, error) {
        (_, Error::Size) => size_error,
        (true, Error::ResponseMime(kind)) => Error::CatalogueMime(kind),
        (true, Error::InvalidResponse) => Error::CatalogueFormat,
        (false, Error::InvalidResponse) => Error::HttpResponseFormat,
        (_, error) => error,
    }
}
fn send_inner(
    request: Request<'_>,
    allow_missing_stream_mime: bool,
    chunk: &mut dyn FnMut(&[u8]) -> Result<()>,
    usage: crate::plan_usage::Capture<'_>,
) -> Result<String> {
    if std::env::var_os("MRML_CA_BUNDLE").is_some() {
        return Err(Error::LocalPolicy);
    }
    #[cfg(windows)]
    {
        windows::send(request, allow_missing_stream_mime, chunk, usage)
    }
    #[cfg(not(windows))]
    {
        let _ = allow_missing_stream_mime; // Compatibility is limited to the WinHTTP path.
        let client = mrml_http::Client::new().user_agent("mrml-chatgpt-plan/1");
        let url = format!("https://{HOST}{}", request.path());
        let headers = request.headers();
        let response = match &request {
            Request::Catalog(_) => client.get(&url, &headers),
            Request::Response { body, .. } => client.post(&url, &headers, body.as_bytes()),
        }
        .map_err(crate::http_error)?;
        match request.body_spec(response.status)? {
            Some((mime, limit)) => {
                if let Some((expires, result)) = usage.filter(|_| matches!(request, Request::Response { .. })) {
                    *result = crate::now().ok().and_then(|now| {
                        crate::plan_usage::Receipt::read(expires, now, |name| {
                            let values = response.headers.iter().filter(|header| header.name.eq_ignore_ascii_case(name));
                            crate::plan_usage::unique(values.map(|header| header.value.as_str()))
                        })
                    });
                }
                crate::limited(response, limit, mime, chunk)
            }
            None => Ok(String::new()),
        }
    }
}
pub(super) enum AccountRequest<'a> {
    Keys,
    Discovery,
    Token(&'a str),
    Revoke(&'a str),
}

impl AccountRequest<'_> {
    const fn path(&self) -> &'static str {
        match self {
            Self::Keys => crate::oauth::JWKS_PATH,
            Self::Discovery => "/.well-known/openid-configuration",
            Self::Token(_) => crate::oauth::TOKEN_PATH,
            Self::Revoke(_) => "/api/accounts/oauth/revoke",
        }
    }

    fn parameters(&self) -> (&'static str, &[u8], &[(&str, &str)]) {
        match self {
            Self::Keys | Self::Discovery => ("GET", &[], &[]),
            Self::Token(body) | Self::Revoke(body) => (
                "POST",
                body.as_bytes(),
                &[("Content-Type", "application/x-www-form-urlencoded")],
            ),
        }
    }

    pub(super) fn body_spec(&self, status: u16) -> Result<(Option<&'static str>, usize)> {
        match (self, status) {
            (Self::Keys | Self::Token(_), 200) => Ok((Some("application/json"), 128 * 1024)),
            (Self::Discovery, 200) => Ok((Some("application/json"), 64 * 1024)),
            (Self::Token(_), 400 | 401) => Ok((None, 8192)),
            (Self::Revoke(_), 200) => Ok((None, 1)),
            _ => Err(Error::Http(status)),
        }
    }
}

pub(super) fn account(request: AccountRequest<'_>) -> Result<(u16, String)> {
    if std::env::var_os("MRML_CA_BUNDLE").is_some() {
        return Err(Error::LocalPolicy);
    }
    #[cfg(windows)]
    {
        windows::account(request)
    }
    #[cfg(not(windows))]
    {
        let client = mrml_http::Client::new().user_agent("mrml-chatgpt-account/1");
        let url = format!("{}{}", crate::oauth::ISSUER, request.path());
        let (method, body, headers) = request.parameters();
        let mut response = if method == "GET" {
            client.get(&url, headers)
        } else {
            client.post(&url, headers, body)
        }
        .map_err(crate::http_error)?;
        let status = response.status;
        let (mime, limit) = request.body_spec(status)?;
        let body = if let Some(mime) = mime {
            crate::limited(response, limit, mime, &mut |_| Ok(()))?
        } else {
            let bytes = response.read_to_end(limit).map_err(crate::http_error)?;
            String::from_utf8(bytes.to_vec()).map_err(|_| Error::InvalidResponse)?
        };
        Ok((status, body))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn account_requests_have_fixed_paths_and_bounded_bodies() {
        use super::AccountRequest::*;
        assert_eq!(Keys.parameters(), ("GET", &[][..], &[][..]));
        assert_eq!(Discovery.path(), "/.well-known/openid-configuration");
        assert_eq!(Token("fixture").body_spec(400), Ok((None, 8192)));
        assert_eq!(
            Token("fixture").body_spec(307),
            Err(super::Error::Http(307))
        );
        assert_eq!(Revoke("fixture").body_spec(200), Ok((None, 1)));
    }
    use super::*;
    #[test]
    fn chat_limits_distinguish_request_catalogue_and_stream() {
        use super::{Error, Request, append_chunk};
        let oversized = "x".repeat(256 * 1024 + 1);
        let request = Request::Response {
            bearer: "fixture",
            body: &oversized,
        };
        assert_eq!(request.check_request(), Err(Error::RequestTooLarge));
        for (request, expected) in [
            (Request::Catalog("fixture"), Error::CatalogueTooLarge),
            (
                Request::Response {
                    bearer: "fixture",
                    body: "{}",
                },
                Error::ResponseStreamTooLarge,
            ),
        ] {
            let (_, limit) = request.body_spec(200).unwrap().unwrap();
            let mut buffer = vec![0; limit];
            assert_eq!(append_chunk(&mut buffer, b"x", limit), Err(Error::Size));
            assert_eq!(buffer.len(), limit);
            assert_eq!(request.size_error(), expected);
        }
    }

    #[test]
    fn mime_mismatch_is_phase_specific_and_never_exposes_header_text() {
        use crate::MimeKind;
        for (header, kind) in [
            (Some("text/html; charset=utf-8"), MimeKind::Html),
            (Some("application/json"), MimeKind::Json),
            (Some("application/private-fixture"), MimeKind::Other),
            (Some("text/event-stream, text/html"), MimeKind::Combined),
            (Some(""), MimeKind::Malformed),
            (None, MimeKind::Missing),
        ] {
            let err = crate::check_mime(header, "text/event-stream").unwrap_err();
            assert_eq!(
                response_error(false, Error::ResponseStreamTooLarge, err),
                Error::ResponseMime(kind)
            );
        }
        let err = crate::check_mime(Some("text/event-stream"), "application/json").unwrap_err();
        assert_eq!(
            response_error(true, Error::CatalogueTooLarge, err),
            Error::CatalogueMime(MimeKind::EventStream)
        );
        assert_eq!(
            crate::check_mime(
                Some("TEXT/EVENT-STREAM; charset=utf-8"),
                "text/event-stream"
            ),
            Ok(())
        );
        assert_eq!(
            crate::check_mime(Some("application/json"), "application/json"),
            Ok(())
        );
    }

    #[test]
    fn account_routes_share_only_the_supplied_plan_credential() {
        let catalog = Request::Catalog("Bearer fixture");
        let response = Request::Response {
            bearer: "Bearer fixture",
            body: "{}",
        };
        assert_eq!(catalog.path(), "/v1/models");
        assert_eq!(response.path(), "/v1/responses");
        assert_eq!(
            catalog.headers(),
            [
                ("Authorization", "Bearer fixture"),
                ("Accept", "application/json")
            ]
        );
        assert_eq!(
            response.headers(),
            [
                ("Authorization", "Bearer fixture"),
                ("Content-Type", "application/json"),
                ("Accept", "text/event-stream"),
            ]
        );
        assert_eq!(
            catalog.body_spec(200),
            Ok(Some(("application/json", 2 * 1024 * 1024)))
        );
        assert_eq!(
            response.body_spec(200),
            Ok(Some(("text/event-stream", 2 * 1024 * 1024)))
        );
        for request in [catalog, response] {
            for status in [301, 307, 401, 403, 407, 429, 503] {
                assert_eq!(request.body_spec(status), Err(Error::Http(status)));
            }
        }
    }
}
