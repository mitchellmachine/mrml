//! Fixed-origin requests for the hosted plan check. HTTP errors never expose a body.
use crate::{Error, Result};

pub(super) const HOST: &str = "api.openai.com";
pub(super) enum Request<'a> {
    Catalog(&'a str),
    Response { bearer: &'a str, body: &'a str },
}
impl Request<'_> {
    fn path(&self) -> &'static str {
        match self {
            Self::Catalog(_) => "/v1/models",
            Self::Response { .. } => "/v1/responses",
        }
    }
    fn headers(&self) -> Vec<(&'static str, &str)> {
        match self {
            Self::Catalog(bearer) => vec![("Authorization", bearer)],
            Self::Response { bearer, .. } => vec![
                ("Authorization", bearer),
                ("Content-Type", "application/json"),
            ],
        }
    }
    // Decide whether to read a bounded success body. A reachability check
    // consumes neither a credential nor any response body.
    fn body_spec(&self, status: u16) -> Result<Option<(&'static str, usize)>> {
        match (self, status) {
            (Self::Catalog(_), 200) => Ok(Some(("application/json", 512 * 1024))),
            (Self::Response { .. }, 200) => Ok(Some(("text/event-stream", 128 * 1024))),
            (_, status) => Err(Error::Http(status)),
        }
    }
}

#[cfg(windows)]
#[path = "plan_winhttp.rs"]
mod windows;

pub(super) fn send(request: Request<'_>) -> Result<String> {
    if std::env::var_os("MRML_CA_BUNDLE").is_some() {
        return Err(Error::LocalPolicy);
    }
    #[cfg(windows)]
    {
        windows::send(request)
    }
    #[cfg(not(windows))]
    {
        let client = mrml_http::Client::new().user_agent("mrml-chatgpt-plan/1");
        let url = format!("https://{HOST}{}", request.path());
        let headers = request.headers();
        let response = match &request {
            Request::Catalog(_) => client.get(&url, &headers),
            Request::Response { body, .. } => client.post(&url, &headers, body.as_bytes()),
        }
        .map_err(crate::http_error)?;
        match request.body_spec(response.status)? {
            Some((mime, limit)) => crate::limited(response, limit, mime),
            None => Ok(String::new()),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn account_routes_share_only_the_supplied_plan_credential() {
        let catalog = Request::Catalog("Bearer fixture");
        let response = Request::Response {
            bearer: "Bearer fixture",
            body: "{}",
        };
        assert_eq!(catalog.path(), "/v1/models");
        assert_eq!(response.path(), "/v1/responses");
        assert_eq!(catalog.headers(), [("Authorization", "Bearer fixture")]);
        assert_eq!(
            response.headers(),
            [
                ("Authorization", "Bearer fixture"),
                ("Content-Type", "application/json")
            ]
        );
        assert_eq!(
            catalog.body_spec(200),
            Ok(Some(("application/json", 512 * 1024)))
        );
        assert_eq!(
            response.body_spec(200),
            Ok(Some(("text/event-stream", 128 * 1024)))
        );
        for request in [catalog, response] {
            for status in [301, 307, 401, 403, 407, 429, 503] {
                assert_eq!(request.body_spec(status), Err(Error::Http(status)));
            }
        }
    }
}
