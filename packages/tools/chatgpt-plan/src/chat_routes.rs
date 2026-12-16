//! Explicit credential routing for the interactive terminal.
use crate::{Error, Result, account, now, plan_http::{self, Request}, review};
use mrml_json::{Value, parse};

pub(super) const USAGE_URL: &str = "https://chatgpt.com/settings/usage";

pub(super) const DAYBREAK_UNAVAILABLE: &str =
    "Daybreak is not verified in standalone Plan mode. Use an eligible API project or the official Codex client.";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Route {
    #[default]
    Plan,
    Api,
}

impl Route {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Plan => "ChatGPT plan",
            Self::Api => "API key (API billing)",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Model {
    #[default]
    Sol62,
    Astra63,
    Sol6,
}

impl Model {
    pub(super) const ALL: [Self; 3] = [Self::Sol62, Self::Astra63, Self::Sol6];

    pub(super) fn slug(self) -> &'static str {
        match self {
            Self::Sol62 => "gpt-6.2-sol",
            Self::Astra63 => "gpt-6.3-astra",
            Self::Sol6 => "gpt-6-sol",
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Sol62 => "Sol 6.2",
            Self::Astra63 => "Astra 6.3",
            Self::Sol6 => "Sol 6",
        }
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|model| {
            let alias = match model {
                Self::Sol62 => "sol-6.2",
                Self::Astra63 => "astra-6.3",
                Self::Sol6 => "sol-6",
            };
            [model.slug(), model.label(), alias]
                .iter()
                .any(|spelling| spelling.eq_ignore_ascii_case(value.trim()))
        })
    }
}

fn api_model_present(text: &str, model: Model) -> Result<bool> {
    let catalogue = parse(text).map_err(|_| Error::CatalogueFormat)?;
    let data = catalogue.get("data").and_then(Value::as_array).ok_or(Error::CatalogueFormat)?;
    Ok(data.iter().any(|entry| {
        entry.get("id").and_then(Value::as_str) == Some(model.slug())
    }))
}

pub(super) fn send_on(
    route: Route,
    bearer: &str,
    model: Model,
    body: &str,
    mut send: impl FnMut(Request<'_>) -> Result<String>,
) -> Result<String> {
    let request = Request::Response { bearer, body };
    request.check_request()?;
    let catalogue = send(Request::Catalog(bearer))?;
    let available = match route {
        Route::Plan => review::catalog(&catalogue).map_err(|error| if error == Error::ModelUnavailable { error } else { Error::CatalogueFormat })?.iter().any(|slug| slug == model.slug()),
        Route::Api => api_model_present(&catalogue, model)?,
    };
    if !available {
        return Err(Error::ModelUnavailable);
    }
    let response = send(request)?;
    review::finish_chat(&response)
}

pub(super) fn api_bearer(mut key: String) -> Result<String> {
    if key.is_empty()
        || key.len() > 1024
        || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(Error::LocalPolicy);
    }
    key.insert_str(0, "Bearer ");
    Ok(key)
}

pub(super) fn request_body(route: Route, model: Model, body: String, daybreak: bool) -> Result<String> {
    let mut payload = parse(&body).map_err(|_| Error::ReviewInput)?;
    let Some(object) = payload.as_object() else { return Err(Error::ReviewInput); };
    if object.iter().any(|(key, _)| {
        !matches!(key.as_str(), "model" | "instructions" | "input" | "store" | "stream")
    }) || payload.get("model").and_then(Value::as_str) != Some(model.slug())
        || payload.get("store").and_then(Value::as_bool) != Some(false)
        || payload.get("stream").and_then(Value::as_bool) != Some(true)
        || payload.get("input").and_then(Value::as_array).is_none()
    {
        return Err(Error::ReviewInput);
    }
    if daybreak {
        if route != Route::Api || model != Model::Sol6 {
            return Err(Error::LocalPolicy);
        }
        payload.as_object_mut().ok_or(Error::ReviewInput)?.insert(
            "access_programs".into(),
            mrml_json::json!({"cyber":"daybreak_blue"}),
        );
        return Ok(mrml_json::stringify(&payload).to_string());
    }
    Ok(body)
}

#[cfg(test)]
fn request_blocking(route: Route, profile: String, model: Model, body: String, daybreak: bool) -> Result<String> {
    let body = request_body(route, model, body, daybreak)?;
    send_prepared(route, &profile, model, &body, None, &mut |_| Ok(()), &mut None)
}

pub(super) fn send_prepared(
    route: Route, profile: &str, model: Model, body: &str, api: Option<&str>,
    observe: &mut dyn FnMut(&[u8]) -> Result<()>,
    receipt: &mut Option<crate::plan_usage::Receipt>,
) -> Result<String> {
    match route {
        Route::Plan => account::with_plan(profile, |bearer, expires| {
            if expires <= now()? {
                return Err(Error::Expired);
            }
            send_on(route, bearer, model, body, |query| {
                if expires <= now()? {
                    return Err(Error::Expired);
                }
                observe(&[])?;
                match query {
                    Request::Catalog(_) => plan_http::send(query),
                    Request::Response { .. } => plan_http::send_with_policy(query, true, observe, Some((expires, receipt))),
                }
            })
        }),
        Route::Api => {
            send_on(route, api.ok_or(Error::LocalPolicy)?, model, body, |query| {
                observe(&[])?;
                match query {
                    Request::Catalog(_) => plan_http::send(query),
                    Request::Response { .. } => plan_http::send_with_policy(query, false, observe, None),
                }
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_models_or_their_local_aliases_are_admitted() {
        assert_eq!(Model::default(), Model::Sol62);
        assert_eq!(Route::default(), Route::Plan);
        assert_eq!(Model::parse("astra-6.3"), Some(Model::Astra63));
        assert_eq!(Model::parse("gpt-6-sol"), Some(Model::Sol6));
        assert_eq!(Model::parse("gpt-6.1-sol"), None);
    }

    #[test]
    fn rejects_header_delimiters_and_disallowed_fields_before_io() {
        assert!(api_bearer("fixture\r\nOther: secret".into()).is_err());
        assert_eq!(api_bearer("fixture-foo".into()).unwrap(), "Bearer fixture-foo");
        assert_eq!(
            request_blocking(Route::Api, String::new(), Model::Sol62, r#"{"tools":[]}"#.into(), false),
            Err(Error::ReviewInput)
        );
    }

    #[test]
    fn daybreak_is_explicit_api_only_and_sol_six_only() {
        let input = r#"{"model":"gpt-6-sol","input":[],"store":false,"stream":true}"#;
        assert_eq!(request_body(Route::Plan, Model::Sol6, input.into(), true), Err(Error::LocalPolicy));
        let body = request_body(Route::Api, Model::Sol6, input.into(), true).unwrap();
        assert!(body.contains("daybreak_blue"));
        assert_eq!(request_body(Route::Api, Model::Sol6, input.into(), false).unwrap(), input);
    }

    #[test]
    fn catalog_shape_and_credential_stay_route_specific_without_retries() {
        let mut calls = 0;
        let result = send_on(Route::Api, "fixture-api", Model::Sol62, "fixture-input", |req| {
            calls += 1;
            match req {
                Request::Catalog(key) => {
                    assert_eq!(key, "fixture-api");
                    Ok(r#"{"data":[{"id":"gpt-6.2-sol"}]}"#.into())
                }
                Request::Response { bearer, body } => {
                    assert_eq!(bearer, "fixture-api");
                    assert_eq!(body, "fixture-input");
                    Err(Error::Http(429))
                }
            }
        });
        assert_eq!(result, Err(Error::Http(429)));
        assert_eq!(calls, 2);

        let mut calls = 0;
        let result = send_on(Route::Plan, "fixture-plan", Model::Sol62, "fixture-input", |req| {
            calls += 1;
            assert!(matches!(req, Request::Catalog("fixture-plan")));
            Ok(r#"{"models":[{"slug":"gpt-6-sol","visibility":"list"}]}"#.into())
        });
        assert_eq!(result, Err(Error::ModelUnavailable));
        assert_eq!(calls, 1);
    }
}
