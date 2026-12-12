//! Validates the model, terminal completion, and token counts on an already
//! decoded Responses report. This module has no provider or draft semantics.
use serde_json::Value;

const REPORT_TOKEN_LIMIT: u64 = 1_000_000;
const MODEL_LIMIT: usize = 96;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    Completed,
    Incomplete,
    Failed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResponseMetadata<'a> {
    pub completion: Completion,
    pub model: Option<&'a str>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetadataError {
    Policy,
    Completion,
    Model,
    Usage,
}

/// Accepts the expected model family or its `-YYYY-MM-DD` snapshot.
/// Missing model and usage are preserved, including explicit nulls. Present
/// counts must be unsigned integral JSON numbers. When all counts are known,
/// total must equal input plus output. No missing count is inferred.
/// The caller owns the size bound and parsing of the enclosing JSON document.
pub fn validate_response_metadata<'a>(
    report: &'a Value,
    expected_family: &str,
    output_ceiling: u64,
) -> Result<ResponseMetadata<'a>, MetadataError> {
    use MetadataError as Error;
    if expected_family.is_empty()
        || expected_family.len() > MODEL_LIMIT - 11
        || !expected_family.as_bytes()[0].is_ascii_alphanumeric()
        || !expected_family
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
        || !(1..=REPORT_TOKEN_LIMIT).contains(&output_ceiling)
    {
        return Err(Error::Policy);
    }
    let completion = match report.get("status").and_then(Value::as_str) {
        Some("completed") => Completion::Completed,
        Some("incomplete") => Completion::Incomplete,
        Some("failed") => Completion::Failed,
        Some("cancelled") => Completion::Cancelled,
        _ => return Err(Error::Completion),
    };
    let model = match report.get("model") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let name = value.as_str().ok_or(Error::Model)?;
            let snapshot = name
                .strip_prefix(expected_family)
                .and_then(|suffix| suffix.strip_prefix('-'))
                .is_some_and(is_snapshot_date);
            if name != expected_family && !snapshot {
                return Err(Error::Model);
            }
            Some(name)
        }
    };
    let (input_tokens, output_tokens, total_tokens) = match report.get("usage") {
        None | Some(Value::Null) => (None, None, None),
        Some(usage) if usage.as_object().is_some() => (
            token_count(usage, "input_tokens", REPORT_TOKEN_LIMIT)?,
            token_count(usage, "output_tokens", output_ceiling)?,
            token_count(usage, "total_tokens", REPORT_TOKEN_LIMIT)?,
        ),
        _ => return Err(Error::Usage),
    };
    if let Some(total) = total_tokens {
        if input_tokens.is_some_and(|input| input > total)
            || output_tokens.is_some_and(|output| output > total)
            || matches!((input_tokens, output_tokens), (Some(input), Some(output)) if input + output != total)
        {
            return Err(Error::Usage);
        }
    }
    Ok(ResponseMetadata {
        completion,
        model,
        input_tokens,
        output_tokens,
        total_tokens,
    })
}

fn token_count(usage: &Value, name: &str, ceiling: u64) -> Result<Option<u64>, MetadataError> {
    usage
        .get(name)
        .map(|value| {
            let Value::Number(number) = value else {
                return Err(MetadataError::Usage);
            };
            let digits = number.as_str();
            if digits.is_empty()
                || !digits.bytes().all(|byte| byte.is_ascii_digit())
                || (digits.len() > 1 && digits.starts_with('0'))
            {
                return Err(MetadataError::Usage);
            }
            value
                .as_u64()
                .filter(|count| *count <= ceiling)
                .ok_or(MetadataError::Usage)
        })
        .transpose()
}

fn is_snapshot_date(suffix: &str) -> bool {
    let [y0, y1, y2, y3, b'-', m0, m1, b'-', d0, d1] = *suffix.as_bytes() else {
        return false;
    };
    let digits = [y0, y1, y2, y3, m0, m1, d0, d1];
    if !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let month = (m0 - b'0') * 10 + (m1 - b'0');
    let day = (d0 - b'0') * 10 + (d1 - b'0');
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::parse;

    #[test]
    fn terminal_reports_preserve_known_fields_and_omissions() {
        let report=parse(r#"{"status":"completed","model":"fixture-2026-12-07","usage":{"input_tokens":7,"output_tokens":3,"total_tokens":10}}"#).unwrap();
        assert_eq!(
            validate_response_metadata(&report, "fixture", 3),
            Ok(ResponseMetadata {
                completion: Completion::Completed,
                model: Some("fixture-2026-12-07"),
                input_tokens: Some(7),
                output_tokens: Some(3),
                total_tokens: Some(10)
            })
        );
        let incomplete =
            parse(r#"{"status":"incomplete","model":null,"usage":{"input_tokens":7}}"#).unwrap();
        assert_eq!(
            validate_response_metadata(&incomplete, "fixture", 3),
            Ok(ResponseMetadata {
                completion: Completion::Incomplete,
                model: None,
                input_tokens: Some(7),
                output_tokens: None,
                total_tokens: None
            })
        );
    }

    #[test]
    fn rejects_mismatches_and_invalid_counts() {
        for malformed in ["+1", "01"] {
            let mut report = parse(r#"{"status":"completed","usage":{}}"#).unwrap();
            let fields = report.as_object_mut().unwrap();
            fields
                .get_mut("usage")
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("output_tokens".into(), Value::Number(malformed.into()));
            assert_eq!(
                validate_response_metadata(&report, "fixture", 3),
                Err(MetadataError::Usage)
            );
        }
        for raw in [
            r#"{"status":"in_progress"}"#,
            r#"{"status":"completed","model":"fixture-unrelated"}"#,
            r#"{"status":"completed","usage":[]}"#,
            r#"{"status":"completed","usage":{"output_tokens":4}}"#,
            r#"{"status":"completed","usage":{"input_tokens":1000001}}"#,
            r#"{"status":"completed","usage":{"output_tokens":1.0}}"#,
            r#"{"status":"completed","usage":{"output_tokens":1e0}}"#,
            r#"{"status":"completed","usage":{"output_tokens":-1}}"#,
            r#"{"status":"completed","usage":{"output_tokens":"1"}}"#,
            r#"{"status":"completed","usage":{"output_tokens":null}}"#,
            r#"{"status":"completed","usage":{"input_tokens":7,"output_tokens":3,"total_tokens":9}}"#,
            r#"{"status":"completed","usage":{"input_tokens":7,"total_tokens":6}}"#,
        ] {
            assert!(
                validate_response_metadata(&parse(raw).unwrap(), "fixture", 3).is_err(),
                "{raw}"
            );
        }
    }
}
