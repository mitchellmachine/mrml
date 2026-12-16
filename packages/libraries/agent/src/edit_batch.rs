//! Typed receipts shared by the hosted edit queue and the OSS plan client.
extern crate alloc;

use crate::coding_policy::WorkerPolicy;
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write as _;

pub const MAX_REQUESTS: usize = 4;
pub const MAX_SOURCE: usize = 128 * 1024;
pub const MAX_PROPOSAL: usize = 2560;
pub const MAX_RECEIPT: usize = 512 + MAX_REQUESTS * (MAX_PROPOSAL + 8);
pub const DESTINATION: &str = "https://api.openai.com/v1/responses";
const MANIFEST_VERSION: &str = "mrml-agent-plan-edit-batch-v1";
const REPORT_VERSION: &str = "mrml-agent-plan-edit-fixture-report-v1";

pub fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| b"0123456789abcdef".contains(&byte))
}

pub fn valid_profile(text: &str) -> bool {
    token(text, 32, b"-") && text.bytes().all(|byte| !byte.is_ascii_uppercase())
}

pub fn valid_model(text: &str) -> bool {
    token(text, 100, b"-._")
}

fn token(text: &str, max: usize, punctuation: &[u8]) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || punctuation.contains(&byte))
}

fn valid_step(text: &str) -> bool {
    valid_profile(text) && text.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
}

fn plain_literal(text: &str) -> bool {
    text.len() <= 1024 && !text.chars().any(|character| {
        character.is_control()
            || matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub id: String,
    pub path: String,
    pub attempt: u8,
    pub baseline: String,
    pub offset: usize,
    pub expected: String,
    pub replacement: String,
}

impl Proposal {
    pub fn encode(&self) -> String {
        format!(
            "mrml-agent-edit-result-v1\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.id,
            self.path,
            self.attempt,
            self.baseline,
            self.offset,
            self.expected,
            self.replacement,
        )
    }

    pub fn parse(text: &str) -> Result<Self, &'static str> {
        if text.len() > MAX_PROPOSAL {
            return Err("typed edit proposal exceeds its size limit");
        }
        let fields: Vec<_> = text
            .strip_suffix('\n')
            .unwrap_or(text)
            .split('\t')
            .take(9)
            .collect();
        let &[
            "mrml-agent-edit-result-v1",
            id,
            path,
            attempt,
            baseline,
            offset,
            expected,
            replacement,
        ] = fields.as_slice()
        else {
            return Err("invalid typed edit proposal");
        };
        let attempt = attempt.parse().map_err(|_| "invalid proposal attempt")?;
        let offset = offset.parse().map_err(|_| "invalid proposal byte offset")?;
        if !valid_step(id)
            || !token(path, 180, b"/-._")
            || !matches!(attempt, 1..=3)
            || !is_digest(baseline)
            || expected.is_empty()
            || expected == replacement
            || !plain_literal(expected)
            || !plain_literal(replacement)
        {
            return Err("invalid typed edit scope");
        }
        Ok(Self {
            id: id.into(),
            path: path.into(),
            attempt,
            baseline: baseline.into(),
            offset,
            expected: expected.into(),
            replacement: replacement.into(),
        })
    }
}

pub struct Request {
    pub bytes: usize,
    pub proposal: Proposal,
}

pub struct Batch {
    pub session: String,
    pub nonce: String,
    pub profile: String,
    pub model: String,
    pub policy: Option<WorkerPolicy>,
    pub requests: Vec<Request>,
}

impl Batch {
    pub fn encode(&self) -> String {
        let mut out = format!(
            "{MANIFEST_VERSION}\t{}\t{}\t{}\t{}\t{DESTINATION}\t{}",
            self.session,
            self.nonce,
            self.profile,
            self.model,
            self.requests.len(),
        );
        if let Some(policy) = self.policy {
            write!(out, "\t{}", policy.id()).unwrap();
        }
        out.push('\n');
        for request in &self.requests {
            write!(out, "{}\t{}", request.bytes, request.proposal.encode()).unwrap();
        }
        out
    }

    pub fn parse(text: &str) -> Result<Self, &'static str> {
        if text.len() > MAX_RECEIPT {
            return Err("batch manifest exceeds its size limit");
        }
        let mut lines = text.lines();
        let header = lines.next().ok_or("missing batch manifest")?;
        let fields: Vec<_> = header.split('\t').take(9).collect();
        let &[
            MANIFEST_VERSION,
            session,
            nonce,
            profile,
            model,
            DESTINATION,
            count,
            ref policy @ ..,
        ] = fields.as_slice()
        else {
            return Err("invalid batch manifest header");
        };
        let policy = match policy {
            [] => None,
            [policy] => Some(WorkerPolicy::parse(policy).ok_or("invalid worker policy")?),
            _ => return Err("invalid batch policy record"),
        };
        let count: usize = count.parse().map_err(|_| "invalid batch request count")?;
        if !valid_step(session)
            || !token(nonce, 96, b"-")
            || !valid_profile(profile)
            || !valid_model(model)
            || !(1..=MAX_REQUESTS).contains(&count)
        {
            return Err("invalid batch request bounds");
        }
        let mut requests: Vec<Request> = Vec::new();
        for line in lines {
            if requests.len() == count {
                return Err("too many batch requests");
            }
            let (bytes, proposal) = line.split_once('\t').ok_or("invalid batch request")?;
            let bytes = bytes.parse::<usize>().map_err(|_| "invalid source size")?;
            let proposal = Proposal::parse(proposal)?;
            if bytes > MAX_SOURCE
                || proposal
                    .offset
                    .checked_add(proposal.expected.len())
                    .is_none_or(|end| end > bytes)
                || requests.iter().any(|request| {
                    request.proposal.id == proposal.id
                        || request.proposal.path.eq_ignore_ascii_case(&proposal.path)
                })
            {
                return Err("invalid source bounds or conflicting batch requests");
            }
            requests.push(Request { bytes, proposal });
        }
        let batch = Self {
            session: session.into(),
            nonce: nonce.into(),
            profile: profile.into(),
            model: model.into(),
            policy,
            requests,
        };
        if batch.requests.len() != count || batch.encode() != text {
            return Err("incomplete or noncanonical batch manifest");
        }
        Ok(batch)
    }

    pub fn report(&self, digest: &str, results: &[Proposal]) -> Result<String, &'static str> {
        if results.len() != self.requests.len()
            || !is_digest(digest)
            || self
                .requests
                .iter()
                .zip(results)
                .any(|(request, result)| &request.proposal != result)
        {
            return Err("batch reports must match every authorized edit in manifest order");
        }
        let mut report = format!("{REPORT_VERSION}\t{digest}\n");
        for result in results {
            report.push_str(&result.encode());
        }
        Ok(report)
    }

    pub fn report_digest(report: &str) -> Result<&str, &'static str> {
        let header = report.lines().next().ok_or("missing report header")?;
        let (version, digest) = header.split_once('\t').ok_or("invalid report header")?;
        if version != REPORT_VERSION || !is_digest(digest) {
            return Err("invalid report batch digest");
        }
        Ok(digest)
    }

    #[allow(
        dead_code,
        reason = "The coordinator imports receipts while the companion only writes them."
    )]
    pub fn read_report(&self, digest: &str, report: &str) -> Result<Vec<Proposal>, &'static str> {
        if report.len() > MAX_RECEIPT {
            return Err("batch report exceeds its size limit");
        }
        let (_, payload) = report.split_once('\n').ok_or("missing report header")?;
        if Self::report_digest(report)? != digest {
            return Err("report belongs to a different batch");
        }
        let results: Vec<_> = payload
            .lines()
            .map(Proposal::parse)
            .collect::<Result<_, _>>()?;
        if self.report(digest, &results)? != report {
            return Err("incomplete or noncanonical batch report");
        }
        Ok(results)
    }
}
