//! Bounded, provider-independent scheduling for owner-authored review plans.
extern crate alloc;

use alloc::{string::String, vec, vec::Vec};

pub const MAX_PLAN: usize = 32768;
pub const MAX_STEPS: usize = 16;
pub const MAX_WORKERS: usize = 4;
pub const MAX_ATTEMPTS: u8 = 3;

pub struct Step {
    pub id: String,
    pub needs: Vec<usize>,
    pub source: String,
    pub request: String,
}

pub fn valid_id(text: &str) -> bool {
    text.len() <= 32
        && text.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !matches!(text, "con" | "prn" | "aux" | "nul")
        && !(text.len() == 4
            && (text.starts_with("com") || text.starts_with("lpt"))
            && text.as_bytes()[3].is_ascii_digit())
}

fn valid_source(source: &str) -> bool {
    (source == "README.md"
        || (source.starts_with("docs/") && source.ends_with(".md"))
        || (source.starts_with("packages/") && source.ends_with(".rs")))
        && source.len() <= 180
        && source.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with('.')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && !matches!(
                    part.split('.')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .as_str(),
                    "con"
                        | "prn"
                        | "aux"
                        | "nul"
                        | "com0"
                        | "com1"
                        | "com2"
                        | "com3"
                        | "com4"
                        | "com5"
                        | "com6"
                        | "com7"
                        | "com8"
                        | "com9"
                        | "lpt0"
                        | "lpt1"
                        | "lpt2"
                        | "lpt3"
                        | "lpt4"
                        | "lpt5"
                        | "lpt6"
                        | "lpt7"
                        | "lpt8"
                        | "lpt9"
                )
        })
}

pub const MAX_LITERAL: usize = 1024;

pub struct EditPlan {
    pub steps: Vec<Step>,
    pub edits: Vec<LiteralEdit>,
}

pub struct LiteralEdit {
    pub expected: String,
    pub replacement: String,
    pub previous: Option<usize>,
}

pub fn parse_plan(text: &str) -> Result<Vec<Step>, &'static str> {
    parse(text, "mrml-agent-plan-v1", false).map(|plan| plan.steps)
}

pub fn parse_edit_plan(text: &str) -> Result<EditPlan, &'static str> {
    parse(text, "mrml-agent-edit-plan-v1", true)
}

fn plain_literal(text: &str) -> bool {
    text.len() <= MAX_LITERAL
        && !text.chars().any(|character| {
            character.is_control()
                || matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

fn parse(text: &str, version: &str, edit_plan: bool) -> Result<EditPlan, &'static str> {
    let mut lines = text.lines();
    if text.len() > MAX_PLAN || lines.next() != Some(version) {
        return Err("unexpected plan version or plan exceeds 32768 bytes");
    }
    let rows: Vec<_> = lines
        .filter(|line| !line.is_empty())
        .take(MAX_STEPS + 1)
        .collect();
    if rows.is_empty() || rows.len() > MAX_STEPS {
        return Err("plan must contain 1 to 16 steps");
    }
    let mut steps: Vec<Step> = Vec::new();
    let mut dependencies = Vec::new();
    let mut edits = Vec::new();
    for row in rows {
        let fields: Vec<_> = row.split('\t').take(6).collect();
        let (id, deps, source, request) = match fields.as_slice() {
            &[id, deps, source, request] if !edit_plan => {
                if request.trim().is_empty()
                    || request.len() > 2048
                    || request.chars().any(char::is_control)
                {
                    return Err("expected a nonempty plain-text request up to 2048 bytes");
                }
                (id, deps, source, request)
            }
            &[id, deps, source, expected, replacement] if edit_plan => {
                if expected.is_empty()
                    || expected == replacement
                    || !plain_literal(expected)
                    || !plain_literal(replacement)
                {
                    return Err(
                        "expected one distinct plain-text literal replacement up to 1024 bytes per side",
                    );
                }
                edits.push(LiteralEdit {
                    expected: expected.into(),
                    replacement: replacement.into(),
                    previous: None,
                });
                (id, deps, source, "")
            }
            _ if edit_plan => return Err("each edit step requires five tab-separated fields"),
            _ => return Err("each step requires four tab-separated fields"),
        };
        if !valid_id(id) || steps.iter().any(|step| step.id == id) {
            return Err("invalid or duplicate step ID");
        }
        if !valid_source(source) {
            return Err("expected a repository README, docs Markdown or packages Rust path");
        }
        steps.push(Step {
            id: id.into(),
            needs: Vec::new(),
            source: source.into(),
            request: request.into(),
        });
        dependencies.push(deps);
    }
    for (index, deps) in dependencies.into_iter().enumerate() {
        if deps == "-" {
            continue;
        }
        for dep in deps.split(',') {
            let Some(other) = steps.iter().position(|step| step.id == dep) else {
                return Err("unknown dependency");
            };
            if other == index
                || steps[index].needs.contains(&other)
                || steps[index].needs.len() == MAX_WORKERS
            {
                return Err("a step accepts up to four distinct other steps as dependencies");
            }
            steps[index].needs.push(other);
        }
    }

    let mut ancestors = vec![0u32; steps.len()];
    for _ in 0..steps.len() {
        for (index, step) in steps.iter().enumerate() {
            for &parent in &step.needs {
                ancestors[index] |= (1 << parent) | ancestors[parent];
            }
        }
    }
    for (index, step) in steps.iter().enumerate() {
        if ancestors[index] & (1 << index) != 0 {
            return Err("dependency cycle");
        }
        if !edit_plan {
            for previous in 0..index {
                if step.source.eq_ignore_ascii_case(&steps[previous].source)
                    && ancestors[index] & (1 << previous) == 0
                    && ancestors[previous] & (1 << index) == 0
                {
                    return Err("steps sharing a source must be ordered by dependencies");
                }
            }
        }
    }
    if edit_plan {
        serialize_paths(&mut steps, &mut edits)?;
    }
    Ok(EditPlan { steps, edits })
}

fn serialize_paths(steps: &mut [Step], edits: &mut [LiteralEdit]) -> Result<(), &'static str> {
    let mut visited = 0u32;
    let mut order: Vec<usize> = Vec::with_capacity(steps.len());
    while order.len() < steps.len() {
        let index = steps
            .iter()
            .enumerate()
            .position(|(index, step)| {
                visited & (1 << index) == 0
                    && step.needs.iter().all(|&need| visited & (1 << need) != 0)
            })
            .ok_or("dependency cycle")?;
        let source = &steps[index].source;
        if let Some(previous) = order
            .iter()
            .rev()
            .copied()
            .find(|&previous| source.eq_ignore_ascii_case(&steps[previous].source))
        {
            if *source != steps[previous].source {
                return Err("use one exact spelling for each edit path");
            }
            edits[index].previous = Some(previous);
            if !steps[index].needs.contains(&previous) {
                steps[index].needs.push(previous);
            }
        }
        visited |= 1 << index;
        order.push(index);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Queued,
    Running,
    AwaitingReport,
    Interrupted,
    Failed,
    Done,
}

impl Phase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::AwaitingReport => "awaiting-report",
            Self::Interrupted => "interrupted",
            Self::Failed => "failed",
            Self::Done => "completed",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [
            Self::Queued,
            Self::Running,
            Self::AwaitingReport,
            Self::Interrupted,
            Self::Failed,
            Self::Done,
        ]
        .into_iter()
        .find(|phase| phase.as_str() == text)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Job {
    pub phase: Phase,
    pub attempt: u8,
}

impl Default for Job {
    fn default() -> Self {
        Self {
            phase: Phase::Queued,
            attempt: 0,
        }
    }
}

impl Job {
    pub fn start(&mut self, phase: Phase) -> Result<(), &'static str> {
        if self.phase != Phase::Queued
            || !matches!(phase, Phase::Running | Phase::AwaitingReport)
            || self.attempt >= MAX_ATTEMPTS
        {
            return Err("step cannot start in its current state");
        }
        self.phase = phase;
        self.attempt += 1;
        Ok(())
    }

    pub fn retry(&mut self) -> Result<(), &'static str> {
        if !matches!(
            self.phase,
            Phase::Failed | Phase::Interrupted | Phase::AwaitingReport
        ) || self.attempt >= MAX_ATTEMPTS
        {
            return Err("step cannot be retried");
        }
        self.phase = Phase::Queued;
        Ok(())
    }

    pub fn accepts_report(self, attempt: u8) -> bool {
        self.phase == Phase::AwaitingReport && self.attempt == attempt
    }
}

pub fn ready(step: &Step, jobs: &[Job]) -> bool {
    step.needs
        .iter()
        .all(|&index| jobs.get(index).is_some_and(|job| job.phase == Phase::Done))
}

pub fn runnable(steps: &[Step], jobs: &[Job]) -> Vec<usize> {
    jobs.iter()
        .zip(steps)
        .enumerate()
        .filter(|(_, (job, step))| job.phase == Phase::Queued && ready(step, jobs))
        .map(|(index, _)| index)
        .take(MAX_WORKERS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_steps_run_before_their_dependent() {
        let steps = parse_plan(concat!(
            "mrml-agent-plan-v1\n",
            "join\ta,b\tREADME.md\tSummarize\n",
            "a\t-\tdocs/A.md\tReview A\n",
            "b\t-\tdocs/B.md\tReview B\n",
        ))
        .unwrap();
        let mut jobs = vec![Job::default(); steps.len()];
        assert_eq!(runnable(&steps, &jobs), [1, 2]);
        jobs[1].phase = Phase::Done;
        assert_eq!(runnable(&steps, &jobs), [2]);
        jobs[2].phase = Phase::Done;
        assert_eq!(runnable(&steps, &jobs), [0]);
    }

    #[test]
    fn conflict_and_cycles_fail_before_scheduling() {
        for body in [
            "a\t-\tdocs/A.md\tReview\nb\t-\tdocs/a.md\tCompare\n",
            "a\tb\tdocs/A.md\tReview\nb\ta\tdocs/B.md\tCompare\n",
            "a\t-\tdocs/../outside.md\tReview\n",
            "a\t-\tdocs/aux.md\tReview\n",
            "a\t-\tdocs/example.md:hidden.md\tReview\n",
        ] {
            let plan = alloc::format!("mrml-agent-plan-v1\n{body}");
            assert!(parse_plan(&plan).is_err());
        }
        assert!(
            parse_plan("mrml-agent-plan-v1\na\t-\tdocs/A.md\tReview\nb\ta\tdocs/A.md\tCompare\n")
                .is_ok()
        );
    }

    #[test]
    fn retry_never_accepts_an_old_report() {
        let mut job = Job::default();
        job.start(Phase::AwaitingReport).unwrap();
        assert!(job.accepts_report(1));
        job.retry().unwrap();
        assert!(!job.accepts_report(1));
        job.start(Phase::AwaitingReport).unwrap();
        assert!(!job.accepts_report(1));
        assert!(job.accepts_report(2));
        job.phase = Phase::Done;
        assert!(job.retry().is_err());
    }
}

#[cfg(test)]
mod edit_tests {
    use super::*;

    #[test]
    fn edit_path_order_respects_dependencies_and_retains_parallel_other_paths() {
        let plan = parse_edit_plan(concat!(
            "mrml-agent-edit-plan-v1\n",
            "last\tfirst\tdocs/A.md\tB\tC\n",
            "other\t-\tREADME.md\tOne\tTwo\n",
            "first\t-\tdocs/A.md\tA\tB\n",
            "after\t-\tdocs/A.md\tC\tD\n",
        ))
        .unwrap();
        assert_eq!(
            plan.edits
                .iter()
                .map(|edit| edit.previous)
                .collect::<Vec<_>>(),
            [Some(2), None, None, Some(0)]
        );
        assert_eq!(plan.steps[3].needs, [0]);
        let mut jobs = vec![Job::default(); plan.steps.len()];
        assert_eq!(runnable(&plan.steps, &jobs), [1, 2]);
        jobs[2].phase = Phase::Done;
        assert_eq!(runnable(&plan.steps, &jobs), [0, 1]);
    }

    #[test]
    fn edit_plan_refuses_case_aliases_and_ambiguous_authority() {
        let plan = "mrml-agent-edit-plan-v1\none\t-\tdocs/A.md\tA\tB\ntwo\t-\tdocs/a.md\tB\tC\n";
        assert!(parse_edit_plan(plan).is_err());
        for fields in [
            "one\t-\tdocs/../../foo.md\tA\tB",
            "one\t-\tdocs/A.md\t\tB",
            "one\t-\tdocs/A.md\tA\tA",
            "one\t-\tdocs/A.md\tA\tB\tunexpected",
        ] {
            let plan = alloc::format!("mrml-agent-edit-plan-v1\n{fields}\n");
            assert!(parse_edit_plan(&plan).is_err());
        }
        assert!(parse_edit_plan("mrml-agent-edit-plan-v1\none\t-\tdocs/A.md\tA\t\n").is_ok());
    }
}
