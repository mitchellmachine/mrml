use std::{
    env,
    ffi::OsStr,
    io::Read,
    process::{Command, ExitCode, Stdio},
};

const ACCOUNT_PLAN_V1: &str = concat!(
    "cert-account-rollover-plan|version=1|operation=account-rollover",
    "|scope=account-only|certificate_renewal=out-of-scope|request_generation=",
);
const COMPARISON_FIELDS: [&str; 5] = [
    "canonical_bytes_identical=",
    "request_generation_changed=",
    "policy_generation_changed=",
    "owner_authorization_digest_changed=",
    "payload_changed=",
];
const MAX_REPORT_BYTES: u64 = 256;

fn read_summary(stdout: &[u8]) -> Result<(u64, u64), &'static str> {
    let malformed = "expected one version 1 account-only plan summary";
    let line = std::str::from_utf8(stdout)
        .map_err(|_| malformed)?
        .strip_suffix('\n')
        .ok_or(malformed)?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    let (request, policy) = line
        .strip_prefix(ACCOUNT_PLAN_V1)
        .and_then(|fields| fields.split_once("|policy_generation="))
        .ok_or(malformed)?;
    Ok((generation(request)?, generation(policy)?))
}

fn generation(value: &str) -> Result<u64, &'static str> {
    let invalid = "expected a positive canonical generation";
    if value.starts_with('0') || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid);
    }
    value.parse().map_err(|_| invalid)
}

fn inspect(mrml: &OsStr, request: &OsStr) -> Result<(), Failure> {
    let report = run_plan(
        plan_command(mrml)
            .arg("--request")
            .arg(request)
            .args(["--output", "structured"]),
        "account plan inspection failed",
    )?;
    let (request, policy) = read_summary(&report)?;
    println!("account-only plan inspected request_generation={request} policy_generation={policy}");
    Ok(())
}

fn read_comparison(stdout: &[u8]) -> Result<(&str, bool), &'static str> {
    let malformed = "expected one account-rollover comparison record";
    let line = std::str::from_utf8(stdout)
        .map_err(|_| malformed)?
        .strip_suffix('\n')
        .ok_or(malformed)?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    let fields = line
        .strip_prefix("comparison=account-rollover ")
        .ok_or(malformed)?;
    let mut fields = fields.split(' ');
    let mut flags = [false; COMPARISON_FIELDS.len()];
    for (name, flag) in COMPARISON_FIELDS.into_iter().zip(&mut flags) {
        *flag = match fields.next().and_then(|field| field.strip_prefix(name)) {
            Some("true") => true,
            Some("false") => false,
            _ => return Err(malformed),
        };
    }
    let [identical, changes @ ..] = flags;
    let any_change = changes.into_iter().any(|changed| changed);
    if fields.next().is_some() || identical == any_change {
        return Err(malformed);
    }
    Ok((line, identical))
}

struct Failure {
    message: &'static str,
    code: ExitCode,
}

impl From<&'static str> for Failure {
    fn from(message: &'static str) -> Self {
        Self {
            message,
            code: ExitCode::FAILURE,
        }
    }
}

fn plan_command(mrml: &OsStr) -> Command {
    let mut command = Command::new(mrml);
    command.args(["cert", "account-rollover-plan"]);
    command
}

fn run_plan(command: &mut Command, failed: &'static str) -> Result<Vec<u8>, Failure> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed)?;
    let mut stdout = Vec::new();
    let read = child.stdout.take().ok_or(failed).and_then(|pipe| {
        pipe.take(MAX_REPORT_BYTES + 1)
            .read_to_end(&mut stdout)
            .map_err(|_| "could not read account plan report")
    });
    let status = child.wait().map_err(|_| failed)?;
    if !status.success() {
        let code = status.code().and_then(|code| u8::try_from(code).ok());
        return Err(Failure {
            message: failed,
            code: code.map_or(ExitCode::FAILURE, ExitCode::from),
        });
    }
    if read? as u64 > MAX_REPORT_BYTES {
        return Err("account plan report is too long".into());
    }
    Ok(stdout)
}

fn compare(mrml: &OsStr, reviewed: &OsStr, candidate: &OsStr) -> Result<Vec<u8>, Failure> {
    run_plan(
        plan_command(mrml).arg("--compare").args([reviewed, candidate]),
        "account plan comparison failed",
    )
}

struct Pin<'a> {
    request: &'a str,
    policy: &'a str,
    digest: &'a OsStr,
}

impl<'a> Pin<'a> {
    fn parse(request: &'a OsStr, policy: &'a OsStr, digest: &'a OsStr) -> Result<Self, &'static str> {
        let request = request.to_str().ok_or("invalid saved request generation")?;
        let policy = policy.to_str().ok_or("invalid saved policy generation")?;
        generation(request)?;
        generation(policy)?;
        let digest_text = digest.to_str().ok_or("invalid saved SHA-256")?;
        if digest_text.len() != 64
            || !digest_text
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("invalid saved SHA-256");
        }
        Ok(Self {
            request,
            policy,
            digest,
        })
    }

    fn check_report(&self, stdout: &[u8]) -> Result<(), &'static str> {
        let expected = (generation(self.request)?, generation(self.policy)?);
        if read_summary(stdout)? != expected {
            return Err("preflight report generations differ from the saved review");
        }
        Ok(())
    }
}

fn pinned_preflight(
    mrml: &OsStr,
    path: &OsStr,
    pin: &Pin<'_>,
    failed: &'static str,
) -> Result<(), Failure> {
    let report = run_plan(
        plan_command(mrml)
            .arg("--preflight")
            .arg(path)
            .args(["--expected-request-generation", pin.request])
            .args(["--expected-policy-generation", pin.policy])
            .arg("--expected-digest")
            .arg(pin.digest)
            .args(["--output", "structured"]),
        failed,
    )?;
    pin.check_report(&report)?;
    Ok(())
}

fn review(mrml: &OsStr, reviewed: &OsStr, candidate: &OsStr, pin: Pin<'_>) -> Result<(), Failure> {
    pinned_preflight(
        mrml,
        reviewed,
        &pin,
        "reviewed account plan preflight failed",
    )?;
    let report = compare(mrml, reviewed, candidate)?;
    let (_, identical) = read_comparison(&report)?;
    if !identical {
        return Err(Failure {
            message: "candidate differs from the reviewed account plan",
            code: ExitCode::from(2),
        });
    }
    pinned_preflight(
        mrml,
        candidate,
        &pin,
        "candidate account plan preflight failed",
    )?;
    println!("offline account plan matches saved review");
    Ok(())
}

fn run() -> Result<(), Failure> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [mrml, mode, reviewed, candidate] if mode == "--compare" => {
            let report = compare(mrml, reviewed, candidate)?;
            println!("{}", read_comparison(&report)?.0);
            Ok(())
        }
        [mrml, mode, reviewed, candidate, request, policy, digest] if mode == "--review" => {
            review(mrml, reviewed, candidate, Pin::parse(request, policy, digest)?)
        }
        [mrml, request] => inspect(mrml, request),
        _ => Err(concat!(
            "usage: cert-account-plan-consumer MRML (REQUEST | --compare REVIEWED CANDIDATE",
            " | --review REVIEWED CANDIDATE REQUEST_GENERATION POLICY_GENERATION SHA256)",
        ).into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", error.message);
            error.code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> String {
        format!("{ACCOUNT_PLAN_V1}11|policy_generation=7\n")
    }

    #[test]
    fn accepts_version_one_account_plan() {
        let summary = sample();
        assert_eq!(read_summary(summary.as_bytes()), Ok((11, 7)));
        let windows = summary.replace('\n', "\r\n");
        assert_eq!(read_summary(windows.as_bytes()), Ok((11, 7)));
    }

    #[test]
    fn refuses_output_outside_the_version_one_schema() {
        let summary = sample();
        let rejected = [
            String::new(),
            summary.replace("version=1", "version=2"),
            summary.replace("scope=account-only", "scope=certificate"),
            summary.replace("operation=account-rollover", "operation=identity-renew"),
            summary.replace("certificate_renewal=out-of-scope", "certificate_renewal=scheduled"),
            summary.replace("|policy_generation=7", ""),
            summary.replace("|policy_generation=7", "|policy_generation=7|policy_generation=7"),
            summary.replace("|policy_generation=7", "|policy_generation=7|extra=1"),
            summary.replace("request_generation=11", "request_generation=0"),
            summary.replace("request_generation=11", "request_generation=011"),
            summary.replace("request_generation=11", "request_generation=18446744073709551616"),
            summary.trim_end().to_owned(),
            format!("{summary}{summary}"),
        ];
        for record in rejected {
            assert!(read_summary(record.as_bytes()).is_err());
        }
        assert!(read_summary(&[255]).is_err());
    }

    const IDENTICAL: &str = concat!(
        "comparison=account-rollover canonical_bytes_identical=true ",
        "request_generation_changed=false policy_generation_changed=false ",
        "owner_authorization_digest_changed=false payload_changed=false\n",
    );

    #[test]
    fn reads_identical_and_changed_comparisons() {
        assert_eq!(
            read_comparison(IDENTICAL.as_bytes()),
            Ok((IDENTICAL.trim_end(), true))
        );
        let changed = IDENTICAL
            .replace(
                "canonical_bytes_identical=true",
                "canonical_bytes_identical=false",
            )
            .replace("payload_changed=false", "payload_changed=true")
            .replace('\n', "\r\n");
        assert_eq!(
            read_comparison(changed.as_bytes()),
            Ok((changed.trim_end(), false))
        );
    }

    #[test]
    fn refuses_unexpected_comparison_records() {
        let invalid = [
            String::new(),
            IDENTICAL.trim_end().to_owned(),
            format!("{IDENTICAL}{IDENTICAL}"),
            IDENTICAL.replace("account-rollover", "identity-renew"),
            IDENTICAL.replace(" policy_generation_changed=false", ""),
            IDENTICAL.replace("payload_changed=false", "payload_changed=0"),
            IDENTICAL.replace("payload_changed=false", "payload_changed=true"),
            IDENTICAL.replace(
                "canonical_bytes_identical=true",
                "canonical_bytes_identical=false",
            ),
            IDENTICAL.replace('\n', " extra=false\n"),
        ];
        for record in invalid {
            assert!(read_comparison(record.as_bytes()).is_err());
        }
        assert!(read_comparison(&[255]).is_err());
    }

    #[test]
    fn pinned_review_checks_report_generations_and_pin_spelling() {
        let digest = "1a".repeat(32);
        let pin = Pin::parse(OsStr::new("11"), OsStr::new("7"), OsStr::new(&digest)).unwrap();
        assert_eq!(pin.check_report(sample().as_bytes()), Ok(()));
        let wrong = sample().replace("policy_generation=7", "policy_generation=8");
        assert_eq!(
            pin.check_report(wrong.as_bytes()),
            Err("preflight report generations differ from the saved review")
        );
        assert!(Pin::parse(OsStr::new("11"), OsStr::new("7"), OsStr::new("")).is_err());
        assert!(Pin::parse(OsStr::new("011"), OsStr::new("7"), OsStr::new(&digest)).is_err());
    }
}
