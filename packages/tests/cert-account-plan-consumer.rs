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
const MAX_COMPARISON_BYTES: u64 = 256;

fn read_summary(success: bool, stdout: &[u8]) -> Result<(u64, u64), &'static str> {
    if !success {
        return Err("account plan inspection failed");
    }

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

fn inspect(mrml: &OsStr, request: &OsStr) -> Result<ExitCode, &'static str> {
    let output = Command::new(mrml)
        .args(["cert", "account-rollover-plan", "--request"])
        .arg(request)
        .args(["--output", "structured"])
        .output()
        .map_err(|_| "could not run account plan inspector")?;
    let (request, policy) = read_summary(output.status.success(), &output.stdout)?;
    println!("account-only plan inspected request_generation={request} policy_generation={policy}");
    Ok(ExitCode::SUCCESS)
}

fn read_comparison(stdout: &[u8]) -> Result<&str, &'static str> {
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
    Ok(line)
}

fn compare(mrml: &OsStr, reviewed: &OsStr, candidate: &OsStr) -> Result<ExitCode, &'static str> {
    let failed = "could not run account plan comparator";
    let mut child = Command::new(mrml)
        .args(["cert", "account-rollover-plan", "--compare"])
        .args([reviewed, candidate])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed)?;
    let mut stdout = Vec::new();
    let read = child.stdout.take().ok_or(failed).and_then(|pipe| {
        pipe.take(MAX_COMPARISON_BYTES + 1)
            .read_to_end(&mut stdout)
            .map_err(|_| "could not read account plan comparison")
    });
    let status = child.wait().map_err(|_| failed)?;
    if !status.success() {
        eprintln!("account plan comparison failed");
        let code = status.code().and_then(|code| u8::try_from(code).ok());
        return Ok(code.map_or(ExitCode::FAILURE, ExitCode::from));
    }
    if read? as u64 > MAX_COMPARISON_BYTES {
        return Err("account plan comparison record is too long");
    }
    println!("{}", read_comparison(&stdout)?);
    Ok(ExitCode::SUCCESS)
}

fn run() -> Result<ExitCode, &'static str> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [mrml, mode, reviewed, candidate] if mode == "--compare" => {
            compare(mrml, reviewed, candidate)
        }
        [mrml, request] => inspect(mrml, request),
        _ => Err("usage: cert-account-plan-consumer MRML (REQUEST | --compare REVIEWED CANDIDATE)"),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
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
        assert_eq!(read_summary(true, summary.as_bytes()), Ok((11, 7)));
        let windows = summary.replace('\n', "\r\n");
        assert_eq!(read_summary(true, windows.as_bytes()), Ok((11, 7)));
    }

    #[test]
    fn refuses_failed_command_even_with_a_valid_record() {
        assert_eq!(
            read_summary(false, sample().as_bytes()),
            Err("account plan inspection failed")
        );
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
            assert!(read_summary(true, record.as_bytes()).is_err());
        }
        assert!(read_summary(true, &[255]).is_err());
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
            Ok(IDENTICAL.trim_end())
        );
        let changed = IDENTICAL
            .replace(
                "canonical_bytes_identical=true",
                "canonical_bytes_identical=false",
            )
            .replace("payload_changed=false", "payload_changed=true")
            .replace('\n', "\r\n");
        assert_eq!(read_comparison(changed.as_bytes()), Ok(changed.trim_end()));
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
}
