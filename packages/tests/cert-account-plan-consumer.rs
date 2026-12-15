use std::{
    env,
    process::{Command, ExitCode},
};

const ACCOUNT_PLAN_V1: &str = concat!(
    "cert-account-rollover-plan|version=1|operation=account-rollover",
    "|scope=account-only|certificate_renewal=out-of-scope|request_generation=",
);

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

fn run() -> Result<(), &'static str> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [mrml, request] = args.as_slice() else {
        return Err("usage: cert-account-plan-consumer MRML REQUEST");
    };
    let output = Command::new(mrml)
        .args(["cert", "account-rollover-plan", "--request"])
        .arg(request)
        .args(["--output", "structured"])
        .output()
        .map_err(|_| "could not run account plan inspector")?;
    let (request, policy) = read_summary(output.status.success(), &output.stdout)?;
    println!("account-only plan inspected request_generation={request} policy_generation={policy}");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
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
}
