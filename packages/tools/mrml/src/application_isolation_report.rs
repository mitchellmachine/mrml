//! Explain an existing application-isolation machine line without promoting it
//! to result, cleanup, or authorization evidence.

#[derive(Debug, Eq, PartialEq)]
struct AdmissionLine<'a> {
    backend: &'a str,
    system_generation: u64,
    policy_generation: u64,
}

fn parse(line: &str) -> Result<AdmissionLine<'_>, &'static str> {
    if line.len() > 512 || line.bytes().any(|byte| matches!(byte, b'\n' | b'\r')) {
        return Err("invalid application-isolation line");
    }
    let mut fields = line.split('|');
    if fields.next() != Some("application-isolation")
        || fields.next() != Some("status=PASS")
        || fields.next() != Some("scope=single-application")
    {
        return Err("unsupported application-isolation line");
    }
    let backend = fields
        .next()
        .and_then(|field| field.strip_prefix("backend="))
        .ok_or("missing application backend")?;
    if !matches!(backend, "kvm" | "whp") {
        return Err("unsupported application backend");
    }
    let number = |prefix: &str, value: Option<&str>| -> Result<u64, &'static str> {
        value
            .and_then(|value| value.strip_prefix(prefix))
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or("invalid application-isolation field")
    };
    let system_generation = number("system_generation=", fields.next())?;
    let policy_generation = number("policy_generation=", fields.next())?;
    let eligible = number("eligible=", fields.next())?;
    let microvm = number("microvm=", fields.next())?;
    let native_fallback = number("native_fallback=", fields.next())?;
    if fields.next().is_some()
        || system_generation == 0
        || policy_generation == 0
        || eligible != 1
        || microvm != 1
        || native_fallback != 0
    {
        return Err("inconsistent application-isolation line");
    }
    Ok(AdmissionLine {
        backend,
        system_generation,
        policy_generation,
    })
}

fn explain(line: &str) -> Result<String, &'static str> {
    let report = parse(line)?;
    Ok(format!(
        "Untrusted application-isolation diagnostic\nBackend: {}\nAdmission placement: reported PASS for one application (system generation {}, policy generation {})\nSigned application member: not reported\nRetained Storage file-version READ custody: not reported\nResult collection: not reported\nBacking retirement: not reported\nThis line does not authorize launch, publication, or backing reuse.\n",
        report.backend, report.system_generation, report.policy_generation
    ))
}

pub(super) fn validate_line(line: &str) -> Result<(), &'static str> {
    parse(line).map(|_| ())
}

pub(super) fn command(args: &[String]) -> Result<(), String> {
    let [line] = args else {
        return Err("usage: mrml explain-application-isolation MACHINE_LINE".into());
    };
    print!("{}", explain(line).map_err(str::to_owned)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KVM: &str = "application-isolation|status=PASS|scope=single-application|backend=kvm|system_generation=7|policy_generation=11|eligible=1|microvm=1|native_fallback=0";
    const WHP: &str = "application-isolation|status=PASS|scope=single-application|backend=whp|system_generation=7|policy_generation=11|eligible=1|microvm=1|native_fallback=0";

    #[test]
    fn accepted_admission_does_not_report_result_or_cleanup() {
        for line in [KVM, WHP] {
            let rendered = explain(line).unwrap();
            assert!(rendered.contains("Admission placement: reported PASS"));
            assert!(rendered.contains("Signed application member: not reported"));
            assert!(rendered.contains("Retained Storage file-version READ custody: not reported"));
            assert!(rendered.contains("Result collection: not reported"));
            assert!(rendered.contains("Backing retirement: not reported"));
            assert!(rendered.contains("does not authorize launch, publication, or backing reuse"));
        }
    }

    #[test]
    fn unknown_cleanup_cannot_be_promoted_by_extra_diagnostic_text() {
        assert!(explain(&format!("{KVM}|backing_retirement=confirmed")).is_err());
        assert!(explain(&KVM.replace("microvm=1", "microvm=0")).is_err());
    }

    #[test]
    fn examples_follow_both_runner_machine_formats() {
        let kvm_source = include_str!("../../vmm/kvm-run/src/main.rs");
        let whp_source = include_str!("../../vmm/whp-run/src/main.rs");
        for source in [kvm_source, whp_source] {
            assert!(
                source.contains(
                    "application-isolation|status=PASS|scope=single-application|backend="
                )
            );
            assert!(source.contains("|system_generation={}|policy_generation={}|eligible={}|microvm={}|native_fallback={}"));
        }
    }
}
