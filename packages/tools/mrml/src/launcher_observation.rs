//! Opt-in interpretation of copied hosted observations. This issues no authority.

use crate::{application_isolation_report, arch_guest};

fn summarize(preflight: &str, admission: &str, result: &str) -> Result<String, String> {
    let observed = arch_guest::observe_preflight_line(preflight)?;
    application_isolation_report::validate_line(admission).map_err(str::to_owned)?;
    let payload = if observed.contains("|reported_payload=checked_accept|") {
        "reported_accept"
    } else if observed.contains("|reported_payload=checked_refusal|") {
        "reported_refusal"
    } else if observed.contains("|reported_payload=incomplete|") {
        "incomplete"
    } else {
        return Err("unsupported preflight observation".into());
    };
    if result.len() > 256 || result.bytes().any(|b| matches!(b, b'\r' | b'\n')) {
        return Err("invalid hosted result observation".into());
    }
    let mut fields = result.split(' ');
    let ingress = fields.next().and_then(|s| s.strip_prefix("ingress="));
    let collection = fields.next().and_then(|s| s.strip_prefix("result="));
    if fields.next() != Some("backing=unknown")
        || fields.next() != Some("installed_admission=not_checked")
        || fields.next() != Some("hardware=not_checked")
        || fields.next().is_some()
    {
        return Err("unsupported hosted result observation".into());
    }
    let (route, collection) = match (ingress, collection) {
        (Some("Open"), Some("Receiving")) => ("open", "receiving"),
        (Some("Open"), Some("AwaitingValidation")) => ("open", "awaiting_validation"),
        (Some("Open"), Some("Unavailable")) => ("open", "unavailable"),
        (Some("Closed"), Some("AwaitingValidation")) => ("closed", "awaiting_validation"),
        (Some("Closed"), Some("Validated")) => ("closed", "validated"),
        (Some("Closed"), Some("Unavailable")) => ("closed", "unavailable"),
        _ => return Err("inconsistent hosted result observation".into()),
    };
    Ok(format!(
        "launcher_observation|preflight={payload}|admission=reported_placement_pass|route={route}|result={collection}|association=unverified|cleanup=not_checked|backing=unknown|installed_admission=not_checked|hardware=not_checked|report_trust=untrusted"
    ))
}

pub(super) fn command(args: &[String]) -> Result<(), String> {
    let [preflight, admission, result] = args else {
        return Err("usage: mrml summarize-launcher-observations PREFLIGHT_LINE ADMISSION_LINE RESULT_LINE".into());
    };
    println!("{}", summarize(preflight, admission, result)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCEPT: &str = "arch_guest_preflight|media=checked_accept initrd=checked_accept kernel=checked_accept layout=checked_accept owner_generation=not_checked native_startup=not_checked";
    const REFUSE: &str = "arch_guest_preflight|media=checked_accept initrd=checked_refusal kernel=not_checked layout=not_checked owner_generation=not_checked native_startup=not_checked";
    const INCOMPLETE: &str = "arch_guest_preflight|media=checked_accept initrd=not_checked kernel=not_checked layout=not_checked owner_generation=not_checked native_startup=not_checked";
    const ADMISSION: &str = "application-isolation|status=PASS|scope=single-application|backend=kvm|system_generation=7|policy_generation=11|eligible=1|microvm=1|native_fallback=0";
    const OTHER_ADMISSION: &str = "application-isolation|status=PASS|scope=single-application|backend=kvm|system_generation=8|policy_generation=11|eligible=1|microvm=1|native_fallback=0";
    const VALID: &str = "ingress=Closed result=Validated backing=unknown installed_admission=not_checked hardware=not_checked";
    const MISSING: &str = "ingress=Closed result=Unavailable backing=unknown installed_admission=not_checked hardware=not_checked";

    #[test]
    fn hosted_summary_keeps_refusal_incomplete_and_native_cleanup_unverified() {
        for (preflight, result, expected) in [
            (REFUSE, MISSING, "preflight=reported_refusal"),
            (INCOMPLETE, MISSING, "preflight=incomplete"),
            (ACCEPT, VALID, "preflight=reported_accept"),
        ] {
            let line = summarize(preflight, ADMISSION, result).unwrap();
            assert!(line.contains(expected));
            assert!(line.contains("|association=unverified|cleanup=not_checked|backing=unknown|installed_admission=not_checked|hardware=not_checked|report_trust=untrusted"));
        }
        // The preflight report has no invocation identity, and the result
        // readout has no generation. Neither an operator-paired record nor a
        // different hosted generation can be promoted to a matched launch.
        for admission in [ADMISSION, OTHER_ADMISSION] {
            let line = summarize(ACCEPT, admission, VALID).unwrap();
            assert!(line.contains("|association=unverified|"));
            assert!(!line.contains("association=matched"));
        }
        assert!(summarize(ACCEPT, ADMISSION, "ingress=Open result=Validated backing=unknown installed_admission=not_checked hardware=not_checked").is_err());
        assert!(summarize(ACCEPT, ADMISSION, "ingress=Closed result=Validated backing=confirmed installed_admission=not_checked hardware=not_checked").is_err());
        assert!(summarize(ACCEPT, "application-isolation|status=PASS", VALID).is_err());
    }

    #[test]
    fn captured_result_requires_one_complete_exact_row() {
        let line = summarize(ACCEPT, ADMISSION, VALID).unwrap();
        assert!(line.contains("|route=closed|result=validated|association=unverified|"));

        for capture in [
            format!("{VALID}\n{MISSING}"),
            format!("{VALID}\r\n"),
            format!("{VALID} receipt=confirmed"),
            VALID.strip_suffix(" hardware=not_checked").unwrap().to_owned(),
        ] {
            assert!(summarize(ACCEPT, ADMISSION, &capture).is_err());
        }
        // A copied row has no capture-length or owning-invocation proof. A
        // complete-looking prefix of a lost capture remains untrusted.
    }
}
