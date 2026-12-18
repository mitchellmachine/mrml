//! Disposable localhost PKI for the hosted HTTP test process.

use std::env;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const FIXTURE_ENV: &str = "MRML_CI_HTTP_LOCALHOST_FIXTURE";
const CONFIG: &str = r"
[req]
distinguished_name = dn
[dn]
[ca]
default_ca = fixture_ca
[fixture_ca]
database = index.txt
serial = serial
new_certs_dir = .
certificate = ca.pem
private_key = ca-key.pem
default_md = sha256
default_days = 1
policy = names
x509_extensions = localhost
[names]
commonName = supplied
[localhost]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost
";

fn report_phase(phase: &str) {
    let _ = writeln!(io::stderr().lock(), "localhost HTTP test fixture phase={phase}");
}

struct Fixture(PathBuf);

impl Fixture {
    fn create() -> Result<Self, Box<dyn std::error::Error>> {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::path::absolute(env::temp_dir())?
            .join(format!("mrml-http-localhost-{}-{stamp}", std::process::id()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            DirBuilder::new().mode(0o700).create(&path)?;
        }
        #[cfg(not(unix))]
        DirBuilder::new().create(&path)?;
        Ok(Self(path))
    }

    fn populate(&self, openssl: &OsStr) -> io::Result<()> {
        report_phase("write-provisioning-inputs");
        fs::write(self.0.join("fixture.cnf"), CONFIG)?;
        fs::write(self.0.join("index.txt"), "")?;
        fs::write(self.0.join("serial"), "01\n")?;
        self.openssl(openssl, "create-ca", &[
            "req", "-x509", "-batch", "-newkey", "rsa:2048", "-noenc", "-sha256",
            "-days", "1", "-set_serial", "0x1000", "-subj", "/CN=MRML localhost test CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", "ca-key.pem", "-out", "ca.pem",
        ])?;
        self.openssl(openssl, "create-leaf-request", &[
            "req", "-new", "-batch", "-newkey", "rsa:2048", "-noenc", "-sha256",
            "-subj", "/CN=localhost", "-keyout", "leaf-key.pem", "-out", "leaf.csr",
        ])?;
        self.openssl(openssl, "sign-leaf", &[
            "ca", "-config", "fixture.cnf", "-batch", "-notext", "-in", "leaf.csr",
            "-out", "leaf.pem",
        ])?;
        self.openssl(openssl, "encode-ca", &[
            "x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der",
        ])?;
        self.openssl(openssl, "encode-leaf", &[
            "x509", "-in", "leaf.pem", "-outform", "DER", "-out", "leaf.der",
        ])?;
        // The HTTP verifier expects SHA-256 CertID and an RSA/SHA-256 issuer
        // signature, with the responder identified by name and no embedded cert.
        self.openssl(openssl, "create-ocsp-staple", &[
            "ocsp", "-index", "index.txt", "-CA", "ca.pem", "-rsigner", "ca.pem",
            "-rkey", "ca-key.pem", "-rmd", "sha256", "-resp_no_certs", "-ndays", "1",
            "-no_nonce", "-sha256", "-issuer", "ca.pem", "-cert", "leaf.pem",
            "-respout", "staple.der",
        ])?;
        report_phase("remove-ca-key");
        fs::remove_file(self.0.join("ca-key.pem"))
    }

    fn openssl(&self, executable: &OsStr, phase: &str, args: &[&str]) -> io::Result<()> {
        report_phase(phase);
        let output = Command::new(executable)
            .current_dir(&self.0)
            .env("OPENSSL_CONF", "fixture.cnf")
            .args(args)
            .stdin(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "OpenSSL {} failed ({}): {}",
                args[0],
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        report_phase("cleanup");
        match fs::remove_dir_all(&self.0) {
            Ok(()) => report_phase("cleanup-complete"),
            Err(error) => eprintln!("could not remove disposable HTTP fixture: {error}"),
        }
    }
}

fn run() -> Result<bool, Box<dyn std::error::Error>> {
    let usage = "usage: http-localhost-fixture <suite|harness> <openssl> <test-command> [args...]";
    let mut args = env::args_os().skip(1);
    let mode = args.next().ok_or(usage)?;
    let openssl = args.next().ok_or(usage)?;
    let test = args.next().ok_or(usage)?;
    if mode != "suite" && mode != "harness" {
        return Err(usage.into());
    }

    if !Path::new(&openssl).is_absolute() {
        return Err("OpenSSL must be an absolute executable path".into());
    }

    report_phase("create-fixture-directory");
    let fixture = Fixture::create()?;
    fixture.populate(&openssl)?;
    let mut command = Command::new(test);
    command.args(args);
    if mode == "suite" {
        // The MRML runner installs the fixture solely in the HTTP test child.
        command.env(FIXTURE_ENV, &fixture.0);
    } else {
        command
            .env("MRML_HTTP_IPV6_FIXTURE", &fixture.0)
            .env("MRML_CA_BUNDLE", fixture.0.join("ca.pem"));
    }
    report_phase(if mode == "suite" { "suite-child" } else { "harness-child" });
    let success = command.status()?.success();
    report_phase(if success { "child-passed" } else { "child-failed" });
    Ok(success)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("localhost HTTP test fixture: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod phase_receipt_tests {
    const FIXTURE: &str = "localhost HTTP test fixture phase=";
    const SELECTOR_PREFIX: &str =
        "test ipv6_tests::direct_doq::owned_doq_retirement_leaves_an_independent_loopback_peer_available ... ";

    #[derive(Debug, PartialEq, Eq)]
    enum Outcome {
        Complete,
        Deadline,
        OtherFailure,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Cleanup {
        Started,
        Complete,
        Failed,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Exchange {
        query_sent: Option<bool>,
        reply_acknowledged: Option<bool>,
        h3_accepted: Option<bool>,
        response_sent: Option<bool>,
        outcome: Outcome,
    }

    #[derive(Debug, Default, PartialEq, Eq)]
    struct Receipt {
        first: Option<Exchange>,
        second: Option<Exchange>,
        child_passed: Option<bool>,
        cleanup: Option<Cleanup>,
    }

    fn field<'a>(record: &'a str, prefix: &str) -> Option<&'a str> {
        record.split("; ").find_map(|field| field.strip_prefix(prefix))
    }

    // The caller supplies the combined output of one exact local harness invocation.
    // The child result, exchange snapshots, and wrapper cleanup are independent.
    fn parse_receipt(log: &str) -> Option<Receipt> {
        parse_records(log.lines(), "harness-child")
    }

    fn parse_records<'a>(
        records: impl Iterator<Item = &'a str>,
        child_phase: &str,
    ) -> Option<Receipt> {
        let mut receipt = Receipt::default();
        let mut child_started = false;
        let mut first_started = false;
        let mut second_started = false;
        for line in records {
            if let Some(phase) = line.strip_prefix(FIXTURE) {
                match phase {
                    "create-fixture-directory" if child_started => return None,
                    "harness-child" | "suite-child" if child_started => return None,
                    phase if phase == child_phase => child_started = true,
                    "child-passed" if child_started => receipt.child_passed = Some(true),
                    "child-failed" if child_started => receipt.child_passed = Some(false),
                    "cleanup" if child_started => receipt.cleanup = Some(Cleanup::Started),
                    "cleanup-complete" if child_started => receipt.cleanup = Some(Cleanup::Complete),
                    _ => {}
                }
                continue;
            }
            if !child_started {
                continue;
            }
            if line.starts_with("could not remove disposable HTTP fixture: ") {
                receipt.cleanup = Some(Cleanup::Failed);
                continue;
            }
            let line = line.strip_prefix(SELECTOR_PREFIX).unwrap_or(line);
            let Some((label, record)) = line
                .strip_prefix("owned DoQ exchange=")
                .and_then(|line| line.split_once("; "))
            else {
                continue;
            };
            let (started, slot) = match label {
                "first" => (&mut first_started, &mut receipt.first),
                "second" => (&mut second_started, &mut receipt.second),
                _ => continue,
            };
            if record == "starting" {
                if *started || slot.is_some() {
                    return None;
                }
                *started = true;
                continue;
            }
            let outcome = match field(record, "routed DoQ fixture: ") {
                Some("Deadline") => Outcome::Deadline,
                Some(_) => Outcome::OtherFailure,
                None if record.ends_with("; complete") => Outcome::Complete,
                None => continue,
            };
            if slot.is_some() {
                return None;
            }
            let (h3_accepted, response_sent) = match field(record, "H3: ") {
                Some("accept not entered" | "accept entered") => (Some(false), Some(false)),
                Some("connection accepted" | "request checked") => (Some(true), Some(false)),
                Some("response sent") => (Some(true), Some(true)),
                _ => (None, None),
            };
            *slot = Some(Exchange {
                query_sent: match field(record, "HTTPS client: ") {
                    Some("query sent") => Some(true),
                    Some("query send failed") => Some(false),
                    _ => None,
                },
                reply_acknowledged: match field(record, "HTTPS: ") {
                    Some("reply acknowledged") => Some(true),
                    Some("query not received" | "query checked" | "reply sent") => Some(false),
                    _ => None,
                },
                h3_accepted,
                response_sent,
                outcome,
            });
        }
        child_started.then_some(receipt)
    }

    /// The retained hosted step covers the whole suite. HTTP component status, DoQ
    /// exchange evidence and suite status must remain separate.
    #[derive(Debug, PartialEq, Eq)]
    struct HostedReceipt {
        http_passed: Option<bool>,
        fixture: Receipt,
    }

    fn retained_payload(line: &str) -> &str {
        let Some((stamp, payload)) = line.split_once(' ') else {
            return line;
        };
        let stamp = stamp.as_bytes();
        if stamp.len() >= 20
            && stamp.get(4) == Some(&b'-')
            && stamp.get(7) == Some(&b'-')
            && stamp.get(10) == Some(&b'T')
            && stamp.get(13) == Some(&b':')
            && stamp.get(16) == Some(&b':')
            && stamp.last() == Some(&b'Z')
        {
            payload
        } else {
            line
        }
    }

    fn read_hosted_step(log: &str) -> Option<HostedReceipt> {
        const HTTP_COMPONENT: &str = "result|operation=test|component=org.mrml.library.http|";
        let mut suite_started = false;
        let mut http_started = false;
        let mut in_http = false;
        let mut http_passed = None;
        let mut duplicate_http = false;
        let records = log.lines().map(retained_payload).filter(|line| {
            if let Some(phase) = line.strip_prefix(FIXTURE) {
                if phase == "suite-child" {
                    suite_started = true;
                } else if matches!(phase, "child-passed" | "child-failed") {
                    in_http = false;
                }
                return true;
            }
            if !suite_started {
                return false;
            }
            if let Some((_, status)) = line.strip_prefix(HTTP_COMPONENT)
                .and_then(|rest| rest.rsplit_once("|status="))
            {
                match status {
                    "START" => {
                        duplicate_http |= http_started;
                        http_started = true;
                        in_http = true;
                    }
                    "PASS" | "FAIL" if in_http => {
                        http_passed = Some(status == "PASS");
                        in_http = false;
                    }
                    _ => {}
                }
                return false;
            }
            if line.starts_with("result|operation=test|") && line.ends_with("|status=START") {
                in_http = false;
            }
            in_http || line.starts_with("could not remove disposable HTTP fixture: ")
        });
        let fixture = parse_records(records, "suite-child")?;
        (!duplicate_http).then_some(HostedReceipt { http_passed, fixture })
    }

    #[test]
    fn retained_hosted_step_keeps_exchange_ids_and_cleanup_evidence() {
        let step = concat!(
            "2026-01-01T00:00:00.0000000Z localhost HTTP test fixture phase=create-fixture-directory\n",
            "2026-01-01T00:00:01.0000000Z localhost HTTP test fixture phase=suite-child\n",
            "2026-01-01T00:00:02.0000000Z result|operation=test|component=org.mrml.library.http|target=WINDOWS|compiler=upstream-rustc|builder=native-rustc|status=START\n",
            "2026-01-01T00:00:03.0000000Z ---- ipv6_tests::direct_doq::owned_doq_retirement_leaves_an_independent_loopback_peer_available stderr ----\n",
            "2026-01-01T00:00:04.0000000Z owned DoQ exchange=first; A client: query sent; HTTPS client: query sent; complete\n",
            "2026-01-01T00:00:05.0000000Z owned DoQ exchange=second; A client: query sent; HTTPS client: sending query; routed DoQ fixture: Deadline; HTTPS: query not received; H3: accept entered\n",
            "2026-01-01T00:00:06.0000000Z result|operation=test|component=org.mrml.library.http|target=WINDOWS|compiler=upstream-rustc|builder=native-rustc|status=FAIL\n",
            "2026-01-01T00:00:07.0000000Z localhost HTTP test fixture phase=child-failed\n",
        );
        let truncated = read_hosted_step(step).unwrap();
        assert_eq!(truncated.http_passed, Some(false));
        assert_eq!(truncated.fixture.child_passed, Some(false));
        let first = truncated.fixture.first.as_ref().unwrap();
        let second = truncated.fixture.second.as_ref().unwrap();
        assert_eq!((&first.outcome, first.query_sent), (&Outcome::Complete, Some(true)));
        assert_eq!((&second.outcome, second.query_sent), (&Outcome::Deadline, None));
        assert_eq!(second.reply_acknowledged, Some(false));
        assert_eq!(truncated.fixture.cleanup, None);

        let cleaned = format!(
            "{step}2026-01-01T00:00:08.0000000Z localhost HTTP test fixture phase=cleanup\n\
             2026-01-01T00:00:09.0000000Z localhost HTTP test fixture phase=cleanup-complete\n"
        );
        let mut expected = truncated;
        expected.fixture.cleanup = Some(Cleanup::Complete);
        assert_eq!(read_hosted_step(&cleaned), Some(expected));
    }

    #[test]
    fn retained_hosted_step_refuses_a_restarted_exchange_within_one_component() {
        let prefix = concat!(
            "localhost HTTP test fixture phase=suite-child\n",
            "result|operation=test|component=org.mrml.library.http|target=WINDOWS|compiler=upstream-rustc|builder=native-rustc|status=START\n",
            "owned DoQ exchange=first; starting\n",
            "owned DoQ exchange=first; A client: query sent; HTTPS client: query sent; complete\n",
        );
        let suffix = concat!(
            "owned DoQ exchange=second; starting\n",
            "owned DoQ exchange=second; A client: query sent; HTTPS client: query sent; complete\n",
            "result|operation=test|component=org.mrml.library.http|target=WINDOWS|compiler=upstream-rustc|builder=native-rustc|status=PASS\n",
            "localhost HTTP test fixture phase=child-passed\n",
            "localhost HTTP test fixture phase=cleanup-complete\n",
        );
        let healthy = read_hosted_step(&format!("{prefix}{suffix}")).unwrap();
        assert_eq!(healthy.http_passed, Some(true));
        assert_eq!(healthy.fixture.first.unwrap().query_sent, Some(true));
        assert_eq!(healthy.fixture.second.unwrap().query_sent, Some(true));

        // A partial concatenation retains the repeated start, but not a second
        // fixture boundary or a new completion for the first exchange.
        let combined = format!("{prefix}owned DoQ exchange=first; starting\n{suffix}");
        assert_eq!(read_hosted_step(&combined), None);
    }

    #[test]
    fn retained_hosted_step_keeps_suite_failure_outside_http_evidence() {
        let receipt = read_hosted_step(concat!(
            "localhost HTTP test fixture phase=suite-child\n",
            "result|operation=test|component=org.mrml.library.http|target=LINUX|compiler=upstream-rustc|builder=native-rustc|status=START\n",
            "test ipv6_tests::direct_doq::owned_doq_retirement_leaves_an_independent_loopback_peer_available ... ok\n",
            "result|operation=test|component=org.mrml.library.http|target=LINUX|compiler=upstream-rustc|builder=native-rustc|status=PASS\n",
            "result|operation=test|component=org.mrml.test.gitd-offline-intake|target=LINUX|compiler=upstream-rustc|builder=native-rustc|status=FAIL\n",
            "localhost HTTP test fixture phase=child-failed\n",
            "localhost HTTP test fixture phase=cleanup\n",
        )).unwrap();
        assert_eq!(receipt.http_passed, Some(true));
        assert_eq!(receipt.fixture.child_passed, Some(false));
        assert_eq!(receipt.fixture.first, None);
        assert_eq!(receipt.fixture.second, None);
        assert_eq!(receipt.fixture.cleanup, Some(Cleanup::Started));
    }

    #[test]
    fn retained_hosted_step_keeps_deadline_after_dns_ack_before_h3_accept() {
        let receipt = read_hosted_step(concat!(
            "localhost HTTP test fixture phase=suite-child\n",
            "result|operation=test|component=org.mrml.library.http|target=WINDOWS|compiler=upstream-rustc|builder=native-rustc|status=START\n",
            "owned DoQ exchange=first; starting\n",
            "owned DoQ exchange=first; A client: query sent; HTTPS client: query sent; ",
            "routed DoQ fixture: Deadline; resolver ready; AAAA client: connected; ",
            "registered DNS Initials: 3; authenticated DNS sessions 3/3; ",
            "A: reply acknowledged; AAAA: reply acknowledged; HTTPS: reply acknowledged; ",
            "H3: accept entered; route approvals: 1; resolver finished: true\n",
            "result|operation=test|component=org.mrml.library.http|target=WINDOWS|compiler=upstream-rustc|builder=native-rustc|status=FAIL\n",
            "localhost HTTP test fixture phase=child-failed\n",
            "localhost HTTP test fixture phase=cleanup\n",
            "localhost HTTP test fixture phase=cleanup-complete\n",
        )).unwrap();
        assert_eq!(receipt.http_passed, Some(false));
        assert_eq!(receipt.fixture.child_passed, Some(false));
        assert_eq!(receipt.fixture.cleanup, Some(Cleanup::Complete));
        assert_eq!(receipt.fixture.first, Some(Exchange {
            query_sent: Some(true),
            reply_acknowledged: Some(true),
            h3_accepted: Some(false),
            response_sent: Some(false),
            outcome: Outcome::Deadline,
        }));
        assert_eq!(receipt.fixture.second, None);
    }

    #[test]
    fn receipt_separates_query_send_reply_ack_deadline_and_cleanup() {
        let receipt = parse_receipt(concat!(
            "localhost HTTP test fixture phase=harness-child\n",
            "test ipv6_tests::direct_doq::owned_doq_retirement_leaves_an_independent_loopback_peer_available ... owned DoQ exchange=first; starting\n",
            "owned DoQ exchange=first; A client: query sent; HTTPS client: query sent; complete\n",
            "owned DoQ exchange=second; starting\n",
            "owned DoQ exchange=second; A client: query sent; HTTPS client: query sent; ",
            "routed DoQ fixture: Deadline; resolver ready; AAAA client: connected; ",
            "registered DNS Initials: 3; authenticated DNS sessions 3/3; ",
            "A: reply acknowledged; AAAA: reply acknowledged; HTTPS: reply acknowledged; ",
            "H3: request checked; route approvals: 1; resolver finished: true\n",
            "localhost HTTP test fixture phase=child-failed\n",
            "localhost HTTP test fixture phase=cleanup\n",
            "localhost HTTP test fixture phase=cleanup-complete\n",
        )).unwrap();
        assert_eq!(receipt.first, Some(Exchange {
            query_sent: Some(true), reply_acknowledged: None, h3_accepted: None, response_sent: None,
            outcome: Outcome::Complete,
        }));
        assert_eq!(receipt.second, Some(Exchange {
            query_sent: Some(true), reply_acknowledged: Some(true), h3_accepted: Some(true), response_sent: Some(false),
            outcome: Outcome::Deadline,
        }));
        assert_eq!(receipt.child_passed, Some(false));
        assert_eq!(receipt.cleanup, Some(Cleanup::Complete));
    }

    #[test]
    fn receipt_distinguishes_missing_evidence_from_explicit_failures() {
        let incomplete = parse_receipt(concat!(
            "localhost HTTP test fixture phase=harness-child\n",
            "owned DoQ exchange=first; starting\n",
        )).unwrap();
        assert_eq!(incomplete, Receipt::default());

        let failed = parse_receipt(concat!(
            "localhost HTTP test fixture phase=harness-child\n",
            "owned DoQ exchange=first; A client: query sent; HTTPS client: query send failed; ",
            "routed DoQ fixture: Deadline; HTTPS: query not received; H3: accept entered\n",
            "localhost HTTP test fixture phase=child-failed\n",
            "localhost HTTP test fixture phase=cleanup\n",
            "could not remove disposable HTTP fixture: synthetic error\n",
        )).unwrap();
        assert_eq!(failed.first, Some(Exchange {
            query_sent: Some(false), reply_acknowledged: Some(false), h3_accepted: Some(false), response_sent: Some(false),
            outcome: Outcome::Deadline,
        }));
        assert_eq!(failed.second, None);
        assert_eq!(failed.child_passed, Some(false));
        assert_eq!(failed.cleanup, Some(Cleanup::Failed));
    }

    #[test]
    fn receipt_refuses_to_merge_local_attempts() {
        assert_eq!(parse_receipt("owned DoQ exchange=second; HTTPS client: query sent; complete"), None);
        assert_eq!(parse_receipt(concat!(
            "localhost HTTP test fixture phase=harness-child\n",
            "owned DoQ exchange=first; HTTPS client: query sent; complete\n",
            "localhost HTTP test fixture phase=cleanup-complete\n",
            "localhost HTTP test fixture phase=create-fixture-directory\n",
            "localhost HTTP test fixture phase=harness-child\n",
        )), None);
    }
}
