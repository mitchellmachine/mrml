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
