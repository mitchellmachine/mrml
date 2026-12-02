//! Optional Arch integration test with BRLTTY's actual AT-SPI screen driver.
//! The parent supplies a read-only filesystem, private runtime, display, bus and PID namespace.
use std::{
    env, fs,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const TEST: &str = "brltty_check::public_terminal_edit";
const RUNTIME: &str = "/tmp/mrml-reader";
const LOG: &str = "/tmp/mrml-reader/reader.log";

struct Process(Child);
impl Process {
    fn start(command: &mut Command) -> Result<Self> {
        Ok(Self(command.spawn()?))
    }
    fn wait(&mut self, seconds: u64) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        while Instant::now() < deadline {
            if let Some(status) = self.0.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!("fixture process exited {status}").into())
                };
            }
            thread::sleep(Duration::from_millis(40));
        }
        Err("fixture process timed out".into())
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn required_path(name: &str) -> Result<PathBuf> {
    Ok(fs::canonicalize(env::var_os(name).ok_or_else(|| {
        format!("set {name} to the local signed fixture path")
    })?)?)
}
fn wait_for(description: &str, mut ready: impl FnMut() -> Result<bool>) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(12);
    while Instant::now() < end {
        if ready()? {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(40));
    }
    Err(format!("timed out waiting for {description}").into())
}
fn reader_log() -> Result<String> {
    let mut log = String::new();
    fs::File::open(LOG)?.take(131073).read_to_string(&mut log)?;
    if log.len() >= 131072 {
        return Err("BRLTTY diagnostic bound exceeded".into());
    }
    Ok(log)
}
fn private_session(exe: &Path, image: &Path, key: &Path) -> Result<()> {
    let mut command = Command::new("bwrap");
    command
        .args([
            "--die-with-parent",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--dev-bind",
            "/dev/kvm",
            "/dev/kvm",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/var/lib/brltty",
            "--unshare-net",
            "--unshare-pid",
            "--proc",
            "/proc",
            "--perms",
            "0700",
            "--dir",
            RUNTIME,
            "--unsetenv",
            "DISPLAY",
            "--unsetenv",
            "WAYLAND_DISPLAY",
            "--unsetenv",
            "DBUS_SESSION_BUS_ADDRESS",
            "--unsetenv",
            "AT_SPI_BUS_ADDRESS",
            "--unsetenv",
            "NO_AT_BRIDGE",
            "--setenv",
            "XDG_RUNTIME_DIR",
            RUNTIME,
            "--setenv",
            "XDG_CONFIG_HOME",
            "/tmp/mrml-reader/config",
            "--setenv",
            "XDG_CACHE_HOME",
            "/tmp/mrml-reader/cache",
            "--setenv",
            "XDG_DATA_HOME",
            "/tmp/mrml-reader/data",
            "--setenv",
            "LC_ALL",
            "C",
            "--setenv",
            "GSETTINGS_BACKEND",
            "memory",
            "--setenv",
            "GDK_BACKEND",
            "broadway",
            "--setenv",
            "BROADWAY_DISPLAY",
            ":8",
            "--setenv",
            "GTK_MODULES",
            "gail:atk-bridge",
            "--setenv",
            "MRML_BRLTTY_FIXTURE_WORKER",
            "1",
            "--",
            "dbus-run-session",
            "--",
        ])
        .arg(exe)
        .args(["--ignored", "--exact", TEST, "--nocapture"])
        .env("MRML_DESKTOP_TEST_IMAGE", image)
        .env("MRML_DESKTOP_TEST_PUBLIC_KEY", key);
    Process::start(&mut command)?.wait(55)
}
fn worker(exe: &Path, image: &Path, key: &Path) -> Result<()> {
    if env::var("XDG_RUNTIME_DIR").as_deref() != Ok(RUNTIME)
        || env::var_os("DISPLAY").is_some()
        || Path::new("/dev/input").exists()
        || Path::new("/dev/snd").exists()
    {
        return Err("expected a private device-isolated fixture".into());
    }
    for d in ["cache", "config", "data"] {
        fs::create_dir(Path::new(RUNTIME).join(d))?;
    }
    let socket = "/tmp/mrml-reader/client.sock";
    let _display = Process::start(
        Command::new("broadwayd")
            .args(["-u", socket, ":8"])
            .stdout(Stdio::null()),
    )?;
    wait_for("private Broadway socket", || Ok(Path::new(socket).exists()))?;
    let log = fs::File::create_new(LOG)?;
    let mut reader = Process::start(
        Command::new("bwrap")
            .args([
                "--die-with-parent",
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--bind",
                RUNTIME,
                RUNTIME,
                "--",
                "prlimit",
                "--fsize=131072:131072",
                "--",
                "brltty",
                "-n",
                "-e",
                "-N",
                "-f",
                "/dev/null",
                "-F",
                "/dev/null",
                "-b",
                "no",
                "-s",
                "no",
                "-x",
                "a2",
                "-U",
                RUNTIME,
                "-W",
                RUNTIME,
                "-P",
                "/tmp/mrml-reader/brltty.pid",
                "-l",
                "info,scrdrv",
            ])
            .stderr(Stdio::from(log))
            .stdout(Stdio::null()),
    )?;
    wait_for("BRLTTY AT-SPI driver", || {
        if reader.0.try_wait()?.is_some() {
            return Err("BRLTTY exited during startup".into());
        }
        Ok(reader_log()?.contains("Screen Driver: a2 [AtSpi2]"))
    })?;
    let launcher = exe.with_file_name("mrml-desktop-vmm");
    Process::start(
        Command::new(launcher)
            .arg(image)
            .arg(key)
            .args(["--reader", "--check"])
            .stdin(Stdio::null())
            .stdout(Stdio::null()),
    )?
    .wait(25)?;
    wait_for(
        "BRLTTY focus, public insertion and independent history read",
        || {
            let log = reader_log()?;
            let lower = log.to_ascii_lowercase();
            if lower.contains("cedar") || lower.contains("statuz") {
                return Err("private editing data reached BRLTTY".into());
            }
            Ok(log.contains("state changed focus to role terminal")
                && log.contains("screen driver: 'Shell ready'")
                && log.contains("screen driver: 'Shell ready\nPrivate output'")
                && log.lines().collect::<Vec<_>>().windows(2).any(|lines| {
                    lines[0].contains("screen driver: new term ")
                        && lines[0].ends_with(" with text Shell ready")
                        && lines[1] == "Private output"
                }))
        },
    )?;
    println!("BRLTTY AT-SPI passed terminal focus, public insertion, redaction and history review");
    Ok(())
}

#[test]
#[ignore = "requires signed local desktop fixture, KVM, BRLTTY, GTK Broadway and bwrap"]
fn public_terminal_edit() -> Result<()> {
    if fs::metadata("/proc/self")?.uid() == 0 {
        return Err(io::Error::other(
            "run the BRLTTY fixture as an unprivileged user with KVM access",
        )
        .into());
    }
    let image = required_path("MRML_DESKTOP_TEST_IMAGE")?;
    let key = required_path("MRML_DESKTOP_TEST_PUBLIC_KEY")?;
    let exe = env::current_exe()?;
    if env::var_os("MRML_BRLTTY_FIXTURE_WORKER").is_some() {
        worker(&exe, &image, &key)
    } else {
        private_session(&exe, &image, &key)
    }
}
