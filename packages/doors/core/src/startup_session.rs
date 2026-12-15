//! Session-owned Windows startup data for the hosted process fixture.

use crate::{
    ConsoleFixture, FixtureError, FixtureStartError, STD_OUTPUT_HANDLE,
    current_directory::{CurrentDirectory, CurrentDirectoryError, MAX_CURRENT_DIRECTORY_UNITS},
    hosted::{HostedConsole, STD_ERROR_HANDLE},
    hosted_startup::{EnvironmentBlock, EnvironmentBlockError, MAX_ENVIRONMENT_UNITS},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupSessionError {
    Environment(EnvironmentBlockError),
    CurrentDirectory(CurrentDirectoryError),
    Process(FixtureStartError),
}

/// Nonblocking observation of a hosted session's first modeled exit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitObservation {
    /// The caller has not supplied an exit.
    Pending,
    /// The first observation of the exact supplied DWORD.
    Exited(u32),
    /// The exit was previously observed through this session.
    AlreadyObserved,
}

/// Failure to retire this session's owner-local capture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureRetirementError {
    PendingExit,
    AlreadyRetired,
}

/// Status of any backing outside this hosted fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalBackingStatus {
    Unverified,
}

/// The exact output prefixes and retained modeled exit from one local session.
///
/// Its read-only streams borrow their original caller-supplied buffers. This
/// capture carries no receipt for installed backing or guest retirement.
#[derive(Debug)]
pub struct RetiredCapture<'a> {
    stdout: &'a [u8],
    stderr: Option<&'a [u8]>,
    exit_status: u32,
}

impl<'a> RetiredCapture<'a> {
    pub fn stdout(&self) -> &'a [u8] {
        self.stdout
    }

    /// The exact stderr prefix if a separate stderr buffer was granted.
    pub fn stderr(&self) -> Option<&'a [u8]> {
        self.stderr
    }

    pub fn exit_status(&self) -> u32 {
        self.exit_status
    }

    pub fn external_backing(&self) -> ExternalBackingStatus {
        ExternalBackingStatus::Unverified
    }

    /// Consumes the borrowed capture and retains only counts and the modeled exit.
    ///
    /// The caller can keep the summary while reusing the original buffers once
    /// the startup session and other borrows have ended.
    pub fn into_summary(self) -> TerminalSummary {
        TerminalSummary {
            stdout_bytes: self.stdout.len(),
            stderr_bytes: self.stderr.map(<[u8]>::len),
            exit_status: self.exit_status,
        }
    }
}

/// The byte counts and modeled exit from a retired hosted capture.
///
/// This value carries no output data or borrowing lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TerminalSummary {
    stdout_bytes: usize,
    stderr_bytes: Option<usize>,
    exit_status: u32,
}

impl TerminalSummary {
    pub fn stdout_bytes(&self) -> usize {
        self.stdout_bytes
    }

    /// The accepted stderr count, including zero if a grant was present and empty.
    pub fn stderr_bytes(&self) -> Option<usize> {
        self.stderr_bytes
    }

    pub fn exit_status(&self) -> u32 {
        self.exit_status
    }

    pub fn external_backing(&self) -> ExternalBackingStatus {
        ExternalBackingStatus::Unverified
    }
}

/// An in-memory process fixture with an immutable, independently owned startup snapshot.
///
/// The arguments, environment, and directory come from explicit caller inputs.
/// The optional output buffers stay separately borrowed from the caller.
pub struct StartupSession<'a> {
    console: HostedConsole<'a>,
    environment: [u16; MAX_ENVIRONMENT_UNITS],
    environment_len: usize,
    directory: [u16; MAX_CURRENT_DIRECTORY_UNITS],
    directory_len: usize,
    exit_observed: bool,
    capture_retired: bool,
}

impl<'a> StartupSession<'a> {
    pub fn start(
        command_line: &[u16],
        environment: &[u16],
        directory: &[u16],
        stdout: Option<&'a mut [u8]>,
    ) -> Result<Self, StartupSessionError> {
        Self::start_with_outputs(command_line, environment, directory, stdout, None)
    }

    /// Starts with a separate caller-owned stderr buffer.
    ///
    /// Stdout can be omitted. Each lent buffer has its own capacity even when
    /// one is empty. The process view keeps the original guest selectors.
    pub fn start_with_stderr(
        command_line: &[u16],
        environment: &[u16],
        directory: &[u16],
        stdout: Option<&'a mut [u8]>,
        stderr: &'a mut [u8],
    ) -> Result<Self, StartupSessionError> {
        Self::start_with_outputs(command_line, environment, directory, stdout, Some(stderr))
    }

    fn start_with_outputs(
        command_line: &[u16],
        environment: &[u16],
        directory: &[u16],
        stdout: Option<&'a mut [u8]>,
        stderr: Option<&'a mut [u8]>,
    ) -> Result<Self, StartupSessionError> {
        EnvironmentBlock::parse(environment).map_err(StartupSessionError::Environment)?;
        CurrentDirectory::parse(directory).map_err(StartupSessionError::CurrentDirectory)?;
        let process = ConsoleFixture::with_command_line(stdout, command_line)
            .map_err(StartupSessionError::Process)?;
        let console = HostedConsole::with_fixture(process, stderr)
            .map_err(|error| StartupSessionError::Process(FixtureStartError::Fixture(error)))?;

        let mut snapshot = Self {
            console,
            environment: [0; MAX_ENVIRONMENT_UNITS],
            environment_len: environment.len(),
            directory: [0; MAX_CURRENT_DIRECTORY_UNITS],
            directory_len: directory.len(),
            exit_observed: false,
            capture_retired: false,
        };
        snapshot.environment[..environment.len()].copy_from_slice(environment);
        snapshot.directory[..directory.len()].copy_from_slice(directory);
        Ok(snapshot)
    }

    /// A validated, immutable view into this session's environment snapshot.
    pub fn environment(&self) -> EnvironmentBlock<'_> {
        EnvironmentBlock::parse(&self.environment[..self.environment_len])
            .expect("immutable, validated startup environment")
    }

    /// A validated, immutable view into this session's directory snapshot.
    pub fn current_directory(&self) -> CurrentDirectory<'_> {
        CurrentDirectory::parse(&self.directory[..self.directory_len])
            .expect("immutable, validated startup directory")
    }

    /// Observes the existing parsed arguments, captured bytes, and modeled terminal state.
    pub fn process(&self) -> &ConsoleFixture<'a> {
        self.console.process()
    }

    /// Writes through this session's own explicitly supplied stdout grant.
    pub fn write_stdout(&mut self, bytes: &[u8]) -> Result<usize, FixtureError> {
        self.console.write_stdout(bytes)
    }

    /// Writes the longest prefix that fits this session's granted stdout buffer.
    ///
    /// The caller keeps the unwritten suffix. A full capture accepts zero bytes.
    /// This uses the same stdout grant and exit checks as [Self::write_stdout].
    pub fn write_stdout_prefix(&mut self, bytes: &[u8]) -> Result<usize, FixtureError> {
        let handle = self.console.get_std_handle(STD_OUTPUT_HANDLE)?;
        self.console.write_prefix(handle, bytes)
    }

    /// Writes the longest prefix that fits this session's separate stderr grant.
    ///
    /// The caller keeps any unwritten suffix. Without stderr this returns
    /// [FixtureError::UnsupportedSelector], as in the hosted stream adapter.
    pub fn write_stderr_prefix(&mut self, bytes: &[u8]) -> Result<usize, FixtureError> {
        let handle = self.console.get_std_handle(STD_ERROR_HANDLE)?;
        self.console.write_prefix(handle, bytes)
    }

    /// Observes the session's modeled exit once, without blocking.
    ///
    /// This leaves the process's retained exit status and captured output intact.
    pub fn observe_exit(&mut self) -> ExitObservation {
        let Some(status) = self.console.exit_status() else {
            return ExitObservation::Pending;
        };
        if self.exit_observed {
            return ExitObservation::AlreadyObserved;
        }
        self.exit_observed = true;
        ExitObservation::Exited(status)
    }

    /// Takes the exact local capture once, after the caller supplies an exit.
    ///
    /// The session detaches both output grants and retains the modeled status.
    /// Wait observation is independent and can occur before or after this call.
    pub fn retire_capture(&mut self) -> Result<RetiredCapture<'a>, CaptureRetirementError> {
        let status = self
            .console
            .exit_status()
            .ok_or(CaptureRetirementError::PendingExit)?;
        if self.capture_retired {
            return Err(CaptureRetirementError::AlreadyRetired);
        }
        let (stdout, stderr) = self.console.take_output_captures();
        self.capture_retired = true;
        Ok(RetiredCapture {
            stdout,
            stderr,
            exit_status: status,
        })
    }

    pub fn exit_process(&mut self, status: u32) -> Result<(), FixtureError> {
        self.console.exit_process(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::current_directory::DirectoryRead;

    #[test]
    fn stream_error_and_low_and_high_exit_values_stay_distinct_through_capture() {
        use crate::hosted::{HostedConsole, HostedWriteStatusError};

        let mut peer_output = [0; 1];
        let peer = HostedConsole::new(Some(&mut peer_output), None).unwrap();
        let foreign = peer.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        let mut stream_output = [0; 1];
        let mut stream = HostedConsole::new(Some(&mut stream_output), None).unwrap();
        let stream_error = stream.write_prefix_with_status(foreign, b"x").unwrap_err();

        assert_eq!(stream_error, HostedWriteStatusError::InvalidHandle);
        assert_eq!(stream_error.win32_code(), Some(6));
        assert!(peer.stdout().is_empty());
        assert!(stream.stdout().is_empty());

        let args = [65, 0];
        let env = [0, 0];
        let cwd = [81, 58, 92, 0];
        let mut low_output = [0; 2];
        let mut high_output = [0; 2];
        let mut low = StartupSession::start(&args, &env, &cwd, Some(&mut low_output)).unwrap();
        let mut high = StartupSession::start(&args, &env, &cwd, Some(&mut high_output)).unwrap();

        assert_eq!(low.write_stdout(b"low"), Err(FixtureError::OutputLimit));
        assert_eq!(low.write_stdout(b"lo"), Ok(2));
        assert_eq!(high.write_stdout(b"h"), Ok(1));
        low.exit_process(6).unwrap();
        let low_capture = low.retire_capture().unwrap();
        assert_eq!(low_capture.stdout(), b"lo");
        assert_eq!(low_capture.exit_status(), 6);
        assert_eq!(low.observe_exit(), ExitObservation::Exited(6));
        assert_eq!(high.observe_exit(), ExitObservation::Pending);
        assert_eq!(high.write_stdout(b"i"), Ok(1));
        high.exit_process(0x8000_0006).unwrap();
        assert_eq!(high.observe_exit(), ExitObservation::Exited(0x8000_0006));
        let high_capture = high.retire_capture().unwrap();

        assert_eq!(high_capture.stdout(), b"hi");
        assert_eq!(high_capture.exit_status(), 0x8000_0006);
        assert_eq!(
            low_capture.external_backing(),
            ExternalBackingStatus::Unverified
        );
        assert_eq!(
            high_capture.external_backing(),
            ExternalBackingStatus::Unverified
        );
        assert_eq!(low.process().exit_status(), Some(6));
        assert_eq!(high.process().exit_status(), Some(0x8000_0006));
        assert!(matches!(
            low.retire_capture(),
            Err(CaptureRetirementError::AlreadyRetired)
        ));
        assert!(matches!(
            high.retire_capture(),
            Err(CaptureRetirementError::AlreadyRetired)
        ));
        assert_eq!(stream_error.win32_code(), Some(6));
    }

    #[test]
    fn retires_only_the_exact_capture_and_keeps_unobserved_exit() {
        let mut stdout = [b'.'; 8];
        let mut session =
            StartupSession::start(&[65, 0], &[0, 0], &[81, 58, 92, 0], Some(&mut stdout)).unwrap();
        assert_eq!(session.write_stdout(b"ok"), Ok(2));
        assert!(matches!(
            session.retire_capture(),
            Err(CaptureRetirementError::PendingExit)
        ));
        assert_eq!(session.process().output(), b"ok");
        assert_eq!(session.observe_exit(), ExitObservation::Pending);

        session.exit_process(0xffff_ffff).unwrap();
        let retired = session.retire_capture().unwrap();
        assert_eq!(retired.stdout(), b"ok");
        assert_eq!(retired.exit_status(), 0xffff_ffff);
        assert_eq!(
            retired.external_backing(),
            ExternalBackingStatus::Unverified
        );
        assert!(session.process().output().is_empty());
        assert_eq!(session.process().exit_status(), Some(0xffff_ffff));
        assert_eq!(session.observe_exit(), ExitObservation::Exited(0xffff_ffff));
        assert!(matches!(
            session.retire_capture(),
            Err(CaptureRetirementError::AlreadyRetired)
        ));
        assert_eq!(session.write_stdout(b"late"), Err(FixtureError::Exited));
        assert_eq!(retired.stdout(), b"ok");
        assert_eq!(stdout, *b"ok......");
    }

    #[test]
    fn can_retire_without_an_output_grant_after_observing_exit() {
        let mut session = StartupSession::start(&[65, 0], &[0, 0], &[81, 58, 92, 0], None).unwrap();
        assert_eq!(
            session.write_stdout(b"no"),
            Err(FixtureError::ConsoleNotGranted)
        );
        session.exit_process(0).unwrap();
        assert_eq!(session.observe_exit(), ExitObservation::Exited(0));
        let retired = session.retire_capture().unwrap();
        assert!(retired.stdout().is_empty());
        assert_eq!(retired.exit_status(), 0);
        assert_eq!(
            retired.external_backing(),
            ExternalBackingStatus::Unverified
        );
        assert_eq!(session.observe_exit(), ExitObservation::AlreadyObserved);
        assert!(matches!(
            session.retire_capture(),
            Err(CaptureRetirementError::AlreadyRetired)
        ));
    }

    #[test]
    fn observes_each_modeled_exit_once_without_reserving_a_dword() {
        for status in [0, 259, u32::MAX] {
            let mut session =
                StartupSession::start(&[65, 0], &[0, 0], &[81, 58, 92, 0], None).unwrap();

            assert_eq!(session.observe_exit(), ExitObservation::Pending);
            assert_eq!(session.observe_exit(), ExitObservation::Pending);
            assert_eq!(
                session.write_stdout(b"no"),
                Err(FixtureError::ConsoleNotGranted)
            );
            assert_eq!(session.observe_exit(), ExitObservation::Pending);

            session.exit_process(status).unwrap();
            assert_eq!(session.exit_process(1), Err(FixtureError::Exited));
            assert_eq!(session.observe_exit(), ExitObservation::Exited(status));
            assert_eq!(session.observe_exit(), ExitObservation::AlreadyObserved);
            assert_eq!(session.process().exit_status(), Some(status));
            assert_eq!(session.write_stdout(b"late"), Err(FixtureError::Exited));
            assert!(session.process().output().is_empty());
        }
    }

    #[test]
    fn snapshots_exact_startup_units_without_a_stdout_grant() {
        let mut arguments = [65, 32, 34, 34, 0];
        let mut environment = [65, 61, 0xd83c, 0xdf3f, 0, 0];
        let mut directory = [81, 58, 92, 0];
        let mut session =
            StartupSession::start(&arguments, &environment, &directory, None).unwrap();

        arguments.fill(0);
        environment.fill(0);
        directory.fill(0);

        let mut output = [0xffff; 5];
        assert_eq!(
            session.current_directory().read_into(&mut output),
            DirectoryRead::Written(3)
        );
        assert_eq!(output, [81, 58, 92, 0, 0xffff]);
        assert_eq!(
            session.environment().value("a"),
            Some(&[0xd83c, 0xdf3f][..])
        );
        let args = session.process().command_line().unwrap();
        assert_eq!(args.raw_units(), &[65, 32, 34, 34, 0]);
        assert_eq!(args.args().nth(1), Some(&[][..]));
        assert_eq!(
            session.write_stdout(b"no"),
            Err(FixtureError::ConsoleNotGranted)
        );
        assert!(session.process().output().is_empty());

        session.exit_process(0xffff_ffff).unwrap();
        assert_eq!(session.process().exit_status(), Some(0xffff_ffff));
        assert_eq!(session.write_stdout(b"no"), Err(FixtureError::Exited));
    }

    #[test]
    fn rejects_invalid_startup_before_touching_stdout() {
        let mut output = [0xee; 2];
        let command_line = [65, 0];
        let environment = [0, 0];
        let directory = [81, 58, 92, 0];
        assert!(matches!(
            StartupSession::start(&command_line, &[0], &directory, Some(&mut output)),
            Err(StartupSessionError::Environment(
                EnvironmentBlockError::MissingTerminator
            ))
        ));
        assert!(matches!(
            StartupSession::start(&command_line, &environment, &[81, 0], Some(&mut output)),
            Err(StartupSessionError::CurrentDirectory(
                CurrentDirectoryError::UnsupportedPath
            ))
        ));
        assert!(matches!(
            StartupSession::start(&[65], &environment, &directory, Some(&mut output)),
            Err(StartupSessionError::Process(
                FixtureStartError::CommandLine(_)
            ))
        ));
        assert_eq!(output, [0xee; 2]);
    }
}
