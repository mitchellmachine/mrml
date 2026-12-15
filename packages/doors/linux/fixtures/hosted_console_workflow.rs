//! Bounded policy for the local hosted startup-to-result example.

use core::num::NonZeroUsize;
use mrml_doors_linux::{
    LinuxTermination, LinuxWaitStatus,
    console::{
        ConsoleCancellation, ConsoleDrive, ConsoleTerminalState, ConsoleWriteFinish,
        ConsoleWriteState, HostedConsoleLifecycle,
    },
    descriptor::WriteByteCount,
    input::ConsoleReadState,
    startup::{HostedStartupRequest, StartupArgumentTable},
};

#[derive(Debug, Eq, PartialEq)]
pub(super) enum WorkflowResult {
    Completed(LinuxTermination),
    Cancelled(ConsoleCancellation),
}

pub(super) struct HostedWorkflow<'session, 'read_input, 'write_input> {
    pub(super) table: StartupArgumentTable,
    pub(super) console: HostedConsoleLifecycle<'session, 'read_input, 'write_input>,
}

impl<'session, 'read_input, 'write_input> HostedWorkflow<'session, 'read_input, 'write_input> {
    pub(super) fn prepare(
        request: &HostedStartupRequest,
        startup_window: &[u8],
        console: HostedConsoleLifecycle<'session, 'read_input, 'write_input>,
    ) -> Result<Self, HostedConsoleLifecycle<'session, 'read_input, 'write_input>> {
        match request.argument_table(startup_window, 0) {
            Some(table) => Ok(Self { table, console }),
            None => Err(console),
        }
    }

    /// Drives at most the given number of steps after the caller closes input.
    ///
    /// This example cancels if the drive budget ends before observed EOF.
    /// A writer refusal or missing terminal observation returns the workflow
    /// intact for retry. Finished output is not driven on retry.
    pub(super) fn finish(
        mut self,
        drive_limit: NonZeroUsize,
        mut write: impl FnMut(&[u8]) -> Option<WriteByteCount>,
        observe_wait: impl FnOnce() -> Option<LinuxWaitStatus>,
    ) -> Result<WorkflowResult, Self> {
        if self.console.read_status() != ConsoleReadState::Closed {
            return Err(self);
        }

        if self.console.write_status().state != ConsoleWriteState::Finished {
            for _ in 0..drive_limit.get() {
                match self.console.drive_write(&mut write) {
                    Ok(ConsoleDrive::Progress(_) | ConsoleDrive::WouldBlock) => {}
                    Ok(ConsoleDrive::Eof) => {
                        if self.console.finish_write() != ConsoleWriteFinish::Finished {
                            return Err(self);
                        }
                        break;
                    }
                    Err(_) => return Err(self),
                }
            }
        }

        match self.console.terminal_status() {
            ConsoleTerminalState::PendingDrain => {
                return self
                    .console
                    .cancel()
                    .map(WorkflowResult::Cancelled)
                    .map_err(|console| Self {
                        console,
                        table: self.table,
                    });
            }
            ConsoleTerminalState::AwaitingObservation => {
                if self.console.observe_terminal(observe_wait).is_err() {
                    return Err(self);
                }
            }
            ConsoleTerminalState::Completed(_) => {}
        }

        self.console
            .into_completion()
            .map(WorkflowResult::Completed)
            .map_err(|console| Self {
                console,
                table: self.table,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_doors_linux::{
        console::ConsoleSession,
        input::{ConsoleReadClose, ConsoleReadSession, FiniteInput},
    };

    #[test]
    fn startup_and_open_input_refusals_keep_the_same_console_for_retry() {
        let request = HostedStartupRequest::new(&[], &[], b"/").unwrap();
        let metadata = [0x5a; 24];
        let mut input = FiniteInput::new(b"");
        let mut output = FiniteInput::new(b"");
        let mut scratch = [0; 1];
        let console = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut input),
            ConsoleSession::new(&mut output, &mut scratch).unwrap(),
        );
        let console = match HostedWorkflow::prepare(&request, &metadata[..23], console) {
            Err(console) => console,
            Ok(_) => panic!("short startup window was admitted"),
        };
        assert_eq!(
            console.terminal_status(),
            ConsoleTerminalState::PendingDrain
        );

        let workflow = HostedWorkflow::prepare(&request, &metadata, console)
            .unwrap_or_else(|_| panic!("exact startup window was refused"));
        let mut workflow = match workflow.finish(
            NonZeroUsize::MIN,
            |_| panic!("open input must not drive output"),
            || panic!("open input must not observe wait"),
        ) {
            Err(workflow) => workflow,
            Ok(_) => panic!("open input unexpectedly finalized"),
        };
        assert_eq!(workflow.console.read_status(), ConsoleReadState::Open);
        assert_eq!(workflow.console.close_read(), ConsoleReadClose::Closed);
        let receipt = workflow.finish(
            NonZeroUsize::MIN,
            |_| panic!("empty output must not invoke the sink"),
            || LinuxWaitStatus::from_raw(0),
        );
        assert!(matches!(
            receipt,
            Ok(WorkflowResult::Completed(LinuxTermination::Exited(0)))
        ));
        assert!(metadata == [0x5a; 24]);
    }

    #[test]
    fn refused_writer_and_missing_wait_retry_without_reopening_finished_output() {
        let request = HostedStartupRequest::new(&[], &[], b"/").unwrap();
        let mut input = FiniteInput::new(b"");
        let mut output = FiniteInput::new(b"ok");
        let mut scratch = [0; 2];
        let console = HostedConsoleLifecycle::new(
            ConsoleReadSession::new(&mut input),
            ConsoleSession::new(&mut output, &mut scratch).unwrap(),
        );
        let mut workflow = HostedWorkflow::prepare(&request, &[0; 24], console)
            .unwrap_or_else(|_| panic!("exact startup window was refused"));
        assert_eq!(workflow.console.close_read(), ConsoleReadClose::Closed);
        let workflow = match workflow.finish(
            NonZeroUsize::MIN,
            |_| None,
            || panic!("refused write must not observe wait"),
        ) {
            Err(workflow) => workflow,
            Ok(_) => panic!("writer refusal unexpectedly finalized"),
        };
        assert_eq!(workflow.console.write_status().pending_bytes, 2);

        let mut sink = [0; 2];
        let workflow = match workflow.finish(
            NonZeroUsize::new(2).unwrap(),
            |bytes| {
                sink.copy_from_slice(bytes);
                WriteByteCount::new(2)
            },
            || None,
        ) {
            Err(workflow) => workflow,
            Ok(_) => panic!("missing wait unexpectedly finalized"),
        };
        assert!(sink == *b"ok");
        assert_eq!(
            workflow.console.terminal_status(),
            ConsoleTerminalState::AwaitingObservation
        );
        let expected = LinuxWaitStatus::from_raw(15).unwrap();
        let receipt = workflow.finish(
            NonZeroUsize::MIN,
            |_| panic!("wait retry must not reopen finished output"),
            || Some(expected),
        );
        assert!(matches!((receipt, expected), (
            Ok(WorkflowResult::Completed(actual)), LinuxWaitStatus::Terminated(expected)
        ) if actual == expected));
        assert!(sink == *b"ok");
    }
}
