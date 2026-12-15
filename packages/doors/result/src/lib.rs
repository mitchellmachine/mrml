//! Bounded, instance-bound console and termination results for Windows compatibility.

#![no_std]
#![forbid(unsafe_code)]

pub mod launch_plan;

use mrml_doors_common::console_bytes::{self, MAX_CONSOLE_BYTES};
use mrml_kernel::{
    ApplicationMicrovmEndpoint, IsolationAdmissionTable, RetiredApplicationMicrovm,
    RoutedIsolationApplication,
};
pub use mrml_windows_compat::GuestResultEvent;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsoleBudget(usize);

impl ConsoleBudget {
    pub const fn new(bytes: usize) -> Option<Self> {
        if bytes <= MAX_CONSOLE_BYTES {
            Some(Self(bytes))
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResultRefusal {
    WrongInstance,
    InactiveAdmission,
    OutOfOrder,
    EmptyOutput,
    OutputLimit,
    AfterTermination,
    Rejected,
    IngressOpen,
    IngressClosed,
    WrongRetirement,
    MissingTermination,
    Finished,
}

/// Progress of the collector's local result validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResultState {
    /// The collector is accepting records and has yet to receive an exit.
    Receiving,
    /// An exit is staged. Validation still requires closed ingress and exact guest teardown.
    AwaitingValidation,
    /// The one successful validation call returned the local result to its caller.
    Validated,
    /// This collector can no longer yield a result.
    Unavailable,
}

/// The collector's local ingress closure observation. Closure does not imply
/// guest teardown, projection retirement, or publication eligibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResultIngressState {
    Open,
    Closed,
}

#[derive(Clone, Copy)]
enum Records {
    Receiving,
    Terminated(u32),
    Rejected,
}

#[derive(Clone, Copy)]
enum Phase {
    Open(Records),
    Closed(Records),
    Validated,
    FinishedWithoutResult,
}

/// Consumes the supervisor's unique route for one admitted application.
/// The adapter keeps the authoritative admission table and submits records
/// only through the capability bound to the actual source endpoint.
pub struct ApplicationResultCollector {
    route: RoutedIsolationApplication<ApplicationMicrovmEndpoint>,
    phase: Phase,
    budget: ConsoleBudget,
    next_sequence: u32,
    stdout: [u8; MAX_CONSOLE_BYTES],
    stdout_len: usize,
}

impl ApplicationResultCollector {
    pub fn new(
        route: RoutedIsolationApplication<ApplicationMicrovmEndpoint>,
        budget: ConsoleBudget,
    ) -> Self {
        Self {
            route,
            phase: Phase::Open(Records::Receiving),
            budget,
            next_sequence: 0,
            stdout: [0; MAX_CONSOLE_BYTES],
            stdout_len: 0,
        }
    }

    pub const fn endpoint(&self) -> ApplicationMicrovmEndpoint {
        *self.route.endpoint()
    }

    /// Observes collection progress without reading records or consuming validation.
    pub const fn state(&self) -> ResultState {
        match self.phase {
            Phase::Open(Records::Receiving) => ResultState::Receiving,
            Phase::Open(Records::Terminated(_)) | Phase::Closed(Records::Terminated(_)) => {
                ResultState::AwaitingValidation
            }
            Phase::Validated => ResultState::Validated,
            Phase::Open(Records::Rejected)
            | Phase::Closed(Records::Receiving | Records::Rejected)
            | Phase::FinishedWithoutResult => ResultState::Unavailable,
        }
    }

    /// Reads the route-closure phase without consuming the result or guest.
    /// `AwaitingValidation` can occur on either side of this transition.
    pub const fn ingress_state(&self) -> ResultIngressState {
        match self.phase {
            Phase::Open(_) => ResultIngressState::Open,
            Phase::Closed(_) | Phase::Validated | Phase::FinishedWithoutResult => {
                ResultIngressState::Closed
            }
        }
    }

    /// `source` must come from the adapter's authenticated route, never from
    /// guest-supplied numbering. A refusal before validation discards the
    /// entire candidate, including any previously staged bytes.
    pub fn record<const N: usize>(
        &mut self,
        admission: &IsolationAdmissionTable<N>,
        source: ApplicationMicrovmEndpoint,
        sequence: u32,
        event: GuestResultEvent<'_>,
    ) -> Result<(), ResultRefusal> {
        self.check_record(admission, source, sequence)?;

        match event {
            GuestResultEvent::Stdout([]) => return self.reject(ResultRefusal::EmptyOutput),
            GuestResultEvent::Stdout(bytes) => {
                let Some(end) =
                    console_bytes::append(&mut self.stdout, self.stdout_len, self.budget.0, bytes)
                else {
                    return self.reject(ResultRefusal::OutputLimit);
                };
                self.stdout_len = end;
                // Every preceding record consumed at least one byte of the
                // bounded console grant. A terminal record ends sequencing.
                self.next_sequence += 1;
            }
            GuestResultEvent::Exit(status) => {
                self.phase = Phase::Open(Records::Terminated(status));
            }
        }
        Ok(())
    }

    fn check_record<const N: usize>(
        &mut self,
        admission: &IsolationAdmissionTable<N>,
        source: ApplicationMicrovmEndpoint,
        sequence: u32,
    ) -> Result<(), ResultRefusal> {
        match self.phase {
            Phase::Validated | Phase::FinishedWithoutResult => return Err(ResultRefusal::Finished),
            Phase::Closed(_) => return self.reject(ResultRefusal::IngressClosed),
            Phase::Open(Records::Rejected) => return Err(ResultRefusal::Rejected),
            Phase::Open(Records::Terminated(_)) => {
                return self.reject(ResultRefusal::AfterTermination);
            }
            Phase::Open(Records::Receiving) => {}
        }

        if source != self.endpoint() {
            return self.reject(ResultRefusal::WrongInstance);
        }
        if !self.route.is_live_in(admission) {
            return self.reject(ResultRefusal::InactiveAdmission);
        }
        if sequence != self.next_sequence {
            return self.reject(ResultRefusal::OutOfOrder);
        }
        Ok(())
    }

    /// Closes the input route using the same admission table as the runner.
    /// Do this even after record rejection, before destroying the guest.
    pub fn close_ingress<const N: usize>(
        &mut self,
        admission: &mut IsolationAdmissionTable<N>,
    ) -> Result<(), ResultRefusal> {
        let records = match self.phase {
            Phase::Open(records) => records,
            Phase::Closed(_) => return Err(ResultRefusal::IngressClosed),
            Phase::Validated | Phase::FinishedWithoutResult => return Err(ResultRefusal::Finished),
        };
        if self.route.retire_in(admission).is_err() {
            return self.reject(ResultRefusal::InactiveAdmission);
        }
        self.phase = Phase::Closed(records);
        Ok(())
    }

    /// Validates the console record and guest status at most once, after
    /// ingress closure and exact guest teardown. A live publisher still
    /// needs the projection owner's retirement evidence for this endpoint.
    pub fn validate_after_teardown(
        &mut self,
        retired: &RetiredApplicationMicrovm,
    ) -> Result<ValidatedApplicationResult<'_>, ResultRefusal> {
        let records = match self.phase {
            Phase::Open(_) => return Err(ResultRefusal::IngressOpen),
            Phase::Closed(records) => records,
            Phase::Validated | Phase::FinishedWithoutResult => return Err(ResultRefusal::Finished),
        };
        if retired.endpoint() != self.endpoint() {
            return self.reject(ResultRefusal::WrongRetirement);
        }

        self.phase = if matches!(records, Records::Terminated(_)) {
            Phase::Validated
        } else {
            Phase::FinishedWithoutResult
        };
        match records {
            Records::Receiving => Err(ResultRefusal::MissingTermination),
            Records::Rejected => Err(ResultRefusal::Rejected),
            Records::Terminated(guest_exit_code) => Ok(ValidatedApplicationResult {
                endpoint: self.endpoint(),
                stdout: &self.stdout[..self.stdout_len],
                guest_exit_code,
            }),
        }
    }

    fn reject<T>(&mut self, reason: ResultRefusal) -> Result<T, ResultRefusal> {
        self.phase = match self.phase {
            Phase::Open(_) => Phase::Open(Records::Rejected),
            Phase::Closed(_) => Phase::Closed(Records::Rejected),
            Phase::Validated | Phase::FinishedWithoutResult => self.phase,
        };
        self.stdout[..self.stdout_len].fill(0);
        self.stdout_len = 0;
        Err(reason)
    }
}

/// Validated console bytes and the full unsigned Windows guest status.
/// Live publication requires matching projection retirement.
#[derive(Debug, Eq, PartialEq)]
pub struct ValidatedApplicationResult<'a> {
    endpoint: ApplicationMicrovmEndpoint,
    stdout: &'a [u8],
    guest_exit_code: u32,
}

impl<'a> ValidatedApplicationResult<'a> {
    pub const fn endpoint(&self) -> ApplicationMicrovmEndpoint {
        self.endpoint
    }

    pub const fn stdout(&self) -> &'a [u8] {
        self.stdout
    }

    pub const fn guest_exit_code(&self) -> u32 {
        self.guest_exit_code
    }
}

#[cfg(test)]
mod tests;
