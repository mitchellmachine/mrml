use super::*;
extern crate std;
use mrml_kernel::{
    AdmittedApplicationGuestFactory, IsolationApplicationSpec, IsolationMode, IsolationPlacement,
    ObjectId, PreparedMicrovmApplicationBackend, route_isolation_application,
};
use mrml_windows_compat::{ConsoleFixture, STD_OUTPUT_HANDLE};

const ORIGINAL_STDOUT: &[u8] = b"MRML PE console fixture\r\n";
const WIDE_EXIT: u32 = 0x0102_0325;

type Backend = PreparedMicrovmApplicationBackend<AdmittedApplicationGuestFactory<()>>;

struct Instance {
    collector: ApplicationResultCollector,
    backend: Backend,
    admission: IsolationAdmissionTable<1>,
}

impl Instance {
    fn new(limit: usize) -> Self {
        let spec = IsolationApplicationSpec::new(
            ObjectId(1),
            ObjectId(2),
            3,
            [4; 64],
            5,
            6,
            IsolationPlacement::Microvm,
        )
        .unwrap();
        let mut admission =
            IsolationAdmissionTable::new(IsolationMode::TotalMicrovm, 5, 6).unwrap();
        let mut backend = Backend::new(AdmittedApplicationGuestFactory::new(spec, ()));
        let route = route_isolation_application(&mut admission, &mut backend, spec).unwrap();
        let collector = ApplicationResultCollector::new(route, ConsoleBudget::new(limit).unwrap());
        Self {
            collector,
            backend,
            admission,
        }
    }

    fn record(&mut self, sequence: u32, event: GuestResultEvent<'_>) -> Result<(), ResultRefusal> {
        self.collector
            .record(&self.admission, self.collector.endpoint(), sequence, event)
    }

    fn retire(&mut self) -> RetiredApplicationMicrovm {
        self.collector.close_ingress(&mut self.admission).unwrap();
        self.backend
            .retire_guest(&self.collector.endpoint())
            .unwrap()
    }

    fn assert_rejected(&mut self) {
        assert_eq!(self.collector.stdout_len, 0);
        assert!(self.collector.stdout.iter().all(|byte| *byte == 0));
        let receipt = self.retire();
        assert_eq!(
            self.collector.validate_after_teardown(&receipt),
            Err(ResultRefusal::Rejected)
        );
    }
}

#[test]
fn exact_fixture_bytes_and_unsigned_exit_are_committed_only_once() {
    for status in [37, WIDE_EXIT, u32::MAX] {
        let mut scratch = [0; MAX_CONSOLE_BYTES];
        let mut model = ConsoleFixture::new(Some(&mut scratch)).unwrap();
        let stdout = model.get_std_handle(STD_OUTPUT_HANDLE).unwrap();
        model.write_file(stdout, ORIGINAL_STDOUT).unwrap();
        model.exit_process(status).unwrap();

        let mut instance = Instance::new(ORIGINAL_STDOUT.len());
        let endpoint = instance.collector.endpoint();
        for (index, chunk) in model.output().chunks(11).enumerate() {
            instance
                .record(index as u32, GuestResultEvent::Stdout(chunk))
                .unwrap();
        }
        instance
            .record(3, GuestResultEvent::Exit(model.exit_status().unwrap()))
            .unwrap();
        let receipt = instance.retire();
        let validated = instance
            .collector
            .validate_after_teardown(&receipt)
            .unwrap();
        assert_eq!(validated.endpoint(), endpoint);
        assert_eq!(validated.stdout(), ORIGINAL_STDOUT);
        assert_eq!(validated.guest_exit_code(), status);
        assert_eq!(
            instance.collector.validate_after_teardown(&receipt),
            Err(ResultRefusal::Finished)
        );
        assert_eq!(
            instance.record(4, GuestResultEvent::Exit(status)),
            Err(ResultRefusal::Finished)
        );
    }
}

#[test]
fn zero_byte_stdout_write_at_capacity_preserves_terminal_sequence() {
    use mrml_windows_compat::ConsoleImport;
    use mrml_windows_compat::x64::{CallFrame, CallOutcome, ConsoleGuestBytes, ConsoleX64};

    const STACK_BASE: u64 = 0x7000;
    const DATA_BASE: u64 = 0x1_4000_2000;
    const FIRST_COUNT_OFFSET: usize = 64;
    const EMPTY_COUNT_OFFSET: usize = 68;

    let mut instance = Instance::new(ORIGINAL_STDOUT.len());
    let endpoint = instance.collector.endpoint();
    let mut output = [0; ORIGINAL_STDOUT.len()];
    let mut abi = ConsoleX64::new(ConsoleFixture::new(Some(&mut output)).unwrap());
    let mut stack = [0xa5; 128];
    stack[48..56].fill(0);
    let initial_stack = stack;
    let mut memory =
        ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, ORIGINAL_STDOUT))).unwrap();
    let frame = CallFrame {
        rcx: u64::from(STD_OUTPUT_HANDLE),
        rdx: 0,
        r8: 0,
        r9: 0,
        rsp: STACK_BASE + 8,
    };
    let handle = abi
        .dispatch(ConsoleImport::GetStdHandle, frame, &mut memory)
        .unwrap();
    let CallOutcome::Returned { rax: token, stdout: None } = handle else {
        panic!("expected a synthetic stdout handle");
    };

    let write = CallFrame {
        rcx: token,
        rdx: DATA_BASE,
        r8: ORIGINAL_STDOUT.len() as u64,
        r9: STACK_BASE + FIRST_COUNT_OFFSET as u64,
        ..frame
    };
    let line = abi
        .dispatch(ConsoleImport::WriteFile, write, &mut memory)
        .unwrap();
    assert_eq!(line, CallOutcome::Returned { rax: 1, stdout: Some(ORIGINAL_STDOUT) });
    instance.record(0, line.event().unwrap()).unwrap();

    let empty = abi
        .dispatch(
            ConsoleImport::WriteFile,
            CallFrame { r8: 0, r9: STACK_BASE + EMPTY_COUNT_OFFSET as u64, ..write },
            &mut memory,
        )
        .unwrap();
    assert_eq!(empty, CallOutcome::Returned { rax: 1, stdout: None });
    assert_eq!(empty.event(), None);
    assert_eq!(instance.collector.state(), ResultState::Receiving);

    let exit = abi
        .dispatch(
            ConsoleImport::ExitProcess,
            CallFrame { rcx: u64::from(WIDE_EXIT), ..frame },
            &mut memory,
        )
        .unwrap();
    assert_eq!(exit, CallOutcome::Terminated(WIDE_EXIT));
    instance.record(1, exit.event().unwrap()).unwrap();

    let mut expected_stack = initial_stack;
    expected_stack[FIRST_COUNT_OFFSET..FIRST_COUNT_OFFSET + 4]
        .copy_from_slice(&(ORIGINAL_STDOUT.len() as u32).to_le_bytes());
    expected_stack[EMPTY_COUNT_OFFSET..EMPTY_COUNT_OFFSET + 4]
        .copy_from_slice(&0_u32.to_le_bytes());
    assert_eq!(stack, expected_stack);

    let receipt = instance.retire();
    let result = instance.collector.validate_after_teardown(&receipt).unwrap();
    assert_eq!(result.endpoint(), endpoint);
    assert_eq!(result.stdout(), ORIGINAL_STDOUT);
    assert_eq!(result.guest_exit_code(), WIDE_EXIT);
}

#[test]
fn mixed_console_writes_preserve_units_and_collector_order() {
    use mrml_windows_compat::ConsoleImport;
    use mrml_windows_compat::x64::{CallFrame, CallOutcome, ConsoleGuestBytes, ConsoleX64};

    const STACK_BASE: u64 = 0x7000;
    const DATA_BASE: u64 = 0x1_4000_2000;
    const WIDE_COUNT_OFFSET: usize = 64;
    const BYTE_COUNT_OFFSET: usize = 68;
    const INPUT: &[u8] = b"\xe9\x00\x3d\xd8\x42\xdeok!\n";
    const WIDE_TEXT: &[u8] = "é🙂".as_bytes();
    const BYTE_LINE: &[u8] = b"ok!\n";
    const EXPECTED: &[u8] = "é🙂ok!\n".as_bytes();

    let mut instance = Instance::new(EXPECTED.len());
    let endpoint = instance.collector.endpoint();
    let mut output = [0; EXPECTED.len()];
    let mut abi = ConsoleX64::with_screen_buffer(ConsoleFixture::new(Some(&mut output)).unwrap());
    let mut stack = [0xa5; 128];
    stack[48..56].fill(0);
    let initial_stack = stack;
    let mut memory =
        ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, INPUT))).unwrap();
    let frame = CallFrame {
        rcx: u64::from(STD_OUTPUT_HANDLE),
        rdx: 0,
        r8: 0,
        r9: 0,
        rsp: STACK_BASE + 8,
    };
    let handle = abi.dispatch(ConsoleImport::GetStdHandle, frame, &mut memory).unwrap();
    let CallOutcome::Returned { rax: token, stdout: None } = handle else {
        panic!("expected a synthetic stdout handle");
    };

    let write = CallFrame {
        rcx: token,
        rdx: DATA_BASE,
        r8: 3,
        r9: STACK_BASE + WIDE_COUNT_OFFSET as u64,
        ..frame
    };
    let wide = abi.write_console_w(write, &mut memory).unwrap();
    assert_eq!(wide, CallOutcome::Returned { rax: 1, stdout: Some(WIDE_TEXT) });
    instance.record(0, wide.event().unwrap()).unwrap();

    let bytes = abi
        .dispatch(
            ConsoleImport::WriteFile,
            CallFrame {
                rdx: DATA_BASE + 6,
                r8: BYTE_LINE.len() as u64,
                r9: STACK_BASE + BYTE_COUNT_OFFSET as u64,
                ..write
            },
            &mut memory,
        )
        .unwrap();
    assert_eq!(bytes, CallOutcome::Returned { rax: 1, stdout: Some(BYTE_LINE) });
    instance.record(1, bytes.event().unwrap()).unwrap();
    assert_eq!(instance.collector.state(), ResultState::Receiving);

    let exit = abi
        .dispatch(
            ConsoleImport::ExitProcess,
            CallFrame { rcx: u64::from(WIDE_EXIT), ..frame },
            &mut memory,
        )
        .unwrap();
    assert_eq!(exit, CallOutcome::Terminated(WIDE_EXIT));
    instance.record(2, exit.event().unwrap()).unwrap();
    assert_eq!(instance.collector.state(), ResultState::AwaitingValidation);

    let mut expected_stack = initial_stack;
    expected_stack[WIDE_COUNT_OFFSET..WIDE_COUNT_OFFSET + 4].copy_from_slice(&3_u32.to_le_bytes());
    expected_stack[BYTE_COUNT_OFFSET..BYTE_COUNT_OFFSET + 4].copy_from_slice(&4_u32.to_le_bytes());
    assert_eq!(stack, expected_stack);

    let retired = instance.retire();
    let result = instance.collector.validate_after_teardown(&retired).unwrap();
    assert_eq!(result.endpoint(), endpoint);
    assert_eq!(result.stdout(), EXPECTED);
    assert_eq!(result.guest_exit_code(), WIDE_EXIT);
    assert_eq!(instance.collector.state(), ResultState::Validated);
}

#[test]
fn state_tracks_collection_and_exact_retirement_without_consuming_the_result() {
    let mut instance = Instance::new(8);
    let endpoint = instance.collector.endpoint();
    assert_eq!(instance.collector.state(), ResultState::Receiving);
    instance
        .record(0, GuestResultEvent::Stdout(b"one "))
        .unwrap();
    instance
        .record(1, GuestResultEvent::Stdout(b"two"))
        .unwrap();
    assert_eq!(instance.collector.state(), ResultState::Receiving);

    instance
        .record(2, GuestResultEvent::Exit(WIDE_EXIT))
        .unwrap();
    assert_eq!(instance.collector.state(), ResultState::AwaitingValidation);
    instance
        .collector
        .close_ingress(&mut instance.admission)
        .unwrap();
    assert_eq!(instance.collector.state(), ResultState::AwaitingValidation);
    let receipt = instance.backend.retire_guest(&endpoint).unwrap();
    assert_eq!(instance.collector.state(), ResultState::AwaitingValidation);

    let validated = instance
        .collector
        .validate_after_teardown(&receipt)
        .unwrap();
    assert_eq!(validated.endpoint(), endpoint);
    assert_eq!(validated.stdout(), b"one two");
    assert_eq!(validated.guest_exit_code(), WIDE_EXIT);
    assert_eq!(instance.collector.state(), ResultState::Validated);
    assert_eq!(
        instance.collector.validate_after_teardown(&receipt),
        Err(ResultRefusal::Finished)
    );
}

#[test]
fn ingress_observation_does_not_promote_pending_or_unavailable_results() {
    let mut accepted = Instance::new(8);
    let endpoint = accepted.collector.endpoint();
    accepted.record(0, GuestResultEvent::Exit(WIDE_EXIT)).unwrap();
    assert_eq!(accepted.collector.state(), ResultState::AwaitingValidation);
    assert_eq!(accepted.collector.ingress_state(), ResultIngressState::Open);
    assert_eq!(accepted.backend.active(), Some(endpoint));

    accepted.collector.close_ingress(&mut accepted.admission).unwrap();
    assert_eq!(accepted.collector.ingress_state(), ResultIngressState::Closed);
    assert_eq!(accepted.collector.state(), ResultState::AwaitingValidation);
    assert_eq!(accepted.backend.active(), Some(endpoint));
    let retired = accepted.backend.retire_guest(&endpoint).unwrap();
    assert_eq!(accepted.collector.state(), ResultState::AwaitingValidation);
    assert_eq!(
        accepted.collector.validate_after_teardown(&retired).unwrap().endpoint(),
        endpoint
    );
    assert_eq!(accepted.collector.ingress_state(), ResultIngressState::Closed);

    let mut missing = Instance::new(8);
    let missing_endpoint = missing.collector.endpoint();
    missing.collector.close_ingress(&mut missing.admission).unwrap();
    assert_eq!(missing.collector.ingress_state(), ResultIngressState::Closed);
    assert_eq!(missing.collector.state(), ResultState::Unavailable);
    assert_eq!(missing.backend.active(), Some(missing_endpoint));

    let mut refused = Instance::new(8);
    assert_eq!(
        refused.record(1, GuestResultEvent::Exit(0)),
        Err(ResultRefusal::OutOfOrder)
    );
    assert_eq!(refused.collector.state(), ResultState::Unavailable);
    assert_eq!(refused.collector.ingress_state(), ResultIngressState::Open);
    refused.collector.close_ingress(&mut refused.admission).unwrap();
    assert_eq!(refused.collector.ingress_state(), ResultIngressState::Closed);
    assert_eq!(refused.collector.state(), ResultState::Unavailable);
    assert_eq!(refused.backend.active(), Some(refused.collector.endpoint()));
}

#[test]
fn hosted_caller_keeps_ingress_result_and_owner_backing_observation_separate() {
    // The result collector has no backing owner. Its caller can read these
    // first two facts, but has no third receipt to turn into a release claim.
    let read = |collector: &ApplicationResultCollector| {
        (collector.ingress_state(), collector.state(), "backing_not_observed")
    };
    let report = |collector: &ApplicationResultCollector| {
        std::format!(
            "ingress={:?} result={:?} backing=unknown installed_admission=not_checked hardware=not_checked",
            collector.ingress_state(),
            collector.state()
        )
    };
    let mut instance = Instance::new(8);
    let endpoint = instance.collector.endpoint();
    assert_eq!(
        read(&instance.collector),
        (ResultIngressState::Open, ResultState::Receiving, "backing_not_observed")
    );

    instance.record(0, GuestResultEvent::Exit(WIDE_EXIT)).unwrap();
    assert_eq!(
        read(&instance.collector),
        (ResultIngressState::Open, ResultState::AwaitingValidation, "backing_not_observed")
    );
    instance.collector.close_ingress(&mut instance.admission).unwrap();
    assert_eq!(instance.backend.active(), Some(endpoint));
    assert_eq!(
        read(&instance.collector),
        (ResultIngressState::Closed, ResultState::AwaitingValidation, "backing_not_observed")
    );
    assert_eq!(
        report(&instance.collector),
        "ingress=Closed result=AwaitingValidation backing=unknown installed_admission=not_checked hardware=not_checked"
    );
    std::println!("{}", report(&instance.collector));
    let retired = instance.backend.retire_guest(&endpoint).unwrap();
    assert_eq!(
        read(&instance.collector),
        (ResultIngressState::Closed, ResultState::AwaitingValidation, "backing_not_observed")
    );
    assert_eq!(
        instance.collector.validate_after_teardown(&retired).unwrap().endpoint(),
        endpoint
    );
    assert_eq!(
        read(&instance.collector),
        (ResultIngressState::Closed, ResultState::Validated, "backing_not_observed")
    );
    assert_eq!(
        report(&instance.collector),
        "ingress=Closed result=Validated backing=unknown installed_admission=not_checked hardware=not_checked"
    );
    std::println!("{}", report(&instance.collector));

    let mut missing = Instance::new(8);
    missing.collector.close_ingress(&mut missing.admission).unwrap();
    assert_eq!(
        read(&missing.collector),
        (ResultIngressState::Closed, ResultState::Unavailable, "backing_not_observed")
    );
    assert!(missing.backend.active().is_some());
    assert_eq!(
        report(&missing.collector),
        "ingress=Closed result=Unavailable backing=unknown installed_admission=not_checked hardware=not_checked"
    );
    std::println!("{}", report(&missing.collector));
}

#[test]
fn completed_endpoint_cannot_retire_again_or_disturb_independent_next_result() {
    let mut prior = Instance::new(8);
    let prior_endpoint = prior.collector.endpoint();
    prior.record(0, GuestResultEvent::Exit(37)).unwrap();
    let prior_retired = prior.retire();
    assert_eq!(
        prior
            .collector
            .validate_after_teardown(&prior_retired)
            .unwrap()
            .endpoint(),
        prior_endpoint
    );

    let mut next = Instance::new(8);
    let next_endpoint = next.collector.endpoint();
    assert_ne!(next_endpoint, prior_endpoint);
    assert!(matches!(
        prior.backend.retire_guest(&prior_endpoint),
        Err(mrml_kernel::ApplicationMicrovmError::WrongEndpoint)
    ));
    assert!(matches!(
        next.backend.retire_guest(&prior_endpoint),
        Err(mrml_kernel::ApplicationMicrovmError::WrongEndpoint)
    ));
    assert_eq!(next.backend.active(), Some(next_endpoint));
    assert_eq!(next.collector.ingress_state(), ResultIngressState::Open);
    assert_eq!(next.collector.state(), ResultState::Receiving);

    next.record(0, GuestResultEvent::Exit(WIDE_EXIT)).unwrap();
    let next_retired = next.retire();
    let next_result = next
        .collector
        .validate_after_teardown(&next_retired)
        .unwrap();
    assert_eq!(next_result.endpoint(), next_endpoint);
    assert_eq!(next_result.guest_exit_code(), WIDE_EXIT);
    assert_eq!(
        prior.collector.validate_after_teardown(&prior_retired),
        Err(ResultRefusal::Finished)
    );
}

#[test]
fn reporting_outcome_keeps_exact_cleanup_owner_after_wrong_endpoint_refusal() {
    for accepted in [true, false] {
        let mut original = Instance::new(8);
        let original_endpoint = original.collector.endpoint();
        if accepted {
            original.record(0, GuestResultEvent::Exit(37)).unwrap();
        } else {
            assert_eq!(
                original.record(1, GuestResultEvent::Exit(37)),
                Err(ResultRefusal::OutOfOrder)
            );
        }
        original
            .collector
            .close_ingress(&mut original.admission)
            .unwrap();

        let mut later = Instance::new(8);
        let later_endpoint = later.collector.endpoint();
        assert_ne!(original_endpoint, later_endpoint);
        later.record(0, GuestResultEvent::Exit(WIDE_EXIT)).unwrap();
        assert!(matches!(
            original.backend.retire_guest(&later_endpoint),
            Err(mrml_kernel::ApplicationMicrovmError::WrongEndpoint)
        ));
        assert_eq!(original.backend.active(), Some(original_endpoint));
        assert_eq!(later.backend.active(), Some(later_endpoint));
        assert_eq!(original.collector.ingress_state(), ResultIngressState::Closed);

        let later_retired = later.retire();
        let later_result = later
            .collector
            .validate_after_teardown(&later_retired)
            .unwrap();
        assert_eq!(later_result.endpoint(), later_endpoint);
        assert_eq!(later_result.guest_exit_code(), WIDE_EXIT);
        assert_eq!(original.backend.active(), Some(original_endpoint));

        let original_retired = original.backend.retire_guest(&original_endpoint).unwrap();
        if accepted {
            let result = original
                .collector
                .validate_after_teardown(&original_retired)
                .unwrap();
            assert_eq!(result.endpoint(), original_endpoint);
            assert_eq!(result.guest_exit_code(), 37);
        } else {
            assert_eq!(
                original.collector.validate_after_teardown(&original_retired),
                Err(ResultRefusal::Rejected)
            );
        }
        assert_eq!(original.backend.active(), None);
        assert_eq!(
            original.record(1, GuestResultEvent::Exit(37)),
            Err(ResultRefusal::Finished)
        );
    }
}

#[test]
fn different_launch_of_the_same_application_cannot_finish_this_stream() {
    let mut current = Instance::new(8);
    let sibling = Instance::new(8);
    let source = sibling.collector.endpoint();
    assert_eq!(source.spec(), current.collector.endpoint().spec());
    assert_ne!(source, current.collector.endpoint());
    current.record(0, GuestResultEvent::Stdout(b"ok")).unwrap();
    assert_eq!(
        current
            .collector
            .record(&current.admission, source, 1, GuestResultEvent::Exit(0)),
        Err(ResultRefusal::WrongInstance),
    );
    current.assert_rejected();
}

#[test]
fn duplicate_terminal_discards_the_first_outcome_and_console_prefix() {
    let mut instance = Instance::new(8);
    instance
        .record(0, GuestResultEvent::Stdout(b"prefix"))
        .unwrap();
    instance
        .record(1, GuestResultEvent::Exit(WIDE_EXIT))
        .unwrap();
    assert_eq!(
        instance.record(1, GuestResultEvent::Exit(WIDE_EXIT)),
        Err(ResultRefusal::AfterTermination),
    );
    instance.assert_rejected();
}

#[test]
fn sequence_gap_or_replayed_sequence_poisons_the_whole_result() {
    for sequence in [0, 2] {
        let mut instance = Instance::new(8);
        instance
            .record(0, GuestResultEvent::Stdout(b"first"))
            .unwrap();
        assert_eq!(
            instance.record(sequence, GuestResultEvent::Exit(0)),
            Err(ResultRefusal::OutOfOrder),
        );
        assert_eq!(
            instance.record(1, GuestResultEvent::Exit(0)),
            Err(ResultRefusal::Rejected)
        );
        instance.assert_rejected();
    }
}

#[test]
fn cumulative_budget_and_nonempty_records_bound_the_stream() {
    assert_eq!(ConsoleBudget::new(MAX_CONSOLE_BYTES + 1), None);
    let cap = [b'x'; MAX_CONSOLE_BYTES];
    let mut exact = Instance::new(MAX_CONSOLE_BYTES);
    exact.record(0, GuestResultEvent::Stdout(&cap)).unwrap();
    exact.record(1, GuestResultEvent::Exit(0)).unwrap();
    let receipt = exact.retire();
    assert_eq!(
        exact
            .collector
            .validate_after_teardown(&receipt)
            .unwrap()
            .stdout(),
        &cap
    );

    for (offending, reason) in [
        (&b"xx"[..], ResultRefusal::OutputLimit),
        (&b""[..], ResultRefusal::EmptyOutput),
    ] {
        let mut denied = Instance::new(5);
        denied.record(0, GuestResultEvent::Stdout(b"four")).unwrap();
        assert_eq!(
            denied.record(1, GuestResultEvent::Stdout(offending)),
            Err(reason)
        );
        denied.assert_rejected();
    }

    let mut no_console = Instance::new(0);
    no_console
        .record(0, GuestResultEvent::Exit(WIDE_EXIT))
        .unwrap();
    let receipt = no_console.retire();
    let validated = no_console
        .collector
        .validate_after_teardown(&receipt)
        .unwrap();
    assert_eq!(validated.stdout(), b"");
    assert_eq!(validated.guest_exit_code(), WIDE_EXIT);
}

#[test]
fn an_unrelated_teardown_receipt_cannot_validate_a_terminal_result() {
    let mut active = Instance::new(8);
    let mut sibling = Instance::new(8);
    active.record(0, GuestResultEvent::Stdout(b"data")).unwrap();
    active.record(1, GuestResultEvent::Exit(0)).unwrap();
    let receipt = active.retire();
    let wrong = sibling.retire();
    assert_eq!(
        active.collector.validate_after_teardown(&wrong),
        Err(ResultRefusal::WrongRetirement)
    );
    assert_eq!(
        active.collector.validate_after_teardown(&receipt),
        Err(ResultRefusal::Rejected)
    );
}

#[test]
fn teardown_without_terminal_and_records_after_closure_fail() {
    let mut incomplete = Instance::new(8);
    incomplete
        .record(0, GuestResultEvent::Stdout(b"half"))
        .unwrap();
    let receipt = incomplete.retire();
    assert_eq!(incomplete.collector.state(), ResultState::Unavailable);
    assert_eq!(
        incomplete.collector.validate_after_teardown(&receipt),
        Err(ResultRefusal::MissingTermination)
    );
    assert_eq!(incomplete.collector.state(), ResultState::Unavailable);

    let mut closed = Instance::new(8);
    closed.record(0, GuestResultEvent::Exit(0)).unwrap();
    let receipt = closed.retire();
    assert_eq!(
        closed.record(1, GuestResultEvent::Stdout(b"late")),
        Err(ResultRefusal::IngressClosed)
    );
    assert_eq!(
        closed.collector.validate_after_teardown(&receipt),
        Err(ResultRefusal::Rejected)
    );
}

#[test]
fn retirement_receipt_does_not_bypass_closing_the_admitted_route() {
    let mut instance = Instance::new(8);
    instance.record(0, GuestResultEvent::Exit(37)).unwrap();
    let receipt = instance
        .backend
        .retire_guest(&instance.collector.endpoint())
        .unwrap();
    assert_eq!(
        instance.collector.validate_after_teardown(&receipt),
        Err(ResultRefusal::IngressOpen)
    );
    instance
        .collector
        .close_ingress(&mut instance.admission)
        .unwrap();
    assert_eq!(
        instance
            .collector
            .validate_after_teardown(&receipt)
            .unwrap()
            .guest_exit_code(),
        37
    );
}

#[test]
fn stale_collector_cannot_use_a_replacement_admission_slot() {
    let mut original = Instance::new(8);
    let endpoint = original.collector.endpoint();
    original
        .record(0, GuestResultEvent::Stdout(b"old"))
        .unwrap();

    // The supervisor revokes the first route and admits the same spec again.
    original
        .collector
        .route
        .retire_in(&mut original.admission)
        .unwrap();
    let spec = endpoint.spec();
    let mut replacement = Backend::new(AdmittedApplicationGuestFactory::new(spec, ()));
    let replacement =
        route_isolation_application(&mut original.admission, &mut replacement, spec).unwrap();
    assert_ne!(*replacement.endpoint(), endpoint);

    assert_eq!(
        original.record(1, GuestResultEvent::Exit(WIDE_EXIT)),
        Err(ResultRefusal::InactiveAdmission),
    );
    assert_eq!(original.collector.stdout_len, 0);
    assert_eq!(
        original.collector.close_ingress(&mut original.admission),
        Err(ResultRefusal::InactiveAdmission),
    );
    let receipt = original.backend.retire_guest(&endpoint).unwrap();
    assert_eq!(
        original.collector.validate_after_teardown(&receipt),
        Err(ResultRefusal::IngressOpen),
    );
    assert!(replacement.is_live_in(&original.admission));
}


fn launch_layout() -> mrml_windows_compat::launch_layout::ApplicationLaunchLayout {
    mrml_windows_compat::launch_layout::ApplicationLaunchLayout {
        image: 0x1000..0x4000,
        entry: 0x1000,
        stack: 0x8000..0x8100,
        entry_stack: 0x80d8..0x8100,
    }
}

fn launch_spec(generation: u64) -> IsolationApplicationSpec {
    IsolationApplicationSpec::new(
        ObjectId(1),
        ObjectId(2),
        generation,
        [4; 64],
        5,
        6,
        IsolationPlacement::Microvm,
    )
    .unwrap()
}

#[test]
fn launch_plan_preserves_layout_and_refuses_widened_permissions() {
    use crate::launch_plan::{ApplicationLaunchPlan as Plan, LaunchPlanError};
    use mrml_kernel::Rights;

    let spec = launch_spec(3);
    let budget = ConsoleBudget::new(25);
    let plan = Plan::new(
        spec,
        launch_layout(),
        Plan::ENTRY_PERMISSIONS,
        Plan::STACK_PERMISSIONS,
        budget,
    )
    .unwrap();
    assert_eq!(plan.layout(), &launch_layout());
    assert_eq!(plan.stdout_budget(), budget);
    assert_eq!(plan.spec(), spec);

    for (entry, stack) in [
        (
            Plan::ENTRY_PERMISSIONS.union(Rights::WRITE),
            Plan::STACK_PERMISSIONS,
        ),
        (
            Plan::ENTRY_PERMISSIONS,
            Plan::STACK_PERMISSIONS.union(Rights::EXECUTE),
        ),
        (
            Plan::ENTRY_PERMISSIONS,
            Plan::STACK_PERMISSIONS.union(Rights::MAP),
        ),
        (Rights::READ, Plan::STACK_PERMISSIONS),
    ] {
        assert_eq!(
            Plan::new(spec, launch_layout(), entry, stack, None),
            Err(LaunchPlanError::Permissions),
        );
    }

    let mut layout = launch_layout();
    layout.image.end = layout.stack.start + 1;
    assert_eq!(
        Plan::new(
            spec,
            layout,
            Plan::ENTRY_PERMISSIONS,
            Plan::STACK_PERMISSIONS,
            None,
        ),
        Err(LaunchPlanError::Layout),
    );
}

#[test]
fn launch_plan_checks_the_exact_supplied_route_and_generation() {
    use crate::launch_plan::{ApplicationLaunchPlan as Plan, LaunchPlanError};

    let spec = launch_spec(3);
    let plan = Plan::new(
        spec,
        launch_layout(),
        Plan::ENTRY_PERMISSIONS,
        Plan::STACK_PERMISSIONS,
        None,
    )
    .unwrap();
    assert_eq!(plan.stdout_budget(), None);

    let mut admission = IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 5, 6).unwrap();
    let mut backend = Backend::new(AdmittedApplicationGuestFactory::new(plan.spec(), ()));
    let route = route_isolation_application(&mut admission, &mut backend, spec).unwrap();
    let endpoint = *route.endpoint();
    assert_eq!(plan.check_route(&admission, &route, endpoint), Ok(()));

    let mut sibling_admission =
        IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 5, 6).unwrap();
    let mut sibling_backend = Backend::new(AdmittedApplicationGuestFactory::new(spec, ()));
    let sibling =
        route_isolation_application(&mut sibling_admission, &mut sibling_backend, spec).unwrap();
    assert_eq!(
        plan.check_route(&admission, &route, *sibling.endpoint()),
        Err(LaunchPlanError::Endpoint)
    );

    let changed = Plan::new(
        launch_spec(4),
        launch_layout(),
        Plan::ENTRY_PERMISSIONS,
        Plan::STACK_PERMISSIONS,
        None,
    )
    .unwrap();
    assert_eq!(
        changed.check_route(&admission, &route, endpoint),
        Err(LaunchPlanError::Application)
    );

    route.retire_in(&mut admission).unwrap();
    assert_eq!(
        plan.check_route(&admission, &route, endpoint),
        Err(LaunchPlanError::InactiveRoute)
    );
    backend.retire_guest(&endpoint).unwrap();
}

mod stderr {
    use super::*;
    use mrml_windows_compat::ConsoleImport;
    use mrml_windows_compat::x64::{CallFrame, CallOutcome, ConsoleGuestBytes, ConsoleX64};

    // The caller supplies a separate budget for a dedicated buffer. This
    // value represents the test grant itself, without a Win32 handle token.
    struct StderrGrant {
        endpoint: ApplicationMicrovmEndpoint,
        budget: ConsoleBudget,
        bytes: [u8; MAX_CONSOLE_BYTES],
        len: usize,
    }

    impl StderrGrant {
        fn new(endpoint: ApplicationMicrovmEndpoint, budget: ConsoleBudget) -> Self {
            Self {
                endpoint,
                budget,
                bytes: [0; MAX_CONSOLE_BYTES],
                len: 0,
            }
        }

        fn record(
            &mut self,
            instance: &mut Instance,
            sequence: u32,
            bytes: &[u8],
        ) -> Result<usize, ResultRefusal> {
            let collector = &mut instance.collector;
            collector.check_record(&instance.admission, self.endpoint, sequence)?;

            if bytes.is_empty() {
                return collector.reject(ResultRefusal::EmptyOutput);
            }
            let Some(end) = console_bytes::append(&mut self.bytes, self.len, self.budget.0, bytes)
            else {
                return collector.reject(ResultRefusal::OutputLimit);
            };
            self.len = end;
            collector.next_sequence += 1;
            Ok(bytes.len())
        }

        fn validate<'a>(
            &'a self,
            instance: &'a mut Instance,
            retired: &RetiredApplicationMicrovm,
        ) -> Result<(ValidatedApplicationResult<'a>, &'a [u8]), ResultRefusal> {
            if self.endpoint != instance.collector.endpoint() {
                return Err(ResultRefusal::WrongInstance);
            }
            let result = instance.collector.validate_after_teardown(retired)?;
            Ok((result, &self.bytes[..self.len]))
        }
    }

    enum FixtureRecord<'a> {
        X64(CallOutcome<'a>),
        Stderr {
            grant: &'a mut StderrGrant,
            bytes: &'a [u8],
        },
    }

    fn record_fixture(
        instance: &mut Instance,
        sequence: u32,
        record: FixtureRecord<'_>,
    ) -> Result<(), ResultRefusal> {
        match record {
            FixtureRecord::X64(outcome) => instance.record(
                sequence,
                outcome.event().expect("expected an x64 result event"),
            ),
            FixtureRecord::Stderr { grant, bytes } => {
                grant.record(instance, sequence, bytes).map(|_| ())
            }
        }
    }

    #[test]
    fn x64_stdout_and_modeled_stderr_share_the_collector_sequence() {
        const STACK_BASE: u64 = 0x5000;
        const DATA_BASE: u64 = 0x8000;
        const FIRST_COUNT: usize = 64;
        const SECOND_COUNT: usize = 68;

        let mut instance = Instance::new(ORIGINAL_STDOUT.len());
        let endpoint = instance.collector.endpoint();
        let mut stderr = StderrGrant::new(endpoint, ConsoleBudget::new(7).unwrap());
        let mut stdout_backing = [0; 25];
        let mut abi = ConsoleX64::new(ConsoleFixture::new(Some(&mut stdout_backing)).unwrap());
        let mut stack = [0xa5; 128];
        stack[48..56].fill(0); // Fifth WriteFile argument: no overlapped I/O.
        let initial_stack = stack;
        let mut memory =
            ConsoleGuestBytes::new(STACK_BASE, &mut stack, Some((DATA_BASE, ORIGINAL_STDOUT)))
                .unwrap();

        let base = CallFrame {
            rcx: 0,
            rdx: 0,
            r8: 0,
            r9: 0,
            rsp: STACK_BASE + 8,
        };
        let handle = abi
            .dispatch(
                ConsoleImport::GetStdHandle,
                CallFrame {
                    rcx: u64::from(STD_OUTPUT_HANDLE),
                    ..base
                },
                &mut memory,
            )
            .unwrap();
        let CallOutcome::Returned { rax: token, stdout: None } = handle else {
            panic!("expected only the stdout handle");
        };

        let (first, rest) = ORIGINAL_STDOUT.split_at(8);
        let write = CallFrame {
            rcx: token,
            rdx: DATA_BASE,
            r8: first.len() as u64,
            r9: STACK_BASE + FIRST_COUNT as u64,
            ..base
        };
        let outcome = abi
            .dispatch(ConsoleImport::WriteFile, write, &mut memory)
            .unwrap();
        assert_eq!(
            outcome,
            CallOutcome::Returned { rax: 1, stdout: Some(first) }
        );
        record_fixture(&mut instance, 0, FixtureRecord::X64(outcome)).unwrap();
        record_fixture(
            &mut instance,
            1,
            FixtureRecord::Stderr {
                grant: &mut stderr,
                bytes: b"note:",
            },
        )
        .unwrap();
        assert_eq!(stderr.len, 5);

        let outcome = abi
            .dispatch(
                ConsoleImport::WriteFile,
                CallFrame {
                    rdx: DATA_BASE + first.len() as u64,
                    r8: rest.len() as u64,
                    r9: STACK_BASE + SECOND_COUNT as u64,
                    ..write
                },
                &mut memory,
            )
            .unwrap();
        assert_eq!(
            outcome,
            CallOutcome::Returned { rax: 1, stdout: Some(rest) }
        );
        record_fixture(&mut instance, 2, FixtureRecord::X64(outcome)).unwrap();
        record_fixture(
            &mut instance,
            3,
            FixtureRecord::Stderr {
                grant: &mut stderr,
                bytes: b"\r\n",
            },
        )
        .unwrap();
        assert_eq!(stderr.len, 7);

        let outcome = abi
            .dispatch(
                ConsoleImport::ExitProcess,
                CallFrame {
                    rcx: u64::from(WIDE_EXIT),
                    ..base
                },
                &mut memory,
            )
            .unwrap();
        assert_eq!(outcome, CallOutcome::Terminated(WIDE_EXIT));
        record_fixture(&mut instance, 4, FixtureRecord::X64(outcome)).unwrap();

        let mut expected_stack = initial_stack;
        expected_stack[FIRST_COUNT..FIRST_COUNT + 4].copy_from_slice(&8_u32.to_le_bytes());
        expected_stack[SECOND_COUNT..SECOND_COUNT + 4].copy_from_slice(&17_u32.to_le_bytes());
        assert_eq!(stack, expected_stack);

        let retired = instance.retire();
        let (result, stderr_bytes) = stderr.validate(&mut instance, &retired).unwrap();
        assert_eq!(result.endpoint(), endpoint);
        assert_eq!(result.stdout(), ORIGINAL_STDOUT);
        assert_eq!(stderr_bytes, b"note:\r\n");
        assert_eq!(result.guest_exit_code(), WIDE_EXIT);
    }

    #[test]
    fn two_instances_keep_interleaved_stdout_and_stderr_order_independent() {
        let mut left = Instance::new(b"left ok\n".len());
        let mut right = Instance::new(b"R ok\n".len());
        let left_endpoint = left.collector.endpoint();
        let right_endpoint = right.collector.endpoint();
        assert_ne!(left_endpoint, right_endpoint);
        let mut left_stderr =
            StderrGrant::new(left_endpoint, ConsoleBudget::new(b"L note\n".len()).unwrap());
        let mut right_stderr =
            StderrGrant::new(right_endpoint, ConsoleBudget::new(b"right note\n".len()).unwrap());

        left.record(0, GuestResultEvent::Stdout(b"left ")).unwrap();
        right_stderr.record(&mut right, 0, b"right ").unwrap();
        left_stderr.record(&mut left, 1, b"L ").unwrap();
        right.record(1, GuestResultEvent::Stdout(b"R ")).unwrap();
        right_stderr.record(&mut right, 2, b"note\n").unwrap();
        left.record(2, GuestResultEvent::Stdout(b"ok\n")).unwrap();
        right.record(3, GuestResultEvent::Stdout(b"ok\n")).unwrap();
        left_stderr.record(&mut left, 3, b"note\n").unwrap();

        right.record(4, GuestResultEvent::Exit(WIDE_EXIT)).unwrap();
        let retired_right = right.retire();
        let (right_result, right_errors) = right_stderr.validate(&mut right, &retired_right).unwrap();
        assert_eq!(right_result.endpoint(), right_endpoint);
        assert_eq!(right_result.stdout(), b"R ok\n");
        assert_eq!(right_errors, b"right note\n");
        assert_eq!(right_result.guest_exit_code(), WIDE_EXIT);
        assert_eq!(left.collector.state(), ResultState::Receiving);

        left.record(4, GuestResultEvent::Exit(0)).unwrap();
        let retired_left = left.retire();
        let (left_result, left_errors) = left_stderr.validate(&mut left, &retired_left).unwrap();
        assert_eq!(left_result.endpoint(), left_endpoint);
        assert_eq!(left_result.stdout(), b"left ok\n");
        assert_eq!(left_errors, b"L note\n");
        assert_eq!(left_result.guest_exit_code(), 0);
    }

    #[test]
    fn independent_stderr_grant_works_with_a_zero_stdout_budget() {
        let mut instance = Instance::new(0);
        let mut stderr =
            StderrGrant::new(instance.collector.endpoint(), ConsoleBudget::new(4).unwrap());
        assert_eq!(stderr.record(&mut instance, 0, b"note"), Ok(4));
        instance.record(1, GuestResultEvent::Exit(WIDE_EXIT)).unwrap();

        let retired = instance.retire();
        let (result, stderr_bytes) = stderr.validate(&mut instance, &retired).unwrap();
        assert_eq!(result.stdout(), b"");
        assert_eq!(stderr_bytes, b"note");
        assert_eq!(result.guest_exit_code(), WIDE_EXIT);
    }

    #[test]
    fn interleaved_stream_one_byte_over_budget_exposes_no_result() {
        let (first_stdout, remaining_stdout) = ORIGINAL_STDOUT.split_at(8);
        let stdout_cap = ORIGINAL_STDOUT.len();
        let stderr_cap = b"note:\r\n".len();

        for (stdout_budget, stderr_budget, refusal_sequence) in
            [(stdout_cap - 1, stderr_cap, 2), (stdout_cap, stderr_cap - 1, 3)]
        {
            let mut instance = Instance::new(stdout_budget);
            let mut stderr = StderrGrant::new(
                instance.collector.endpoint(),
                ConsoleBudget::new(stderr_budget).unwrap(),
            );
            instance
                .record(0, GuestResultEvent::Stdout(first_stdout))
                .unwrap();
            assert_eq!(stderr.record(&mut instance, 1, b"note:"), Ok(5));

            let stdout = instance.record(2, GuestResultEvent::Stdout(remaining_stdout));
            let refused = if refusal_sequence == 2 {
                stdout
            } else {
                stdout.unwrap();
                let length = instance.collector.stdout_len;
                assert_eq!(&instance.collector.stdout[..length], ORIGINAL_STDOUT);
                stderr.record(&mut instance, 3, b"\r\n").map(|_| ())
            };
            assert_eq!(refused, Err(ResultRefusal::OutputLimit));
            assert_eq!(instance.collector.next_sequence, refusal_sequence);
            assert_eq!(instance.collector.stdout_len, 0);
            assert!(instance.collector.stdout.iter().all(|&byte| byte == 0));
            assert_eq!(&stderr.bytes[..stderr.len], b"note:");
            assert!(stderr.bytes[stderr.len..].iter().all(|&byte| byte == 0));

            assert_eq!(
                instance.record(refusal_sequence, GuestResultEvent::Exit(WIDE_EXIT)),
                Err(ResultRefusal::Rejected)
            );
            let retired = instance.retire();
            assert_eq!(
                stderr.validate(&mut instance, &retired),
                Err(ResultRefusal::Rejected)
            );
        }
    }
}
