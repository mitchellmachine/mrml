use super::*;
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
    assert_eq!(
        incomplete.collector.validate_after_teardown(&receipt),
        Err(ResultRefusal::MissingTermination)
    );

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

    #[test]
    fn independent_stderr_grant_preserves_interleaved_channels_and_wide_exit() {
        let mut instance = Instance::new(ORIGINAL_STDOUT.len());
        let endpoint = instance.collector.endpoint();
        let mut stderr = StderrGrant::new(endpoint, ConsoleBudget::new(7).unwrap());
        let mut stdout_backing = [0; 25];
        let mut console = ConsoleFixture::new(Some(&mut stdout_backing)).unwrap();
        let handle = console.get_std_handle(STD_OUTPUT_HANDLE).unwrap();

        let (first, rest) = ORIGINAL_STDOUT.split_at(8);
        assert_eq!(console.write_file(handle, first), Ok(8));
        instance
            .record(0, GuestResultEvent::Stdout(console.output()))
            .unwrap();
        assert_eq!(stderr.record(&mut instance, 1, b"note:"), Ok(5));
        assert_eq!(console.write_file(handle, rest), Ok(17));
        instance
            .record(2, GuestResultEvent::Stdout(&console.output()[8..]))
            .unwrap();
        assert_eq!(stderr.record(&mut instance, 3, b"\r\n"), Ok(2));
        console.exit_process(WIDE_EXIT).unwrap();
        instance
            .record(4, GuestResultEvent::Exit(console.exit_status().unwrap()))
            .unwrap();

        let retired = instance.retire();
        let (result, stderr_bytes) = stderr.validate(&mut instance, &retired).unwrap();
        assert_eq!(result.endpoint(), endpoint);
        assert_eq!(result.stdout(), ORIGINAL_STDOUT);
        assert_eq!(stderr_bytes, b"note:\r\n");
        assert_eq!(result.guest_exit_code(), WIDE_EXIT);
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
}
