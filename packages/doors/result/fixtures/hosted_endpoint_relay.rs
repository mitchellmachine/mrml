//! Hosted-only composition of console readiness and launch-bound result collection.
#![forbid(unsafe_code)]

#[path = "../../linux/fixtures/hosted_output_view.rs"]
pub mod hosted_output_view;

use hosted_output_view::{DispatchTurn, HostedOutputView, ReadyOutput, ReadyRead, with_notice_relay};
use mrml_doors_linux::{
    console::{ConsoleDrive, ConsoleSession, ConsoleWriteFinish},
    input::FiniteInput,
};
use mrml_kernel::{
    AdmittedApplicationGuestFactory, ApplicationMicrovmError, IsolationAdmissionTable,
    IsolationApplicationSpec, IsolationMode, IsolationPlacement, ObjectId,
    PreparedMicrovmApplicationBackend, route_isolation_application,
};
use mrml_windows_compat_result::{
    ApplicationResultCollector, ConsoleBudget, GuestResultEvent, ResultIngressState, ResultState,
};

type HostedBackend = PreparedMicrovmApplicationBackend<AdmittedApplicationGuestFactory<()>>;

fn admit_pair(
    budgets: [usize; 2],
) -> (
    IsolationAdmissionTable<2>,
    [HostedBackend; 2],
    [ApplicationResultCollector; 2],
) {
    let specs = [1, 2].map(|domain| {
        IsolationApplicationSpec::new(
            ObjectId(domain),
            ObjectId(domain + 2),
            3,
            [4; 64],
            5,
            6,
            IsolationPlacement::Microvm,
        )
        .unwrap()
    });
    // Unit backing uses the existing admitted factory without creating a VM.
    let mut backends = specs.map(|spec| {
        PreparedMicrovmApplicationBackend::new(AdmittedApplicationGuestFactory::new(spec, ()))
    });
    let mut admission = IsolationAdmissionTable::<2>::new(IsolationMode::TotalMicrovm, 5, 6).unwrap();
    let collectors = std::array::from_fn(|stream| {
        let route = route_isolation_application(&mut admission, &mut backends[stream], specs[stream])
            .unwrap();
        assert!(route.is_live_in(&admission));
        ApplicationResultCollector::new(route, ConsoleBudget::new(budgets[stream]).unwrap())
    });
    (admission, backends, collectors)
}

#[test]
fn two_hosted_launches_keep_results_separate_when_one_view_reconnects() {
    let payloads = [b"abc".as_slice(), b"xy".as_slice()];
    let (mut admission, mut backends, mut collectors) = admit_pair(payloads.map(|bytes| bytes.len()));
    // The hosted owner binds each view slot to the exact admitted endpoint.
    let endpoints = [collectors[0].endpoint(), collectors[1].endpoint()];
    assert_ne!(
        endpoints[0].launch_generation(),
        endpoints[1].launch_generation()
    );
    for (backend, endpoint) in backends.iter().zip(endpoints) {
        assert_eq!(backend.active(), Some(endpoint));
    }
    assert!(matches!(
        backends[0].retire_guest(&endpoints[1]),
        Err(ApplicationMicrovmError::WrongEndpoint)
    ));

    let [mut left_input, mut right_input] = payloads.map(FiniteInput::new);
    let [mut left_scratch, mut right_scratch] = [[0; 3]; 2];
    let mut writers = [
        ConsoleSession::new(&mut left_input, &mut left_scratch).unwrap(),
        ConsoleSession::new(&mut right_input, &mut right_scratch).unwrap(),
    ];
    let [mut left_output, mut right_output] = [[0; 3]; 2];
    let mut view = HostedOutputView::new([
        ReadyOutput::new(&mut left_output),
        ReadyOutput::new(&mut right_output),
    ]);
    for (stream, writer) in writers.iter_mut().enumerate() {
        view.arm(stream);
        assert!(matches!(
            writer.drive(|pending| view.sinks[stream].offer_available(pending)),
            Ok(ConsoleDrive::Progress(count)) if count.get() == [3, 2][stream]
        ));
        assert_eq!(writer.drive(|_| None), Ok(ConsoleDrive::Eof));
        assert_eq!(
            view.sinks[stream].finish_with(|| writer.finish_write()),
            ConsoleWriteFinish::Finished
        );
        view.queue_ready(stream);
    }

    let exits = [0x0102_0325, 0x8000_0013];
    let mut sequences = [0, 0];
    with_notice_relay(|submit, delivered| {
        let retired_registration = view.take_notice().unwrap();
        assert_eq!(retired_registration.stream, 0);
        submit.send(retired_registration).unwrap();
        view.disconnect(0);
        view.arm(0);
        view.queue_ready(0);
        assert_ne!(view.ready_notice(0), Some(retired_registration));

        let mut scratch = [[b'.'; 1]; 2];
        let [left, right] = &mut scratch;
        assert_eq!(
            view.dispatch_notice(delivered.recv().unwrap(), &mut [left, right]),
            DispatchTurn::Discarded(retired_registration)
        );
        assert_eq!(scratch, [[b'.'; 1]; 2]);

        for (stream, expected) in [
            (1, ReadyRead::Bytes(1)),
            (0, ReadyRead::Bytes(1)),
            (1, ReadyRead::Bytes(1)),
            (0, ReadyRead::Bytes(1)),
            (1, ReadyRead::Eof),
            (0, ReadyRead::Bytes(1)),
            (0, ReadyRead::Eof),
        ] {
            let queued = view.take_notice().unwrap();
            assert_eq!(view.ready_notice(stream), Some(queued));
            submit.send(queued).unwrap();
            let notice = delivered.recv().unwrap();
            assert_eq!(notice, queued);
            let [left, right] = &mut scratch;
            let outcome = view.dispatch_notice(notice, &mut [left, right]);
            let progressed = expected == ReadyRead::Bytes(1);
            assert_eq!(outcome, DispatchTurn::Read(notice, expected));

            let collector = &mut collectors[stream];
            let endpoint = endpoints[stream];
            if progressed {
                collector
                    .record(
                        &admission,
                        endpoint,
                        sequences[stream],
                        GuestResultEvent::Stdout(&scratch[stream]),
                    )
                    .unwrap();
                sequences[stream] += 1;
                view.arm(stream);
                view.queue_ready(stream);
                continue;
            }

            // The modeled terminal result is an independent producer input.
            collector
                .record(
                    &admission,
                    endpoint,
                    sequences[stream],
                    GuestResultEvent::Exit(exits[stream]),
                )
                .unwrap();
            collector.close_ingress(&mut admission).unwrap();
            let retired = backends[stream].retire_guest(&endpoint).unwrap();
            let result = collector.validate_after_teardown(&retired).unwrap();
            assert_eq!(result.endpoint(), endpoint);
            assert_eq!(result.stdout(), payloads[stream]);
            assert_eq!(result.guest_exit_code(), exits[stream]);
            if stream == 1 {
                assert_eq!(backends[0].active(), Some(endpoints[0]));
                assert_eq!(collectors[0].state(), ResultState::Receiving);
                assert_eq!(sequences[0], 2);
                submit.send(notice).unwrap();
                let [left, right] = &mut scratch;
                assert_eq!(
                    view.dispatch_notice(delivered.recv().unwrap(), &mut [left, right]),
                    DispatchTurn::Discarded(notice)
                );
            }
        }
        assert_eq!(view.take_notice(), None);
        drop(submit);
        assert!(delivered.recv().is_err());
        Ok(())
    })
    .unwrap();

    assert_eq!(sequences, [3, 2]);
    assert_eq!(backends.map(|backend| backend.active()), [None, None]);
    assert_eq!(
        collectors.map(|collector| collector.state()),
        [ResultState::Validated; 2]
    );
}

#[test]
fn full_stdout_collector_keeps_its_result_when_peer_retires() {
    let (mut admission, [mut full_backend, mut peer_backend], [mut full, mut peer]) =
        admit_pair([3, 2]);
    let full_endpoint = full.endpoint();
    let peer_endpoint = peer.endpoint();
    assert_ne!(full_endpoint, peer_endpoint);

    full.record(&admission, full_endpoint, 0, GuestResultEvent::Stdout(b"a"))
        .unwrap();
    peer.record(
        &admission,
        peer_endpoint,
        0,
        GuestResultEvent::Stdout(b"ok"),
    )
    .unwrap();
    full.record(
        &admission,
        full_endpoint,
        1,
        GuestResultEvent::Stdout(b"bc"),
    )
    .unwrap();
    assert_eq!(full.state(), ResultState::Receiving);

    peer.record(&admission, peer_endpoint, 1, GuestResultEvent::Exit(19))
        .unwrap();
    peer.close_ingress(&mut admission).unwrap();
    let peer_retired = peer_backend.retire_guest(&peer_endpoint).unwrap();
    let peer_result = peer.validate_after_teardown(&peer_retired).unwrap();
    assert_eq!(peer_result.endpoint(), peer_endpoint);
    assert_eq!(peer_result.stdout(), b"ok");
    assert_eq!(peer_result.guest_exit_code(), 19);
    assert_eq!(peer_backend.active(), None);

    assert_eq!(full_backend.active(), Some(full_endpoint));
    assert_eq!(full.ingress_state(), ResultIngressState::Open);
    assert_eq!(full.state(), ResultState::Receiving);
    full.record(&admission, full_endpoint, 2, GuestResultEvent::Exit(37))
        .unwrap();
    full.close_ingress(&mut admission).unwrap();
    let full_retired = full_backend.retire_guest(&full_endpoint).unwrap();
    let full_result = full.validate_after_teardown(&full_retired).unwrap();
    assert_eq!(full_result.endpoint(), full_endpoint);
    assert_eq!(full_result.stdout(), b"abc");
    assert_eq!(full_result.guest_exit_code(), 37);
    assert_eq!(full_backend.active(), None);

    assert_eq!(peer_result.stdout(), b"ok");
    assert_eq!(peer_result.guest_exit_code(), 19);
}
