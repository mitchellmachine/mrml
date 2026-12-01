//! Hosted invocation of the service handler with a separately signed ordinary
//! application image. The retained application backing here is staged metadata.
extern crate std;
use super::*;
use crate::matvec::latency::{Failure, GpuEstimate, GpuMatvec, ProviderReadiness, Selector};
use core::cell::Cell;
use mrml_kernel::{
    AdmittedApplicationGuestFactory, CpuBudgetSpec, CpuBudgetTable, IsolationApplicationSpec,
    IsolationMode, IsolationPlacement, MemoryPoolTable, MicrovmProjectionDescriptor,
    MicrovmProjectionRequirements, PhysAddr, PreparedMicrovmApplicationBackend, SignedArtifact,
    TrustRoot, admit_microvm_projection, launch_prepared_isolation_application_route,
    prepare_isolation_application_route, reserve_microvm_guest_ram,
};
use std::io::Read;

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Dispatch,
    DispatchWithdraw,
    Collect,
    Expiry,
    ExpireDuringSubmit,
    Withdraw,
    RouteRetired,
    DropPending,
    NoComputeProjection,
}

// Eligibility probe only. A ready but unmeasured provider must stay off GPU.
#[derive(Default)]
struct Unmeasured {
    estimates: Cell<usize>,
}
impl GpuMatvec for Unmeasured {
    fn estimate(&self, _: Matvec<'_>) -> Option<GpuEstimate> {
        self.estimates.set(self.estimates.get() + 1);
        None
    }
    fn execute(&mut self, _: Matvec<'_>, _: &mut [f32]) -> Result<(), Failure> {
        panic!("unmeasured provider was dispatched");
    }
}

fn exercise(
    image: &VerifiedExecutable<'_>,
    length: usize,
    case: Case,
    selector: &mut Selector,
    readiness: &ProviderReadiness,
    expect_ready: bool,
    after_collect: impl FnOnce(),
) {
    let a = image.artifact();
    let domain = ObjectId(80);
    let spec = IsolationApplicationSpec::new(
        domain,
        ObjectId(81),
        a.version(),
        *a.digest(),
        3,
        4,
        IsolationPlacement::Microvm,
    )
    .unwrap();
    let va = image.image().image_base();
    let phys = |v| PhysAddr::new(v).unwrap();
    let staged = ApplicationLaunch::new(
        phys(0x100000),
        length as u64,
        phys(0x400000),
        u64::from(image.image().image_size()).div_ceil(4096),
        va,
        va + u64::from(image.image().entry_rva()),
        phys(0x800000),
        8,
        0x70000000,
        phys(0xa00000),
        32,
        a.version(),
        *a.digest(),
    )
    .unwrap();
    let mut admission =
        IsolationAdmissionTable::<1>::new(IsolationMode::HostedRegression, 3, 4).unwrap();
    let pending = prepare_isolation_application_route(&mut admission, spec).unwrap();
    let mut backend =
        PreparedMicrovmApplicationBackend::new(AdmittedApplicationGuestFactory::new(spec, staged));
    let route =
        launch_prepared_isolation_application_route(&mut admission, &mut backend, pending).unwrap();
    let source = *route.endpoint();
    let mut other_admission =
        IsolationAdmissionTable::<1>::new(IsolationMode::HostedRegression, 3, 4).unwrap();
    let other_pending = prepare_isolation_application_route(&mut other_admission, spec).unwrap();
    let mut other_backend =
        PreparedMicrovmApplicationBackend::new(AdmittedApplicationGuestFactory::new(spec, staged));
    let other_route = launch_prepared_isolation_application_route(
        &mut other_admission,
        &mut other_backend,
        other_pending,
    )
    .unwrap();
    let other = *other_route.endpoint();
    let admission = RefCell::new(admission);

    let mut caps = CapabilitySpace::<8>::new();
    let mut memory = MemoryPoolTable::<1, 1>::new(90).unwrap();
    let (pool, memory_cap) = memory
        .create_root(
            32,
            1,
            0,
            Rights::ALLOCATE
                .union(Rights::INSPECT)
                .union(Rights::CONTROL),
            &mut caps,
        )
        .unwrap();
    let (ram, ram_cap) =
        reserve_microvm_guest_ram(&mut memory, pool, memory_cap, 32, &mut caps).unwrap();
    let mut cpu = CpuBudgetTable::<1, 1>::new(91).unwrap();
    let (budget, cpu_cap) = cpu
        .create_root(CpuBudgetSpec::new(1, 5000, 10000, 7, 1).unwrap(), &mut caps)
        .unwrap();
    let vcpu = cpu
        .reserve_vcpus(budget, cpu_cap, domain, 1, &caps)
        .unwrap();
    let object = ObjectId(82);
    let grant = caps.insert(object, Rights::EXECUTE).unwrap();
    let render = caps.insert(ObjectId(83), Rights::SIGNAL).unwrap();
    let mut descriptors = [
        Some(
            MicrovmProjectionDescriptor::new(
                MicrovmProjectionKind::InterfaceTransport,
                ObjectId(83),
                1,
                render,
                Rights::SIGNAL,
            )
            .unwrap(),
        ),
        None,
    ];
    if case != Case::NoComputeProjection {
        descriptors[1] = Some(
            MicrovmProjectionDescriptor::new(
                MicrovmProjectionKind::VirtualGpu,
                object,
                1,
                grant,
                Rights::EXECUTE,
            )
            .unwrap(),
        );
    }
    let kinds = [
        MicrovmProjectionKind::InterfaceTransport,
        MicrovmProjectionKind::VirtualGpu,
    ];
    let required = if case == Case::NoComputeProjection {
        &kinds[..1]
    } else {
        &kinds[..]
    };
    let requirements =
        MicrovmProjectionRequirements::for_application(spec, 32, 1, required).unwrap();
    let plan = admit_microvm_projection(
        requirements,
        ram,
        ram_cap,
        &memory,
        vcpu,
        cpu_cap,
        &cpu,
        descriptors,
        &caps,
    )
    .unwrap();
    let installed = (source, plan.activate_data_plane().unwrap());
    let owner = ComputeOwner {
        route: &route,
        admission: &admission,
        projection: &installed,
        staged: backend.active_guest(source).unwrap(),
        image,
        caps: &mut caps,
        compute_object: object,
    };
    let mut weights = [0xff; 34];
    weights[..2].copy_from_slice(&0x3800u16.to_le_bytes());
    let mut unmeasured = Unmeasured::default();
    let acquired = Cell::new(false);
    let time = Cell::new(10);
    let clock_reads = Cell::new(0);
    let now = || {
        let read = clock_reads.get() + 1;
        clock_reads.set(read);
        if case == Case::ExpireDuringSubmit && read == 3 {
            time.set(20); // After admission and execution, before returning the fence.
        }
        time.get()
    };
    'lease: {
        if matches!(
            case,
            Case::Dispatch | Case::DispatchWithdraw | Case::NoComputeProjection
        ) {
            let mut activation = [0; 128];
            for bytes in activation.chunks_exact_mut(4) {
                bytes.copy_from_slice(&3.0f32.to_le_bytes());
            }
            let bound = CpuRowDispatcher::bind(owner, &weights, activation, selector, &now, 20);
            if case == Case::NoComputeProjection {
                assert!(matches!(bound, Err(ComputeError::Denied)));
                drop(bound);
                assert_eq!(caps.authorize_exact(grant, Rights::EXECUTE), Ok(object));
                return;
            }
            exercise_dispatch(&mut bound.unwrap(), source, other, grant, render, case);
            break 'lease;
        }
        let provider = readiness.provider(|| {
            acquired.set(true);
            &mut unmeasured
        });
        assert_eq!(acquired.get(), expect_ready);
        let endpoint = OneShotRow::bind(owner, &weights, selector.begin(provider), None, &now, 20);
        let mut endpoint = endpoint.unwrap();
        let mut snapshot = [0; 132];
        for b in snapshot[4..].chunks_exact_mut(4) {
            b.copy_from_slice(&3.0f32.to_le_bytes());
        }
        let request = wire::SubmitRowRequest {
            activation: wire::BorrowedReadView::within(4, 128, 132).unwrap(),
        };
        assert_eq!(
            endpoint.submit_row(other, grant, request, &snapshot),
            Err(wire::SubmitRowError::PermissionDenied)
        );
        assert_eq!(
            endpoint.submit_row(source, render, request, &snapshot),
            Err(wire::SubmitRowError::PermissionDenied)
        );
        let submitted = endpoint.submit_row(source, grant, request, &snapshot);
        if case == Case::ExpireDuringSubmit {
            assert_eq!(submitted, Err(wire::SubmitRowError::PermissionDenied));
            break 'lease;
        }
        let fence = submitted.unwrap();
        snapshot.fill(0);
        let collect = wire::CollectRowRequest { fence };
        assert_eq!(
            endpoint.collect_row(source, grant, wire::CollectRowRequest { fence: fence + 1 }),
            Err(wire::CollectRowError::InvalidRequest)
        );
        assert_eq!(
            endpoint.submit_row(source, grant, request, &snapshot),
            Err(wire::SubmitRowError::Unavailable)
        );
        match case {
            Case::Collect => {
                assert_eq!(
                    endpoint.collect_row(other, grant, collect),
                    Err(wire::CollectRowError::PermissionDenied)
                );
                assert_eq!(
                    endpoint.collect_row(source, render, collect),
                    Err(wire::CollectRowError::PermissionDenied)
                );
                let reply = endpoint.collect_row(source, grant, collect).unwrap();
                assert_eq!(
                    (
                        f32::from_bits(reply.value_bits),
                        reply.backend,
                        reply.reason
                    ),
                    (
                        -48.0,
                        wire::BACKEND_CPU,
                        if expect_ready {
                            wire::REASON_UNKNOWN_LATENCY
                        } else {
                            wire::REASON_CPU_ONLY
                        }
                    )
                );
                after_collect();
                assert_eq!(
                    endpoint.submit_row(source, grant, request, &snapshot),
                    Err(wire::SubmitRowError::Unavailable)
                );
                assert_eq!(
                    endpoint.collect_row(source, grant, collect),
                    Err(wire::CollectRowError::Unavailable)
                );
            }
            Case::Expiry => {
                time.set(20);
                assert_eq!(
                    endpoint.collect_row(source, grant, collect),
                    Err(wire::CollectRowError::PermissionDenied)
                );
            }
            Case::Withdraw => {
                endpoint.retire();
                after_collect();
                assert_eq!(
                    endpoint.submit_row(source, grant, request, &snapshot),
                    Err(wire::SubmitRowError::Unavailable)
                );
                assert_eq!(
                    endpoint.collect_row(source, grant, collect),
                    Err(wire::CollectRowError::Unavailable)
                );
            }
            Case::RouteRetired => {
                route.retire_in(&mut admission.borrow_mut()).unwrap();
                assert_eq!(
                    endpoint.collect_row(source, grant, collect),
                    Err(wire::CollectRowError::PermissionDenied)
                );
            }
            Case::DropPending => {}
            Case::Dispatch
            | Case::DispatchWithdraw
            | Case::NoComputeProjection
            | Case::ExpireDuringSubmit => unreachable!(),
        }
    }

    assert_eq!(unmeasured.estimates.get(), usize::from(expect_ready));
    assert!(caps.authorize_exact(grant, Rights::EXECUTE).is_err());
    assert_eq!(
        caps.authorize_exact(render, Rights::SIGNAL),
        Ok(ObjectId(83))
    );
    backend.retire_guest(&source).unwrap();
}

fn exercise_dispatch(
    dispatcher: &mut CpuRowDispatcher<'_, 1, 8, 2>,
    source: ApplicationMicrovmEndpoint,
    sibling: ApplicationMicrovmEndpoint,
    grant: Capability,
    signal: Capability,
    case: Case,
) {
    let submit = wire::SubmitRowRequest {
        activation: wire::BorrowedReadView::within(0, 128, 128).unwrap(),
    };
    let submit_frame = submit.encode();
    for (caller, leaf) in [(sibling, grant), (source, signal)] {
        let reply = dispatcher.dispatch(caller, leaf, &submit_frame).unwrap();
        assert_eq!(
            submit.decode_reply(&reply),
            Some(Err(wire::SubmitRowError::PermissionDenied))
        );
    }
    let completed = dispatcher.dispatch(source, grant, &submit_frame).unwrap();
    let fence = submit.decode_reply(&completed).unwrap().unwrap();
    let collect = wire::CollectRowRequest { fence };
    let collect_frame = collect.encode();
    for (caller, leaf) in [(sibling, grant), (source, signal)] {
        let reply = dispatcher.dispatch(caller, leaf, &collect_frame).unwrap();
        assert_eq!(
            collect.decode_reply(&reply),
            Some(Err(wire::CollectRowError::PermissionDenied))
        );
    }
    if case == Case::DispatchWithdraw {
        dispatcher.retire();
    } else {
        let reply = dispatcher.dispatch(source, grant, &collect_frame).unwrap();
        let row = collect.decode_reply(&reply).unwrap().unwrap();
        assert_eq!(row.value_bits, (-48.0f32).to_bits());
        assert_eq!(
            (row.backend, row.reason),
            (wire::BACKEND_CPU, wire::REASON_CPU_ONLY)
        );
    }
    let reply = dispatcher.dispatch(source, grant, &collect_frame).unwrap();
    assert_eq!(
        collect.decode_reply(&reply),
        Some(Err(wire::CollectRowError::Unavailable))
    );
}

#[test]
#[ignore = "requires a separately signed application envelope and independent development root"]
fn signed_app_scoped_row_lifecycle() {
    const MAX_FIXTURE_SIZE: u64 = 1 << 20;
    let mut bytes = std::vec::Vec::new();
    std::fs::File::open(std::env::var_os("MRML_COMPUTE_APP").unwrap())
        .unwrap()
        .take(MAX_FIXTURE_SIZE + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() as u64 <= MAX_FIXTURE_SIZE);
    let digest = std::env::var("MRML_GRAPHICS_CLIENT_ROOT").unwrap();
    assert_eq!(digest.len(), 128);
    let key = core::array::from_fn(|i| u8::from_str_radix(&digest[i * 2..i * 2 + 2], 16).unwrap());
    let root = TrustRoot::new(ArtifactKind::ApplicationImage, key, 1);
    let image = SignedArtifact::decode(&bytes)
        .unwrap()
        .verify_executable(&root, ArtifactKind::ApplicationImage)
        .unwrap();
    let readiness = ProviderReadiness::default();
    let mut selector = Selector::default();
    for case in [
        Case::Dispatch,
        Case::DispatchWithdraw,
        Case::Expiry,
        Case::ExpireDuringSubmit,
        Case::Withdraw,
        Case::RouteRetired,
        Case::DropPending,
        Case::NoComputeProjection,
    ] {
        exercise(
            &image,
            bytes.len(),
            case,
            &mut selector,
            &readiness,
            false,
            || {},
        );
    }

    // The worker cannot complete startup until the owner collects the CPU
    // answer. Synchronize entry too, so a late-starting worker cannot pass.
    let (release, wait) = std::sync::mpsc::sync_channel::<()>(1);
    let (entered, entering) = std::sync::mpsc::sync_channel::<()>(0);
    let timeout = std::time::Duration::from_secs(10);
    std::thread::scope(|scope| {
        let event = &readiness;
        let init = scope.spawn(move || {
            entered.send(()).unwrap();
            let release = wait.recv_timeout(timeout);
            // Unblock both sides on test failure, then propagate the error.
            event.publish_ready();
            release.unwrap();
        });
        entering.recv_timeout(timeout).unwrap();
        exercise(
            &image,
            bytes.len(),
            Case::Collect,
            &mut selector,
            &readiness,
            false,
            || {
                release.send(()).unwrap();
                init.join().unwrap();
            },
        );
    });
    exercise(
        &image,
        bytes.len(),
        Case::Collect,
        &mut selector,
        &readiness,
        true,
        || {},
    );
}
