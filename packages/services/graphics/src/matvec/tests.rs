use super::latency::*;
use super::*;

const SHAPE: Shape = Shape {
    rows: 1,
    columns: 32,
};

#[test]
fn scalar_matches_independent_dequantization_across_blocks_and_tail_rows() {
    let shape = Shape {
        rows: 9,
        columns: 64,
    };
    let mut bytes = [0; 9 * 68];
    let mut x = [0.0; 64];
    for (i, value) in x.iter_mut().enumerate() {
        *value = (i as f32 - 20.0) / 8.0;
    }
    let mut expected = [0.0f64; 9];
    for (index, block) in bytes.chunks_exact_mut(34).enumerate() {
        let (bits, scale): (u16, f64) = match index % 4 {
            0 => (0xc000, -2.0),
            1 => (1, 1.0 / 16_777_216.0),
            2 => (0x3800, 0.5),
            _ => (0x8000, -0.0),
        };
        block[..2].copy_from_slice(&bits.to_le_bytes());
        for (j, q) in block[2..].iter_mut().enumerate() {
            *q = (128 + 11 * j + index) as u8;
            expected[index / 2] += f64::from(*q as i8) * scale * f64::from(x[index % 2 * 32 + j]);
        }
    }
    let command = Matvec::new(Matrix::new(shape, &bytes).unwrap(), &x).unwrap();
    let mut result = [0.0; 9];
    let d = Selector::default()
        .begin(None)
        .dispatch(command, &mut result, None, None)
        .unwrap();
    assert_eq!((d.backend, d.reason), (Backend::Cpu, Reason::CpuOnly));
    for (v, expected) in result.into_iter().zip(expected) {
        assert!((f64::from(v) - expected).abs() < 0.001);
    }
}

#[test]
fn malformed_views_and_nonfinite_values_fail_before_publication() {
    for (rows, columns, size) in [
        (0, 32, 0),
        (1, 31, 34),
        (usize::MAX, 32, 34),
        (1024, 4096, 34),
        (1, 32, 33),
    ] {
        assert!(Matrix::new(Shape { rows, columns }, &[0; 34][..size]).is_err());
    }
    let mut bytes = [127; 34];
    bytes[1] = 0x7c;
    assert!(Matrix::new(SHAPE, &bytes).is_err());
    bytes[..2].copy_from_slice(&0x4000u16.to_le_bytes());
    let matrix = Matrix::new(SHAPE, &bytes).unwrap();
    assert!(Matvec::new(matrix, &[0.0; 31]).is_err());
    assert!(Matvec::new(matrix, &[f32::NAN; 32]).is_err());
    let cmd = Matvec::new(matrix, &[f32::MAX; 32]).unwrap();
    let mut out = [123.0];
    let mut policy = Selector::default();
    let mut scope = policy.begin(None);
    assert_eq!(
        scope.dispatch(cmd, &mut [], None, None),
        Err(Failure::OutputLength)
    );
    assert_eq!(
        scope.dispatch(cmd, &mut out, None, None),
        Err(Failure::NonFinite)
    );
    assert_eq!(out, [123.0]);
}

// Synthetic policy fixture. It only records dispatches, never represents
// hardware or supplies evidence about numerical CUDA execution.
struct Fixture {
    cost: GpuEstimate,
    calls: usize,
    lose: bool,
}
impl GpuMatvec for Fixture {
    fn estimate(&self, _: Matvec<'_>) -> Option<GpuEstimate> {
        Some(self.cost)
    }
    fn execute(&mut self, _: Matvec<'_>, out: &mut [f32]) -> Result<(), Failure> {
        self.calls += 1;
        out.fill(9.0);
        if self.lose {
            Err(Failure::ProviderLost)
        } else {
            Ok(())
        }
    }
}
fn fixture() -> Fixture {
    Fixture {
        calls: 0,
        lose: false,
        cost: GpuEstimate {
            shape: SHAPE,
            compute_ns: Some(150_000),
            queue_ns: Some(20_000),
            transfer_ns: Some(30_000),
            resident: true,
            warm: true,
            weight_upload_ns: None,
            warmup_ns: None,
        },
    }
}
const CPU: Option<CpuSample> = Some(CpuSample {
    shape: SHAPE,
    ns: 210_000,
});

#[test]
fn readiness_is_sampled_at_the_session_boundary() {
    let mut gpu = fixture();
    let mut policy = Selector::default();
    let event = ProviderReadiness::default();
    let mut bytes = [0xff; 34];
    bytes[..2].copy_from_slice(&0x3800u16.to_le_bytes());
    let cmd = Matvec::new(Matrix::new(SHAPE, &bytes).unwrap(), &[3.0; 32]).unwrap();
    let mut out = [0.0];
    {
        let mut session = policy.begin(event.provider(|| panic!("pending provider was acquired")));
        let d = session.dispatch(cmd, &mut out, CPU, None).unwrap();
        assert_eq!(
            (d.backend, d.reason, out[0]),
            (Backend::Cpu, Reason::CpuOnly, -48.0)
        );
        event.publish_ready();
        let d = session.dispatch(cmd, &mut out, CPU, None).unwrap();
        assert_eq!((d.backend, d.reason), (Backend::Cpu, Reason::SessionPinned));
    }
    let d = policy
        .begin(event.provider(|| &mut gpu))
        .dispatch(cmd, &mut out, CPU, Some(205_000))
        .unwrap();
    assert_eq!(
        (d.backend, d.reason, gpu.calls),
        (Backend::Gpu, Reason::Deadline, 1)
    );
}

#[test]
fn costs_require_matching_measurements_and_all_applicable_phases() {
    let cmd = Matvec::new(Matrix::new(SHAPE, &[0; 34]).unwrap(), &[1.0; 32]).unwrap();
    let mut gpu = fixture();
    let mut out = [0.0];
    let mut run = |gpu: &mut Fixture, cpu| {
        Selector::default()
            .begin(Some(gpu))
            .dispatch(cmd, &mut out, cpu, None)
            .unwrap()
    };
    assert_eq!(run(&mut gpu, CPU).gpu_ns, Some(200_000));
    gpu.cost.resident = false;
    assert_eq!(run(&mut gpu, CPU).reason, Reason::UnknownLatency);
    gpu.cost.weight_upload_ns = Some(20_000);
    assert_eq!(run(&mut gpu, CPU).backend, Backend::Cpu);
    gpu.cost.warm = false;
    assert_eq!(run(&mut gpu, CPU).gpu_ns, None);
    gpu.cost.warmup_ns = Some(5_000);
    assert_eq!(run(&mut gpu, CPU).gpu_ns, Some(225_000));
    gpu.cost.queue_ns = Some(u64::MAX);
    assert_eq!(run(&mut gpu, CPU).reason, Reason::UnknownLatency);
    gpu.cost.queue_ns = None;
    assert_eq!(run(&mut gpu, CPU).backend, Backend::Cpu);
    gpu.cost.queue_ns = Some(1);
    assert_eq!(run(&mut gpu, None).reason, Reason::UnknownLatency);
    gpu.cost.shape.rows += 1;
    assert_eq!(run(&mut gpu, CPU).gpu_ns, None);
}

#[test]
fn deadlines_override_hysteresis_only_at_boundaries_and_loss_is_terminal() {
    let cmd = Matvec::new(Matrix::new(SHAPE, &[0; 34]).unwrap(), &[1.0; 32]).unwrap();
    let mut policy = Selector::default();
    let mut gpu = fixture();
    let mut out = [123.0];
    policy
        .begin(None)
        .dispatch(cmd, &mut out, CPU, None)
        .unwrap();
    {
        let mut utterance = policy.begin(Some(&mut gpu));
        assert_eq!(
            utterance.dispatch(cmd, &mut out, CPU, None).unwrap().reason,
            Reason::Hysteresis
        );
        let pinned = utterance
            .dispatch(cmd, &mut out, CPU, Some(205_000))
            .unwrap();
        assert_eq!(
            (pinned.backend, pinned.reason),
            (Backend::Cpu, Reason::SessionPinned)
        );
    }
    assert_eq!(gpu.calls, 0);
    let d = policy
        .begin(Some(&mut gpu))
        .dispatch(cmd, &mut out, CPU, Some(205_000))
        .unwrap();
    assert_eq!(
        (d.backend, d.reason, gpu.calls),
        (Backend::Gpu, Reason::Deadline, 1)
    );
    let miss = policy
        .begin(Some(&mut gpu))
        .dispatch(cmd, &mut out, CPU, Some(100_000))
        .unwrap();
    assert_eq!(
        (miss.backend, miss.reason),
        (Backend::Gpu, Reason::PredictedDeadlineMiss)
    );
    gpu.lose = true;
    out[0] = 123.0;
    let mut utterance = policy.begin(Some(&mut gpu));
    assert_eq!(
        utterance.dispatch(cmd, &mut out, CPU, None),
        Err(Failure::ProviderLost)
    );
    assert_eq!(
        utterance.dispatch(cmd, &mut out, CPU, None),
        Err(Failure::SessionLost)
    );
    assert_eq!(out, [123.0]);
    assert_eq!(gpu.calls, 3);
}
