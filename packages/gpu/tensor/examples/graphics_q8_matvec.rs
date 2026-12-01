#![no_std]
#![no_main]

use mrml_graphics::matvec::{
    Matrix, Matvec, Shape,
    latency::{CpuSample, GpuMatvec, Selector},
};
use mrml_runtime::{Instant, Vector, mrml_println};
use mrml_tensor::cuda::graphics_matvec::HostedMatvec;

fn application_main() -> mrml_tensor::error::Result<()> {
    for shape in [
        Shape {
            rows: 9,
            columns: 64,
        },
        Shape {
            rows: 320,
            columns: 960,
        },
        Shape {
            rows: 960,
            columns: 2560,
        },
    ] {
        let mut weights = Vector::new();
        weights.resize(shape.rows * shape.columns / 32 * 34, 0u8);
        for (i, block) in weights.chunks_exact_mut(34).enumerate() {
            let scale = [0x3800u16, 0x8001, 0xb400, 0x3222][i % 4];
            block[..2].copy_from_slice(&scale.to_le_bytes());
            for (j, q) in block[2..].iter_mut().enumerate() {
                *q = (i * 13 + j * 11) as u8;
            }
        }
        let mut input = Vector::new();
        for i in 0..shape.columns {
            input.push(((i % 127) as f32 - 63.0) / 31.0);
        }
        let command = Matvec::new(Matrix::new(shape, &weights).unwrap(), &input).unwrap();
        let mut expected = Vector::new();
        expected.resize(shape.rows, 0.0);
        let mut actual = expected.clone();
        let mut policy = Selector::default();
        let mut cpu_samples = [0u64; 9];
        for sample in &mut cpu_samples {
            let start = Instant::now();
            policy
                .begin(None)
                .dispatch(command, &mut expected, None, None)
                .unwrap();
            *sample = start.elapsed().as_nanos().try_into().unwrap();
        }
        cpu_samples.sort_unstable();
        let cpu_ns = cpu_samples[4];
        let mut gpu = HostedMatvec::new(command.matrix());
        let first = policy
            .begin(Some(&mut gpu))
            .dispatch(
                command,
                &mut actual,
                Some(CpuSample { shape, ns: cpu_ns }),
                None,
            )
            .unwrap();
        assert_eq!(
            first.reason,
            mrml_graphics::matvec::latency::Reason::UnknownLatency
        );
        assert!(!gpu.estimate(command).unwrap().resident);
        let calibration = gpu.calibrate(command).unwrap();
        let mut gpu_samples = [0u64; 9];
        for sample in &mut gpu_samples {
            let start = Instant::now();
            gpu.execute(command, &mut actual).unwrap();
            *sample = start.elapsed().as_nanos().try_into().unwrap();
        }
        gpu_samples.sort_unstable();
        for (&v, &reference) in actual.iter().zip(expected.iter()) {
            assert!(
                (v - reference).abs() <= 0.005 + 1e-5 * reference.abs(),
                "{v} versus {reference}"
            );
        }
        mrml_println!(
            "warm wall time (9 samples) CPU median={} ns max={} ns, CUDA median={} ns max={} ns",
            cpu_ns,
            cpu_samples[8],
            gpu_samples[4],
            gpu_samples[8]
        );
        actual.fill(f32::NAN);
        let decision = policy
            .begin(Some(&mut gpu))
            .dispatch(
                command,
                &mut actual,
                Some(CpuSample { shape, ns: cpu_ns }),
                None,
            )
            .unwrap();
        assert!(
            actual
                .iter()
                .zip(expected.iter())
                .all(|(v, r)| (v - r).abs() <= 0.005 + 1e-5 * r.abs())
        );
        mrml_println!(
            "hosted CUDA {:?} calibration {:?} decision {:?}",
            shape,
            calibration,
            decision
        );
        let mut next = gpu.for_next_matrix(command.matrix());
        let cold = policy
            .begin(Some(&mut next))
            .dispatch(
                command,
                &mut actual,
                Some(CpuSample { shape, ns: cpu_ns }),
                None,
            )
            .unwrap();
        assert_eq!(
            next.estimate(command).unwrap().resident,
            cold.backend == mrml_graphics::matvec::latency::Backend::Gpu
        );
        assert!(
            actual
                .iter()
                .zip(expected.iter())
                .all(|(v, r)| (v - r).abs() <= 0.005 + 1e-5 * r.abs())
        );
        mrml_println!("new binding {:?} decision {:?}", shape, cold);
    }
    Ok(())
}
mrml_runtime::mrml_entrypoint!(application_main);
