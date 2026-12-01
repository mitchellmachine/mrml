//! Timed host-driver runs over the same three immutable GGUF row views.
use super::*;
use mrml_graphics::matvec::latency::{CpuSample, Decision, GpuMatvec, ProviderReadiness};
use mrml_tensor::cuda::graphics_matvec::HostedMatvec;

struct Binding<'a> {
    weights: &'a [u8],
    provider: HostedMatvec<'a>,
    selector: Selector,
    cpu: CpuSample,
}

#[derive(Clone, Copy, Debug, Default)]
struct Phases {
    setup_ns: u64,
    weights_ns: u64,
    queue_ns: u64,
    activation_ns: u64,
    launch_and_fence_ns: u64,
    readback_ns: u64,
}

#[derive(Clone, Copy, Default)]
struct Run {
    wall_ns: u128,
    phases: Phases,
    decisions: [Option<Decision>; 3],
    max_error: f64,
}

#[derive(Clone, Copy)]
enum Mode<'a> {
    DirectCuda,
    Adaptive(&'a ProviderReadiness),
}

fn run(bindings: &mut [Binding<'_>], input: &[f32], oracle: &[f64], mode: Mode<'_>) -> Result<Run> {
    let mut out = [f32::NAN; ROWS];
    let mut run = Run::default();
    let start = Instant::now();
    let mut first = 0;
    for (tile, binding) in bindings.iter_mut().enumerate() {
        let rows = TILES[tile];
        let end = first + rows;
        let command = tile_command(binding.weights, rows, input)?;
        let p = &mut binding.provider;
        let mut before = None;
        let backend = match mode {
            Mode::DirectCuda => {
                before = p.estimate(command);
                p.execute(command, &mut out[first..end])
                    .map_err(|e| anyhow!("host CUDA tile {tile}: {e:?}"))?;
                Backend::Gpu
            }
            Mode::Adaptive(readiness) => {
                let decision = binding
                    .selector
                    .begin(readiness.provider(|| {
                        before = p.estimate(command);
                        p
                    }))
                    .dispatch(command, &mut out[first..end], Some(binding.cpu), None)
                    .map_err(|e| anyhow!("adaptive tile {tile}: {e:?}"))?;
                run.decisions[tile] = Some(decision);
                decision.backend
            }
        };
        if backend == Backend::Gpu {
            let before = before.ok_or_else(|| anyhow!("wrong CUDA row binding"))?;
            let measured = p
                .estimate(command)
                .ok_or_else(|| anyhow!("missing fenced estimate"))?;
            if !measured.warm || !measured.resident {
                bail!("incomplete CUDA preparation");
            }
            let ns = |v: Option<u64>| v.ok_or_else(|| anyhow!("missing CUDA timing"));
            if !before.warm {
                run.phases.setup_ns += ns(measured.warmup_ns)?;
            }
            if !before.resident {
                run.phases.weights_ns += ns(measured.weight_upload_ns)?;
            }
            run.phases.queue_ns += ns(measured.queue_ns)?;
            run.phases.launch_and_fence_ns += ns(measured.compute_ns)?;
            let (upload, readback) = p
                .last_transfers_ns()
                .ok_or_else(|| anyhow!("missing CUDA transfers"))?;
            run.phases.activation_ns += upload;
            run.phases.readback_ns += readback;
        }
        first = end;
    }
    run.wall_ns = start.elapsed().as_nanos();
    run.max_error = compare(&out, oracle)?;
    Ok(run)
}

pub(super) fn check(weights: &[u8], input: &[f32], oracle: &[f64], cpu_ns: [u64; 3]) -> Result<()> {
    let start = Instant::now();
    let mut bindings = Vector::new();
    let mut first = 0;
    for (tile, rows) in TILES.into_iter().enumerate() {
        let end = first + rows;
        let view = &weights[first * ROW_BYTES..end * ROW_BYTES];
        let matrix = tile_command(view, rows, input)?.matrix();
        bindings.push(Binding {
            weights: view,
            provider: HostedMatvec::new(matrix),
            selector: Selector::default(),
            cpu: CpuSample {
                shape: matrix.shape(),
                ns: cpu_ns[tile],
            },
        });
        first = end;
    }
    let bind_ns = start.elapsed().as_nanos();
    let readiness = ProviderReadiness::default();
    let pending = run(&mut bindings, input, oracle, Mode::Adaptive(&readiness))?;
    if !pending
        .decisions
        .iter()
        .all(|d| matches!(d, Some(d) if (d.backend, d.reason) == (Backend::Cpu, Reason::CpuOnly)))
    {
        bail!("pending initialization did not complete all three tiles on CPU");
    }
    mrml_println!(
        "host bind_ns={bind_ns} pending_cpu_ns={} decisions={:?}",
        pending.wall_ns,
        pending.decisions
    );
    let cold = run(&mut bindings, input, oracle, Mode::DirectCuda)?;
    mrml_println!(
        "host CUDA cold_ns={} phases={:?} max_abs_error={}",
        cold.wall_ns,
        cold.phases,
        cold.max_error
    );
    let mut samples = [Run::default(); 9];
    for sample in &mut samples {
        *sample = run(&mut bindings, input, oracle, Mode::DirectCuda)?;
    }
    samples.sort_unstable_by_key(|s| s.wall_ns);
    let median = samples[4];
    let max_error = samples
        .iter()
        .fold(cold.max_error, |m, s| m.max(s.max_error));
    mrml_println!(
        "host CUDA resident median9_ns={} max9_ns={} median_phases={:?} all_runs_max_abs_error={max_error}",
        median.wall_ns,
        samples[8].wall_ns,
        median.phases
    );
    readiness.publish_ready();
    let chosen = run(&mut bindings, input, oracle, Mode::Adaptive(&readiness))?;
    mrml_println!(
        "resident adaptive_ns={} phases={:?} decisions={:?} max_abs_error={}",
        chosen.wall_ns,
        chosen.phases,
        chosen.decisions,
        chosen.max_error
    );
    Ok(())
}
