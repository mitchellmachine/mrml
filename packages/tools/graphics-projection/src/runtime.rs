//! Hosted checks of the pinned SmolLM2 model and its first gate projection.

use mrml_crypto::Sha256;
use mrml_graphics::matvec::{
    Matrix, Matvec, Shape,
    latency::{Backend, Reason, Selector},
};
use mrml_runtime::{File, Instant, Vector, command_arguments, mrml_println};
use mrml_tensor::{
    DType, GgufFile,
    error::{Result, anyhow, bail},
    quant::dequantize_q8_0,
};

use crate::command_matcher;
#[path = "cpu_logits.rs"]
mod cpu_logits;
#[cfg(feature = "cuda")]
#[path = "hosted_cuda.rs"]
mod hosted_cuda;
#[path = "model_checks.rs"]
mod model_checks;
#[path = "tokenizer_cases.rs"]
mod tokenizer_cases;

const NAME: &str = "blk.0.ffn_gate.weight";
const ROWS: usize = 2560;
const COLS: usize = 960;
const ROW_BYTES: usize = COLS / 32 * 34;
const TILES: [usize; 3] = [1024, 1024, 512];
const FILE_BYTES: u64 = 386_404_992;
const FILE_SHA: [u8; 32] = [
    0x48, 0xab, 0x30, 0x34, 0xd0, 0xdd, 0x40, 0x1f, 0xbc, 0x72, 0x1e, 0xb1, 0xdf, 0x32, 0x17, 0x90,
    0x2f, 0xee, 0x7d, 0xab, 0x90, 0x78, 0x99, 0x2d, 0x66, 0x43, 0x1f, 0x09, 0xb7, 0x75, 0x02, 0x01,
];
const WEIGHT_SHA: [u8; 32] = [
    0x05, 0xb6, 0xbd, 0x69, 0x4c, 0x63, 0xa4, 0x3a, 0xe4, 0x8e, 0xb7, 0x5d, 0x5f, 0x7c, 0x02, 0x65,
    0xa9, 0x54, 0x9e, 0x0c, 0xac, 0xe5, 0xe2, 0xc8, 0x15, 0xbc, 0x9e, 0x06, 0xe7, 0x1d, 0xab, 0x26,
];
// SHA-256 of all 2560 little-endian FP64 oracle results in GGUF row order.
const REFERENCE_SHA: [u8; 32] = [
    0xd2, 0x37, 0x62, 0x92, 0xd3, 0x67, 0x69, 0x56, 0x83, 0x50, 0x33, 0xf6, 0xea, 0xac, 0x0f, 0xc8,
    0x1d, 0xfc, 0x22, 0x90, 0x44, 0xe8, 0x17, 0x8a, 0xae, 0x5d, 0x26, 0xa7, 0x19, 0x24, 0x2e, 0xc0,
];

fn verify_artifact(path: &str) -> Result<()> {
    let mut file = File::open(path)?;
    if file.len()? != FILE_BYTES {
        bail!("unexpected SmolLM2 artifact length");
    }
    let mut hash = Sha256::new();
    let mut buffer = [0; 32768];
    for _ in 0..FILE_BYTES / buffer.len() as u64 {
        file.read_exact(&mut buffer)?;
        hash.update(&buffer);
    }
    let tail = (FILE_BYTES % buffer.len() as u64) as usize;
    file.read_exact(&mut buffer[..tail])?;
    hash.update(&buffer[..tail]);
    if hash.finalize() != FILE_SHA {
        bail!("SmolLM2 file digest mismatch");
    }
    Ok(())
}

fn load_gate(path: &str) -> Result<Vector<u8>> {
    let start = Instant::now();
    verify_artifact(path)?;
    let verify_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    let gguf = GgufFile::open(path)?;
    let metadata_ns = start.elapsed().as_nanos();
    if gguf.version != 3
        || gguf
            .get_meta("general.architecture")
            .and_then(|v| v.as_str())
            != Some("llama")
    {
        bail!("expected GGUF v3 llama architecture");
    }
    for (key, expected) in [
        ("llama.embedding_length", COLS as u32),
        ("llama.block_count", 32),
        ("llama.feed_forward_length", ROWS as u32),
        ("llama.attention.head_count", 15),
        ("llama.attention.head_count_kv", 5),
        ("llama.rope.dimension_count", 64),
        ("llama.context_length", 8192),
        ("llama.vocab_size", 49152),
    ] {
        if gguf.get_meta(key).and_then(|v| v.as_u32()) != Some(expected) {
            bail!("unexpected or absent {key}");
        }
    }
    let info = gguf
        .tensors
        .get(NAME)
        .ok_or_else(|| anyhow!("missing {NAME}"))?;
    if info.dtype != DType::Q8_0
        || info.shape.n_dims != 2
        || info.shape.dims != [COLS, ROWS, 1, 1]
        || info.size_bytes != ROWS * ROW_BYTES
    {
        bail!("unexpected {NAME} type or shape");
    }
    let start = Instant::now();
    let weights = gguf.read_tensor_bytes(info)?;
    let read_ns = start.elapsed().as_nanos();
    if Sha256::digest(&weights) != WEIGHT_SHA {
        bail!("gate tensor digest mismatch");
    }
    mrml_println!(
        "file_verify_ns={verify_ns} gguf_parse_ns={metadata_ns} weight_read_ns={read_ns} weight_bytes={}",
        weights.len()
    );
    Ok(weights)
}

fn reference(weights: &[u8], input: &[f32]) -> Result<Vector<f64>> {
    let mut output = Vector::new();
    let mut dequantized = [0.0; COLS];
    let mut hash = Sha256::new();
    for row in weights.chunks_exact(ROW_BYTES) {
        dequantize_q8_0(row, &mut dequantized);
        let dot: f64 = dequantized
            .iter()
            .zip(input)
            .map(|(&w, &x)| f64::from(w) * f64::from(x))
            .sum();
        hash.update(&dot.to_le_bytes());
        output.push(dot);
    }
    if output.len() != ROWS || hash.finalize() != REFERENCE_SHA {
        bail!("independent all-row oracle digest mismatch");
    }
    Ok(output)
}

fn compare(output: &[f32], oracle: &[f64]) -> Result<f64> {
    if output.len() != ROWS || oracle.len() != ROWS {
        bail!("incomplete projection");
    }
    let mut max_error = 0.0_f64;
    for (index, (&actual, &expected)) in output.iter().zip(oracle).enumerate() {
        let delta = (f64::from(actual) - expected).abs();
        if !actual.is_finite() || delta > 2e-5 + 2e-6 * expected.abs() {
            bail!("projection row {index}: {actual} versus {expected}");
        }
        max_error = max_error.max(delta);
    }
    Ok(max_error)
}

#[derive(Clone, Copy, Default)]
struct CpuTiming {
    total_ns: u128,
    prepare_ns: [u128; 3],
    execute_ns: [u128; 3],
}

fn tile_command<'a>(weights: &'a [u8], rows: usize, input: &'a [f32]) -> Result<Matvec<'a>> {
    let matrix = Matrix::new(
        Shape {
            rows,
            columns: COLS,
        },
        weights,
    )
    .map_err(|e| anyhow!("invalid gate tile: {e:?}"))?;
    Matvec::new(matrix, input).map_err(|e| anyhow!("invalid activation: {e:?}"))
}

fn cpu_projection(weights: &[u8], input: &[f32], output: &mut [f32]) -> Result<CpuTiming> {
    let start = Instant::now();
    let mut timing = CpuTiming::default();
    let mut selector = Selector::default();
    let mut first = 0;
    for (tile, rows) in TILES.into_iter().enumerate() {
        let end = first + rows;
        let prepare = Instant::now();
        let command = tile_command(&weights[first * ROW_BYTES..end * ROW_BYTES], rows, input)?;
        timing.prepare_ns[tile] = prepare.elapsed().as_nanos();
        let execute = Instant::now();
        let decision = selector
            .begin(None)
            .dispatch(command, &mut output[first..end], None, None)
            .map_err(|e| anyhow!("gate dispatch: {e:?}"))?;
        timing.execute_ns[tile] = execute.elapsed().as_nanos();
        if (decision.backend, decision.reason) != (Backend::Cpu, Reason::CpuOnly) {
            bail!("unexpected provider");
        }
        first = end;
    }
    timing.total_ns = start.elapsed().as_nanos();
    if first != ROWS {
        bail!("incomplete tiling");
    }
    Ok(timing)
}

pub(super) fn application_main() -> Result<()> {
    let args = command_arguments();
    if args.len() == 2 && args[1].as_str() == "--match-final-stdin" {
        return command_matcher::match_final_stdin();
    }
    if args.len() == 2 && args[1].as_str() == "--matcher-bench" {
        return command_matcher::benchmark();
    }
    if args.len() == 3 && args[2].as_str() == "--model-extents" {
        return model_checks::smollm(&args[1]);
    }
    if args.len() == 4 && args[2].as_str() == "--joiner-logits" {
        return model_checks::check_joiner(&args[1], &args[3]);
    }
    if args.len() == 4 {
        if args[2].as_str() == "--cpu-logits-streamed" {
            return cpu_logits::check_streamed(&args[1], &args[3]);
        }
        let mode = match args[2].as_str() {
            "--cpu-logits" => Some(cpu_logits::Storage::Compact),
            "--cpu-logits-expanded" => Some(cpu_logits::Storage::Expanded),
            _ => None,
        };
        if let Some(mode) = mode {
            return cpu_logits::check(&args[1], &args[3], mode);
        }
    }
    if args.len() == 3 && args[2].as_str() == "--tokenizer" {
        return tokenizer_cases::check(&args[1]);
    }
    if args.len() == 3 && args[2].as_str() == "--proposal-bench" {
        return cpu_logits::proposals::benchmark(&args[1]);
    }
    let cuda = args.len() == 3 && args[2].as_str() == "--hosted-cuda";
    if args.len() != 2 && !cuda {
        bail!(
            "usage: mrml-graphics-projection --match-final-stdin | --matcher-bench | <exact-smollm2-360m-instruct-q8_0.gguf> [--hosted-cuda | --tokenizer | --proposal-bench | --cpu-logits REFERENCE | --cpu-logits-expanded REFERENCE | --cpu-logits-streamed REFERENCE | --model-extents] | MODEL.onnx --joiner-logits REFERENCE"
        );
    }
    #[cfg(not(feature = "cuda"))]
    if cuda {
        bail!("--hosted-cuda requires the cuda build profile");
    }
    let weights = load_gate(&args[1])?;
    let input: [f32; COLS] =
        core::array::from_fn(|i| (((i * 37) % 257) as i32 - 128) as f32 / 128.0);
    let oracle = reference(&weights, &input)?;
    let mut output = [f32::NAN; ROWS];
    let first = cpu_projection(&weights, &input, &mut output)?;
    let mut max_error = compare(&output, &oracle)?;
    let mut samples = [CpuTiming::default(); 9];
    for sample in &mut samples {
        output.fill(f32::NAN);
        *sample = cpu_projection(&weights, &input, &mut output)?;
        max_error = max_error.max(compare(&output, &oracle)?);
    }
    samples.sort_unstable_by_key(|sample| sample.total_ns);
    let median = samples[4];
    mrml_println!(
        "SmolLM2 llama blocks=32 {NAME} type=8 shape=[960,2560] tiles={TILES:?} rows_verified={ROWS} max_abs_error={max_error}"
    );
    mrml_println!(
        "host CPU first_ns={} median9_ns={} max9_ns={} median_run_prepare_ns={:?} median_run_execute_ns={:?}",
        first.total_ns,
        median.total_ns,
        samples[8].total_ns,
        median.prepare_ns,
        median.execute_ns
    );
    #[cfg(feature = "cuda")]
    if cuda {
        let cpu_ns = core::array::from_fn(|tile| {
            let mut costs = samples.map(|sample| sample.execute_ns[tile] as u64);
            costs.sort_unstable();
            costs[4]
        });
        hosted_cuda::check(&weights, &input, &oracle, cpu_ns)?;
    }
    Ok(())
}
