//! Single-stream exact-weight CPU diagnostic. Reference logits are independent input.
use super::{tokenizer_cases::plain_prompt, verify_artifact};
use mrml_crypto::Sha256;
use mrml_runtime::{File, Instant, Vector, mrml_format, mrml_println};
use mrml_tensor::{
    GgufFile,
    error::{Result, bail},
};
#[path = "cpu_logits/graph.rs"]
mod graph;
#[path = "cpu_logits/proposals.rs"]
pub(super) mod proposals;
use super::{FILE_BYTES, FILE_SHA, model_checks::with_reader};
pub(super) use graph::Storage;
use graph::{Model, Streamed, VOCAB};
use mrml_model_cpu::extent::Identity;
use mrml_tensor::error::anyhow;

trait Evaluation {
    fn reset(&mut self);
    fn logits(&mut self, ids: &[u32]) -> Result<Vector<f32>>;
    fn check_cache(&self, pos: usize) -> Result<()>;
}

const ORACLE_SHA: [u8; 32] = [
    0x62, 0x1c, 0x01, 0xe7, 0xd0, 0xb5, 0xd7, 0xf8, 0x59, 0xe0, 0xbe, 0xc8, 0x58, 0x7f, 0x95, 0xcc,
    0xb0, 0x5b, 0x98, 0xa6, 0xe6, 0x82, 0xbc, 0xc1, 0x1c, 0x0f, 0x22, 0x7d, 0xb9, 0x1b, 0x70, 0x90,
];
const NEXT: u32 = 14297;
fn reference(path: &str) -> Result<Vector<f32>> {
    let mut file = File::open(path)?;
    if file.len()? != (2 * VOCAB * 4) as u64 {
        bail!("wrong reference size");
    }
    let mut bytes = Vector::new();
    bytes.resize(2 * VOCAB * 4, 0u8);
    file.read_exact(&mut bytes)?;
    if Sha256::digest(&bytes) != ORACLE_SHA {
        bail!("reference digest mismatch");
    }
    Ok(bytes
        .chunks_exact(4)
        .map(|v| f32::from_le_bytes(v.try_into().unwrap()))
        .collect())
}
fn compare(label: &str, actual: &[f32], expected: &[f32]) -> Result<bool> {
    if actual.len() != VOCAB || expected.len() != VOCAB {
        bail!("incomplete vocabulary");
    }
    let mut max = 0f64;
    let mut sq = 0f64;
    let (mut top, mut reference_top) = (0, 0);
    for (i, (&a, &b)) in actual.iter().zip(expected).enumerate() {
        if !a.is_finite() || !b.is_finite() {
            bail!("nonfinite logit");
        }
        let delta = f64::from(a) - f64::from(b);
        max = max.max(delta.abs());
        sq += delta * delta;
        if a > actual[top] {
            top = i;
        }
        if b > expected[reference_top] {
            reference_top = i;
        }
    }
    let rms = mrml_math::sqrt((sq / VOCAB as f64) as f32);
    mrml_println!(
        "{label} entries={VOCAB} max_abs={max} rms={rms} top={top} reference_top={reference_top}"
    );
    Ok(max <= 0.30 && rms <= 0.060 && top == reference_top)
}
pub(super) fn check(path: &str, oracle_path: &str, storage: Storage) -> Result<()> {
    let total = Instant::now();
    let start = Instant::now();
    verify_artifact(path)?;
    let hash_ns = start.elapsed().as_nanos();
    let golden = reference(oracle_path)?;
    let start = Instant::now();
    let file = GgufFile::open(path)?;
    let prompt = plain_prompt(&file)?;
    let metadata_prompt_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    let mut model = Model::load(&file, storage)?;
    drop(file);
    let weights_ns = start.elapsed().as_nanos();
    let ready_ns = total.elapsed().as_nanos();
    let timing = mrml_format!(
        "storage={storage:?} cold_ready_ns={ready_ns} artifact_hash_ns={hash_ns} metadata_prompt_ns={metadata_prompt_ns} weights_ns={weights_ns}"
    );
    evaluate(&mut model, &prompt, &golden, &timing)
}

pub(super) fn check_streamed(path: &str, oracle_path: &str) -> Result<()> {
    let start = Instant::now();
    let golden = reference(oracle_path)?;
    with_reader(
        File::open(path)?,
        Identity {
            bytes: FILE_BYTES,
            sha256: FILE_SHA,
        },
        |reader| {
            let verify_ns = start.elapsed().as_nanos();
            let mut read = |at, dst: &mut [u8]| {
                reader
                    .read_exact(at, dst)
                    .map_err(|e| anyhow!("model extent at {at}: {e:?}"))
            };
            let file = GgufFile::from_extents(FILE_BYTES, &mut read)?;
            let prompt = plain_prompt(&file)?;
            let mut model = Streamed::new(&file, &mut read)?;
            let ready_ns = start.elapsed().as_nanos();
            let timing = mrml_format!(
                "storage=Streamed cold_ready_ns={ready_ns} oracle_and_backing_verify_ns={verify_ns}"
            );
            evaluate(&mut model, &prompt, &golden, &timing)
        },
    )
}

fn evaluate(
    model: &mut impl Evaluation,
    prompt: &[u32],
    golden: &[f32],
    timing: &str,
) -> Result<()> {
    model.check_cache(0)?;
    let start = Instant::now();
    let pre = model.logits(prompt)?;
    let prefill_ns = start.elapsed().as_nanos();
    model.check_cache(prompt.len())?;
    let start = Instant::now();
    let decoded = model.logits(&[NEXT])?;
    let decode_ns = start.elapsed().as_nanos();
    mrml_println!("{timing} prefill_33_ns={prefill_ns} cached_token_ns={decode_ns}");
    let mut digest = Sha256::new();
    for value in pre.iter().chain(decoded.iter()) {
        digest.update(&value.to_le_bytes());
    }
    mrml_println!("ordered prefill+decode SHA-256 {:02x?}", digest.finalize());
    model.check_cache(prompt.len() + 1)?;
    let a = compare("prefill", &pre, &golden[..VOCAB])?;
    let b = compare("cached_decode", &decoded, &golden[VOCAB..])?;
    model.reset();
    model.check_cache(0)?;
    let mut fresh: Vector<u32> = prompt.iter().copied().collect();
    fresh.push(NEXT);
    let replay = model.logits(&fresh)?;
    model.check_cache(fresh.len())?;
    if replay
        .iter()
        .zip(&decoded)
        .any(|(a, b)| a.to_bits() != b.to_bits())
    {
        bail!("fresh full-prefix logits differ from cached decode");
    }
    mrml_println!(
        "reset/full-prefix replay bit-identical for {VOCAB} logits; positions 0..{}; FP32 KV per layer [positions,5,64]",
        fresh.len() - 1
    );
    if !a || !b {
        bail!("reference logits outside acceptance budget");
    }
    Ok(())
}
