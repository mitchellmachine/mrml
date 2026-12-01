//! Hosted diagnostic adapter. Core operators receive an owned handle through
//! the Backing trait; only the explicit hosted CLI resolves paths.
use super::{FILE_BYTES, FILE_SHA};
use mrml_crypto::Sha256;
use mrml_model_cpu::{
    extent::{Backing, Error, Identity, PAGE_BYTES, Reader},
    joiner,
};
use mrml_runtime::{File, Vector, mrml_println};
use mrml_tensor::error::{Result, anyhow, bail};

pub(super) struct Input(File);
impl Backing for Input {
    fn byte_len(&self) -> core::result::Result<u64, Error> {
        self.0.len().map_err(|_| Error::Io)
    }
    fn read_at(&mut self, at: u64, out: &mut [u8]) -> core::result::Result<usize, Error> {
        self.0.seek(at).map_err(|_| Error::Io)?;
        self.0.read_exact(out).map_err(|_| Error::Io)?;
        Ok(out.len())
    }
}
pub(super) fn with_reader(
    file: File,
    id: Identity,
    f: impl FnOnce(&mut Reader<'_, Input>) -> Result<()>,
) -> Result<()> {
    let pages = id.pages().map_err(|e| anyhow!("index size: {e:?}"))?;
    let mut index = Vector::new();
    index
        .try_resize(pages, [0; 32])
        .map_err(|_| anyhow!("index allocation"))?;
    let mut page = [0; PAGE_BYTES];
    let mut r = Reader::open(Input(file), id, &mut index, &mut page)
        .map_err(|e| anyhow!("model verification: {e:?}"))?;
    mrml_println!(
        "backing_bytes={} index_bytes={} private_page_bytes={}",
        id.bytes,
        pages * 32,
        PAGE_BYTES
    );
    f(&mut r)
}
pub(super) fn smollm(path: &str) -> Result<()> {
    const ROW_DIGEST: [u8; 32] = [
        0xd9, 0x0f, 0xcd, 0x31, 0xde, 0x2b, 0x2d, 0x55, 0xc5, 0x8d, 0x38, 0x87, 0x09, 0x3b, 0x5a,
        0x61, 0x50, 0x0d, 0xec, 0x0b, 0x9a, 0x4f, 0xca, 0x1e, 0xee, 0x14, 0xd9, 0xa7, 0x18, 0x12,
        0xb4, 0xbe,
    ];
    with_reader(
        File::open(path)?,
        Identity {
            bytes: FILE_BYTES,
            sha256: FILE_SHA,
        },
        |r| {
            // Pinned token_embd.weight, shape [960,49152], type 8; row stride 30*34.
            let mut hash = Sha256::new();
            let mut row = [0; 1020];
            for token in [57u64, 22806] {
                r.read_exact(1_786_752 + token * 1020, &mut row)
                    .map_err(|e| anyhow!("row: {e:?}"))?;
                hash.update(&row);
            }
            if hash.finalize() != ROW_DIGEST {
                bail!("SmolLM2 rows differ")
            }
            mrml_println!("SmolLM2 tied rows 57 and 22806 matched");
            Ok(())
        },
    )
}
pub(super) fn check_joiner(path: &str, reference: &str) -> Result<()> {
    const REF_SHA: [u8; 32] = [
        0xef, 0x25, 0x18, 0xa7, 0xbf, 0x79, 0x07, 0x86, 0xf4, 0x90, 0x07, 0xdc, 0x7a, 0x16, 0xac,
        0x81, 0x82, 0x56, 0x68, 0x29, 0x6d, 0x69, 0x46, 0xb3, 0xaa, 0x2d, 0xdd, 0x98, 0x07, 0x3f,
        0x85, 0x6a,
    ];
    let mut file = File::open(reference)?;
    let mut raw = [0u8; 6 * 500 * 4];
    if file.len()? != raw.len() as u64 {
        bail!("oracle length")
    }
    file.read_exact(&mut raw)?;
    if Sha256::digest(&raw) != REF_SHA {
        bail!("oracle identity")
    }
    with_reader(File::open(path)?, joiner::MODEL, |r| {
        let mut pass = true;
        for (case, want) in raw.chunks_exact(500 * 4).enumerate() {
            let mut enc = [0.0; 512];
            let mut dec = [0.0; 512];
            for i in 0..512 {
                let n = i as i32;
                (enc[i], dec[i]) = match case {
                    0 => (0.0, 0.0),
                    1 | 2 => (
                        ((n * (13 + case as i32)) % 31 - 15) as f32 / 16.0,
                        ((n * 7) % 19 - 9) as f32 / 16.0,
                    ),
                    3 | 4 => {
                        let sign = if case == 3 { 1.0 } else { -1.0 };
                        (
                            sign * ((n % 23 + 1) as f32) / 16.0,
                            sign * ((n % 5 + 1) as f32) / 32.0,
                        )
                    }
                    _ => (
                        [-24.0, 24.0, 0.0, 4.0, -4.0, 12.0, -12.0, 1.0][i % 8],
                        ((n % 3) - 1) as f32 / 8.0,
                    ),
                };
            }
            let got = joiner::evaluate(r, &enc, &dec).map_err(|e| anyhow!("joiner: {e:?}"))?;
            let mut max = 0.0f64;
            let mut sq = 0.0;
            let mut top = 0;
            let mut ref_top = 0;
            let mut ref_max = f32::NEG_INFINITY;
            for (i, (&v, b)) in got.iter().zip(want.chunks_exact(4)).enumerate() {
                let w = f32::from_le_bytes(b.try_into().unwrap());
                if !v.is_finite() || !w.is_finite() {
                    bail!("nonfinite joiner logit")
                }
                let delta = f64::from(v) - f64::from(w);
                max = max.max(delta.abs());
                sq += delta * delta;
                if v > got[top] {
                    top = i
                };
                if w > ref_max {
                    ref_top = i;
                    ref_max = w
                }
            }
            let rms = mrml_math::sqrt((sq / 500.0) as f32);
            pass &= max <= 0.0001 && sq / 500.0 <= (0.00002f64 * 0.00002) && top == ref_top;
            mrml_println!(
                "case={case} count=500 max_abs={max} rms={rms} top={top} reference_top={ref_top}"
            );
        }
        if !pass {
            bail!("joiner outside predeclared budget")
        }
        Ok(())
    })
}
