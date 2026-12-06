//! Layer-major traversal reuses each verified weight extent for every new
//! position before dropping that layer. Only KV and output norm persist between calls.
use super::*;
use mrml_model_cpu::extent::PAGE_BYTES;

type ReadAt<'a> = dyn FnMut(u64, &mut [u8]) -> Result<()> + 'a;
const STRIDE: usize = DIM / 32 * 34;
const TILE_ROWS: usize = PAGE_BYTES / STRIDE;

pub(in crate::runtime::cpu_logits) struct Streamed<'a> {
    file: &'a GgufFile,
    read: &'a mut ReadAt<'a>,
    embedding: u64,
    output_norm: Vector<f32>,
    caches: Vector<(Vector<f32>, Vector<f32>)>,
    position: usize,
}

impl<'a> Streamed<'a> {
    pub(in crate::runtime::cpu_logits) fn new(file: &'a GgufFile, read: &'a mut ReadAt<'a>) -> Result<Self> {
        validate_model(file)?;
        let info = matrix_info(file, "token_embd.weight", DIM, VOCAB)?;
        let embedding = file.data_offset + info.offset;
        let output_norm = norm_weights(file, "output_norm.weight", &mut |t| {
            load_extent(file, t, read)
        })?;
        Ok(Self {
            file,
            read,
            embedding,
            output_norm,
            caches: (0..LAYERS)
                .map(|_| (Vector::new(), Vector::new()))
                .collect(),
            position: 0,
        })
    }

    fn forward(&mut self, ids: &[u32]) -> Result<Vector<f32>> {
        let mut states = Vector::new();
        states
            .try_resize(ids.len() * DIM, 0.0)
            .map_err(|_| anyhow!("hidden state allocation"))?;
        let mut row = [0u8; STRIDE];
        for (&id, state) in ids.iter().zip(states.chunks_exact_mut(DIM)) {
            (self.read)(self.embedding + u64::from(id) * STRIDE as u64, &mut row)?;
            quant::dequantize_q8_0(&row, state);
        }
        for (i, (keys, values)) in self.caches.iter_mut().enumerate() {
            let mut layer = Layer::load(self.file, i, Storage::Compact, &mut |t| {
                load_extent(self.file, t, self.read)
            })?;
            core::mem::swap(keys, &mut layer.keys);
            core::mem::swap(values, &mut layer.values);
            for (n, hidden) in states.chunks_exact_mut(DIM).enumerate() {
                layer.step(hidden, self.position + n)?;
            }
            core::mem::swap(keys, &mut layer.keys);
            core::mem::swap(values, &mut layer.values);
        }
        let last = &states[states.len() - DIM..];
        let input: Vector<f64> = norm(last, &self.output_norm)
            .into_iter()
            .map(f64::from)
            .collect();
        let mut tile = Vector::new();
        tile.try_resize(TILE_ROWS * STRIDE, 0)
            .map_err(|_| anyhow!("head tile allocation"))?;
        let mut logits = Vector::new();
        logits
            .try_resize(VOCAB, 0.0)
            .map_err(|_| anyhow!("logits allocation"))?;
        for (n, outputs) in logits.chunks_mut(TILE_ROWS).enumerate() {
            let rows = &mut tile[..outputs.len() * STRIDE];
            (self.read)(self.embedding + (n * TILE_ROWS * STRIDE) as u64, rows)?;
            for (out, row) in outputs.iter_mut().zip(rows.chunks_exact(STRIDE)) {
                *out = compact_dot(row, &input);
            }
        }
        self.position += ids.len();
        Ok(logits)
    }
}

// Matrix and norm loaders validate each fixed tensor's type and dimensions
// before calling this function. GGUF parsing already checked its entire range.
fn load_extent(
    file: &GgufFile,
    tensor: &GgufTensorInfo,
    read: &mut ReadAt<'_>,
) -> Result<Vector<u8>> {
    let mut data = Vector::new();
    data.try_resize(tensor.size_bytes, 0)
        .map_err(|_| anyhow!("tensor staging allocation"))?;
    let mut offset = file.data_offset + tensor.offset;
    for piece in data.chunks_mut(PAGE_BYTES) {
        read(offset, piece)?;
        offset += piece.len() as u64;
    }
    Ok(data)
}

impl Evaluation for Streamed<'_> {
    fn reset(&mut self) {
        for (keys, values) in &mut self.caches {
            keys.clear();
            values.clear();
        }
        self.position = 0;
    }

    fn logits(&mut self, ids: &[u32]) -> Result<Vector<f32>> {
        if ids.is_empty()
            || ids.len() > LIMIT - self.position
            || ids.iter().any(|&id| id as usize >= VOCAB)
        {
            bail!("invalid diagnostic sequence");
        }
        let result = self.forward(ids);
        if result.is_err() {
            self.reset();
        }
        result
    }

    fn check_cache(&self, pos: usize) -> Result<()> {
        if self.position != pos
            || self
                .caches
                .iter()
                .any(|(k, v)| k.len() != pos * KV || v.len() != pos * KV)
        {
            bail!("cache geometry mismatch");
        }
        Ok(())
    }
}
