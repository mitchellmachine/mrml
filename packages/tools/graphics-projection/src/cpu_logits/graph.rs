//! Fixed-shape CPU graph for the verified SmolLM2-360M-Instruct GGUF.
use mrml_runtime::{Vector, mrml_format};
use mrml_tensor::{
    DType, GgufFile,
    error::{Result, anyhow, bail},
    ops, quant,
};
pub(super) const DIM: usize = 960;
const FF: usize = 2560;
const HEAD: usize = 64;
const Q_HEADS: usize = 15;
const KV_HEADS: usize = 5;
const KV: usize = KV_HEADS * HEAD;
const LAYERS: usize = 32;
pub(super) const VOCAB: usize = 49152;
const LIMIT: usize = 64;
const EPS: f32 = 1e-5;
const BASE: f32 = 100000.0;

struct Matrix {
    weights: Vector<f32>,
    width: usize,
}
impl Matrix {
    fn load(g: &GgufFile, name: &str, width: usize, rows: usize) -> Result<Self> {
        let t = g
            .tensors
            .get(name)
            .ok_or_else(|| anyhow!("missing {name}"))?;
        if t.dtype != DType::Q8_0
            || t.shape.n_dims != 2
            || t.shape.dims != [width, rows, 1, 1]
            || t.size_bytes != rows * (width / 32) * 34
        {
            bail!("wrong matrix {name}");
        }
        // Q8_0 values dequantize exactly into FP32. Activations stay floating
        // point, matching the upstream Transformers GGUF load path.
        let mut weights = Vector::new();
        weights
            .try_resize(rows * width, 0.0)
            .map_err(|_| anyhow!("weight allocation for {name}"))?;
        quant::dequantize_q8_0(&g.read_tensor_bytes(t)?, &mut weights);
        Ok(Self { weights, width })
    }
    fn row(&self, id: usize) -> &[f32] {
        &self.weights[id * self.width..(id + 1) * self.width]
    }
    fn project(&self, input: &[f32]) -> Result<Vector<f32>> {
        if input.len() != self.width {
            bail!("projection width mismatch");
        }
        Ok(self
            .weights
            .chunks_exact(self.width)
            .map(|row| {
                row.iter()
                    .zip(input)
                    .map(|(&w, &x)| f64::from(w) * f64::from(x))
                    .sum::<f64>() as f32
            })
            .collect())
    }
}

fn norm_weights(g: &GgufFile, name: &str) -> Result<Vector<f32>> {
    let t = g
        .tensors
        .get(name)
        .ok_or_else(|| anyhow!("missing {name}"))?;
    if t.dtype != DType::F32 || t.shape.n_dims != 1 || t.shape.dims != [DIM, 1, 1, 1] {
        bail!("wrong normalization {name}");
    }
    Ok(g.read_tensor_bytes(t)?
        .chunks_exact(4)
        .map(|v| f32::from_le_bytes(v.try_into().unwrap()))
        .collect())
}
fn norm(x: &[f32], gain: &[f32]) -> Vector<f32> {
    let squares: f64 = x.iter().map(|&v| f64::from(v * v)).sum();
    let scale = 1.0 / mrml_math::sqrt((squares / x.len() as f64) as f32 + EPS);
    x.iter().zip(gain).map(|(&v, &g)| v * scale * g).collect()
}

/// GGUF Llama Q/K rows use adjacent rotary pairs (the converter has already
/// permuted the upstream split-half projection rows).
fn rotate(heads: &mut [f32], pos: usize) {
    let factor = mrml_math::pow(BASE, -2.0 / HEAD as f32);
    for head in heads.chunks_exact_mut(HEAD) {
        let mut angle = pos as f32;
        for pair in head.chunks_exact_mut(2) {
            let (c, s) = (mrml_math::cos(angle), mrml_math::sin(angle));
            let (x, y) = (pair[0], pair[1]);
            pair[0] = x * c - y * s;
            pair[1] = x * s + y * c;
            angle *= factor;
        }
    }
}
struct Layer {
    q: Matrix,
    k: Matrix,
    v: Matrix,
    o: Matrix,
    gate: Matrix,
    up: Matrix,
    down: Matrix,
    attn_norm: Vector<f32>,
    ffn_norm: Vector<f32>,
    keys: Vector<f32>,
    values: Vector<f32>,
}
impl Layer {
    fn load(g: &GgufFile, i: usize) -> Result<Self> {
        let name = |part: &str| mrml_format!("blk.{i}.{part}.weight");
        Ok(Self {
            q: Matrix::load(g, &name("attn_q"), DIM, DIM)?,
            k: Matrix::load(g, &name("attn_k"), DIM, KV)?,
            v: Matrix::load(g, &name("attn_v"), DIM, KV)?,
            o: Matrix::load(g, &name("attn_output"), DIM, DIM)?,
            gate: Matrix::load(g, &name("ffn_gate"), DIM, FF)?,
            up: Matrix::load(g, &name("ffn_up"), DIM, FF)?,
            down: Matrix::load(g, &name("ffn_down"), FF, DIM)?,
            attn_norm: norm_weights(g, &name("attn_norm"))?,
            ffn_norm: norm_weights(g, &name("ffn_norm"))?,
            keys: Vector::new(),
            values: Vector::new(),
        })
    }
    fn step(&mut self, x: &mut [f32], pos: usize) -> Result<()> {
        if self.keys.len() != pos * KV || self.values.len() != pos * KV {
            bail!("KV position mismatch");
        }
        let h = norm(x, &self.attn_norm);
        let mut q = self.q.project(&h)?;
        let mut k = self.k.project(&h)?;
        let v = self.v.project(&h)?;
        rotate(&mut q, pos);
        rotate(&mut k, pos);
        self.keys
            .try_extend_from_slice(&k)
            .map_err(|_| anyhow!("KV allocation"))?;
        self.values
            .try_extend_from_slice(&v)
            .map_err(|_| anyhow!("KV allocation"))?;
        let mut context = [0.0; DIM];
        for (h, query) in q.chunks_exact(HEAD).enumerate() {
            let base = (h / (Q_HEADS / KV_HEADS)) * HEAD;
            let mut scores = [0f32; LIMIT];
            let active = &mut scores[..=pos];
            for (score, key) in active.iter_mut().zip(self.keys.chunks_exact(KV)) {
                *score = query
                    .iter()
                    .zip(&key[base..base + HEAD])
                    .map(|(&a, &b)| f64::from(a * b))
                    .sum::<f64>() as f32
                    / 8.0;
            }
            let maximum = active.iter().copied().fold(f32::NEG_INFINITY, f32::max);
            let mut sum = 0.0_f64;
            for value in active.iter_mut() {
                *value = mrml_math::exp(*value - maximum);
                sum += f64::from(*value);
            }
            let inv = (1.0 / sum) as f32;
            for value in active.iter_mut() {
                *value *= inv;
            }
            let head = &mut context[h * HEAD..(h + 1) * HEAD];
            let mut sums = [0.0_f64; HEAD];
            for (&score, value) in active.iter().zip(self.values.chunks_exact(KV)) {
                for (dst, &v) in sums.iter_mut().zip(&value[base..base + HEAD]) {
                    *dst += f64::from(score * v);
                }
            }
            for (dst, sum) in head.iter_mut().zip(sums) {
                *dst = sum as f32;
            }
        }
        let attn = self.o.project(&context)?;
        for (dst, v) in x.iter_mut().zip(attn) {
            *dst += v;
        }
        let h = norm(x, &self.ffn_norm);
        let gate = self.gate.project(&h)?;
        let up = self.up.project(&h)?;
        let mut mixed = [0.0; FF];
        ops::swiglu(&gate, &up, &mut mixed);
        let ff = self.down.project(&mixed)?;
        for (dst, v) in x.iter_mut().zip(ff) {
            *dst += v;
        }
        Ok(())
    }
}
pub(super) struct Model {
    embedding: Matrix,
    output_norm: Vector<f32>,
    layers: Vector<Layer>,
    position: usize,
}
impl Model {
    pub fn load(g: &GgufFile) -> Result<Self> {
        for (key, exact) in [
            ("llama.context_length", 8192),
            ("llama.embedding_length", DIM),
            ("llama.block_count", LAYERS),
            ("llama.feed_forward_length", FF),
            ("llama.attention.head_count", Q_HEADS),
            ("llama.attention.head_count_kv", KV_HEADS),
            ("llama.rope.dimension_count", HEAD),
            ("llama.vocab_size", VOCAB),
        ] {
            if g.get_meta(key).and_then(|v| v.as_u32()) != Some(exact as u32) {
                bail!("incompatible {key}");
            }
        }
        if g.get_meta("general.architecture").and_then(|v| v.as_str()) != Some("llama")
            || g.get_meta("llama.rope.freq_base").and_then(|v| v.as_f32()) != Some(BASE)
            || g.get_meta("llama.attention.layer_norm_rms_epsilon")
                .and_then(|v| v.as_f32())
                != Some(EPS)
            || g.tensors.get("output.weight").is_some()
            || g.tensors.len() != LAYERS * 9 + 2
        {
            bail!("unexpected architecture or tied head");
        }
        let embedding = Matrix::load(g, "token_embd.weight", DIM, VOCAB)?;
        let output_norm = norm_weights(g, "output_norm.weight")?;
        let mut layers = Vector::new();
        for i in 0..LAYERS {
            layers.push(Layer::load(g, i)?);
        }
        Ok(Self {
            embedding,
            output_norm,
            layers,
            position: 0,
        })
    }
    pub fn reset(&mut self) {
        for layer in &mut self.layers {
            layer.keys.clear();
            layer.values.clear();
        }
        self.position = 0;
    }
    pub fn logits(&mut self, ids: &[u32]) -> Result<Vector<f32>> {
        if ids.is_empty()
            || ids.len() > LIMIT - self.position
            || ids.iter().any(|&id| id as usize >= VOCAB)
        {
            bail!("invalid diagnostic sequence");
        }
        let mut hidden = [0.0; DIM];
        for &id in ids {
            hidden.copy_from_slice(self.embedding.row(id as usize));
            for layer in &mut self.layers {
                if let Err(e) = layer.step(&mut hidden, self.position) {
                    self.reset();
                    return Err(e);
                }
            }
            self.position += 1;
        }
        self.embedding.project(&norm(&hidden, &self.output_norm))
    }
    pub fn check_cache(&self, pos: usize) -> Result<()> {
        if self.position != pos
            || self
                .layers
                .iter()
                .any(|l| l.keys.len() != pos * KV || l.values.len() != pos * KV)
        {
            bail!("cache geometry mismatch");
        }
        Ok(())
    }
}
