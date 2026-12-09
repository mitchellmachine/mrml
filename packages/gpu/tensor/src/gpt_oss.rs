//! Hosted evaluator for the supported GPT-OSS 20B and 120B GGUF geometries.
//! CPU by default, with explicit CUDA projection offload and no tool access.
use crate::{
    DType, GgufFile, GgufValue,
    error::{Result, anyhow, bail},
    mxfp4, parallel, quant,
};
use mrml_runtime::{File, Instant, Text, Vector, mrml_format as format};

use crate::gpt_oss_harmony::{END, Harmony, visible_text};

pub const MAX_POSITIONS: usize = 1024;
const DIM: usize = 2880;
const LAYERS: usize = 24;
const HEAD: usize = 64;
const QUERY_HEADS: usize = 64;
const KV_HEADS: usize = 8;
const QW: usize = QUERY_HEADS * HEAD;
const KVW: usize = KV_HEADS * HEAD;
const VOCAB: usize = 201088;
const EXPERTS: usize = 32;
const TOP: usize = 4;

fn filled<T: Clone>(len: usize, value: T) -> Result<Vector<T>> {
    let mut out = Vector::with_capacity(len).map_err(|_| anyhow!("allocation failed"))?;
    out.resize(len, value);
    Ok(out)
}

fn finite(x: f32) -> Result<f32> {
    if x.is_finite() {
        Ok(x)
    } else {
        Err(anyhow!("non-finite GPT-OSS value"))
    }
}

#[cfg(feature = "cuda")]
#[derive(Clone, Copy)]
struct LayerProjection {
    name: &'static str,
    expert: Option<usize>,
    rows: usize,
    input: usize,
}

struct Kv {
    keys: Vector<f32>,
    values: Vector<f32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backend {
    Cpu,
    Cuda,
    Hybrid,
}

impl Backend {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cpu => "mrml-cpu",
            Self::Cuda => "mrml-cuda",
            Self::Hybrid => "mrml-hybrid",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ModelSize {
    Small,
    Large,
}

impl ModelSize {
    fn layers(self) -> usize {
        match self {
            Self::Small => LAYERS,
            Self::Large => 36,
        }
    }
    fn experts(self) -> usize {
        match self {
            Self::Small => EXPERTS,
            Self::Large => 128,
        }
    }
    fn from_geometry(layers: u32, experts: u32, bytes: u64) -> Result<Self> {
        match (layers, experts) {
            (24, 32) if bytes <= (14u64 << 30) => Ok(Self::Small),
            (36, 128) if bytes <= (64u64 << 30) => Ok(Self::Large),
            _ => Err(anyhow!(
                "unsupported GPT-OSS layer/expert counts or file size"
            )),
        }
    }
}

pub type GptOssCpu = GptOssEngine;

pub struct GptOssEngine {
    #[cfg(feature = "cuda")]
    projections: Option<crate::cuda::gpt_oss::Projections>,
    #[cfg(feature = "cuda")]
    cpu_f32: mrml_runtime::OrderedMap<Text, Vector<u8>>,
    #[cfg(feature = "cuda")]
    gpu_expert_layers: usize,
    size: ModelSize,
    gguf: GgufFile,
    file: File,
    bytes: Vector<u8>,
    cache: Vector<Kv>,
    position: usize,
    broken: bool,
}

impl GptOssEngine {
    pub fn open(path: &str) -> Result<Self> {
        let mut file = File::open(path)?;
        let len = file.len()?;
        // Bound the file before admitting either known metadata layout.
        if len > 64 * 1024 * 1024 * 1024 {
            bail!("GPT-OSS model exceeds the hosted file budget");
        }
        let gguf = GgufFile::from_extents(len, &mut |offset, bytes| {
            file.seek(offset)?;
            file.read_exact(bytes)?;
            Ok(())
        })?;
        for (key, value) in [
            ("general.architecture", "gpt-oss"),
            ("gpt-oss.rope.scaling.type", "yarn"),
        ] {
            if gguf.get_meta(key).and_then(GgufValue::as_str) != Some(value) {
                bail!("unsupported GPT-OSS metadata at {key}");
            }
        }
        let size = ModelSize::from_geometry(
            gguf.get_meta("gpt-oss.block_count")
                .and_then(GgufValue::as_u32)
                .unwrap_or(0),
            gguf.get_meta("gpt-oss.expert_count")
                .and_then(GgufValue::as_u32)
                .unwrap_or(0),
            len,
        )?;
        for (key, value) in [
            ("gpt-oss.embedding_length", DIM),
            ("gpt-oss.expert_feed_forward_length", DIM),
            ("gpt-oss.expert_used_count", TOP),
            ("gpt-oss.attention.head_count", QUERY_HEADS),
            ("gpt-oss.attention.head_count_kv", KV_HEADS),
            ("gpt-oss.attention.key_length", HEAD),
            ("gpt-oss.attention.value_length", HEAD),
            ("gpt-oss.attention.sliding_window", 128),
            ("gpt-oss.rope.scaling.original_context_length", 4096),
        ] {
            if gguf.get_meta(key).and_then(GgufValue::as_u32) != Some(value as u32) {
                bail!("unsupported GPT-OSS geometry at {key}");
            }
        }
        for (key, value) in [
            ("gpt-oss.rope.freq_base", 150_000.0f32),
            ("gpt-oss.rope.scaling.factor", 32.0),
            ("gpt-oss.rope.scaling.yarn_beta_fast", 32.0),
            ("gpt-oss.rope.scaling.yarn_beta_slow", 1.0),
            ("gpt-oss.attention.layer_norm_rms_epsilon", 1.0e-5),
        ] {
            if !matches!(gguf.get_meta(key), Some(GgufValue::Float32(x)) if *x == value) {
                bail!("unsupported GPT-OSS parameters at {key}");
            }
        }
        let cache = (0..size.layers())
            .map(|_| Kv {
                keys: Vector::new(),
                values: Vector::new(),
            })
            .collect();
        Ok(Self {
            #[cfg(feature = "cuda")]
            projections: None,
            #[cfg(feature = "cuda")]
            cpu_f32: mrml_runtime::OrderedMap::new(),
            #[cfg(feature = "cuda")]
            gpu_expert_layers: 0,
            size,
            gguf,
            file,
            bytes: Vector::new(),
            cache,
            position: 0,
            broken: false,
        })
    }

    fn prepare_backend(&mut self, backend: Backend) -> Result<()> {
        match backend {
            Backend::Cpu => Ok(()),
            Backend::Cuda => {
                #[cfg(feature = "cuda")]
                {
                    if self.size != ModelSize::Small {
                        bail!("use --backend hybrid for 120B");
                    }
                    let size = VOCAB * (DIM / 32 * 34);
                    let skip = usize::try_from(self.extent(
                        "token_embd.weight",
                        DType::Q8_0,
                        &[DIM, VOCAB],
                        0,
                        size,
                    )?)?;
                    let end = skip
                        .checked_add(size)
                        .ok_or_else(|| anyhow!("embedding extent overflow"))?;
                    self.projections = Some(crate::cuda::gpt_oss::Projections::load(
                        &mut self.file,
                        self.gguf.data_offset,
                        skip..end,
                        QW.max(TOP * DIM),
                        VOCAB,
                    )?);
                    self.gpu_expert_layers = self.size.layers();
                    self.cache_host_weights()?;
                    Ok(())
                }
                #[cfg(not(feature = "cuda"))]
                bail!("this MRML build does not have CUDA support");
            }
            Backend::Hybrid => {
                #[cfg(feature = "cuda")]
                {
                    if self.size != ModelSize::Large {
                        bail!("use --backend cuda for 20B");
                    }
                    self.prepare_hybrid()
                }
                #[cfg(not(feature = "cuda"))]
                bail!("this MRML build does not have CUDA support");
            }
        }
    }

    #[cfg(feature = "cuda")]
    fn prepare_hybrid(&mut self) -> Result<()> {
        use crate::cuda::gpt_oss::Projections;
        let budget = Projections::hybrid_budget()?;
        let mut spans = Vector::new();
        let mut chosen_bytes = 0usize;
        let mut push = |start: u64, size: usize| -> Result<()> {
            let start = usize::try_from(start)?;
            let end = start
                .checked_add(size)
                .ok_or_else(|| anyhow!("hybrid span overflow"))?;
            chosen_bytes = chosen_bytes
                .checked_add(size)
                .ok_or_else(|| anyhow!("hybrid budget overflow"))?;
            spans.push(start..end);
            Ok(())
        };
        let q8_size = |cols: usize, rows: usize| cols / 32 * 34 * rows;
        let out_len = q8_size(DIM, VOCAB);
        push(
            self.extent("output.weight", DType::Q8_0, &[DIM, VOCAB], 0, out_len)?,
            out_len,
        )?;
        for l in 0..self.size.layers() {
            for (stem, cols, rows) in [
                ("attn_q", DIM, QW),
                ("attn_k", DIM, KVW),
                ("attn_v", DIM, KVW),
                ("attn_output", QW, DIM),
            ] {
                let len = q8_size(cols, rows);
                push(
                    self.extent(
                        &format!("blk.{l}.{stem}.weight"),
                        DType::Q8_0,
                        &[cols, rows],
                        0,
                        len,
                    )?,
                    len,
                )?;
            }
        }
        if chosen_bytes > budget {
            bail!("not enough GPU memory for the hybrid dense projections");
        }
        let experts = self.size.experts();
        let matrix_bytes = (DIM / 32 * 17) * DIM * experts;
        let expert_layers = ((budget - chosen_bytes) / (3 * matrix_bytes)).min(self.size.layers());
        for l in 0..expert_layers {
            for stem in ["ffn_gate_exps", "ffn_up_exps", "ffn_down_exps"] {
                let offset = usize::try_from(self.extent(
                    &format!("blk.{l}.{stem}.weight"),
                    DType::Mxfp4,
                    &[DIM, DIM, experts],
                    0,
                    matrix_bytes,
                )?)?;
                let end = offset
                    .checked_add(matrix_bytes)
                    .ok_or_else(|| anyhow!("hybrid expert span overflow"))?;
                spans.push(offset..end);
            }
        }
        self.projections = Some(Projections::load_selected(
            &mut self.file,
            self.gguf.data_offset,
            spans,
            budget,
            QW.max(TOP * DIM),
            VOCAB,
        )?);
        self.gpu_expert_layers = expert_layers;
        self.cache_host_weights()?;
        Ok(())
    }

    fn extent(
        &self,
        name: &str,
        kind: DType,
        shape: &[usize],
        at: usize,
        count: usize,
    ) -> Result<u64> {
        let t = self
            .gguf
            .tensors
            .get(name)
            .ok_or_else(|| anyhow!("missing tensor {name}"))?;
        if t.dtype != kind || t.shape.n_dims != shape.len() || &t.shape.dims[..shape.len()] != shape
        {
            bail!("unsupported type or shape for GPT-OSS tensor {name}");
        }
        at.checked_add(count)
            .filter(|&n| n <= t.size_bytes)
            .ok_or_else(|| anyhow!("tensor slice outside extent: {name}"))?;
        t.offset
            .checked_add(at as u64)
            .ok_or_else(|| anyhow!("tensor address overflow: {name}"))
    }

    fn read<'a>(
        &'a mut self,
        name: &str,
        kind: DType,
        shape: &[usize],
        at: usize,
        count: usize,
    ) -> Result<&'a [u8]> {
        let offset = self.extent(name, kind, shape, at, count)?;
        #[cfg(feature = "cuda")]
        if kind == DType::F32 {
            if let Some(data) = self.cpu_f32.get(name) {
                return data
                    .get(at..at + count)
                    .ok_or_else(|| anyhow!("host weight cache extent mismatch"));
            }
        }
        let start = self
            .gguf
            .data_offset
            .checked_add(offset)
            .ok_or_else(|| anyhow!("tensor address overflow: {name}"))?;
        self.bytes.resize(count, 0);
        self.file.seek(start)?;
        self.file.read_exact(&mut self.bytes)?;
        Ok(&self.bytes)
    }

    fn bias(&mut self, name: &str, width: usize, expert: Option<usize>) -> Result<Vector<f32>> {
        let expert_shape = [width, self.size.experts()];
        let plain_shape = [width];
        let shape = if expert.is_some() {
            &expert_shape[..]
        } else {
            &plain_shape[..]
        };
        self.read(
            name,
            DType::F32,
            shape,
            expert.unwrap_or(0) * width * 4,
            width * 4,
        )?
        .chunks_exact(4)
        .map(|b| finite(f32::from_le_bytes([b[0], b[1], b[2], b[3]])))
        .collect()
    }

    fn matrix(
        &mut self,
        name: &str,
        xs: &[f32],
        width: usize,
        expert: Option<usize>,
        bias: &[f32],
    ) -> Result<Vector<f32>> {
        let kind = if expert.is_some() {
            DType::Mxfp4
        } else if width == self.size.experts() {
            DType::F32
        } else {
            DType::Q8_0
        };
        let expert_shape = [xs.len(), width, self.size.experts()];
        let plain_shape = [xs.len(), width];
        let shape = if expert.is_some() {
            &expert_shape[..]
        } else {
            &plain_shape[..]
        };
        let stride = xs.len() / kind.block_size() * kind.type_size();
        let len = stride * width;
        let relative = expert.unwrap_or(0) * len;
        #[cfg(feature = "cuda")]
        if self.projections.is_some() && kind == DType::Q8_0 {
            let offset = usize::try_from(self.extent(name, kind, shape, relative, len)?)?;
            let mut result = filled(width, 0.0)?;
            self.projections.as_mut().expect("CUDA selected").project(
                kind,
                offset,
                xs,
                &mut result,
            )?;
            for (value, b) in result.iter_mut().zip(bias) {
                *value = finite(*value + b)?;
            }
            return Ok(result);
        }
        let fast_fp4 = self.size == ModelSize::Large;
        let data = self.read(name, kind, shape, relative, len)?;
        let results = parallel::map(width, 256, |row| {
            let w = &data[row * stride..(row + 1) * stride];
            let dot = match kind {
                DType::Mxfp4 if fast_fp4 => mxfp4::dot_row_fast(w, xs).unwrap_or(f32::NAN),
                DType::Mxfp4 => mxfp4::dot_row(w, xs).unwrap_or(f32::NAN),
                DType::F32 => w
                    .chunks_exact(4)
                    .zip(xs)
                    .map(|(b, x)| f32::from_le_bytes([b[0], b[1], b[2], b[3]]) * x)
                    .sum(),
                _ => q8_dot(w, xs),
            };
            dot + bias.get(row).copied().unwrap_or(0.0)
        });
        if results.iter().any(|x| !x.is_finite()) {
            bail!("non-finite GPT-OSS projection {name}");
        }
        Ok(results)
    }

    fn norm(&mut self, name: &str, xs: &[f32]) -> Result<Vector<f32>> {
        let scale = self.bias(name, DIM, None)?;
        let square: f32 = xs.iter().map(|x| x * x).sum();
        let inv = 1.0 / mrml_math::sqrt(finite(square)? / DIM as f32 + 1.0e-5);
        xs.iter()
            .zip(scale)
            .map(|(x, weight)| finite(x * inv * weight))
            .collect()
    }

    fn layer_matrix(
        &mut self,
        layer: usize,
        stem: &str,
        xs: &[f32],
        out: usize,
        expert: Option<usize>,
    ) -> Result<Vector<f32>> {
        let prefix = format!("blk.{layer}.{stem}");
        let bias = self.bias(&format!("{prefix}.bias"), out, expert)?;
        self.matrix(&format!("{prefix}.weight"), xs, out, expert, &bias)
    }

    #[cfg(feature = "cuda")]
    fn cache_host_weights(&mut self) -> Result<()> {
        let mut remaining = 32 * 1024 * 1024;
        for (name, tensor) in self.gguf.tensors.iter() {
            if tensor.dtype != DType::F32 || tensor.size_bytes > remaining {
                continue;
            }
            let offset = self
                .gguf
                .data_offset
                .checked_add(tensor.offset)
                .ok_or_else(|| anyhow!("host weight address overflow"))?;
            let mut data = filled(tensor.size_bytes, 0)?;
            self.file.seek(offset)?;
            self.file.read_exact(&mut data)?;
            remaining -= tensor.size_bytes;
            self.cpu_f32
                .try_insert(name.clone(), data)
                .map_err(|_| anyhow!("host weight cache allocation failed"))?;
        }
        Ok(())
    }

    #[cfg(feature = "cuda")]
    fn layer_batch(
        &mut self,
        layer: usize,
        kind: DType,
        columns: usize,
        tasks: &[LayerProjection],
        input: &[f32],
    ) -> Result<Vector<f32>> {
        use crate::cuda::gpt_oss::Projection;
        let mut jobs = Vector::new();
        let mut biases = Vector::new();
        for task in tasks {
            let stem = format!("blk.{layer}.{}", task.name);
            let plain_shape = [columns, task.rows];
            let expert_shape = [columns, task.rows, self.size.experts()];
            let shape = if task.expert.is_some() {
                &expert_shape[..]
            } else {
                &plain_shape[..]
            };
            let extent = columns / kind.block_size() * kind.type_size() * task.rows;
            let offset = self.extent(
                &format!("{stem}.weight"),
                kind,
                shape,
                task.expert.unwrap_or(0) * extent,
                extent,
            )?;
            jobs.push(Projection {
                weight: usize::try_from(offset)?,
                input: task.input,
                columns,
                rows: task.rows,
            });
            biases.extend(self.bias(&format!("{stem}.bias"), task.rows, task.expert)?);
        }
        let mut result = filled(biases.len(), 0.0)?;
        self.projections
            .as_mut()
            .ok_or_else(|| anyhow!("CUDA is not ready"))?
            .project_batch(kind, &jobs, input, &mut result)?;
        for (value, b) in result.iter_mut().zip(biases) {
            *value = finite(*value + b)?;
        }
        Ok(result)
    }

    fn query_key_value(
        &mut self,
        layer: usize,
        input: &[f32],
    ) -> Result<(Vector<f32>, Vector<f32>, Vector<f32>)> {
        #[cfg(feature = "cuda")]
        if self.projections.is_some() {
            let tasks = [
                LayerProjection {
                    name: "attn_q",
                    expert: None,
                    rows: QW,
                    input: 0,
                },
                LayerProjection {
                    name: "attn_k",
                    expert: None,
                    rows: KVW,
                    input: 0,
                },
                LayerProjection {
                    name: "attn_v",
                    expert: None,
                    rows: KVW,
                    input: 0,
                },
            ];
            let combined = self.layer_batch(layer, DType::Q8_0, DIM, &tasks, input)?;
            let (q, tail) = combined.split_at(QW);
            let (k, v) = tail.split_at(KVW);
            return Ok((
                q.iter().copied().collect(),
                k.iter().copied().collect(),
                v.iter().copied().collect(),
            ));
        }
        Ok((
            self.layer_matrix(layer, "attn_q", input, QW, None)?,
            self.layer_matrix(layer, "attn_k", input, KVW, None)?,
            self.layer_matrix(layer, "attn_v", input, KVW, None)?,
        ))
    }

    #[cfg(feature = "cuda")]
    fn cuda_experts(
        &mut self,
        layer: usize,
        input: &[f32],
        selected: [usize; TOP],
    ) -> Result<Vector<f32>> {
        let gates_and_up: Vector<LayerProjection> = selected
            .into_iter()
            .flat_map(|id| {
                ["ffn_gate_exps", "ffn_up_exps"]
                    .into_iter()
                    .map(move |name| LayerProjection {
                        name,
                        expert: Some(id),
                        rows: DIM,
                        input: 0,
                    })
            })
            .collect();
        let values = self.layer_batch(layer, DType::Mxfp4, DIM, &gates_and_up, input)?;
        let activated: Vector<f32> = values
            .chunks_exact(2 * DIM)
            .flat_map(|expert| {
                let (gate, up) = expert.split_at(DIM);
                gate.iter().zip(up).map(|(&a, &b)| activation(a, b))
            })
            .collect();
        let down = selected.map(|id| LayerProjection {
            name: "ffn_down_exps",
            expert: Some(id),
            rows: DIM,
            input: 0,
        });
        let down: [LayerProjection; TOP] = core::array::from_fn(|i| LayerProjection {
            input: i * DIM,
            ..down[i]
        });
        self.layer_batch(layer, DType::Mxfp4, DIM, &down, &activated)
    }

    fn push_token(&mut self, id: u32, want_logits: bool) -> Result<Option<Vector<f32>>> {
        if self.broken || self.position >= MAX_POSITIONS || id as usize >= VOCAB {
            bail!("GPT-OSS token or context budget refused");
        }
        self.broken = true; // A failed token may have partially consumed the KV state.
        let weight = self.read(
            "token_embd.weight",
            DType::Q8_0,
            &[DIM, VOCAB],
            id as usize * (DIM / 32 * 34),
            DIM / 32 * 34,
        )?;
        let mut hidden = filled(DIM, 0.0)?;
        quant::dequantize_q8_0(weight, &mut hidden);
        let rotation = rotary_pairs(self.position);
        for l in 0..self.size.layers() {
            let input = self.norm(&format!("blk.{l}.attn_norm.weight"), &hidden)?;
            let (mut q, mut k, v) = self.query_key_value(l, &input)?;
            rotate(&mut q, &rotation);
            rotate(&mut k, &rotation);
            let sinks = self.bias(&format!("blk.{l}.attn_sinks.weight"), QUERY_HEADS, None)?;
            let cache = &mut self.cache[l];
            cache
                .keys
                .try_extend_from_slice(&k)
                .map_err(|_| anyhow!("GPT-OSS KV allocation failed"))?;
            cache
                .values
                .try_extend_from_slice(&v)
                .map_err(|_| anyhow!("GPT-OSS KV allocation failed"))?;
            let first = if l % 2 == 0 {
                (self.position + 1).saturating_sub(128)
            } else {
                0
            };
            let state = attention(&q, cache, &sinks, first, self.position)?;
            let projection = self.layer_matrix(l, "attn_output", &state, DIM, None)?;
            for (x, delta) in hidden.iter_mut().zip(projection) {
                *x = finite(*x + delta)?;
            }

            let input = self.norm(&format!("blk.{l}.post_attention_norm.weight"), &hidden)?;
            let router = self.layer_matrix(l, "ffn_gate_inp", &input, self.size.experts(), None)?;
            let selected = route(&router);
            let best = router[selected[0]];
            let total: f32 = selected
                .iter()
                .map(|&i| mrml_math::exp(router[i] - best))
                .sum();
            #[cfg(feature = "cuda")]
            if l < self.gpu_expert_layers {
                let down = self.cuda_experts(l, &input, selected)?;
                for (expert, values) in selected.into_iter().zip(down.chunks_exact(DIM)) {
                    let share = mrml_math::exp(router[expert] - best) / total;
                    for (x, y) in hidden.iter_mut().zip(values) {
                        *x = finite(*x + y * share)?;
                    }
                }
                continue;
            }
            for expert in selected {
                let mut gate = self.layer_matrix(l, "ffn_gate_exps", &input, DIM, Some(expert))?;
                let up = self.layer_matrix(l, "ffn_up_exps", &input, DIM, Some(expert))?;
                for (a, b) in gate.iter_mut().zip(up) {
                    *a = activation(*a, b);
                }
                let down = self.layer_matrix(l, "ffn_down_exps", &gate, DIM, Some(expert))?;
                let share = mrml_math::exp(router[expert] - best) / total;
                for (x, y) in hidden.iter_mut().zip(down) {
                    *x = finite(*x + y * share)?;
                }
            }
        }
        let result = if want_logits {
            let z = self.norm("output_norm.weight", &hidden)?;
            Some(self.matrix("output.weight", &z, VOCAB, None, &[])?)
        } else {
            None
        };
        self.position += 1;
        self.broken = false;
        Ok(result)
    }

    fn retain_system_prefix(&mut self, prefix_tokens: usize) {
        // A failed append may have touched the current slot in only some
        // layers. position counts only fully appended positions, so the
        // retained system prefix is complete or the entire cache is reset.
        let retained = if self.position >= prefix_tokens {
            prefix_tokens
        } else {
            0
        };
        for kv in &mut self.cache {
            kv.keys.truncate(retained * KVW);
            kv.values.truncate(retained * KVW);
        }
        self.position = retained;
        self.broken = false;
    }

    pub fn next_from(&mut self, input: &[u32]) -> Result<u32> {
        if input.is_empty() || input.len() > MAX_POSITIONS - self.position {
            bail!("empty or oversized GPT-OSS input");
        }
        for (index, &id) in input.iter().enumerate() {
            if let Some(logits) = self.push_token(id, index + 1 == input.len())? {
                let picked = logits
                    .iter()
                    .copied()
                    .enumerate()
                    .max_by(|(ia, a), (ib, b)| a.total_cmp(b).then_with(|| ib.cmp(ia)))
                    .ok_or_else(|| anyhow!("GPT-OSS produced no logits"))?;
                return Ok(picked.0 as u32);
            }
        }
        bail!("GPT-OSS produced no logits");
    }
}

fn q8_dot(bytes: &[u8], xs: &[f32]) -> f32 {
    bytes
        .chunks_exact(34)
        .zip(xs.chunks_exact(32))
        .map(|(w, x)| {
            let ratio = quant::f16_to_f32(u16::from_le_bytes([w[0], w[1]]));
            let dot: f32 = w[2..]
                .iter()
                .zip(x)
                .map(|(b, x)| (*b as i8 as f32) * x)
                .sum();
            ratio * dot
        })
        .sum()
}

fn route(scores: &[f32]) -> [usize; TOP] {
    let mut best = [usize::MAX; TOP];
    for (candidate, &score) in scores.iter().enumerate() {
        if let Some(at) = best
            .iter()
            .position(|&id| id == usize::MAX || score.total_cmp(&scores[id]).is_gt())
        {
            best.copy_within(at..TOP - 1, at + 1);
            best[at] = candidate;
        }
    }
    best
}

fn activation(gate: f32, up: f32) -> f32 {
    let gate = gate.min(7.0);
    (gate / (1.0 + mrml_math::exp(-1.702 * gate))) * (1.0 + up.clamp(-7.0, 7.0))
}

fn rotary_pairs(position: usize) -> [(f32, f32); HEAD / 2] {
    let half = (HEAD / 2) as f32;
    let log_base = mrml_math::log2(150_000.0);
    let low = half * mrml_math::log2(4096.0 / (core::f32::consts::TAU * 32.0)) / log_base;
    let high = half * mrml_math::log2(4096.0 / core::f32::consts::TAU) / log_base;
    let amp = 1.0 + 0.1 * 5.0 * core::f32::consts::LN_2;
    core::array::from_fn(|index| {
        let t = index as f32;
        let ratio = ((t - low) / (high - low)).clamp(0.0, 1.0);
        let freq = (1.0 - ratio + ratio / 32.0) / mrml_math::pow(150_000.0, t / half);
        let angle = position as f32 * freq;
        (amp * mrml_math::cos(angle), amp * mrml_math::sin(angle))
    })
}

fn rotate(data: &mut [f32], pairs: &[(f32, f32); HEAD / 2]) {
    for head in data.chunks_exact_mut(HEAD) {
        let (a, b) = head.split_at_mut(HEAD / 2);
        for ((x, y), &(c, s)) in a.iter_mut().zip(b).zip(pairs) {
            let left = *x;
            let right = *y;
            *x = left * c - right * s;
            *y = right * c + left * s;
        }
    }
}

fn attention(
    q: &[f32],
    cache: &Kv,
    sinks: &[f32],
    first: usize,
    last: usize,
) -> Result<Vector<f32>> {
    let mut out = filled(QW, 0.0)?;
    let mut scores = filled(last + 1 - first, 0.0)?;
    for (head, v_out) in out.chunks_exact_mut(HEAD).enumerate() {
        let q = &q[head * HEAD..(head + 1) * HEAD];
        let lane = head / (QUERY_HEADS / KV_HEADS);
        let mut largest = sinks[head];
        for (j, score) in scores.iter_mut().enumerate() {
            let at = (first + j) * KVW + lane * HEAD;
            let dot: f32 = q
                .iter()
                .zip(&cache.keys[at..at + HEAD])
                .map(|(a, b)| a * b)
                .sum();
            *score = finite(dot * 0.125)?;
            largest = largest.max(*score);
        }
        let mut denominator = mrml_math::exp(sinks[head] - largest);
        for (j, &score) in scores.iter().enumerate() {
            let factor = mrml_math::exp(score - largest);
            denominator += factor;
            let at = (first + j) * KVW + lane * HEAD;
            for (o, v) in v_out.iter_mut().zip(&cache.values[at..at + HEAD]) {
                *o += factor * v;
            }
        }
        for o in v_out {
            *o = finite(*o / denominator)?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_the_two_known_layouts_at_their_limits() {
        assert_eq!(
            ModelSize::from_geometry(24, 32, 14u64 << 30).unwrap(),
            ModelSize::Small
        );
        assert_eq!(
            ModelSize::from_geometry(36, 128, 60u64 << 30).unwrap(),
            ModelSize::Large
        );
        assert!(ModelSize::from_geometry(36, 32, 60u64 << 30).is_err());
        assert!(ModelSize::from_geometry(36, 128, 65u64 << 30).is_err());
        let mut scores = [0.0; 128];
        scores[127] = 3.0;
        scores[64] = 3.0;
        assert_eq!(route(&scores), [64, 127, 0, 1]);
    }

    #[test]
    fn router_prefers_stronger_then_lower_id() {
        let mut s = [0.0; EXPERTS];
        s[9] = 2.0;
        s[8] = 1.0;
        assert_eq!(route(&s), [9, 8, 0, 1]);
    }

    #[test]
    fn equal_sink_reduces_the_single_value_by_half() {
        let kv = Kv {
            keys: filled(KVW, 0.0).unwrap(),
            values: filled(KVW, 2.0).unwrap(),
        };
        let out = attention(&[0.0; QW], &kv, &[0.0; QUERY_HEADS], 0, 0).unwrap();
        assert!(out.iter().all(|x| *x == 1.0));
    }

    #[test]
    fn activation_limits_both_inputs_as_specified() {
        assert_eq!(activation(100.0, 100.0), activation(7.0, 7.0));
        assert_eq!(activation(2.0, -100.0), activation(2.0, -7.0));
        assert_eq!(activation(-1.0, -1.0), 0.0);
    }
}
pub struct TextRun {
    pub answer: Text,
    /// All tokens represented in the prompt, including cached history.
    pub prompt_tokens: usize,
    /// Prompt tokens actually evaluated for this reply.
    pub evaluated_prompt_tokens: usize,
    pub generated_tokens: usize,
    pub dropped_turns: usize,
    pub load_seconds: f64,
    pub first_token_seconds: f64,
    pub decode_seconds: f64,
    pub stop: &'static str,
}

/// A hosted local conversation on an explicitly selected backend. Tools,
/// persistent transcripts and remote fallback are intentionally absent.
pub struct ChatSession {
    engine: GptOssEngine,
    harmony: Harmony,
    system: Vector<u32>,
    turns: Vector<Vector<u32>>,
    max_new: usize,
    limit: usize,
    load_seconds: f64,
}

impl ChatSession {
    pub fn open(path: &str, max_new: usize, backend: Backend) -> Result<Self> {
        Self::open_with_limit(path, max_new, backend, MAX_POSITIONS)
    }

    fn open_with_limit(path: &str, max_new: usize, backend: Backend, limit: usize) -> Result<Self> {
        if !(1..=128).contains(&max_new) {
            bail!("GPT-OSS output budget must be 1-128 tokens");
        }
        let started = Instant::now();
        let mut engine = GptOssCpu::open(path)?;
        let harmony = Harmony::open(core::mem::take(&mut engine.gguf.metadata))?;
        let system = harmony.system();
        engine.prepare_backend(backend)?;
        Ok(Self {
            engine,
            harmony,
            system,
            turns: Vector::new(),
            max_new,
            limit,
            load_seconds: started.elapsed().as_secs_f64(),
        })
    }

    pub fn model_label(&self) -> &'static str {
        match self.engine.size {
            ModelSize::Small => "20B",
            ModelSize::Large => "120B",
        }
    }

    pub fn expert_placement(&self) -> (usize, usize) {
        #[cfg(feature = "cuda")]
        let resident = self.engine.gpu_expert_layers;
        #[cfg(not(feature = "cuda"))]
        let resident = 0;
        (resident, self.engine.size.layers())
    }

    pub fn load_seconds(&self) -> f64 {
        self.load_seconds
    }

    /// Context already accepted (including framing), and the context limit.
    pub fn context(&self) -> (usize, usize) {
        (
            self.system.len() + self.turns.iter().map(|turn| turn.len()).sum::<usize>(),
            self.limit,
        )
    }

    pub fn reset(&mut self) {
        self.turns.clear();
        self.engine.retain_system_prefix(self.system.len());
    }

    pub fn reply(&mut self, user: &str) -> Result<TextRun> {
        let mut next_turn = self.harmony.turn(user)?;
        // Reserve for both reply content and its closing delimiter.
        let remove = expired_turns(
            self.system.len(),
            &self.turns,
            next_turn.len(),
            self.max_new + 1,
            self.limit,
        )?;
        let mut prompt = self.system.clone();
        for turn in &self.turns[remove..] {
            prompt.extend(turn.iter().copied());
        }
        let prefix_len = prompt.len();
        prompt.extend(next_turn.iter().copied());
        if remove != 0 {
            // Only the static system prefix still occupies the same positions.
            self.engine.retain_system_prefix(self.system.len());
        }
        let cached = self.engine.position;
        debug_assert!(cached <= prefix_len);
        let evaluated = &prompt[cached..];
        let response = generate_reply(
            &mut self.engine,
            &self.harmony,
            evaluated,
            &mut next_turn,
            self.max_new,
        );
        let (bytes, generated_tokens, first_token_seconds, decode_seconds, stop) = match response {
            Ok(reply) => reply,
            Err(err) => {
                // No failed turn is committed. The next reply can rebuild the
                // previous transcript from the retained tokens, without a reload.
                self.engine.retain_system_prefix(self.system.len());
                return Err(err);
            }
        };
        next_turn.push(END);
        for _ in 0..remove {
            self.turns.remove(0);
        }
        self.turns.push(next_turn);
        Ok(TextRun {
            answer: visible_text(&bytes),
            prompt_tokens: prompt.len(),
            evaluated_prompt_tokens: evaluated.len(),
            generated_tokens,
            dropped_turns: remove,
            load_seconds: self.load_seconds,
            first_token_seconds,
            decode_seconds,
            stop,
        })
    }
}

type Generated = (Vector<u8>, usize, f64, f64, &'static str);
fn generate_reply(
    engine: &mut GptOssEngine,
    harmony: &Harmony,
    evaluated: &[u32],
    turn: &mut Vector<u32>,
    budget: usize,
) -> Result<Generated> {
    let started = Instant::now();
    let mut next = engine.next_from(evaluated)?;
    let first = started.elapsed().as_secs_f64();
    let decode = Instant::now();
    let mut generated = 0;
    let mut bytes = Vector::new();
    let mut stop = "limit";
    for i in 0..budget {
        if !harmony.piece(next, &mut bytes)? {
            stop = "end";
            break;
        }
        turn.push(next);
        generated += 1;
        if i + 1 < budget {
            next = engine.next_from(&[next])?;
        }
    }
    // The closing token (and on a budget stop, the last response token)
    // remains in the transcript. The next turn evaluates this pending suffix.
    Ok((
        bytes,
        generated,
        first,
        decode.elapsed().as_secs_f64(),
        stop,
    ))
}

fn expired_turns(
    system: usize,
    turns: &[Vector<u32>],
    next: usize,
    reserve: usize,
    limit: usize,
) -> Result<usize> {
    let required = system + next + reserve;
    if required > limit {
        bail!(
            "GPT-OSS message and reply budget exceed the context limit; shorten the message or lower the output budget"
        );
    }
    let mut occupied = required + turns.iter().map(|turn| turn.len()).sum::<usize>();
    let mut remove = 0;
    for turn in turns {
        if occupied <= limit {
            break;
        }
        occupied -= turn.len();
        remove += 1;
    }
    Ok(remove)
}

/// A one-shot CPU run with the original context ceiling.
pub fn run_text(path: &str, prompt: &str, max_new: usize) -> Result<TextRun> {
    run_text_with_backend(path, prompt, max_new, Backend::Cpu)
}

pub fn run_text_with_backend(
    path: &str,
    prompt: &str,
    max_new: usize,
    backend: Backend,
) -> Result<TextRun> {
    ChatSession::open_with_limit(path, max_new, backend, 256)?.reply(prompt)
}

#[cfg(test)]
mod chat_tests {
    use super::*;

    fn tokens(count: usize) -> Vector<u32> {
        (0..count as u32).collect()
    }

    #[test]
    fn chat_rotates_only_complete_turns_and_reserves_the_close() {
        let turns = [tokens(12), tokens(20), tokens(8)];
        assert_eq!(expired_turns(5, &turns, 6, 4, 55).unwrap(), 0);
        assert_eq!(expired_turns(5, &turns, 6, 4, 54).unwrap(), 1);
        assert_eq!(expired_turns(5, &turns, 6, 4, 24).unwrap(), 2);
        assert_eq!(expired_turns(5, &turns, 6, 4, 15).unwrap(), 3);
        assert!(expired_turns(5, &turns, 6, 4, 14).is_err());
    }
}
