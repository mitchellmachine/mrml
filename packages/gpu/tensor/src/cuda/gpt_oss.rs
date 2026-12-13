//! Hosted, opt-in GPT-OSS projections on one exclusive CUDA stream.
use super::{
    CudaBuffer, CudaDevice, CudaGraphExec, launch_rust_kernel, launch_rust_kernel_shared,
    rust_ptx_function,
};
use crate::{
    DType,
    error::{Result, anyhow, bail},
};
use core::{ffi::c_void, ops::Range};
use mrml_runtime::{File, Vector};

const CUDA_MX: &str = "rust_cuda_gpt_oss_mxfp4_matvec";
const CUDA_Q8: &str = "rust_graphics_q8_matvec";
const HEADROOM: usize = 512 * 1024 * 1024;
const CHUNK: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct Projection {
    pub weight: usize,
    pub input: usize,
    pub columns: usize,
    pub rows: usize,
}

#[derive(Clone, Copy)]
struct ResidentSpan {
    start: usize,
    end: usize,
    packed: usize,
}

const G20_DIM: usize = 2880;
const G20_Q: usize = 4096;
const G20_KV: usize = 512;
const G20_CONTEXT: usize = 1024;
const G20_LAYERS: usize = 24;
const G20_VOCAB: usize = 201088;
const G20_EXPERTS: usize = 32;
const G20_THREADS: usize = 128;
// Matches the output tile partition in rust_gpt20_norm.
const G20_NORM_BLOCKS: usize = 16;
const G20_ROUTER_SCORE_BLOCKS: usize = G20_EXPERTS / (G20_THREADS / 32);
const _: () = assert!(G20_EXPERTS.is_multiple_of(G20_THREADS / 32));
pub(crate) const G20_FIELDS: usize = 19;
const G20_SCRATCH: usize = G20_DIM * (2 + 2 * 4) + 2 * G20_Q + 2 * G20_KV + G20_EXPERTS + 4;
const G20_WORDS: usize = G20_SCRATCH
    + G20_VOCAB
    + 1024
    + 2 * G20_LAYERS * G20_CONTEXT * G20_KV;

const fn g20_q8(columns: usize, rows: usize) -> usize {
    columns / 32 * 34 * rows
}

const G20_EXPERT_BYTES: usize = G20_DIM / 32 * 17 * G20_DIM * 32;
const G20_EXPECTED: [usize; G20_FIELDS] = [
    G20_DIM * 4,
    g20_q8(G20_DIM, G20_Q),
    G20_Q * 4,
    g20_q8(G20_DIM, G20_KV),
    G20_KV * 4,
    g20_q8(G20_DIM, G20_KV),
    G20_KV * 4,
    64 * 4,
    g20_q8(G20_Q, G20_DIM),
    G20_DIM * 4,
    G20_DIM * 4,
    G20_EXPERTS * G20_DIM * 4,
    G20_EXPERTS * 4,
    G20_EXPERT_BYTES,
    32 * G20_DIM * 4,
    G20_EXPERT_BYTES,
    32 * G20_DIM * 4,
    G20_EXPERT_BYTES,
    32 * G20_DIM * 4,
];

fn graph20_layout_matches(extents: &[Range<usize>], rotations: &[f32]) -> bool {
    extents.len() == G20_FIELDS * G20_LAYERS + 2
        && rotations.len() == 64 * G20_CONTEXT
        && extents
            .iter()
            .zip(
                G20_EXPECTED
                    .into_iter()
                    .cycle()
                    .take(G20_FIELDS * G20_LAYERS)
                    .chain([G20_DIM * 4, g20_q8(G20_DIM, G20_VOCAB)]),
            )
            .all(|(range, size)| range.end.checked_sub(range.start) == Some(size))
}

const G20_SYMBOLS: [&str; 11] = [
    "rust_gpt20_norm",
    "rust_gpt20_qkv",
    "rust_gpt20_kv",
    "rust_gpt20_attention",
    "rust_gpt20_output",
    G20_ROUTER_SCORES,
    "rust_gpt20_gateup",
    "rust_gpt20_down",
    "rust_gpt20_mix",
    "rust_gpt20_vocab",
    "rust_gpt20_pick",
];
const G20_ROUTER_SCORES: &str = "rust_gpt20_router_scores";
const G20_ROUTER_SELECT: &str = "rust_gpt20_router_select";
const G20_PACK: &str = "rust_gpt20_vocab_pack";
const G20_INT8: &str = "rust_gpt20_vocab_int8";
const G20_INT8_ROWS: usize = 8;
const _: () = assert!(G20_VOCAB.is_multiple_of(G20_INT8_ROWS));

// The experimental PTX repacks 16 rows per block in place. Every matrix
// occupies its original byte extent; different live spans must not alias.
const G20_INT8_TILE_ROWS: usize = 16;
const G20_EXPERT_REPACK: &str = "rust_gpt20_expert_repack";
const G20_EXPERT_NORM_PACK: &str = "rust_gpt20_int8_expert_pack_norm";
const G20_EXPERT_GATEUP: &str = "rust_gpt20_int8_expert_gateup";
const G20_EXPERT_ACT_PACK: &str = "rust_gpt20_expert_act_pack";
const G20_EXPERT_DOWN: &str = "rust_gpt20_int8_expert_down";
const G20_REPACK_SHARED: u32 = (G20_INT8_TILE_ROWS * (G20_DIM / 32) * 17) as u32;
const G20_REPACK_BLOCKS: usize = 3 * G20_EXPERTS * G20_DIM / G20_INT8_TILE_ROWS;

fn disjoint_extents(extents: &mut [Range<usize>]) -> bool {
    extents.sort_unstable_by_key(|extent| extent.start);
    extents.iter().all(|extent| !extent.is_empty())
        && extents.windows(2).all(|pair| pair[0].end <= pair[1].start)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Graph20Mode {
    Fp32,
    PairedPrefill,
    Int8Head,
    Int8Experts,
    Int8,
}

impl Graph20Mode {
    fn int8_head(self) -> bool {
        matches!(self, Self::Int8Head | Self::Int8Experts | Self::Int8)
    }

    fn int8_experts(self) -> bool {
        matches!(self, Self::Int8Experts | Self::Int8)
    }
}

const G20_DENSE_ROWS: usize = 8;
const G20_DENSE_REPACK: &str = "rust_gpt20_dense_repack";
const G20_DENSE_PACK: &str = "rust_gpt20_dense_pack";
const G20_DENSE_QKV: &str = "rust_gpt20_dense_qkv";
const G20_DENSE_OUT: &str = "rust_gpt20_dense_output";
const G20_TILED_VOCAB: &str = "rust_gpt20_tiled_vocab_int8";
const G20_DENSE_SHARED: u32 = (G20_Q / 32 * G20_DENSE_ROWS * 34) as u32;
const G20_VOCAB_SHARED: u32 = (G20_DIM / 32 * G20_DENSE_ROWS * 34) as u32;

struct Graph20 {
    // Graph handles must be destroyed before the allocations they reference.
    prefill: Option<CudaGraphExec>,
    decode: Option<CudaGraphExec>,
    paired: Option<CudaGraphExec>,
    paired_tail: Option<CudaGraphExec>,
    paired_data: Option<CudaBuffer<f32>>,
    data: CudaBuffer<f32>,
    control: CudaBuffer<u32>,
    plans: CudaBuffer<u64>,
    rotary: CudaBuffer<f32>,
}

impl Graph20 {
    fn route(&self, owner: &Projections, layer: u32) -> Result<()> {
        self.stage(owner, G20_ROUTER_SCORES, G20_ROUTER_SCORE_BLOCKS, 0, layer)?;
        // Stream order is the barrier for all 32 score writes.
        self.stage(owner, G20_ROUTER_SELECT, 1, 0, layer)
    }

    fn stage(
        &self,
        owner: &Projections,
        symbol: &str,
        grid: usize,
        shared: u32,
        layer: u32,
    ) -> Result<()> {
        let mut weights = owner.weights.as_ptr();
        let mut data = self.data.as_ptr().cast_mut();
        let mut control = self.control.as_ptr().cast_mut();
        let mut plans = self.plans.as_ptr();
        let mut rotary = self.rotary.as_ptr();
        let mut layer = layer;
        let mut args = [
            (&raw mut weights).cast::<c_void>(),
            (&raw mut data).cast(),
            (&raw mut control).cast(),
            (&raw mut plans).cast(),
            (&raw mut rotary).cast(),
            (&raw mut layer).cast(),
        ];
        // SAFETY: the private stage table declares the same argument ABI for
        // every symbol. Geometry, model extents, position, alignment and all
        // scratch/cache ranges are validated on the host. This exclusive
        // stream owns its mutable allocations until draining or destruction.
        unsafe {
            launch_rust_kernel_shared(
                symbol,
                (grid as u32, 1, 1),
                (G20_THREADS as u32, 1, 1),
                shared,
                owner.device.stream,
                &mut args,
            )
        }
    }

    fn capture(&self, owner: &Projections, output: bool, mode: Graph20Mode) -> Result<CudaGraphExec> {
        let full_int8 = mode == Graph20Mode::Int8;
        owner.device.capture(|| {
            let stage =
                |id, grid, shared, layer| self.stage(owner, G20_SYMBOLS[id], grid, shared, layer);
            for layer in 0..G20_LAYERS as u32 {
                stage(0, G20_NORM_BLOCKS, 0, layer)?;
                if full_int8 {
                    self.stage(owner, G20_DENSE_PACK, G20_DIM.div_ceil(G20_THREADS), 0, 0)?;
                    self.stage(owner, G20_DENSE_QKV, (G20_Q + 2 * G20_KV) / G20_DENSE_ROWS, 0, layer)?;
                } else {
                    stage(1, (G20_Q + 2 * G20_KV).div_ceil(8), 0, layer)?;
                }
                stage(2, ((G20_Q + G20_KV) / 2).div_ceil(128), 0, layer)?;
                stage(3, 64, (G20_CONTEXT * 4) as u32, layer)?;
                if full_int8 {
                    self.stage(owner, G20_DENSE_PACK, G20_Q / G20_THREADS, 0, 1)?;
                    self.stage(owner, G20_DENSE_OUT, G20_DIM / G20_DENSE_ROWS, 0, layer)?;
                } else {
                    stage(4, G20_DIM.div_ceil(8), 0, layer)?;
                }
                stage(0, G20_NORM_BLOCKS, 0, layer + G20_LAYERS as u32)?;
                self.route(owner, layer)?;
                if mode.int8_experts() {
                    self.stage(owner, G20_EXPERT_NORM_PACK, G20_DIM.div_ceil(G20_THREADS), 0, layer)?;
                    self.stage(owner, G20_EXPERT_GATEUP, (8 * G20_DIM).div_ceil(16), 0, layer)?;
                    self.stage(owner, G20_EXPERT_ACT_PACK, (4 * G20_DIM).div_ceil(G20_THREADS), 0, layer)?;
                    self.stage(owner, G20_EXPERT_DOWN, (4 * G20_DIM).div_ceil(16), 0, layer)?;
                } else {
                    stage(6, (8 * G20_DIM).div_ceil(4), 0, layer)?;
                    stage(
                        8,
                        (4 * G20_DIM).div_ceil(G20_THREADS),
                        0,
                        layer + G20_LAYERS as u32,
                    )?;
                    stage(7, (4 * G20_DIM).div_ceil(4), 0, layer)?;
                }
                stage(8, G20_DIM.div_ceil(128), 0, layer)?;
            }
            if output {
                stage(0, G20_NORM_BLOCKS, 0, 2 * G20_LAYERS as u32)?;
                if mode.int8_head() {
                    self.stage(owner, G20_PACK, 1, 0, 0)?;
                    let vocab = if full_int8 { G20_TILED_VOCAB } else { G20_INT8 };
                    self.stage(owner, vocab, G20_VOCAB / G20_INT8_ROWS, 0, 0)?;
                } else {
                    stage(9, G20_VOCAB.div_ceil(8), 0, 0)?;
                }
                stage(10, 512, 0, 0)?;
                stage(10, 1, 0, 1)?;
            }
            Ok(())
        })
    }
}

pub(crate) struct Projections {
    graph20: Option<Graph20>,
    device: CudaDevice,
    lost: bool,
    weights_repacked: bool,
    weights: CudaBuffer<u8>,
    skipped: Range<usize>,
    selected: Option<Vector<ResidentSpan>>,
    input: CudaBuffer<f32>,
    output: CudaBuffer<f32>,
}

impl Projections {
    pub(crate) fn load(
        file: &mut File,
        start: u64,
        skip: Range<usize>,
        cols: usize,
        rows: usize,
    ) -> Result<Self> {
        let length = usize::try_from(
            file.len()?
                .checked_sub(start)
                .ok_or_else(|| anyhow!("invalid GPU weight file extent"))?,
        )?;
        if skip.start >= skip.end || skip.end > length || length > (14usize << 30) {
            bail!("invalid host-only embedding extent");
        }
        let mut runner = Self::allocate(length - skip.len(), cols, rows)?;
        let mut staging = Vector::with_capacity(CHUNK.min(runner.weights.len()))
            .map_err(|_| anyhow!("CUDA model upload staging allocation failed"))?;
        let mut offset = 0;
        for span in [0..skip.start, skip.end..length] {
            file.seek(
                start
                    .checked_add(span.start as u64)
                    .ok_or_else(|| anyhow!("CUDA weight address overflow"))?,
            )?;
            let mut remaining = span.len();
            while remaining != 0 {
                let width = CHUNK.min(remaining);
                staging.resize(width, 0);
                file.read_exact(&mut staging)?;
                runner.weights.copy_from_host_at(offset, &staging)?;
                offset += width;
                remaining -= width;
            }
        }
        runner.skipped = skip;
        Ok(runner)
    }

    pub(crate) fn hybrid_budget() -> Result<usize> {
        // Select a live device/context before reporting available memory.
        let _device = CudaDevice::new(0)?;
        let (free, _) = CudaDevice::get_memory_info(0)?;
        Ok(free.saturating_sub(1024 * 1024 * 1024).min(12usize << 30))
    }

    pub(crate) fn load_selected(
        file: &mut File,
        start: u64,
        mut ranges: Vector<Range<usize>>,
        budget: usize,
        cols: usize,
        rows: usize,
    ) -> Result<Self> {
        let length = usize::try_from(
            file.len()?
                .checked_sub(start)
                .ok_or_else(|| anyhow!("invalid GPU weight file extent"))?,
        )?;
        ranges.sort_unstable_by_key(|r| r.start);
        let mut total = 0usize;
        let mut previous_end = 0;
        let mut resident = Vector::new();
        for span in ranges {
            if span.is_empty() || span.start < previous_end || span.end > length {
                bail!("invalid hybrid placement extent");
            }
            resident.push(ResidentSpan {
                start: span.start,
                end: span.end,
                packed: total,
            });
            total = total
                .checked_add(span.len())
                .ok_or_else(|| anyhow!("hybrid placement size overflow"))?;
            previous_end = span.end;
        }
        if total == 0 || total > budget {
            bail!("hybrid GPU weights exceed available budget");
        }
        let mut runner = Self::allocate(total, cols, rows)?;
        let mut staging = Vector::with_capacity(CHUNK.min(total))
            .map_err(|_| anyhow!("hybrid copy allocation failed"))?;
        for span in &resident {
            let offset = start
                .checked_add(span.start as u64)
                .ok_or_else(|| anyhow!("hybrid weight address overflow"))?;
            file.seek(offset)?;
            let mut copied = 0;
            let size = span.end - span.start;
            while copied < size {
                let n = CHUNK.min(size - copied);
                staging.resize(n, 0);
                file.read_exact(&mut staging)?;
                runner
                    .weights
                    .copy_from_host_at(span.packed + copied, &staging)?;
                copied += n;
            }
        }
        runner.selected = Some(resident);
        Ok(runner)
    }

    fn allocate(length: usize, cols: usize, rows: usize) -> Result<Self> {
        let device = CudaDevice::new(0)?;
        rust_ptx_function(CUDA_MX)?;
        rust_ptx_function(CUDA_Q8)?;
        let (available, _) = CudaDevice::get_memory_info(0)?;
        let budget = length
            .checked_add(4 * (cols + rows))
            .and_then(|n| n.checked_add(HEADROOM))
            .ok_or_else(|| anyhow!("CUDA model allocation size overflow"))?;
        if length == 0 || length > (14usize << 30) || available < budget {
            bail!(
                "CUDA needs {} MiB free for resident GPT-OSS weights and headroom; {} MiB available",
                budget.div_ceil(1024 * 1024),
                available / (1024 * 1024)
            );
        }
        Ok(Self {
            graph20: None,
            device,
            lost: false,
            weights_repacked: false,
            weights: CudaBuffer::alloc_on(0, length)?,
            skipped: 0..0,
            selected: None,
            input: CudaBuffer::alloc_on(0, cols)?,
            output: CudaBuffer::alloc_on(0, rows)?,
        })
    }

    pub(crate) fn load_graph20(
        &mut self,
        extents: &[Range<usize>],
        rotations: &[f32],
        mode: Graph20Mode,
    ) -> Result<()> {
        if self.lost
            || self.weights_repacked
            || self.graph20.is_some()
            || self.selected.is_some()
            || !graph20_layout_matches(extents, rotations)
        {
            bail!("unexpected resident GPT-OSS graph geometry");
        }
        let paired_enabled = mode == Graph20Mode::PairedPrefill;
        let int8_experts = mode.int8_experts();
        let full_int8 = mode == Graph20Mode::Int8;
        let extra = if paired_enabled { BP_WORDS } else { 0 };
        let bytes = (G20_WORDS + extra) * 4 + rotations.len() * 4 + extents.len() * 8;
        let (available, _) = CudaDevice::get_memory_info(0)?;
        if available < bytes + HEADROOM {
            bail!("not enough CUDA headroom for resident GPT-OSS working memory");
        }
        let mut plans = Vector::new();
        let mut write_spans = Vector::new();
        for range in extents {
            let start = self
                .resolved_range(range.start, range.end)
                .filter(|p| !range.is_empty() && p.is_multiple_of(4))
                .ok_or_else(|| anyhow!("invalid resident GPT-OSS graph weight extent"))?;
            plans.push(start as u64);
            if int8_experts {
                let end = start.checked_add(range.len())
                    .filter(|end| *end <= self.weights.len())
                    .ok_or_else(|| anyhow!("invalid INT8 resident weight extent"))?;
                write_spans.push(start..end);
            }
        }
        if int8_experts {
            if !disjoint_extents(&mut write_spans) {
                bail!("INT8 repacking requires disjoint resident tensor extents");
            }
            for symbol in [G20_EXPERT_REPACK, G20_EXPERT_NORM_PACK, G20_EXPERT_GATEUP,
                G20_EXPERT_ACT_PACK, G20_EXPERT_DOWN] {
                rust_ptx_function(symbol)?;
            }
        }
        for symbol in G20_SYMBOLS {
            rust_ptx_function(symbol)?;
        }
        rust_ptx_function(G20_ROUTER_SELECT)?;
        if mode.int8_head() {
            rust_ptx_function(G20_PACK)?;
            rust_ptx_function(if full_int8 { G20_TILED_VOCAB } else { G20_INT8 })?;
        }
        if full_int8 {
            for symbol in [G20_DENSE_REPACK, G20_DENSE_PACK, G20_DENSE_QKV, G20_DENSE_OUT] {
                rust_ptx_function(symbol)?;
            }
        }
        let mut runner = Graph20 {
            prefill: None,
            decode: None,
            paired: None,
            paired_tail: None,
            paired_data: None,
            data: CudaBuffer::alloc_on(0, G20_WORDS)?,
            control: CudaBuffer::alloc_on(0, 7)?,
            plans: CudaBuffer::from_host_on(0, &plans)?,
            rotary: CudaBuffer::from_host_on(0, rotations)?,
        };
        if int8_experts {
            runner.control.copy_from_host(&[0; 7])?;
            // Never dispatch the ordinary row-layout kernels against these
            // allocations after a repack is submitted, even if it fails.
            self.weights_repacked = true;
            let repack = (0..G20_LAYERS as u32).try_for_each(|layer| {
                if full_int8 {
                    runner.stage(
                        self, G20_DENSE_REPACK, (G20_Q + 2 * G20_KV + G20_DIM) / G20_DENSE_ROWS,
                        G20_DENSE_SHARED, layer,
                    )?;
                }
                runner.stage(self, G20_EXPERT_REPACK, G20_REPACK_BLOCKS, G20_REPACK_SHARED, layer)
            }).and_then(|()| {
                if full_int8 {
                    runner.stage(self, G20_DENSE_REPACK, G20_VOCAB / G20_DENSE_ROWS,
                        G20_VOCAB_SHARED, G20_LAYERS as u32)?;
                }
                Ok(())
            });
            // Keep the graph allocations alive through the last submitted
            // repack. A partially rearranged model cannot be used as FP32.
            let drained = self.drain();
            if repack.is_err() || drained.is_err() {
                self.lost = true;
            }
            drained?;
            repack?;
            // Repacking changes the only resident weight copy. Fail closed
            // until both graphs are installed, including on readback errors.
            self.lost = true;
            let mut flags = [0; 2];
            runner.control.copy_prefix_to_host(&mut flags)?;
            if flags[1] != 0 {
                bail!("MXFP4 exponent rejected during INT8 expert repacking");
            }
        }
        runner.prefill = Some(runner.capture(self, false, mode)?);
        runner.decode = Some(runner.capture(self, true, mode)?);
        if int8_experts {
            self.lost = false;
        }
        if paired_enabled {
            for symbol in [BP_NORM_GRID, BP_SCORES_GRID, BP_SELECT_GRID, BP_MIX_GRID, BP_KV_GRID, BP_ATTENTION_GRID, BP_OUTPUT_PAIR, BP_PLAN, BP_GATE, BP_DOWN, BP_ADVANCE, BP_REPORT, BP_QKV_SEED, BP_QKV_PAIR] {
                rust_ptx_function(symbol)?;
            }
            let mut zeros = Vector::new();
            zeros.resize(BP_WORDS, 0.0f32);
            runner.paired_data = Some(CudaBuffer::from_host_on(0, &zeros)?);
            runner.paired = Some(runner.capture_paired(self, G20_PAIRED_WIDTH)?);
            runner.paired_tail = Some(runner.capture_paired(self, G20_PAIRED_TAIL)?);
        }
        self.graph20 = Some(runner);
        Ok(())
    }

    pub(crate) fn has_graph20(&self) -> bool {
        self.graph20.is_some()
    }

    pub(crate) fn run_graph20(
        &mut self,
        position: usize,
        embedding: &[f32],
        logits: bool,
    ) -> Result<Option<u32>> {
        if self.lost
            || position >= G20_CONTEXT
            || embedding.len() != G20_DIM
            || embedding.iter().any(|v| !v.is_finite())
        {
            bail!("invalid resident GPT-OSS graph input or stream state");
        }
        let runner = self
            .graph20
            .as_mut()
            .ok_or_else(|| anyhow!("CUDA graph not installed"))?;
        runner.data.copy_from_host_at(0, embedding)?;
        runner
            .control
            .copy_from_host_at(0, &[position as u32, 0, u32::MAX])?;
        let graph = if logits {
            &runner.decode
        } else {
            &runner.prefill
        };
        let launched = self.device.launch_graph(
            graph
                .as_ref()
                .ok_or_else(|| anyhow!("missing CUDA graph"))?,
        );
        if let Err(err) = self.device.sync() {
            self.lost = true;
            return Err(err);
        }
        launched?;
        let mut result = [0u32; 3];
        runner.control.copy_prefix_to_host(&mut result)?;
        if result[1] != 0 || (logits && result[2] as usize >= G20_VOCAB) {
            bail!("invalid numerical value in resident GPT-OSS forward pass");
        }
        Ok(logits.then_some(result[2]))
    }

    pub(crate) fn project(
        &mut self,
        kind: DType,
        at: usize,
        input: &[f32],
        out: &mut [f32],
    ) -> Result<()> {
        let job = Projection {
            weight: at,
            input: 0,
            columns: input.len(),
            rows: out.len(),
        };
        self.project_batch(kind, &[job], input, out)
    }

    fn resolved_range(&self, at: usize, end: usize) -> Option<usize> {
        if let Some(spans) = &self.selected {
            let index = spans
                .partition_point(|span| span.start <= at)
                .checked_sub(1)?;
            let span = &spans[index];
            (end <= span.end).then(|| span.packed + at - span.start)
        } else {
            if !self.skipped.is_empty() && at < self.skipped.end && end > self.skipped.start {
                return None;
            }
            (self.resident_offset(end) <= self.weights.len()).then(|| self.resident_offset(at))
        }
    }

    fn resident_offset(&self, logical: usize) -> usize {
        if logical >= self.skipped.end {
            logical - self.skipped.len()
        } else {
            logical
        }
    }

    fn drain(&mut self) -> Result<()> {
        if let Err(error) = self.device.sync() {
            self.lost = true;
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn project_batch(
        &mut self,
        kind: DType,
        jobs: &[Projection],
        input: &[f32],
        out: &mut [f32],
    ) -> Result<()> {
        let (symbol, bytes_per_block, rows_per_group) = match kind {
            DType::Q8_0 => (CUDA_Q8, 34usize, 8u32),
            DType::Mxfp4 => (CUDA_MX, 17usize, 4u32),
            _ => bail!("unsupported CUDA projection type"),
        };
        if self.lost {
            bail!("CUDA stream previously failed to drain; restart the session");
        }
        if self.weights_repacked {
            bail!("repacked INT8 weights are reserved for their resident graph");
        }
        if jobs.is_empty() || input.len() > self.input.len() || out.len() > self.output.len() {
            bail!("invalid CUDA projection batch");
        }
        let mut rows_total = 0usize;
        let mut resolved = [0usize; 8];
        if jobs.len() > resolved.len() {
            bail!("too many CUDA projections in one batch");
        }
        for (job, offset) in jobs.iter().zip(&mut resolved) {
            if !job.columns.is_multiple_of(32)
                || job.columns == 0
                || job.rows == 0
                || job.columns > i32::MAX as usize
                || job.rows > i32::MAX as usize
                || job
                    .input
                    .checked_add(job.columns)
                    .is_none_or(|end| end > input.len())
            {
                bail!("invalid CUDA projection shape");
            }
            let end = (job.columns / 32)
                .checked_mul(bytes_per_block)
                .and_then(|n| n.checked_mul(job.rows))
                .and_then(|n| job.weight.checked_add(n))
                .ok_or_else(|| anyhow!("CUDA projection weight range overflow"))?;
            *offset = self
                .resolved_range(job.weight, end)
                .ok_or_else(|| anyhow!("CUDA projection exceeds resident weight extent"))?;
            rows_total = rows_total
                .checked_add(job.rows)
                .ok_or_else(|| anyhow!("CUDA row overflow"))?;
        }
        if rows_total != out.len() {
            bail!("CUDA projection batch output length mismatch");
        }
        self.input.copy_from_host_at(0, input)?;
        let mut row_start = 0;
        for (job, offset) in jobs.iter().zip(resolved) {
            // SAFETY: the complete batch was validated before enqueue. The
            // nonempty input/weight slices fit their live allocations; outputs
            // are disjoint contiguous slices and the kernel masks tail rows.
            let (mut weights, mut x, mut y) = unsafe {
                (
                    self.weights.as_ptr().add(offset),
                    self.input.as_ptr().add(job.input),
                    self.output.as_mut_ptr().add(row_start),
                )
            };
            let mut rows = job.rows as i32;
            let mut cols = job.columns as i32;
            let mut args = [
                (&raw mut weights).cast::<c_void>(),
                (&raw mut x).cast(),
                (&raw mut y).cast(),
                (&raw mut rows).cast(),
                (&raw mut cols).cast(),
            ];
            // SAFETY: only the two established signatures are reachable, all
            // accesses are within the checked ranges and share one stream.
            let launched = unsafe {
                launch_rust_kernel(
                    symbol,
                    ((rows as u32).div_ceil(rows_per_group), 1, 1),
                    (128, 1, 1),
                    self.device.stream,
                    &mut args,
                )
            };
            if let Err(error) = launched {
                // Prior kernels may have launched. Drain before returning or
                // the caller could overwrite their input on a later turn.
                self.drain()?;
                return Err(error);
            }
            row_start += job.rows;
        }
        self.drain()?;
        self.output.copy_prefix_to_host(out)?;
        if out.iter().any(|v| !v.is_finite()) {
            bail!("non-finite CUDA projection");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a live CUDA device"]
    fn paired_attention_cannot_read_future_cache_rows() {
        const QKV: usize = 2 * G20_DIM;
        const ATTN: usize = QKV + G20_Q + 2 * G20_KV;
        const CACHE: usize = G20_SCRATCH + G20_VOCAB + 1024;
        const LAYER: usize = 2 * G20_CONTEXT * G20_KV;
        let prior_value = |pos: usize| (pos % 113) as f32 - 57.0;
        let tile_value = |token: usize| 1000.0 + 2.0 * token as f32;
        let mut gpu = Projections::allocate(64 * 4, 1, 1).unwrap();
        gpu.weights.copy_from_host(&[0u8; 64 * 4]).unwrap();
        let mut data = Vector::new();
        data.resize(CACHE + 2 * LAYER, 0.0);
        let mut arena = Vector::new();
        arena.resize(BP_WORDS, 0.0);
        let mut rope = Vector::new();
        rope.resize(G20_CONTEXT * 64, 0.0);
        for pair in rope.chunks_exact_mut(2) { pair[0] = 1.0; }
        let mut runner = Graph20 {
            prefill: None,
            decode: None,
            paired: None,
            paired_tail: None,
            paired_data: Some(CudaBuffer::alloc_on(0, BP_WORDS).unwrap()),
            data: CudaBuffer::alloc_on(0, data.len()).unwrap(),
            control: CudaBuffer::from_host_on(0, &[0; 7]).unwrap(),
            plans: CudaBuffer::from_host_on(0, &[0; 2 * G20_FIELDS]).unwrap(),
            rotary: CudaBuffer::from_host_on(0, &rope).unwrap(),
        };
        for sym in [BP_KV_GRID, BP_ATTENTION_GRID] { rust_ptx_function(sym).unwrap(); }
        for (start, width) in [(0, 16), (120, 16), (128, 8), (1008, 16), (1016, 8)] {
            for layer in 0..2 {
                let cache = CACHE + layer * LAYER;
                let values = cache + G20_CONTEXT * G20_KV;
                for (position, row) in data[values..cache+LAYER].chunks_exact_mut(G20_KV).enumerate() {
                    row.fill(prior_value(position));
                }
                // All keys and ordinary queries are zero, so the sink and every
                // visible key contribute exactly one to the softmax denominator.
                // Later rows already contain different values when attention runs.
                arena.fill(0.0);
                arena[BP_REQUEST] = f32::from_bits(start as u32);
                for token in 0..width {
                    let i = token * BP_STRIDE + QKV + G20_Q + G20_KV;
                    arena[i..i + G20_KV].fill(tile_value(token));
                }
                // Failure in the last record must not mark its neighbors.
                arena[(width - 1) * BP_STRIDE + QKV] = f32::NAN;
                runner.data.copy_from_host(&data).unwrap();
                runner.paired_data.as_mut().unwrap().copy_from_host(&arena).unwrap();
                let arg = (width as u32) << 8 | layer as u32;
                let graph = gpu.device.capture(|| {
                    runner.paired_stage(&gpu, width, BP_KV_GRID,
                        ((G20_Q + G20_KV) / 2).div_ceil(128), 128, arg)?;
                    runner.paired_stage(&gpu, width, BP_ATTENTION_GRID, 64, 128, arg)
                }).unwrap();
                gpu.device.launch_graph(&graph).unwrap();
                gpu.device.sync().unwrap();
                runner.paired_data.as_ref().unwrap().copy_to_host(&mut arena).unwrap();
                runner.data.copy_to_host(&mut data).unwrap();
                for token in 0..width {
                    let pos = start + token;
                    let begin = if layer == 0 { (pos + 1).saturating_sub(128) } else { 0 };
                    let expected: f32 = (begin..=pos).map(|p| {
                        if p < start { prior_value(p) } else { tile_value(p - start) }
                    }).sum::<f32>() / (pos + 2 - begin) as f32;
                    let record = &arena[token * BP_STRIDE..][..BP_STRIDE];
                    assert_eq!(record[BP_LOGITS + 1].to_bits(), u32::from(token == width - 1));
                    for (i, &actual) in record[ATTN..ATTN + G20_Q].iter().enumerate() {
                        assert!((actual - expected).abs() <= 0.0002,
                            "layer {layer} position {pos} output {i}: {actual} vs {expected}");
                    }
                }
                for (position, row) in data[values..cache+LAYER].chunks_exact_mut(G20_KV).enumerate() {
                    let expected = if (start..start+width).contains(&position) {
                        tile_value(position - start)
                    } else {
                        prior_value(position)
                    };
                    assert!(row.iter().all(|&v| v == expected), "wrong cache row {position}");
                }
            }
        }
    }

    #[test]
    #[ignore = "requires a live CUDA device"]
    fn resident_norm_and_expert_dot_match_references() {
        const ACT: usize = 2 * G20_DIM + 2 * G20_Q + 2 * G20_KV;
        const DOWN: usize = ACT + 4 * G20_DIM;
        const NORM_BYTES: usize = 4 * G20_DIM;
        const EXPERT_ROW: usize = 17 * (G20_DIM / 32);
        const BIAS: usize = NORM_BYTES + 4 * EXPERT_ROW;
        let values: [f32; G20_DIM] = core::array::from_fn(|i| (i as i32 % 5 - 2) as f32 * 0.25);
        let gain: [f32; G20_DIM] = core::array::from_fn(|i| (i % 7 + 1) as f32 * 0.25);
        let mut weights = Vector::new();
        weights.resize(BIAS + 4 * 4, 0u8);
        for (&val, bytes) in gain.iter().zip(weights[..NORM_BYTES].chunks_exact_mut(4)) {
            bytes.copy_from_slice(&val.to_le_bytes());
        }
        for (i, block) in weights[NORM_BYTES..BIAS].chunks_exact_mut(17).enumerate() {
            block[0] = 126 + (i % 4) as u8;
            for (j, byte) in block[1..].iter_mut().enumerate() {
                *byte = (j as u8) | ((15 - j as u8) << 4);
            }
        }
        let mut gpu = Projections::allocate(weights.len(), G20_DIM, 4).unwrap();
        gpu.weights.copy_from_host(&weights).unwrap();
        let mut plans = [0; G20_FIELDS];
        plans[17] = NORM_BYTES as u64;
        plans[18] = BIAS as u64;
        let mut runner = Graph20 {
            prefill: None,
            decode: None,
            paired: None,
            paired_tail: None,
            paired_data: None,
            data: CudaBuffer::alloc_on(0, DOWN + 4).unwrap(),
            control: CudaBuffer::from_host_on(0, &[0; 7]).unwrap(),
            plans: CudaBuffer::from_host_on(0, &plans).unwrap(),
            rotary: CudaBuffer::from_host_on(0, &[0.0]).unwrap(),
        };
        runner.data.copy_from_host_at(0, &values).unwrap();
        runner.data.copy_from_host_at(ACT, &values).unwrap();
        for symbol in [G20_SYMBOLS[0], G20_SYMBOLS[7]] {
            rust_ptx_function(symbol).unwrap();
        }
        let graph = gpu
            .device
            .capture(|| {
                runner.stage(&gpu, G20_SYMBOLS[0], G20_NORM_BLOCKS, 0, 0)?;
                runner.stage(&gpu, G20_SYMBOLS[7], 1, 0, 0)
            })
            .unwrap();
        gpu.device.launch_graph(&graph).unwrap();
        gpu.device.sync().unwrap();
        let mut control = [0; 2];
        runner.control.copy_prefix_to_host(&mut control).unwrap();
        assert_eq!(control[1], 0);
        let mut data = Vector::new();
        data.resize(DOWN + 4, 0.0);
        runner.data.copy_to_host(&mut data).unwrap();
        let square: f32 = values.iter().map(|v| v * v).sum();
        let inv = mrml_math::sqrt(square / G20_DIM as f32 + 1e-5).recip();
        for (i, (&v, w)) in values.iter().zip(gain).enumerate() {
            assert!(
                (data[G20_DIM + i] - v * inv * w).abs() < 1e-5,
                "norm index {i}"
            );
        }
        for (row, &got) in weights[NORM_BYTES..BIAS]
            .chunks_exact(EXPERT_ROW)
            .zip(&data[DOWN..])
        {
            let want = crate::mxfp4::dot_row(row, &values).unwrap();
            assert!(
                (got - want).abs() < 1e-5,
                "expert output {got} versus {want}"
            );
        }
        gpu.weights.copy_from_host_at(NORM_BYTES, &[255]).unwrap();
        gpu.device.launch_graph(&graph).unwrap();
        gpu.device.sync().unwrap();
        runner.control.copy_prefix_to_host(&mut control).unwrap();
        assert_eq!(control[1], 1);
    }

    #[test]
    #[ignore = "requires a live CUDA device"]
    fn resident_split_gateup_preserves_rows_and_nonfinite_flag() {
        const NORM: usize = G20_DIM;
        const ACT: usize = 2 * G20_DIM + 2 * G20_Q + 2 * G20_KV;
        const UP: usize = ACT + 4 * G20_DIM;
        const ROW: usize = G20_DIM / 32 * 17;
        const WEIGHT_BYTES: usize = 2 * G20_DIM * ROW;
        const BIAS_BYTES: usize = 2 * G20_DIM * 4;
        const UP_MATRIX: usize = WEIGHT_BYTES + BIAS_BYTES;
        const CASES: [usize; 3] = [0, 1, G20_DIM - 1];
        const EXPERTS: [usize; 4] = [0, 1, 1, 0];
        let values: [f32; G20_DIM] = core::array::from_fn(|i| (i as i32 % 5 - 2) as f32 * 0.25);
        let mut weights = Vector::new();
        weights.resize(2 * (WEIGHT_BYTES + BIAS_BYTES), 0u8);
        let bias = |matrix: usize, expert: usize, row: usize| {
            (matrix as f32 - 0.5) + (expert as f32) * 0.25 - (row % 3) as f32 * 0.125
        };
        for (matrix, base) in [0, UP_MATRIX].into_iter().enumerate() {
            for expert in 0..2 {
                for row in CASES {
                    let id = expert * G20_DIM + row;
                    let input = &mut weights[base + id * ROW..][..ROW];
                    for block in [0, G20_DIM / 32 - 1] {
                        let at = block * 17;
                        input[at] = 124 + matrix as u8 + expert as u8;
                        for (i, packed) in input[at + 1..at + 17].iter_mut().enumerate() {
                            let lo = ((i + row + expert) % 16) as u8;
                            *packed = lo | ((15 - lo) << 4);
                        }
                    }
                    let at = base + WEIGHT_BYTES + id * 4;
                    weights[at..at + 4].copy_from_slice(&bias(matrix, expert, row).to_le_bytes());
                }
            }
        }
        let mut gpu = Projections::allocate(weights.len(), G20_DIM, G20_DIM).unwrap();
        gpu.weights.copy_from_host(&weights).unwrap();
        let mut plans = [0; G20_FIELDS];
        plans[14] = WEIGHT_BYTES as u64;
        plans[15] = UP_MATRIX as u64;
        plans[16] = (UP_MATRIX + WEIGHT_BYTES) as u64;
        let mut ctrl = [0u32; 7];
        for (dst, expert) in ctrl[3..].iter_mut().zip(EXPERTS) {
            *dst = expert as u32;
        }
        let mut runner = Graph20 {
            prefill: None,
            decode: None,
            paired: None,
            paired_tail: None,
            paired_data: None,
            data: CudaBuffer::alloc_on(0, UP + 4 * G20_DIM).unwrap(),
            control: CudaBuffer::from_host_on(0, &ctrl).unwrap(),
            plans: CudaBuffer::from_host_on(0, &plans).unwrap(),
            rotary: CudaBuffer::from_host_on(0, &[0.0]).unwrap(),
        };
        runner.data.copy_from_host_at(NORM, &values).unwrap();
        for symbol in [G20_SYMBOLS[6], G20_SYMBOLS[8]] {
            rust_ptx_function(symbol).unwrap();
        }
        let graph = gpu
            .device
            .capture(|| {
                runner.stage(&gpu, G20_SYMBOLS[6], (8 * G20_DIM).div_ceil(4), 0, 0)?;
                runner.stage(
                    &gpu,
                    G20_SYMBOLS[8],
                    (4 * G20_DIM).div_ceil(G20_THREADS),
                    0,
                    G20_LAYERS as u32,
                )
            })
            .unwrap();
        gpu.device.launch_graph(&graph).unwrap();
        gpu.device.sync().unwrap();
        runner.control.copy_to_host(&mut ctrl).unwrap();
        assert_eq!(ctrl[1], 0);
        let mut out = Vector::new();
        out.resize(UP + 4 * G20_DIM, 0.0);
        runner.data.copy_to_host(&mut out).unwrap();
        for (slot, expert) in EXPERTS.into_iter().enumerate() {
            for row in CASES {
                let at = (expert * G20_DIM + row) * ROW;
                let gate = (crate::mxfp4::dot_row(&weights[at..at + ROW], &values).unwrap()
                    + bias(0, expert, row))
                .min(7.0);
                let up_at = UP_MATRIX + at;
                let up = (crate::mxfp4::dot_row(&weights[up_at..up_at + ROW], &values).unwrap()
                    + bias(1, expert, row))
                .clamp(-7.0, 7.0);
                let want = (gate / (1.0 + mrml_math::exp(-1.702 * gate))) * (1.0 + up);
                let got = out[ACT + slot * G20_DIM + row];
                assert!(
                    (got - want).abs() < 1e-5,
                    "slot {slot} row {row}: {got} vs {want}"
                );
            }
        }
        gpu.weights.copy_from_host_at(UP_MATRIX, &[255]).unwrap();
        gpu.device.launch_graph(&graph).unwrap();
        gpu.device.sync().unwrap();
        runner.control.copy_to_host(&mut ctrl).unwrap();
        assert_eq!(ctrl[1], 1);
        runner.data.copy_to_host(&mut out).unwrap();
        assert_eq!(out[UP].to_bits(), 0.0f32.to_bits());
    }

    #[test]
    #[ignore = "requires a live CUDA device"]
    fn resident_router_covers_all_blocks_and_preserves_ranks() {
        const ROUTE: usize =
            G20_WORDS - 2 * G20_LAYERS * G20_CONTEXT * G20_KV - 1024 - G20_VOCAB - G20_EXPERTS - 4;
        const WEIGHT_BYTES: usize = G20_EXPERTS * G20_DIM * 4;
        let mut weights = Vector::new();
        weights.resize(WEIGHT_BYTES + G20_EXPERTS * 4, 0u8);
        let mut activation = [0.0f32; G20_DIM];
        let axes = [0, 31, 64, G20_DIM - 1];
        for (col, val) in axes.into_iter().zip([1.0, 2.0, -1.0, 0.5]) {
            activation[col] = val;
        }
        let scores: [f32; G20_EXPERTS] = core::array::from_fn(|id| match id {
            27 => 9.0,
            2 | 31 => 8.0,
            7 | 17 => 6.0,
            _ => -(id as f32) - 1.0,
        });
        for (id, &score) in scores.iter().enumerate() {
            let mut dot = 0.0;
            for col in axes {
                let w = (((7 * id + col) % 19) as i32 - 9) as f32;
                let at = 4 * (id * G20_DIM + col);
                weights[at..at + 4].copy_from_slice(&w.to_le_bytes());
                dot += w * activation[col];
            }
            let at = WEIGHT_BYTES + 4 * id;
            weights[at..at + 4].copy_from_slice(&(score - dot).to_le_bytes());
        }
        let mut gpu = Projections::allocate(weights.len(), G20_DIM, G20_EXPERTS).unwrap();
        gpu.weights.copy_from_host(&weights).unwrap();
        let mut plans = [0; G20_FIELDS];
        plans[12] = WEIGHT_BYTES as u64;
        let mut runner = Graph20 {
            prefill: None,
            decode: None,
            paired: None,
            paired_tail: None,
            paired_data: None,
            data: CudaBuffer::alloc_on(0, ROUTE + G20_EXPERTS + 4).unwrap(),
            control: CudaBuffer::alloc_on(0, 7).unwrap(),
            plans: CudaBuffer::from_host_on(0, &plans).unwrap(),
            rotary: CudaBuffer::from_host_on(0, &[0.0]).unwrap(),
        };
        runner.data.copy_from_host_at(G20_DIM, &activation).unwrap();
        runner
            .control
            .copy_from_host(&[0, 0, 0, u32::MAX, u32::MAX, u32::MAX, u32::MAX])
            .unwrap();
        rust_ptx_function(G20_ROUTER_SCORES).unwrap();
        rust_ptx_function(G20_ROUTER_SELECT).unwrap();
        let graph = gpu.device.capture(|| runner.route(&gpu, 0)).unwrap();
        gpu.device.launch_graph(&graph).unwrap();
        gpu.device.sync().unwrap();
        let mut control = [0; 7];
        runner.control.copy_to_host(&mut control).unwrap();
        assert_eq!(control[1], 0);
        assert_eq!(&control[3..], &[27, 2, 31, 7]);
        let mut readback = Vector::new();
        readback.resize(ROUTE + G20_EXPERTS + 4, 0.0);
        runner.data.copy_to_host(&mut readback).unwrap();
        assert_eq!(&readback[ROUTE..ROUTE + G20_EXPERTS], &scores);
        let exp = [1.0f32, 0.367_879_45, 0.367_879_45, 0.049_787_067];
        let total: f32 = exp.iter().sum();
        for (&value, want) in readback[ROUTE + G20_EXPERTS..].iter().zip(exp) {
            assert!((value - want / total).abs() < 1e-5);
        }

        // Replay with a non-finite bias in the last score block. A previous
        // successful graph may not mask its failure flag.
        gpu.weights
            .copy_from_host_at(WEIGHT_BYTES + 31 * 4, &f32::NAN.to_le_bytes())
            .unwrap();
        gpu.device.launch_graph(&graph).unwrap();
        gpu.device.sync().unwrap();
        runner.control.copy_to_host(&mut control).unwrap();
        assert_eq!(control[1], 1);
    }

    #[test]
    #[ignore = "requires a live CUDA device"]
    fn int8_head_matches_scalar_signed_dots_and_rejects_nonfinite_input() {
        const LOGITS: usize = G20_WORDS - 2 * G20_LAYERS * G20_CONTEXT * G20_KV - 1024 - G20_VOCAB;
        const PICK: usize = LOGITS + G20_VOCAB;
        const WORDS: usize = G20_DIM / 4;
        const ROW: usize = g20_q8(G20_DIM, 1);
        let mut weights = Vector::new();
        weights.resize(G20_INT8_ROWS * ROW, 0u8);
        for (i, block) in weights.chunks_exact_mut(34).enumerate() {
            block[..2].copy_from_slice(&[0x3400u16, 0x3800, 0x3c00, 0x4000][i % 4].to_le_bytes());
            for (j, w) in block[2..].iter_mut().enumerate() {
                *w = (31 * i + 19 * j) as u8;
            }
        }
        let mut gpu = Projections::allocate(weights.len(), G20_DIM, G20_INT8_ROWS).unwrap();
        gpu.weights.copy_from_host(&weights).unwrap();
        let mut runner = Graph20 {
            prefill: None,
            decode: None,
            paired: None,
            paired_tail: None,
            paired_data: None,
            data: CudaBuffer::alloc_on(0, PICK + WORDS + 1).unwrap(),
            control: CudaBuffer::from_host_on(0, &[0; 7]).unwrap(),
            plans: CudaBuffer::from_host_on(0, &[0; G20_FIELDS * G20_LAYERS + 2]).unwrap(),
            rotary: CudaBuffer::from_host_on(0, &[0.0]).unwrap(),
        };
        let mut x: [f32; G20_DIM] =
            core::array::from_fn(|i| ((53 * i % 255) as f32 - 127.0) / 128.0);
        x[..4].copy_from_slice(&[1.0, 0.5, -0.5, -1.0]);
        let quant = x.map(|v| (127.0 * v).round_ties_even() as i8);
        let mut readback = Vector::new();
        readback.resize(PICK + WORDS + 1, 0.0);
        for pass in 0..3 {
            if pass == 1 {
                x.fill(0.0);
            } else if pass == 2 {
                x[17] = f32::NAN;
            }
            runner.data.copy_from_host_at(G20_DIM, &x).unwrap();
            runner.control.copy_from_host_at(1, &[0]).unwrap();
            runner.stage(&gpu, G20_PACK, 1, 0, 0).unwrap();
            runner.stage(&gpu, G20_INT8, 1, 0, 0).unwrap();
            gpu.device.sync().unwrap();
            runner.data.copy_to_host(&mut readback).unwrap();
            let mut control = [0; 2];
            runner.control.copy_prefix_to_host(&mut control).unwrap();
            assert_eq!(control[1], u32::from(pass == 2));
            assert_eq!(readback[PICK + WORDS], if pass == 0 { 1.0 } else { 0.0 });
            if pass != 0 {
                assert!(
                    readback[LOGITS..LOGITS + G20_INT8_ROWS]
                        .iter()
                        .all(|&v| v == 0.0)
                );
                continue;
            }
            for (q, word) in quant.chunks_exact(4).zip(&readback[PICK..PICK + WORDS]) {
                assert_eq!(
                    word.to_bits().to_le_bytes(),
                    [q[0] as u8, q[1] as u8, q[2] as u8, q[3] as u8]
                );
            }
            for (i, row) in weights.chunks_exact(ROW).enumerate() {
                let sum: f32 = row
                    .chunks_exact(34)
                    .zip(quant.chunks_exact(32))
                    .map(|(block, q)| {
                        let factor =
                            crate::quant::f16_to_f32(u16::from_le_bytes([block[0], block[1]]));
                        let dot: i32 = block[2..]
                            .iter()
                            .zip(q)
                            .map(|(&w, &x)| i32::from(w as i8) * i32::from(x))
                            .sum();
                        factor * dot as f32
                    })
                    .sum();
                assert!(
                    (readback[LOGITS + i] - sum / 127.0).abs() < 0.001,
                    "row {i}"
                );
            }
        }
    }

    #[test]
    fn int8_repack_requires_disjoint_nonempty_resident_extents() {
        assert!(disjoint_extents(&mut [64..96, 0..32, 32..64]));
        assert!(!disjoint_extents(&mut [0..32, 31..95]));
        assert!(!disjoint_extents(&mut [0..32, 0..32]));
        assert!(!disjoint_extents(&mut [32..32]));
        let invalid = Range { start: 32, end: 16 };
        assert!(!disjoint_extents(&mut [invalid]));
    }

    #[test]
    fn resident_graph_requires_complete_extents_and_coordinate_table() {
        let mut extents: Vector<Range<usize>> = G20_EXPECTED
            .into_iter()
            .cycle()
            .take(G20_FIELDS * G20_LAYERS)
            .chain([G20_DIM * 4, g20_q8(G20_DIM, G20_VOCAB)])
            .map(|size| 0..size)
            .collect();
        let mut rotations = Vector::new();
        rotations.resize(64 * G20_CONTEXT, 0.0);
        assert!(graph20_layout_matches(&extents, &rotations));
        assert!(!graph20_layout_matches(
            &extents,
            &rotations[..rotations.len() - 1]
        ));
        extents[17].end -= 1;
        assert!(!graph20_layout_matches(&extents, &rotations));
        extents[17] = 9..2;
        assert!(!graph20_layout_matches(&extents, &rotations));
    }

    #[test]
    #[ignore = "requires a live CUDA device"]
    fn hosted_cuda_projections_match_cpu_and_reject_bad_extents() {
        const PREFIX: usize = 13; // GGUF weight offsets are relative to tensor-data start.
        const ROWS: usize = 5; // Exercises a partial final launch block.
        const COLS: usize = 64;
        let mut weights = [0u8; PREFIX + ROWS * 2 * 34];
        let mut gpu = Projections::allocate(weights.len(), COLS, ROWS).unwrap();
        let x: [f32; COLS] = core::array::from_fn(|i| (i as f32 - 17.0) / 16.0);
        let mut actual = [0.0; ROWS];

        for (i, block) in weights[PREFIX..PREFIX + ROWS * 2 * 17]
            .chunks_exact_mut(17)
            .enumerate()
        {
            block[0] = 123 + (i % 5) as u8;
            for (j, nibbles) in block[1..].iter_mut().enumerate() {
                *nibbles = (j as u8 + i as u8) & 15 | ((15 - j as u8) << 4);
            }
        }
        gpu.weights.copy_from_host(&weights).unwrap();
        gpu.project(DType::Mxfp4, PREFIX, &x, &mut actual).unwrap();
        for (row, found) in weights[PREFIX..].chunks_exact(34).zip(actual) {
            let expected = crate::mxfp4::dot_row(row, &x).unwrap();
            assert!((expected - found).abs() <= 1e-5);
        }
        assert!(
            gpu.project(DType::Mxfp4, usize::MAX, &x, &mut actual)
                .is_err()
        );
        assert!(
            gpu.project(DType::Mxfp4, PREFIX, &x[1..], &mut actual)
                .is_err()
        );
        gpu.weights.copy_from_host_at(PREFIX, &[255]).unwrap();
        assert!(
            gpu.project(DType::Mxfp4, PREFIX, &[0.0; COLS], &mut actual)
                .is_err()
        );

        for (i, block) in weights[PREFIX..].chunks_exact_mut(34).enumerate() {
            block[..2].copy_from_slice(&0x3800u16.to_le_bytes());
            for (j, byte) in block[2..].iter_mut().enumerate() {
                *byte = (j as i8 - i as i8) as u8;
            }
        }
        gpu.weights.copy_from_host(&weights).unwrap();
        gpu.project(DType::Q8_0, PREFIX, &x, &mut actual).unwrap();
        for (row, found) in weights[PREFIX..].chunks_exact(68).zip(actual) {
            let mut decoded = [0.0; COLS];
            crate::quant::dequantize_q8_0(row, &mut decoded);
            let expected: f32 = decoded.iter().zip(x).map(|(w, v)| *w * v).sum();
            assert!((expected - found).abs() <= 1e-5);
        }
    }

    #[test]
    #[ignore = "requires a live CUDA device"]
    fn validates_packed_projection_batches_on_a_live_device() {
        let mut gpu = Projections::allocate(2 * 17, 64, 2).unwrap();
        let mut weights = [0x22; 34];
        weights[0] = 127; // Each decoded weight is 1.
        weights[17] = 128; // Each decoded weight is 2.
        gpu.weights.copy_from_host(&weights).unwrap();
        let mut x = [1.0; 64];
        x[32..].fill(3.0);
        let first = Projection {
            weight: 0,
            input: 0,
            columns: 32,
            rows: 1,
        };
        let second = Projection {
            weight: 17,
            input: 32,
            columns: 32,
            rows: 1,
        };
        let mut out = [0.0; 2];
        gpu.project_batch(DType::Mxfp4, &[first, second], &x, &mut out)
            .unwrap();
        assert_eq!(out, [32.0, 192.0]);
        assert!(
            gpu.project_batch(DType::Mxfp4, &[first], &x, &mut out)
                .is_err()
        );
        let bad = Projection {
            input: 33,
            ..second
        };
        assert!(
            gpu.project_batch(DType::Mxfp4, &[first, bad], &x, &mut out)
                .is_err()
        );
        assert_eq!(out, [32.0, 192.0]);
        gpu.skipped = 17..34;
        let after_hole = Projection {
            weight: 34,
            ..second
        };
        gpu.project_batch(DType::Mxfp4, &[first, after_hole], &x, &mut out)
            .unwrap();
        assert_eq!(out, [32.0, 192.0]);
        let overlaps = Projection { weight: 1, ..first };
        assert!(
            gpu.project_batch(DType::Mxfp4, &[overlaps, after_hole], &x, &mut out)
                .is_err()
        );
    }

    #[test]
    #[ignore = "requires a live CUDA device"]
    fn hybrid_ranges_are_resident_only_and_do_not_bridge_holes() {
        let mut gpu = Projections::allocate(34, 64, 2).unwrap();
        let mut weights = [0x22; 34];
        weights[0] = 127;
        weights[17] = 128;
        gpu.weights.copy_from_host(&weights).unwrap();
        gpu.selected = Some(
            [
                ResidentSpan {
                    start: 100,
                    end: 117,
                    packed: 0,
                },
                ResidentSpan {
                    start: 1000,
                    end: 1017,
                    packed: 17,
                },
            ]
            .into_iter()
            .collect(),
        );
        let first = Projection {
            weight: 100,
            input: 0,
            columns: 32,
            rows: 1,
        };
        let last = Projection {
            weight: 1000,
            input: 0,
            columns: 32,
            rows: 1,
        };
        let x = [1.0; 32];
        let mut out = [0.0; 2];
        gpu.project_batch(DType::Mxfp4, &[first, last], &x, &mut out)
            .unwrap();
        assert_eq!(out, [32.0, 64.0]);
        let invalid = Projection {
            weight: 101,
            ..first
        };
        assert!(
            gpu.project_batch(DType::Mxfp4, &[invalid, last], &x, &mut out)
                .is_err()
        );
        assert_eq!(out, [32.0, 64.0]);
    }
}



pub(crate) const G20_PAIRED_WIDTH: usize = 16;
pub(crate) const G20_PAIRED_TAIL: usize = 8;
const _: () = assert!(G20_PAIRED_WIDTH.is_multiple_of(2) && G20_LAYERS <= 256);
// Keep this private arena layout in sync with LAYER_* in the PTX crate.
// Each token uses the existing FP32 hidden/FFN offsets, followed by control.
const BP_LOGITS: usize = G20_SCRATCH;
const BP_STRIDE: usize = BP_LOGITS + 7;
const BP_HIDDEN: usize = G20_PAIRED_WIDTH * BP_STRIDE;
const BP_MAX_GROUPS: usize = (G20_PAIRED_WIDTH * 4 + G20_EXPERTS) / 2;
const BP_REQUEST: usize = BP_HIDDEN + G20_PAIRED_WIDTH * G20_DIM + 2 + 3 * BP_MAX_GROUPS;
const BP_WORDS: usize = BP_REQUEST + 2;
const BP_NORM_GRID: &str = "rust_gpt20_layer_norm_grid";
const BP_SCORES_GRID: &str = "rust_gpt20_layer_scores_grid";
const BP_SELECT_GRID: &str = "rust_gpt20_layer_select_grid";
const BP_MIX_GRID: &str = "rust_gpt20_layer_mix_grid";
const BP_KV_GRID: &str = "rust_gpt20_layer_kv_grid";
const BP_ATTENTION_GRID: &str = "rust_gpt20_layer_attention_grid";
const BP_OUTPUT_PAIR: &str = "rust_gpt20_layer_output_pair";
const BP_PLAN: &str = "rust_gpt20_layer_plan";
const BP_GATE: &str = "rust_gpt20_layer_gate2";
const BP_DOWN: &str = "rust_gpt20_layer_down2";
const BP_ADVANCE: &str = "rust_gpt20_batch_advance";
const BP_REPORT: &str = "rust_gpt20_batch_report";
const BP_QKV_SEED: &str = "rust_gpt20_layer_qkv_seed";
const BP_QKV_PAIR: &str = "rust_gpt20_layer_qkv_pair";

impl Graph20 {
    fn paired_stage(
        &self, owner: &Projections, width: usize, sym: &str, grid: usize, threads: usize, arg: u32,
    ) -> Result<()> {
        let arena = self.paired_data.as_ref().ok_or_else(|| anyhow!("missing paired prefill arena"))?;
        let mut w = owner.weights.as_ptr();
        let mut plans = self.plans.as_ptr();
        let mut batch = arena.as_ptr().cast_mut();
        let mut data = self.data.as_ptr().cast_mut();
        let mut state = if sym == BP_KV_GRID {
            self.rotary.as_ptr().cast::<c_void>()
        } else {
            self.control.as_ptr().cast::<c_void>()
        };
        let mut arg = arg;
        let mut args = [
            (&raw mut w).cast::<c_void>(), (&raw mut data).cast(),
            (&raw mut state).cast(), (&raw mut plans).cast(),
            (&raw mut batch).cast(), (&raw mut arg).cast(),
        ];
        let y = if [BP_NORM_GRID, BP_SCORES_GRID, BP_SELECT_GRID, BP_MIX_GRID,
            BP_KV_GRID, BP_ATTENTION_GRID].contains(&sym) { width as u32 } else { 1 };
        let shared = if sym == BP_ATTENTION_GRID { (G20_CONTEXT * 4) as u32 } else { 0 };
        // SAFETY: these paired symbols share a six-argument, pointer-sized
        // ABI; slot three is the correctly typed rotary table for KV and
        // ordinary control otherwise. Y is bounded by the admitted width.
        // The stream owns the records and cache; KV writes have disjoint
        // positions and finish before attention reads any of them.
        unsafe { launch_rust_kernel_shared(sym, (grid as u32, y, 1),
            (threads as u32, 1, 1), shared, owner.device.stream, &mut args) }
    }

    fn capture_paired(&self, owner: &Projections, width: usize) -> Result<CudaGraphExec> {
        if !matches!(width, G20_PAIRED_TAIL | G20_PAIRED_WIDTH) { bail!("invalid paired prefill width"); }
        let arena = self.paired_data.as_ref().ok_or_else(|| anyhow!("missing paired prefill arena"))?;
        if arena.len() != BP_WORDS { bail!("bad paired prefill scratch layout"); }
        let call = |sym, grid, threads, arg| self.paired_stage(owner, width, sym, grid, threads, arg);
        const MIX_GRID: usize = G20_DIM.div_ceil(128);
        const ACT_GRID: usize = (4 * G20_DIM).div_ceil(128);
        owner.device.capture(|| {
            for layer in 0..G20_LAYERS as u32 {
                // Prepare independent projections, then append the tile's
                // disjoint KV positions before evaluating bounded queries.
                call(BP_QKV_SEED, (width * G20_DIM).div_ceil(128), 128, width as u32)?;
                call(BP_NORM_GRID, G20_NORM_BLOCKS, 128, layer)?;
                for token in (0..width).step_by(2) {
                    call(BP_QKV_PAIR, (G20_Q + 2 * G20_KV).div_ceil(8), 128,
                        ((token as u32) << 8) | layer)?;
                }
                let tile = ((width as u32) << 8) | layer;
                call(BP_KV_GRID, ((G20_Q + G20_KV) / 2).div_ceil(128), 128, tile)?;
                call(BP_ATTENTION_GRID, 64, 128, tile)?;
                // Output, the residual and routing touch only their own records.
                for token in (0..width).step_by(2) {
                    call(BP_OUTPUT_PAIR, G20_DIM.div_ceil(8), 128,
                        ((token as u32) << 8) | layer)?;
                }
                call(BP_NORM_GRID, G20_NORM_BLOCKS, 128, layer + G20_LAYERS as u32)?;
                call(BP_SCORES_GRID, G20_ROUTER_SCORE_BLOCKS, 128, layer)?;
                call(BP_SELECT_GRID, 1, 128, layer)?;
                call(BP_PLAN, 1, 32, width as u32)?;
                call(BP_GATE, 2 * BP_MAX_GROUPS * (G20_DIM / 4), 128, layer)?;
                call(BP_MIX_GRID, ACT_GRID, 128, layer + G20_LAYERS as u32)?;
                call(BP_DOWN, BP_MAX_GROUPS * (G20_DIM / 4), 128, layer)?;
                call(BP_MIX_GRID, MIX_GRID, 128, layer)?;
                call(BP_ADVANCE, (width * G20_DIM).div_ceil(128), 128, width as u32)?;
            }
            call(BP_REPORT, 1, 32, width as u32)?;
            Ok(())
        })
    }
}

impl Projections {
    pub(crate) fn has_paired_prefill(&self) -> bool {
        self.graph20.as_ref().is_some_and(|p| p.paired.is_some())
    }

    pub(crate) fn run_paired_prefill(&mut self, position: usize, width: usize, embeddings: &[f32]) -> Result<()> {
        if self.lost || !matches!(width, G20_PAIRED_TAIL | G20_PAIRED_WIDTH)
            || position > G20_CONTEXT - width
            || embeddings.len() != width * G20_DIM
            || embeddings.iter().any(|v| !v.is_finite()) {
            bail!("invalid paired GPT-OSS prefill input");
        }
        let runner = self.graph20.as_mut().ok_or_else(|| anyhow!("missing GPT-OSS graph"))?;
        let buffer = runner.paired_data.as_mut().ok_or_else(|| anyhow!("missing paired scratch"))?;
        buffer.copy_from_host_at(BP_HIDDEN, embeddings)?;
        // Each replay resets the accumulated failure flag before writing KV.
        buffer.copy_from_host_at(BP_REQUEST, &[f32::from_bits(position as u32), 0.0])?;
        let graph = if width == G20_PAIRED_WIDTH { &runner.paired } else { &runner.paired_tail };
        let exec = graph.as_ref().ok_or_else(|| anyhow!("missing paired graph"))?;
        let launched = self.device.launch_graph(exec);
        if let Err(e) = self.device.sync() {
            self.lost = true;
            return Err(e);
        }
        launched?;
        let mut reply = [0u32; 2];
        runner.control.copy_prefix_to_host(&mut reply)?;
        if reply[0] as usize != position + width || reply[1] != 0 {
            bail!("paired GPT-OSS graph returned an invalid position or numerical status");
        }
        Ok(())
    }
}
