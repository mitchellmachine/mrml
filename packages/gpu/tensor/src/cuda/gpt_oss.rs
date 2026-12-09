//! Hosted, opt-in GPT-OSS projections on one exclusive CUDA stream.
use super::{CudaBuffer, CudaDevice, launch_rust_kernel, rust_ptx_function};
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

pub(crate) struct Projections {
    device: CudaDevice,
    lost: bool,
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
            device,
            lost: false,
            weights: CudaBuffer::alloc_on(0, length)?,
            skipped: 0..0,
            selected: None,
            input: CudaBuffer::alloc_on(0, cols)?,
            output: CudaBuffer::alloc_on(0, rows)?,
        })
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
