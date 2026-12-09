//! Hosted, opt-in GPT-OSS projections on one exclusive CUDA stream.
use super::{CudaBuffer, CudaDevice, launch_rust_kernel, rust_ptx_function};
use crate::{
    DType,
    error::{Result, anyhow, bail},
};
use core::ffi::c_void;
use mrml_runtime::{File, Vector};

const CUDA_MX: &str = "rust_cuda_gpt_oss_mxfp4_matvec";
const CUDA_Q8: &str = "rust_graphics_q8_matvec";
const HEADROOM: usize = 512 * 1024 * 1024;
const CHUNK: usize = 32 * 1024 * 1024;

pub(crate) struct Projections {
    device: CudaDevice,
    weights: CudaBuffer<u8>,
    input: CudaBuffer<f32>,
    output: CudaBuffer<f32>,
}

impl Projections {
    pub(crate) fn load(file: &mut File, start: u64, cols: usize, rows: usize) -> Result<Self> {
        let length = file
            .len()?
            .checked_sub(start)
            .ok_or_else(|| anyhow!("invalid GPU weight file extent"))?;
        let length = usize::try_from(length)?;
        let mut runner = Self::allocate(length, cols, rows)?;
        let mut staging = Vector::with_capacity(CHUNK.min(length))
            .map_err(|_| anyhow!("CUDA model upload staging allocation failed"))?;
        file.seek(start)?;
        let mut offset = 0;
        while offset < length {
            let width = CHUNK.min(length - offset);
            staging.resize(width, 0);
            file.read_exact(&mut staging)?;
            runner.weights.copy_from_host_at(offset, &staging)?;
            offset += width;
        }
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
            weights: CudaBuffer::alloc_on(0, length)?,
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
        let (symbol, bytes_per_block, rows_per_group) = match kind {
            DType::Q8_0 => (CUDA_Q8, 34usize, 8u32),
            DType::Mxfp4 => (CUDA_MX, 17usize, 4u32),
            _ => bail!("unsupported CUDA projection type"),
        };
        if input.is_empty()
            || !input.len().is_multiple_of(32)
            || out.is_empty()
            || input.len() > self.input.len()
            || out.len() > self.output.len()
        {
            bail!("invalid CUDA projection shape");
        }
        let end = (input.len() / 32)
            .checked_mul(bytes_per_block)
            .and_then(|n| n.checked_mul(out.len()))
            .and_then(|n| at.checked_add(n))
            .filter(|&end| end <= self.weights.len());
        if end.is_none() {
            bail!("CUDA projection exceeds resident weight extent");
        }
        let mut rows = i32::try_from(out.len())?;
        let mut cols = i32::try_from(input.len())?;
        self.input.copy_from_host_at(0, input)?;
        // SAFETY: the requested nonempty weight range, input prefix and output
        // prefix are within exclusively held live allocations on device 0.
        let mut weights = unsafe { self.weights.as_ptr().add(at) };
        let mut x = self.input.as_ptr();
        let mut y = self.output.as_mut_ptr();
        let mut args = [
            (&raw mut weights).cast::<c_void>(),
            (&raw mut x).cast(),
            (&raw mut y).cast(),
            (&raw mut rows).cast(),
            (&raw mut cols).cast(),
        ];
        // SAFETY: only the two fixed signatures above are reachable, and their
        // tail row and block geometry is derived from validated slice lengths.
        unsafe {
            launch_rust_kernel(
                symbol,
                ((rows as u32).div_ceil(rows_per_group), 1, 1),
                (128, 1, 1),
                self.device.stream,
                &mut args,
            )?;
        }
        self.device.sync()?;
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
}
