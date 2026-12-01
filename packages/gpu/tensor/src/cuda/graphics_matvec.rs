//! Hosted diagnostic adapter for one immutable matrix and an exclusive,
//! synchronous device-0 stream. No guest transport or kernel ID is installed.
use super::{CudaBuffer, CudaDevice, launch_rust_kernel, rust_ptx_function};
use crate::error::Result;
use core::ffi::c_void;
use mrml_graphics::matvec::{
    Matrix, Matvec,
    latency::{Failure, GpuEstimate, GpuMatvec},
};
use mrml_runtime::Instant;

const KERNEL: &str = "rust_graphics_q8_matvec";

fn elapsed(start: Instant) -> u64 {
    start.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}

pub struct HostedMatvec<'w> {
    matrix: Matrix<'w>,
    buffers: Option<Buffers>,
    timing: GpuEstimate,
    lost: bool,
    last_transfers_ns: Option<(u64, u64)>,
}

struct Buffers {
    device: CudaDevice,
    weights: CudaBuffer<u8>,
    input: CudaBuffer<f32>,
    output: CudaBuffer<f32>,
}

impl<'w> HostedMatvec<'w> {
    /// Opening a candidate touches neither driver nor device memory.
    pub fn new(matrix: Matrix<'w>) -> Self {
        Self {
            matrix,
            buffers: None,
            lost: false,
            last_transfers_ns: None,
            timing: GpuEstimate {
                shape: matrix.shape(),
                queue_ns: None,
                compute_ns: None,
                transfer_ns: None,
                weight_upload_ns: None,
                warmup_ns: None,
                warm: false,
                resident: false,
            },
        }
    }

    /// New binding on this device. Only a live provider's same-shape
    /// observations apply. Its allocations remain exclusive to the old binding.
    pub fn for_next_matrix<'a>(&self, matrix: Matrix<'a>) -> HostedMatvec<'a> {
        let mut next = HostedMatvec::new(matrix);
        if !self.lost && matrix.shape() == self.matrix.shape() {
            next.timing = GpuEstimate {
                warm: false,
                resident: false,
                ..self.timing
            };
        }
        next
    }

    fn prepare(&mut self) -> Result<()> {
        let matrix = self.matrix;
        let start = Instant::now();
        let device = CudaDevice::new(0)?;
        rust_ptx_function(KERNEL)?;
        let shape = matrix.shape();
        let input = CudaBuffer::alloc(shape.columns)?;
        let output = CudaBuffer::alloc(shape.rows)?;
        let warmup_ns = Some(elapsed(start));
        let start = Instant::now();
        let weights = CudaBuffer::from_host(matrix.weights())?;
        self.timing.weight_upload_ns = Some(elapsed(start));
        self.timing.warmup_ns = warmup_ns;
        self.timing.warm = true;
        self.timing.resident = true;
        self.buffers = Some(Buffers {
            device,
            weights,
            input,
            output,
        });
        Ok(())
    }

    /// Host wall times of activation upload and result readback, respectively,
    /// from the last successful execution on this binding.
    pub fn last_transfers_ns(&self) -> Option<(u64, u64)> {
        if self.lost {
            None
        } else {
            self.last_transfers_ns
        }
    }

    fn accepts(&self, command: Matvec<'_>) -> bool {
        !self.lost
            && self.matrix.shape() == command.matrix().shape()
            && core::ptr::eq(self.matrix.weights(), command.matrix().weights())
    }

    /// Explicit calibration with a synthetic activation. The result remains
    /// private. Dispatch never duplicates a live request to collect a sample.
    pub fn calibrate(&mut self, command: Matvec<'_>) -> core::result::Result<GpuEstimate, Failure> {
        let mut scratch = [0.0; mrml_graphics::MAX_INVOCATIONS];
        self.execute(command, &mut scratch[..command.matrix().shape().rows])?;
        Ok(self.timing)
    }

    fn run(&mut self, command: Matvec<'_>, staging: &mut [f32]) -> Result<()> {
        if self.buffers.is_none() {
            self.prepare()?;
        }
        let buffers = self
            .buffers
            .as_mut()
            .ok_or_else(|| crate::error::anyhow!("missing Q8 buffers"))?;
        let start = Instant::now();
        buffers.device.sync()?;
        let queue = elapsed(start);
        let start = Instant::now();
        buffers.input.copy_from_host(command.input())?;
        let upload = elapsed(start);
        let shape = self.matrix.shape();
        let mut weights = buffers.weights.as_ptr();
        let mut input = buffers.input.as_ptr();
        let mut output = buffers.output.as_mut_ptr();
        let mut rows = shape.rows as i32;
        let mut cols = shape.columns as i32;
        let mut args = [
            (&raw mut weights).cast::<c_void>(),
            (&raw mut input).cast(),
            (&raw mut output).cast(),
            (&raw mut rows).cast(),
            (&raw mut cols).cast(),
        ];
        let start = Instant::now();
        // SAFETY: validated footprints match these three live device-0
        // allocations. The fixed kernel masks tail rows in each group of eight.
        unsafe {
            launch_rust_kernel(
                KERNEL,
                ((rows as u32).div_ceil(8), 1, 1),
                (128, 1, 1),
                buffers.device.stream,
                &mut args,
            )?;
        }
        buffers.device.sync()?;
        let compute = elapsed(start);
        let start = Instant::now();
        buffers.output.copy_to_host(staging)?;
        let readback = elapsed(start);
        self.last_transfers_ns = Some((upload, readback));
        self.timing.transfer_ns = readback.checked_add(upload);
        self.timing.compute_ns = Some(compute);
        self.timing.queue_ns = Some(queue);
        Ok(())
    }
}

impl GpuMatvec for HostedMatvec<'_> {
    fn estimate(&self, command: Matvec<'_>) -> Option<GpuEstimate> {
        self.accepts(command).then_some(self.timing)
    }

    fn execute(
        &mut self,
        command: Matvec<'_>,
        staging: &mut [f32],
    ) -> core::result::Result<(), Failure> {
        if !self.accepts(command) || staging.len() != self.matrix.shape().rows {
            return Err(Failure::ProviderLost);
        }
        self.lost = true;
        self.run(command, staging)
            .map_err(|_| Failure::ProviderLost)?;
        self.lost = false;
        Ok(())
    }
}
