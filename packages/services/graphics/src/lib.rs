//! Synchronous CPU executor for the graphics service. Each call operates only on
//! the slices borrowed by its caller. Guest handles and wire records belong at
//! the future service admission boundary, outside this execution core.
#![no_std]
#![forbid(unsafe_code)]

pub mod compute;
pub mod compute_endpoint;
pub mod guest_service;
pub mod matvec;
pub mod peer_pair;
pub mod render_queue;
pub mod task_projection;
pub mod transfer;

pub use mrml_interface_gui_surface_v1::SurfaceFormat;
pub use mrml_kernel::Color;
use mrml_kernel::{FramebufferError, FramebufferLayout, PixelFormat};

/// Reference implementation ceilings per operation, independent of caller quotas.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_INVOCATIONS: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Empty,
    Limit,
    LengthMismatch,
    InvalidImage,
    InvalidOperand,
    Raster(FramebufferError),
}

fn check_count(count: usize, limit: usize) -> Result<(), Error> {
    match count {
        0 => Err(Error::Empty),
        n if n > limit => Err(Error::Limit),
        _ => Ok(()),
    }
}

/// Fill exactly the destination view.
pub fn fill(target: &mut [u8], value: u8) -> Result<(), Error> {
    check_count(target.len(), MAX_BYTES)?;
    target.fill(value);
    Ok(())
}

/// Copy two already-resolved, disjoint byte views.
pub fn copy(source: &[u8], target: &mut [u8]) -> Result<(), Error> {
    check_count(source.len(), MAX_BYTES)?;
    if source.len() != target.len() {
        return Err(Error::LengthMismatch);
    }
    target.copy_from_slice(source);
    Ok(())
}

/// One opaque replace rectangle in physical texel coordinates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

pub struct ImageMut<'a> {
    bytes: &'a mut [u8],
    layout: FramebufferLayout,
}

impl<'a> ImageMut<'a> {
    /// Accept exact private backing, including row padding. The initial CPU
    /// subset requires a whole number of four-byte texels per row.
    pub fn new(
        bytes: &'a mut [u8],
        width: u32,
        height: u32,
        stride_bytes: u32,
        format: SurfaceFormat,
    ) -> Result<Self, Error> {
        check_count(bytes.len(), MAX_BYTES)?;
        if !stride_bytes.is_multiple_of(4)
            || u64::from(stride_bytes) * u64::from(height) != bytes.len() as u64
        {
            return Err(Error::InvalidImage);
        }
        let pixel_format = match format {
            SurfaceFormat::Rgba8Srgb => PixelFormat::RedGreenBlueReserved,
            SurfaceFormat::Bgra8Srgb => PixelFormat::BlueGreenRedReserved,
        };
        let layout = FramebufferLayout::new(
            bytes.len() as u64,
            width,
            height,
            stride_bytes / 4,
            pixel_format,
        )
        .map_err(Error::Raster)?;
        Ok(Self { bytes, layout })
    }

    pub(crate) fn apply_opaque(
        &mut self,
        request: mrml_interface_graphics_render_v1::ReplaceOpaqueRequest,
    ) -> Result<u64, mrml_interface_graphics_render_v1::ReplaceOpaqueError> {
        let count = request.pixel_count()?;
        let [blue, green, red, _] = request.rgb.to_le_bytes();
        self.replace_opaque(
            Rect {
                x: request.x,
                y: request.y,
                width: request.width,
                height: request.height,
            },
            Color { red, green, blue },
        )
        .map_err(|_| mrml_interface_graphics_render_v1::ReplaceOpaqueError::InvalidRequest)?;
        Ok(count)
    }

    /// Validate the whole rectangle before writing its opaque pixels. The layout
    /// and exact backing length were checked when the private image was bound.
    pub fn replace_opaque(&mut self, rect: Rect, color: Color) -> Result<(), Error> {
        let right = rect
            .x
            .checked_add(rect.width)
            .ok_or(Error::Raster(FramebufferError::Overflow))?;
        let bottom = rect
            .y
            .checked_add(rect.height)
            .ok_or(Error::Raster(FramebufferError::Overflow))?;
        if rect.width == 0
            || rect.height == 0
            || right > self.layout.width()
            || bottom > self.layout.height()
        {
            return Err(Error::Raster(FramebufferError::OutOfBounds));
        }
        let pixel = match self.layout.format() {
            PixelFormat::RedGreenBlueReserved => [color.red, color.green, color.blue, 255],
            PixelFormat::BlueGreenRedReserved => [color.blue, color.green, color.red, 255],
        };
        let stride = self.layout.stride() as usize;
        let (pixels, _) = self.bytes.as_chunks_mut::<4>();
        for row in
            pixels[rect.y as usize * stride..bottom as usize * stride].chunks_exact_mut(stride)
        {
            row[rect.x as usize..right as usize].fill(pixel);
        }
        Ok(())
    }
}

/// Fixed reference workload for the compute conformance vector. This is an
/// internal backend operation, not a general shader loader or a graph opcode.
pub fn increment_u32(source: &[u32], target: &mut [u32]) -> Result<(), Error> {
    check_count(source.len(), MAX_INVOCATIONS)?;
    use compute::{WordOp, WordProgram};
    let ops = [WordOp::Input, WordOp::Constant(1), WordOp::Add(0, 1)];
    WordProgram::new(&ops)?.dispatch(
        [source.len() as u32, 1, 1],
        [1; 3],
        source,
        target,
        MAX_INVOCATIONS * ops.len(),
    )
}

#[cfg(test)]
mod tests;
