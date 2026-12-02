//! One-turn userspace entry contract for a small pre-bound RGBA8 target.
//! All capabilities and the expected sender come from launch, never the frame.
use crate::{ImageMut, SurfaceFormat};
use mrml_interface_graphics_render_v1 as wire;
use mrml_kernel::TaskId;

pub const WIDTH: u32 = 4;
pub const HEIGHT: u32 = 2;
pub const STRIDE: usize = WIDTH as usize * 4;
pub const TARGET_BYTES: usize = STRIDE * HEIGHT as usize;

pub struct Receipt {
    pub sender: TaskId,
    pub bytes: usize,
    pub capabilities: usize,
}

pub trait GuestRenderIo {
    fn receive(&mut self, frame: &mut [u8]) -> Option<Receipt>;
    fn authorize_target_write(&mut self) -> bool;
    fn write_target(&mut self, offset: usize, bytes: &[u8]) -> bool;
    fn reply(&mut self, frame: &[u8]) -> bool;
}

#[derive(Debug, PartialEq, Eq)]
pub enum GuestError {
    Receive,
    UnexpectedPeer,
    UnexpectedCapabilities,
    OutputUncertain,
    ReplyUncertain,
}

/// Render from an owned snapshot. The kernel must check the write grant again
/// on each row. If publication fails, the target must be discarded by its
/// owner. No successful completion may escape and no call is replayed.
pub fn serve_once(io: &mut impl GuestRenderIo, expected: TaskId) -> Result<(), GuestError> {
    let mut frame = [0; wire::ready::MAX_REQUEST];
    let received = io.receive(&mut frame).ok_or(GuestError::Receive)?;
    if expected.token() >> 32 == 0 || received.sender != expected {
        return Err(GuestError::UnexpectedPeer);
    }
    if received.capabilities != 0 {
        return Err(GuestError::UnexpectedCapabilities);
    }

    let mut replies = [0; wire::ready::MAX_REPLY];
    let length = match frame.get(..received.bytes).and_then(wire::ready::records) {
        Some(calls) => {
            for (call, reply) in calls
                .iter()
                .zip(replies.chunks_exact_mut(wire::RESPONSE_BYTES))
            {
                reply.copy_from_slice(&execute(io, call)?);
            }
            calls.len() * wire::RESPONSE_BYTES
        }
        None => {
            replies[..wire::RESPONSE_BYTES].copy_from_slice(&wire::encode_response(Err(
                wire::ReplaceOpaqueError::InvalidRequest,
            )));
            wire::RESPONSE_BYTES
        }
    };
    io.reply(&replies[..length])
        .then_some(())
        .ok_or(GuestError::ReplyUncertain)
}

fn execute(
    io: &mut impl GuestRenderIo,
    frame: &[u8],
) -> Result<[u8; wire::RESPONSE_BYTES], GuestError> {
    let mut staging = [0; TARGET_BYTES];
    let result = if !io.authorize_target_write() {
        Err(wire::ReplaceOpaqueError::PermissionDenied)
    } else {
        wire::ReplaceOpaqueRequest::decode(frame).and_then(|request| {
            let mut image = ImageMut::new(
                &mut staging,
                WIDTH,
                HEIGHT,
                STRIDE as u32,
                SurfaceFormat::Rgba8Srgb,
            )
            .map_err(|_| wire::ReplaceOpaqueError::InvalidRequest)?;
            image.apply_opaque(request)?;
            Ok(request)
        })
    };
    let response = match result {
        Ok(request) => {
            // apply_opaque validated both ends against this exact fixed image.
            let x = request.x as usize * 4;
            let bytes = request.width as usize * 4;
            for y in request.y..request.y + request.height {
                let start = y as usize * STRIDE + x;
                if !io.write_target(start, &staging[start..start + bytes]) {
                    return Err(GuestError::OutputUncertain);
                }
            }
            Ok(u64::from(request.width) * u64::from(request.height))
        }
        Err(error) => Err(error),
    };
    Ok(wire::encode_response(response))
}

#[cfg(test)]
mod tests;
