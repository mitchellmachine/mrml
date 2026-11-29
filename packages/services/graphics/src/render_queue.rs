//! Staged provider endpoint for one scoped, private CPU image. The supervisor
//! must supply the authoritative descriptor, its exclusive backing, and the
//! capability space for this binding. Retire the binding before replacing the
//! backing, policy, provider or device generation.
use crate::{Color, Error, ImageMut, Rect, SurfaceFormat};
use mrml_interface_graphics_render_v1 as wire;
use mrml_kernel::{
    Capability, CapabilitySpace, GraphicsBufferDescriptor, GraphicsFormat,
    MicrovmInterfaceQueueConsumer, MicrovmInterfaceQueueError, MicrovmInterfaceQueueIdentity,
    MicrovmInterfaceQueuePair, MicrovmInterfaceQueueProvider, MicrovmInterfaceRequestNotification,
    MicrovmInterfaceResponseNotification, MicrovmPeerPageProjection, Rights,
};

pub struct RenderTarget<'a> {
    pub descriptor: GraphicsBufferDescriptor,
    pub private_bytes: &'a mut [u8],
    pub write: Capability,
}

pub struct BindingGenerations {
    pub provider: u64,
    pub system: u64,
    pub policy: u64,
    pub binding: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum RenderQueueError {
    TargetDenied,
    InvalidTarget,
    Image(Error),
    Queue(MicrovmInterfaceQueueError),
    CompletionUncertain,
}

pub struct CpuRenderProvider<'a> {
    queue: MicrovmInterfaceQueueProvider,
    descriptor: GraphicsBufferDescriptor,
    write: Capability,
    image: ImageMut<'a>,
    uncertain: bool,
}

impl<'a> CpuRenderProvider<'a> {
    /// Bind in the control plane. Peers are the exact consumer and provider
    /// address-space grants, in that order. Queue bytes cannot select an image.
    pub fn bind<const C: usize>(
        target: RenderTarget<'a>,
        generations: BindingGenerations,
        projection: &MicrovmPeerPageProjection,
        peers: [Capability; 2],
        caps: &CapabilitySpace<C>,
    ) -> Result<(MicrovmInterfaceQueueConsumer, Self), RenderQueueError> {
        let descriptor = target.descriptor;
        if caps.authorize_exact(target.write, Rights::WRITE) != Ok(descriptor.object()) {
            return Err(RenderQueueError::TargetDenied);
        }
        if target.private_bytes.len() as u64 != descriptor.byte_length() {
            return Err(RenderQueueError::InvalidTarget);
        }
        let format = match descriptor.format() {
            GraphicsFormat::Rgba8Srgb => SurfaceFormat::Rgba8Srgb,
            GraphicsFormat::Bgra8Srgb => SurfaceFormat::Bgra8Srgb,
        };
        let image = ImageMut::new(
            target.private_bytes,
            descriptor.extent().width(),
            descriptor.extent().height(),
            descriptor.stride(),
            format,
        )
        .map_err(RenderQueueError::Image)?;
        let identity = MicrovmInterfaceQueueIdentity::new(
            wire::INTERFACE_FINGERPRINT,
            wire::INTERFACE_GENERATION,
            generations.provider,
            generations.system,
            generations.policy,
            generations.binding,
        )
        .map_err(RenderQueueError::Queue)?;
        let (client, queue) =
            MicrovmInterfaceQueuePair::bind(identity, projection, peers[0], peers[1], caps)
                .map_err(RenderQueueError::Queue)?
                .split();
        Ok((
            client,
            Self {
                queue,
                descriptor,
                write: target.write,
                image,
                uncertain: false,
            },
        ))
    }

    /// Accept only the exact peer notification, then operate on the owned copy
    /// of the payload. A lost acknowledgement after execution retires this path.
    pub fn serve<const C: usize>(
        &mut self,
        page: &mut [u8],
        projection: &MicrovmPeerPageProjection,
        caps: &CapabilitySpace<C>,
        notification: MicrovmInterfaceRequestNotification,
    ) -> Result<MicrovmInterfaceResponseNotification, RenderQueueError> {
        if self.uncertain {
            return Err(RenderQueueError::CompletionUncertain);
        }
        let mut snapshot = [0; wire::REQUEST_BYTES];
        let (sequence, operation, length) = self
            .queue
            .receive_request(page, projection, caps, notification, &mut snapshot)
            .map_err(RenderQueueError::Queue)?;
        let result = if operation != wire::OP_REPLACE_OPAQUE {
            Err(wire::ReplaceOpaqueError::InvalidRequest)
        } else if caps.authorize_exact(self.write, Rights::WRITE) != Ok(self.descriptor.object()) {
            Err(wire::ReplaceOpaqueError::PermissionDenied)
        } else {
            wire::ReplaceOpaqueRequest::decode(&snapshot[..length]).and_then(|request| {
                let [blue, green, red, _] = request.rgb.to_le_bytes();
                self.image
                    .replace_opaque(
                        Rect {
                            x: request.x,
                            y: request.y,
                            width: request.width,
                            height: request.height,
                        },
                        Color { red, green, blue },
                    )
                    .map_err(|_| wire::ReplaceOpaqueError::InvalidRequest)?;
                Ok(u64::from(request.width) * u64::from(request.height))
            })
        };
        self.queue
            .respond(
                page,
                projection,
                caps,
                sequence,
                operation,
                &wire::encode_response(result),
            )
            .map_err(|_| {
                self.uncertain = true;
                RenderQueueError::CompletionUncertain
            })
    }
}

#[cfg(test)]
mod tests;
