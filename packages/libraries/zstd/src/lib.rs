#![no_std]

mod kernel_transport;
mod service_loop;
mod task_runtime_adapter;
mod userspace_syscall_adapter;

use mrml_interface_zstd_v3::{
    decode_decompress_request, encode_decompress_response, encode_output_too_small,
    DecompressError, ProtocolError, ZstdTransport, DECOMPRESS_REQUEST_BYTES,
    DECOMPRESS_RESPONSE_BYTES,
};

pub use kernel_transport::{ZstdKernelTransport, ZstdKernelTransportError};
pub use service_loop::{
    ReceivedZstdEnvelope, ZstdServiceLoop, ZstdServiceLoopError, ZstdServiceSyscalls,
};
pub use task_runtime_adapter::{
    ZstdAdmittedTaskRuntimeEndpoint, ZstdResolvedServiceBinding, ZstdServiceBindingError,
    ZstdTaskRuntimeAdapter, ZstdTaskRuntimeAdapterError, ZstdTaskRuntimeEndpoint,
};
#[cfg(not(target_os = "uefi"))]
pub use task_runtime_adapter::{
    ZstdNativeServiceBackend, ZstdNativeServiceEndpoint, ZstdNativeServiceError,
};
pub use userspace_syscall_adapter::{
    ZstdRawSyscall, ZstdSyscallFrame, ZstdUserspaceSyscallError, ZstdUserspaceSyscalls,
};

pub use mrml_zstd_core::{DecodeIntoError, Error, FRAME_MAGIC, FrameInfo, HTTP_MAX_WINDOW, HttpEncodingProfile, Result, decode_into, inspect_frame};
#[cfg(any(windows, unix))]
pub use mrml_zstd_core::{decode, decode_bounded, encode_http};

/// Canonical in-process provider for
/// `org.mrml.interface.compression.zstd@3`.
///
/// The resolver supplies the immutable provider generation. This value carries
/// no authority and does not perform path or filename lookup.
#[derive(Default)]
pub struct ComponentProvider;

impl ZstdTransport for ComponentProvider {
    fn call(
        &mut self,
        request_bytes: &[u8; DECOMPRESS_REQUEST_BYTES],
        memory: &mut [u8],
    ) -> core::result::Result<[u8; DECOMPRESS_RESPONSE_BYTES], ProtocolError> {
        let request = decode_decompress_request(request_bytes, memory.len() as u64)?;
        let input_start =
            usize::try_from(request.input.offset()).map_err(|_| ProtocolError::InvalidRequest)?;
        let input_end = usize::try_from(
            request
                .input
                .offset()
                .checked_add(request.input.length())
                .ok_or(ProtocolError::InvalidRequest)?,
        )
        .map_err(|_| ProtocolError::InvalidRequest)?;
        let output_start =
            usize::try_from(request.output.offset()).map_err(|_| ProtocolError::InvalidRequest)?;
        let output_capacity =
            usize::try_from(request.output.length()).map_err(|_| ProtocolError::InvalidRequest)?;
        #[cfg(any(windows, unix))]
        {
            let decoded = match decode_bounded(&memory[input_start..input_end], output_capacity) {
                Ok(decoded) => decoded,
                Err(Error::OutputTooSmall(required)) => return Ok(encode_output_too_small(required)),
                Err(_) => {
                    return Ok(encode_decompress_response(Err(
                        DecompressError::InvalidFrame,
                    )));
                }
            };
            let output_end = output_start
                .checked_add(decoded.len())
                .ok_or(ProtocolError::InvalidRequest)?;
            memory[output_start..output_end].copy_from_slice(&decoded);
            Ok(encode_decompress_response(Ok(decoded.len() as u64)))
        }
        #[cfg(not(any(windows, unix)))]
        {
            let output_limit = output_start
                .checked_add(output_capacity)
                .ok_or(ProtocolError::InvalidRequest)?;
            if output_limit > memory.len() {
                return Err(ProtocolError::InvalidRequest);
            }
            let decoded = if input_end <= output_start {
                let (input_memory, output_memory) = memory.split_at_mut(output_start);
                decode_into(
                    &input_memory[input_start..input_end],
                    &mut output_memory[..output_capacity],
                )
            } else if output_limit <= input_start {
                let (output_memory, input_memory) = memory.split_at_mut(input_start);
                decode_into(
                    &input_memory[..input_end - input_start],
                    &mut output_memory[output_start..output_limit],
                )
            } else {
                return Err(ProtocolError::InvalidRequest);
            };
            match decoded {
                Ok(written) => Ok(encode_decompress_response(Ok(written as u64))),
                Err(DecodeIntoError::OutputTooSmall(required)) => {
                    Ok(encode_output_too_small(required))
                }
                Err(DecodeIntoError::Frame(_)) => Ok(encode_decompress_response(Err(
                    DecompressError::InvalidFrame,
                ))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_three_provider_uses_bounded_views_and_reports_required_output() {
        use mrml_interface_zstd_v3::{
            decode_decompress_response, encode_decompress_request, BorrowedReadView,
            BorrowedWriteView,
        };

        let frame = [
            0x28, 0xb5, 0x2f, 0xfd, 0x20, 3, 0x19, 0, 0, b'a', b'b', b'c',
        ];
        let mut memory = [0_u8; 32];
        memory[..frame.len()].copy_from_slice(&frame);
        let input = BorrowedReadView::within(0, frame.len() as u64, 32).unwrap();
        let small = BorrowedWriteView::within(frame.len() as u64, 2, 32).unwrap();
        let request = encode_decompress_request(input, small).unwrap();
        let response = ComponentProvider.call(&request, &mut memory).unwrap();
        assert_eq!(
            decode_decompress_response(&response),
            Ok(Err((DecompressError::OutputTooSmall, 3)))
        );

        let output = BorrowedWriteView::within(frame.len() as u64, 3, 32).unwrap();
        let request = encode_decompress_request(input, output).unwrap();
        let response = ComponentProvider.call(&request, &mut memory).unwrap();
        assert_eq!(decode_decompress_response(&response), Ok(Ok(3)));
        assert_eq!(&memory[frame.len()..frame.len() + 3], b"abc");
    }
}
