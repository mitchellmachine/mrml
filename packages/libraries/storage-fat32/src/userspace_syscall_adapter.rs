use crate::{
    Fat32DispatchSyscalls, Fat32LookupServiceSyscalls, Fat32MountServiceSyscalls,
    Fat32OpenServiceSyscalls, Fat32ReadServiceSyscalls, Fat32ServiceSyscalls,
    Fat32UnmountServiceSyscalls, ReceivedFat32DispatchEnvelope, ReceivedFat32Envelope,
    ReceivedFat32LookupEnvelope, ReceivedFat32MountEnvelope, ReceivedFat32OpenEnvelope,
    ReceivedFat32ReadEnvelope, ReceivedFat32UnmountEnvelope,
};
use mrml_interface_storage_block_provider_v1::{
    BlockProviderReadTransport, ProtocolError as BlockProtocolError,
    READ_REQUEST_BYTES as BLOCK_READ_REQUEST_BYTES,
    READ_RESPONSE_BYTES as BLOCK_READ_RESPONSE_BYTES,
    decode_read_request as decode_block_read_request,
    decode_read_response as decode_block_read_response,
};
use mrml_interface_storage_filesystem_v3::{
    LOOKUP_REQUEST_BYTES, LOOKUP_RESPONSE_BYTES, MOUNT_REQUEST_BYTES, MOUNT_RESPONSE_BYTES,
    OPEN_REQUEST_BYTES, OPEN_RESPONSE_BYTES, PROBE_REQUEST_BYTES, PROBE_RESPONSE_BYTES,
    READ_REQUEST_BYTES, READ_RESPONSE_BYTES, UNMOUNT_REQUEST_BYTES, UNMOUNT_RESPONSE_BYTES,
};
use mrml_kernel::{CAPABILITY_TRANSFER_DESCRIPTOR_BYTES, Capability, Rights};

const SEND_BUFFER: u64 = 4;
const RECEIVE_BUFFER: u64 = 5;
const READ_SHARED_BUFFER: u64 = 7;
const WRITE_SHARED_BUFFER: u64 = 8;
const RELEASE_CAPABILITY: u64 = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fat32SyscallFrame {
    pub rax: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub r10: u64,
    pub r8: u64,
    pub r9: u64,
}

/// # Safety
///
/// Implementations must preserve the MRML syscall ABI and access only the exact
/// pointer/length pairs carried by the frame for the duration of the call.
pub unsafe trait Fat32RawSyscall {
    unsafe fn invoke(&mut self, frame: &mut Fat32SyscallFrame);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fat32UserspaceSyscallError {
    InvalidLaunchBinding,
    UnexpectedSender,
    Kernel(u64),
    Range,
}

pub struct Fat32UserspaceSyscalls<R> {
    raw: R,
    reply_endpoint: u64,
    reply_task: u64,
}

// A transferred leaf can only address the direction and subrange encoded
// by the authenticated request. The kernel independently resolves the live
// mapping and checks its actual size on every shared-buffer syscall.
struct DispatchView {
    operation: u64,
    bytes: core::ops::Range<u64>,
}

impl DispatchView {
    fn from_wire(wire: &[u8]) -> Option<Self> {
        use mrml_interface_storage_filesystem_v3 as fs;
        let (operation, offset, length) = match fs::decode_request_operation(wire).ok()? {
            fs::FilesystemOperation::Read => {
                let view = fs::decode_read_request(wire.try_into().ok()?, u64::MAX).ok()?.output;
                (WRITE_SHARED_BUFFER, view.offset(), view.length())
            }
            op => {
                let view = match op {
                    fs::FilesystemOperation::Probe => fs::decode_probe_request(wire.try_into().ok()?, u64::MAX).ok()?.header,
                    fs::FilesystemOperation::Lookup => fs::decode_lookup_request(wire.try_into().ok()?, u64::MAX).ok()?.name,
                    fs::FilesystemOperation::Write => fs::decode_write_request(wire.try_into().ok()?, u64::MAX).ok()?.input,
                    _ => return None,
                };
                (READ_SHARED_BUFFER, view.offset(), view.length())
            }
        };
        Some(Self { operation, bytes: offset..offset.checked_add(length)? })
    }
}

pub struct Fat32DispatchUserspaceSyscalls<R> {
    raw: R,
    reply_endpoint: u64,
    reply_task: u64,
    received: Option<(Capability, Option<DispatchView>)>,
    reply_pending: bool,
}

impl<R> Fat32DispatchUserspaceSyscalls<R> {
    pub fn new(
        raw: R,
        reply_endpoint: u64,
        reply_task: u64,
    ) -> Result<Self, Fat32UserspaceSyscallError> {
        if reply_endpoint == 0 || reply_task == 0 {
            return Err(Fat32UserspaceSyscallError::InvalidLaunchBinding);
        }
        Ok(Self {
            raw,
            reply_endpoint,
            reply_task,
            received: None,
            reply_pending: false,
        })
    }

    pub fn into_raw(self) -> R {
        self.raw
    }
}

pub struct Fat32MountUserspaceSyscalls<R> {
    raw: R,
    reply_endpoint: u64,
    reply_task: u64,
}

pub struct Fat32LookupUserspaceSyscalls<R> {
    raw: R,
    reply_endpoint: u64,
    reply_task: u64,
}

impl<R> Fat32LookupUserspaceSyscalls<R> {
    pub fn new(
        raw: R,
        reply_endpoint: u64,
        reply_task: u64,
    ) -> Result<Self, Fat32UserspaceSyscallError> {
        if reply_endpoint == 0 || reply_task == 0 {
            return Err(Fat32UserspaceSyscallError::InvalidLaunchBinding);
        }
        Ok(Self {
            raw,
            reply_endpoint,
            reply_task,
        })
    }

    pub fn into_raw(self) -> R {
        self.raw
    }
}

pub struct Fat32UnmountUserspaceSyscalls<R> {
    raw: R,
    reply_endpoint: u64,
    reply_task: u64,
}

pub struct Fat32OpenUserspaceSyscalls<R> {
    raw: R,
    reply_endpoint: u64,
    reply_task: u64,
}

pub struct Fat32ReadUserspaceSyscalls<R> {
    raw: R,
    reply_endpoint: u64,
    reply_task: u64,
}

pub struct Fat32BlockReadUserspaceTransport<R> {
    raw: R,
    endpoint: Capability,
    provider_task: u64,
    local_read: Capability,
    provider_write: Capability,
    shared_bytes: usize,
}

impl<R> Fat32BlockReadUserspaceTransport<R> {
    /// Builds the block client from the exact handles installed by the native
    /// component read-transfer entry ABI.
    ///
    /// # Safety
    ///
    /// `endpoint` must be the exact-SIGNAL block endpoint, `provider_task` its
    /// exact live generational receiver, and the two shared handles must be the
    /// local `MAP|READ` and delegable `MAP|WRITE` projections for one object.
    pub unsafe fn from_installed_projection(
        raw: R,
        endpoint: Capability,
        provider_task: u64,
        local_read: Capability,
        provider_write: Capability,
        shared_bytes: usize,
    ) -> Result<Self, Fat32UserspaceSyscallError> {
        if endpoint.token() == 0
            || endpoint.token() >> 32 == 0
            || provider_task == 0
            || provider_task >> 32 == 0
            || local_read.token() == 0
            || local_read.token() >> 32 == 0
            || provider_write.token() == 0
            || provider_write.token() >> 32 == 0
            || local_read == provider_write
            || shared_bytes == 0
            || shared_bytes > mrml_kernel::PAGE_SIZE as usize
        {
            return Err(Fat32UserspaceSyscallError::InvalidLaunchBinding);
        }
        Ok(Self {
            raw,
            endpoint,
            provider_task,
            local_read,
            provider_write,
            shared_bytes,
        })
    }

    pub fn into_raw(self) -> R {
        self.raw
    }

    fn invoke(&mut self, frame: &mut Fat32SyscallFrame) -> Result<(), BlockProtocolError>
    where
        R: Fat32RawSyscall,
    {
        unsafe { self.raw.invoke(frame) };
        (frame.rax == 0)
            .then_some(())
            .ok_or(BlockProtocolError::Transport)
    }
}

impl<R: Fat32RawSyscall> BlockProviderReadTransport for Fat32BlockReadUserspaceTransport<R> {
    fn read(
        &mut self,
        request: &[u8; BLOCK_READ_REQUEST_BYTES],
        memory: &mut [u8],
    ) -> Result<[u8; BLOCK_READ_RESPONSE_BYTES], BlockProtocolError> {
        memory.fill(0);
        if memory.is_empty() || memory.len() > self.shared_bytes {
            return Err(BlockProtocolError::InvalidRequest);
        }
        let decoded = decode_block_read_request(request, memory.len() as u64)?;
        let mut descriptor = [0; CAPABILITY_TRANSFER_DESCRIPTOR_BYTES];
        descriptor[..8].copy_from_slice(&self.provider_write.token().to_le_bytes());
        descriptor[8..10].copy_from_slice(&Rights::MAP.union(Rights::WRITE).bits().to_le_bytes());
        let mut send = Fat32SyscallFrame {
            rax: SEND_BUFFER,
            rdi: self.endpoint.token(),
            rsi: self.provider_task,
            rdx: request.as_ptr() as u64,
            r10: request.len() as u64,
            r8: descriptor.as_ptr() as u64,
            r9: 1,
        };
        self.invoke(&mut send)?;

        let mut response = [0; BLOCK_READ_RESPONSE_BYTES];
        let mut receive = Fat32SyscallFrame {
            rax: RECEIVE_BUFFER,
            rdi: response.as_mut_ptr() as u64,
            rsi: response.len() as u64,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        };
        self.invoke(&mut receive)?;
        if receive.rdx != response.len() as u64
            || receive.r10 != 0
            || receive.r8 != self.provider_task
        {
            return Err(BlockProtocolError::Transport);
        }
        if let Ok(transferred) = decode_block_read_response(&response, decoded.output.length())? {
            let start = usize::try_from(decoded.output.offset())
                .map_err(|_| BlockProtocolError::InvalidRequest)?;
            let length =
                usize::try_from(transferred).map_err(|_| BlockProtocolError::InvalidRequest)?;
            let end = start
                .checked_add(length)
                .ok_or(BlockProtocolError::InvalidRequest)?;
            let output = memory
                .get_mut(start..end)
                .ok_or(BlockProtocolError::InvalidRequest)?;
            let mut read = Fat32SyscallFrame {
                rax: READ_SHARED_BUFFER,
                rdi: self.local_read.token(),
                rsi: decoded.output.offset(),
                rdx: output.as_mut_ptr() as u64,
                r10: output.len() as u64,
                r8: 0,
                r9: 0,
            };
            if let Err(error) = self.invoke(&mut read) {
                memory.fill(0);
                return Err(error);
            }
        }
        Ok(response)
    }
}

impl<R> Fat32ReadUserspaceSyscalls<R> {
    pub fn new(
        raw: R,
        reply_endpoint: u64,
        reply_task: u64,
    ) -> Result<Self, Fat32UserspaceSyscallError> {
        if reply_endpoint == 0 || reply_task == 0 {
            return Err(Fat32UserspaceSyscallError::InvalidLaunchBinding);
        }
        Ok(Self {
            raw,
            reply_endpoint,
            reply_task,
        })
    }

    pub fn into_raw(self) -> R {
        self.raw
    }
}

impl<R> Fat32OpenUserspaceSyscalls<R> {
    pub fn new(
        raw: R,
        reply_endpoint: u64,
        reply_task: u64,
    ) -> Result<Self, Fat32UserspaceSyscallError> {
        if reply_endpoint == 0 || reply_task == 0 {
            return Err(Fat32UserspaceSyscallError::InvalidLaunchBinding);
        }
        Ok(Self {
            raw,
            reply_endpoint,
            reply_task,
        })
    }

    pub fn into_raw(self) -> R {
        self.raw
    }
}

impl<R> Fat32UnmountUserspaceSyscalls<R> {
    pub fn new(
        raw: R,
        reply_endpoint: u64,
        reply_task: u64,
    ) -> Result<Self, Fat32UserspaceSyscallError> {
        if reply_endpoint == 0 || reply_task == 0 {
            return Err(Fat32UserspaceSyscallError::InvalidLaunchBinding);
        }
        Ok(Self {
            raw,
            reply_endpoint,
            reply_task,
        })
    }

    pub fn into_raw(self) -> R {
        self.raw
    }
}

impl<R> Fat32MountUserspaceSyscalls<R> {
    pub fn new(
        raw: R,
        reply_endpoint: u64,
        reply_task: u64,
    ) -> Result<Self, Fat32UserspaceSyscallError> {
        if reply_endpoint == 0 || reply_task == 0 {
            return Err(Fat32UserspaceSyscallError::InvalidLaunchBinding);
        }
        Ok(Self {
            raw,
            reply_endpoint,
            reply_task,
        })
    }

    pub fn into_raw(self) -> R {
        self.raw
    }
}

impl<R> Fat32UserspaceSyscalls<R> {
    pub fn new(
        raw: R,
        reply_endpoint: u64,
        reply_task: u64,
    ) -> Result<Self, Fat32UserspaceSyscallError> {
        if reply_endpoint == 0 || reply_task == 0 {
            return Err(Fat32UserspaceSyscallError::InvalidLaunchBinding);
        }
        Ok(Self {
            raw,
            reply_endpoint,
            reply_task,
        })
    }

    pub fn into_raw(self) -> R {
        self.raw
    }
}

impl<R: Fat32RawSyscall> Fat32UserspaceSyscalls<R> {
    /// Copies immutable startup data through the exact launch-data capability
    /// installed by the kernel. The capability token is authority; no object ID
    /// embedded in the copied bytes can select a different source.
    pub fn read_launch_data(
        &mut self,
        capability: Capability,
        output: &mut [u8],
    ) -> Result<(), Fat32UserspaceSyscallError> {
        if output.is_empty() || output.len() > mrml_kernel::PAGE_SIZE as usize {
            return Err(Fat32UserspaceSyscallError::Range);
        }
        let mut frame = Fat32SyscallFrame {
            rax: READ_SHARED_BUFFER,
            rdi: capability.token(),
            rsi: 0,
            rdx: output.as_mut_ptr() as u64,
            r10: output.len() as u64,
            r8: 0,
            r9: 0,
        };
        self.invoke(&mut frame)
    }

    /// Releases the startup-only read capability after the immutable launch
    /// record has been copied and validated. Retaining the handle would leave
    /// authority to re-read a resource that the running service no longer
    /// needs.
    pub fn release_launch_data(
        &mut self,
        capability: Capability,
    ) -> Result<(), Fat32UserspaceSyscallError> {
        let mut frame = Fat32SyscallFrame {
            rax: RELEASE_CAPABILITY,
            rdi: capability.token(),
            rsi: 0,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        };
        self.invoke(&mut frame)
    }

    fn invoke(&mut self, frame: &mut Fat32SyscallFrame) -> Result<(), Fat32UserspaceSyscallError> {
        unsafe { self.raw.invoke(frame) };
        if frame.rax == 0 {
            Ok(())
        } else {
            Err(Fat32UserspaceSyscallError::Kernel(frame.rax))
        }
    }

    fn receive_counts(
        frame: &Fat32SyscallFrame,
        payload_capacity: usize,
        capability_capacity: usize,
    ) -> Result<(usize, usize), Fat32UserspaceSyscallError> {
        let payload_length =
            usize::try_from(frame.rdx).map_err(|_| Fat32UserspaceSyscallError::Range)?;
        let capability_count =
            usize::try_from(frame.r10).map_err(|_| Fat32UserspaceSyscallError::Range)?;
        if payload_length > payload_capacity || capability_count > capability_capacity {
            return Err(Fat32UserspaceSyscallError::Range);
        }
        Ok((payload_length, capability_count))
    }
}

unsafe impl<R: Fat32RawSyscall> Fat32DispatchSyscalls for Fat32DispatchUserspaceSyscalls<R> {
    type Error = Fat32UserspaceSyscallError;

    fn receive_dispatch(
        &mut self,
        request: &mut [u8; crate::FAT32_DISPATCH_REQUEST_BYTES],
        capability_tokens: &mut [u64; 1],
    ) -> Result<ReceivedFat32DispatchEnvelope, Self::Error> {
        if self.received.is_some() {
            return Err(Fat32UserspaceSyscallError::Range);
        }
        self.reply_pending = false;
        let mut frame = Fat32SyscallFrame {
            rax: RECEIVE_BUFFER,
            rdi: request.as_mut_ptr() as u64,
            rsi: request.len() as u64,
            rdx: capability_tokens.as_mut_ptr() as u64,
            r10: capability_tokens.len() as u64,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax != 0 {
            return Err(Fat32UserspaceSyscallError::Kernel(frame.rax));
        }
        let (payload_length, capability_count) = Fat32UserspaceSyscalls::<R>::receive_counts(
            &frame,
            request.len(),
            capability_tokens.len(),
        )?;
        if capability_count == 1 {
            let token = capability_tokens[0];
            if token >> 32 == 0 {
                return Err(Fat32UserspaceSyscallError::Range);
            }
            self.received = Some((Capability::from_token(token), None));
        }
        if frame.r8 != self.reply_task {
            request.fill(0);
            let token = core::mem::take(&mut capability_tokens[0]);
            if capability_count == 1 {
                self.release_received(Capability::from_token(token))?;
            }
            return Err(Fat32UserspaceSyscallError::UnexpectedSender);
        }
        if let Some((_, view)) = &mut self.received {
            *view = DispatchView::from_wire(&request[..payload_length]);
        }
        self.reply_pending = true;
        Ok(ReceivedFat32DispatchEnvelope {
            payload_length,
            capability_count,
        })
    }

    fn read_shared(
        &mut self,
        capability: Capability,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), Self::Error> {
        self.invoke_shared(
            READ_SHARED_BUFFER,
            capability,
            offset,
            output.as_mut_ptr() as u64,
            output.len(),
        )
    }

    fn write_shared(
        &mut self,
        capability: Capability,
        offset: u64,
        input: &[u8],
    ) -> Result<(), Self::Error> {
        self.invoke_shared(
            WRITE_SHARED_BUFFER,
            capability,
            offset,
            input.as_ptr() as u64,
            input.len(),
        )
    }

    fn release_received(&mut self, capability: Capability) -> Result<(), Self::Error> {
        let (leaf, view) = self.received.as_mut().ok_or(Fat32UserspaceSyscallError::Range)?;
        if *leaf != capability {
            return Err(Fat32UserspaceSyscallError::Range);
        }
        *view = None; // Only release may be retried after an uncertain result.
        let mut frame = Fat32SyscallFrame {
            rax: RELEASE_CAPABILITY,
            rdi: capability.token(),
            rsi: 0,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        };
        self.invoke(&mut frame)?;
        self.received = None;
        Ok(())
    }

    fn send_dispatch_response(&mut self, response: &[u8]) -> Result<(), Self::Error> {
        if !self.reply_pending || self.received.is_some() || response.is_empty() || response.len() > crate::FAT32_DISPATCH_RESPONSE_BYTES {
            return Err(Fat32UserspaceSyscallError::Range);
        }
        let mut frame = Fat32SyscallFrame {
            rax: SEND_BUFFER,
            rdi: self.reply_endpoint,
            rsi: self.reply_task,
            rdx: response.as_ptr() as u64,
            r10: response.len() as u64,
            r8: 0,
            r9: 0,
        };
        self.reply_pending = false;
        self.invoke(&mut frame)
    }
}

impl<R: Fat32RawSyscall> Fat32DispatchUserspaceSyscalls<R> {
    fn invoke(&mut self, frame: &mut Fat32SyscallFrame) -> Result<(), Fat32UserspaceSyscallError> {
        unsafe { self.raw.invoke(frame) };
        if frame.rax == 0 {
            Ok(())
        } else {
            Err(Fat32UserspaceSyscallError::Kernel(frame.rax))
        }
    }

    fn invoke_shared(
        &mut self,
        operation: u64,
        capability: Capability,
        offset: u64,
        pointer: u64,
        length: usize,
    ) -> Result<(), Fat32UserspaceSyscallError> {
        let Some((leaf, Some(view))) = &self.received else {
            return Err(Fat32UserspaceSyscallError::Range);
        };
        if *leaf != capability || operation != view.operation || length == 0
            || offset < view.bytes.start
            || !offset.checked_add(length as u64).is_some_and(|end| end <= view.bytes.end)
        {
            return Err(Fat32UserspaceSyscallError::Range);
        }
        let mut frame = Fat32SyscallFrame {
            rax: operation,
            rdi: capability.token(),
            rsi: offset,
            rdx: pointer,
            r10: length as u64,
            r8: 0,
            r9: 0,
        };
        self.invoke(&mut frame)
    }
}

unsafe impl<R: Fat32RawSyscall> Fat32ServiceSyscalls for Fat32UserspaceSyscalls<R> {
    type Error = Fat32UserspaceSyscallError;

    fn receive(
        &mut self,
        request: &mut [u8; PROBE_REQUEST_BYTES],
        capability_tokens: &mut [u64; 1],
    ) -> Result<ReceivedFat32Envelope, Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: RECEIVE_BUFFER,
            rdi: request.as_mut_ptr() as u64,
            rsi: request.len() as u64,
            rdx: capability_tokens.as_mut_ptr() as u64,
            r10: capability_tokens.len() as u64,
            r8: 0,
            r9: 0,
        };
        self.invoke(&mut frame)?;
        let (payload_length, capability_count) =
            Self::receive_counts(&frame, request.len(), capability_tokens.len())?;
        Ok(ReceivedFat32Envelope {
            payload_length,
            capability_count,
        })
    }

    fn read_shared(
        &mut self,
        capability: Capability,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: READ_SHARED_BUFFER,
            rdi: capability.token(),
            rsi: offset,
            rdx: output.as_mut_ptr() as u64,
            r10: output.len() as u64,
            r8: 0,
            r9: 0,
        };
        self.invoke(&mut frame)
    }

    fn send_response(&mut self, response: &[u8; PROBE_RESPONSE_BYTES]) -> Result<(), Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: SEND_BUFFER,
            rdi: self.reply_endpoint,
            rsi: self.reply_task,
            rdx: response.as_ptr() as u64,
            r10: response.len() as u64,
            r8: 0,
            r9: 0,
        };
        self.invoke(&mut frame)
    }

    fn release_received(&mut self, capability: Capability) -> Result<(), Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: RELEASE_CAPABILITY,
            rdi: capability.token(),
            rsi: 0,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        };
        self.invoke(&mut frame)
    }
}

unsafe impl<R: Fat32RawSyscall> Fat32MountServiceSyscalls for Fat32MountUserspaceSyscalls<R> {
    type Error = Fat32UserspaceSyscallError;

    fn receive_mount(
        &mut self,
        request: &mut [u8; MOUNT_REQUEST_BYTES],
    ) -> Result<ReceivedFat32MountEnvelope, Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: RECEIVE_BUFFER,
            rdi: request.as_mut_ptr() as u64,
            rsi: request.len() as u64,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax != 0 {
            return Err(Fat32UserspaceSyscallError::Kernel(frame.rax));
        }
        let (payload_length, capability_count) =
            Fat32UserspaceSyscalls::<R>::receive_counts(&frame, request.len(), 0)?;
        Ok(ReceivedFat32MountEnvelope {
            payload_length,
            capability_count,
        })
    }

    fn send_mount_response(
        &mut self,
        response: &[u8; MOUNT_RESPONSE_BYTES],
    ) -> Result<(), Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: SEND_BUFFER,
            rdi: self.reply_endpoint,
            rsi: self.reply_task,
            rdx: response.as_ptr() as u64,
            r10: response.len() as u64,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax == 0 {
            Ok(())
        } else {
            Err(Fat32UserspaceSyscallError::Kernel(frame.rax))
        }
    }
}

unsafe impl<R: Fat32RawSyscall> Fat32UnmountServiceSyscalls for Fat32UnmountUserspaceSyscalls<R> {
    type Error = Fat32UserspaceSyscallError;

    fn receive_unmount(
        &mut self,
        request: &mut [u8; UNMOUNT_REQUEST_BYTES],
    ) -> Result<ReceivedFat32UnmountEnvelope, Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: RECEIVE_BUFFER,
            rdi: request.as_mut_ptr() as u64,
            rsi: request.len() as u64,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax != 0 {
            return Err(Fat32UserspaceSyscallError::Kernel(frame.rax));
        }
        let (payload_length, capability_count) =
            Fat32UserspaceSyscalls::<R>::receive_counts(&frame, request.len(), 0)?;
        Ok(ReceivedFat32UnmountEnvelope {
            payload_length,
            capability_count,
        })
    }

    fn send_unmount_response(
        &mut self,
        response: &[u8; UNMOUNT_RESPONSE_BYTES],
    ) -> Result<(), Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: SEND_BUFFER,
            rdi: self.reply_endpoint,
            rsi: self.reply_task,
            rdx: response.as_ptr() as u64,
            r10: response.len() as u64,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax == 0 {
            Ok(())
        } else {
            Err(Fat32UserspaceSyscallError::Kernel(frame.rax))
        }
    }
}

unsafe impl<R: Fat32RawSyscall> Fat32OpenServiceSyscalls for Fat32OpenUserspaceSyscalls<R> {
    type Error = Fat32UserspaceSyscallError;

    fn receive_open(
        &mut self,
        request: &mut [u8; OPEN_REQUEST_BYTES],
    ) -> Result<ReceivedFat32OpenEnvelope, Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: RECEIVE_BUFFER,
            rdi: request.as_mut_ptr() as u64,
            rsi: request.len() as u64,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax != 0 {
            return Err(Fat32UserspaceSyscallError::Kernel(frame.rax));
        }
        let (payload_length, capability_count) =
            Fat32UserspaceSyscalls::<R>::receive_counts(&frame, request.len(), 0)?;
        Ok(ReceivedFat32OpenEnvelope {
            payload_length,
            capability_count,
        })
    }

    fn send_open_response(
        &mut self,
        response: &[u8; OPEN_RESPONSE_BYTES],
    ) -> Result<(), Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: SEND_BUFFER,
            rdi: self.reply_endpoint,
            rsi: self.reply_task,
            rdx: response.as_ptr() as u64,
            r10: response.len() as u64,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax == 0 {
            Ok(())
        } else {
            Err(Fat32UserspaceSyscallError::Kernel(frame.rax))
        }
    }
}

unsafe impl<R: Fat32RawSyscall> Fat32ReadServiceSyscalls for Fat32ReadUserspaceSyscalls<R> {
    type Error = Fat32UserspaceSyscallError;

    fn receive_read(
        &mut self,
        request: &mut [u8; READ_REQUEST_BYTES],
        capability_tokens: &mut [u64; 1],
    ) -> Result<ReceivedFat32ReadEnvelope, Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: RECEIVE_BUFFER,
            rdi: request.as_mut_ptr() as u64,
            rsi: request.len() as u64,
            rdx: capability_tokens.as_mut_ptr() as u64,
            r10: capability_tokens.len() as u64,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax != 0 {
            return Err(Fat32UserspaceSyscallError::Kernel(frame.rax));
        }
        let (payload_length, capability_count) = Fat32UserspaceSyscalls::<R>::receive_counts(
            &frame,
            request.len(),
            capability_tokens.len(),
        )?;
        Ok(ReceivedFat32ReadEnvelope {
            payload_length,
            capability_count,
        })
    }

    fn write_shared(
        &mut self,
        capability: Capability,
        offset: u64,
        input: &[u8],
    ) -> Result<(), Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: WRITE_SHARED_BUFFER,
            rdi: capability.token(),
            rsi: offset,
            rdx: input.as_ptr() as u64,
            r10: input.len() as u64,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax == 0 {
            Ok(())
        } else {
            Err(Fat32UserspaceSyscallError::Kernel(frame.rax))
        }
    }

    fn release_received(&mut self, capability: Capability) -> Result<(), Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: RELEASE_CAPABILITY,
            rdi: capability.token(),
            rsi: 0,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax == 0 {
            Ok(())
        } else {
            Err(Fat32UserspaceSyscallError::Kernel(frame.rax))
        }
    }

    fn send_read_response(
        &mut self,
        response: &[u8; READ_RESPONSE_BYTES],
    ) -> Result<(), Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: SEND_BUFFER,
            rdi: self.reply_endpoint,
            rsi: self.reply_task,
            rdx: response.as_ptr() as u64,
            r10: response.len() as u64,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax == 0 {
            Ok(())
        } else {
            Err(Fat32UserspaceSyscallError::Kernel(frame.rax))
        }
    }
}

unsafe impl<R: Fat32RawSyscall> Fat32LookupServiceSyscalls for Fat32LookupUserspaceSyscalls<R> {
    type Error = Fat32UserspaceSyscallError;

    fn receive_lookup(
        &mut self,
        request: &mut [u8; LOOKUP_REQUEST_BYTES],
        capability_tokens: &mut [u64; 1],
    ) -> Result<ReceivedFat32LookupEnvelope, Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: RECEIVE_BUFFER,
            rdi: request.as_mut_ptr() as u64,
            rsi: request.len() as u64,
            rdx: capability_tokens.as_mut_ptr() as u64,
            r10: capability_tokens.len() as u64,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax != 0 {
            return Err(Fat32UserspaceSyscallError::Kernel(frame.rax));
        }
        let (payload_length, capability_count) = Fat32UserspaceSyscalls::<R>::receive_counts(
            &frame,
            request.len(),
            capability_tokens.len(),
        )?;
        Ok(ReceivedFat32LookupEnvelope {
            payload_length,
            capability_count,
        })
    }

    fn read_shared(
        &mut self,
        capability: Capability,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: READ_SHARED_BUFFER,
            rdi: capability.token(),
            rsi: offset,
            rdx: output.as_mut_ptr() as u64,
            r10: output.len() as u64,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax == 0 {
            Ok(())
        } else {
            Err(Fat32UserspaceSyscallError::Kernel(frame.rax))
        }
    }

    fn send_lookup_response(
        &mut self,
        response: &[u8; LOOKUP_RESPONSE_BYTES],
    ) -> Result<(), Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: SEND_BUFFER,
            rdi: self.reply_endpoint,
            rsi: self.reply_task,
            rdx: response.as_ptr() as u64,
            r10: response.len() as u64,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax == 0 {
            Ok(())
        } else {
            Err(Fat32UserspaceSyscallError::Kernel(frame.rax))
        }
    }

    fn release_received(&mut self, capability: Capability) -> Result<(), Self::Error> {
        let mut frame = Fat32SyscallFrame {
            rax: RELEASE_CAPABILITY,
            rdi: capability.token(),
            rsi: 0,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        };
        unsafe { self.raw.invoke(&mut frame) };
        if frame.rax == 0 {
            Ok(())
        } else {
            Err(Fat32UserspaceSyscallError::Kernel(frame.rax))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Fat32ServiceLoop;
    use mrml_interface_storage_filesystem_v3::{
        BorrowedReadView, OpaqueHandle, decode_probe_response, encode_probe_request,
    };

    const TOKEN: u64 = (9_u64 << 32) | 4;

    struct Raw {
        request: [u8; PROBE_REQUEST_BYTES],
        shared: [u8; 512],
        response: [u8; PROBE_RESPONSE_BYTES],
        operations: [u64; 4],
        count: usize,
    }

    unsafe impl Fat32RawSyscall for Raw {
        unsafe fn invoke(&mut self, frame: &mut Fat32SyscallFrame) {
            self.operations[self.count] = frame.rax;
            self.count += 1;
            match frame.rax {
                RECEIVE_BUFFER => unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.request.as_ptr(),
                        frame.rdi as *mut u8,
                        self.request.len(),
                    );
                    (frame.rdx as *mut u64).write(TOKEN);
                    frame.rdx = PROBE_REQUEST_BYTES as u64;
                    frame.r10 = 1;
                },
                READ_SHARED_BUFFER => unsafe {
                    assert_eq!(frame.rdi, TOKEN);
                    core::ptr::copy_nonoverlapping(
                        self.shared.as_ptr().add(frame.rsi as usize),
                        frame.rdx as *mut u8,
                        frame.r10 as usize,
                    );
                },
                RELEASE_CAPABILITY => assert_eq!(frame.rdi, TOKEN),
                SEND_BUFFER => unsafe {
                    core::ptr::copy_nonoverlapping(
                        frame.rdx as *const u8,
                        self.response.as_mut_ptr(),
                        frame.r10 as usize,
                    );
                },
                _ => panic!("unexpected syscall"),
            }
            frame.rax = 0;
        }
    }

    #[test]
    fn launch_data_read_uses_exact_capability_at_zero_offset() {
        let raw = Raw {
            request: [0; PROBE_REQUEST_BYTES],
            shared: crate::tests::boot_sector(),
            response: [0; PROBE_RESPONSE_BYTES],
            operations: [0; 4],
            count: 0,
        };
        let mut expected = [0; 144];
        expected.copy_from_slice(&raw.shared[..144]);
        let mut syscalls = Fat32UserspaceSyscalls::new(raw, 12, 13).unwrap();
        let mut output = [0; 144];
        syscalls
            .read_launch_data(Capability::from_token(TOKEN), &mut output)
            .unwrap();
        let raw = syscalls.into_raw();
        assert_eq!(output, expected);
        assert_eq!(&raw.operations[..raw.count], &[READ_SHARED_BUFFER]);
    }

    #[test]
    fn launch_data_capability_is_released_only_after_the_exact_read() {
        let raw = Raw {
            request: [0; PROBE_REQUEST_BYTES],
            shared: crate::tests::boot_sector(),
            response: [0; PROBE_RESPONSE_BYTES],
            operations: [0; 4],
            count: 0,
        };
        let capability = Capability::from_token(TOKEN);
        let mut syscalls = Fat32UserspaceSyscalls::new(raw, 12, 13).unwrap();
        let mut output = [0; 144];
        syscalls.read_launch_data(capability, &mut output).unwrap();
        syscalls.release_launch_data(capability).unwrap();
        let raw = syscalls.into_raw();
        assert_eq!(
            &raw.operations[..raw.count],
            &[READ_SHARED_BUFFER, RELEASE_CAPABILITY]
        );
    }

    #[test]
    fn register_adapter_preserves_exact_call_release_reply_order() {
        let request = encode_probe_request(
            OpaqueHandle::new(3, 8).unwrap(),
            BorrowedReadView::within(0, 512, 512).unwrap(),
        )
        .unwrap();
        let raw = Raw {
            request,
            shared: crate::tests::boot_sector(),
            response: [0; PROBE_RESPONSE_BYTES],
            operations: [0; 4],
            count: 0,
        };
        let mut syscalls = Fat32UserspaceSyscalls::new(raw, 12, 13).unwrap();
        let mut request_buffer = [0; PROBE_REQUEST_BYTES];
        let mut tokens = [0; 1];
        let mut scratch = [0; 4096];
        let mut response = [0; PROBE_RESPONSE_BYTES];
        Fat32ServiceLoop::new()
            .serve_one(
                &mut syscalls,
                &mut request_buffer,
                &mut tokens,
                &mut scratch,
                &mut response,
            )
            .unwrap();
        let raw = syscalls.into_raw();
        assert_eq!(
            raw.operations,
            [
                RECEIVE_BUFFER,
                READ_SHARED_BUFFER,
                RELEASE_CAPABILITY,
                SEND_BUFFER
            ]
        );
        assert_eq!(decode_probe_response(&raw.response), Ok(Ok(100)));
    }

    #[test]
    fn rejects_kernel_counts_beyond_supplied_receive_buffers() {
        let frame = Fat32SyscallFrame {
            rax: 0,
            rdi: 0,
            rsi: 0,
            rdx: PROBE_REQUEST_BYTES as u64 + 1,
            r10: 1,
            r8: 0,
            r9: 0,
        };
        assert_eq!(
            Fat32UserspaceSyscalls::<Raw>::receive_counts(&frame, PROBE_REQUEST_BYTES, 1),
            Err(Fat32UserspaceSyscallError::Range)
        );
        let frame = Fat32SyscallFrame {
            rdx: 0,
            r10: 2,
            ..frame
        };
        assert_eq!(
            Fat32UserspaceSyscalls::<Raw>::receive_counts(&frame, PROBE_REQUEST_BYTES, 1),
            Err(Fat32UserspaceSyscallError::Range)
        );
    }

    struct MountRaw {
        request: [u8; MOUNT_REQUEST_BYTES],
        response: [u8; MOUNT_RESPONSE_BYTES],
        operations: [u64; 2],
        count: usize,
        reported_capabilities: u64,
    }

    unsafe impl Fat32RawSyscall for MountRaw {
        unsafe fn invoke(&mut self, frame: &mut Fat32SyscallFrame) {
            self.operations[self.count] = frame.rax;
            self.count += 1;
            match frame.rax {
                RECEIVE_BUFFER => unsafe {
                    assert_eq!(frame.rdx, 0);
                    assert_eq!(frame.r10, 0);
                    core::ptr::copy_nonoverlapping(
                        self.request.as_ptr(),
                        frame.rdi as *mut u8,
                        self.request.len(),
                    );
                    frame.rdx = MOUNT_REQUEST_BYTES as u64;
                    frame.r10 = self.reported_capabilities;
                },
                SEND_BUFFER => unsafe {
                    core::ptr::copy_nonoverlapping(
                        frame.rdx as *const u8,
                        self.response.as_mut_ptr(),
                        frame.r10 as usize,
                    );
                },
                _ => panic!("unexpected mount syscall"),
            }
            frame.rax = 0;
        }
    }

    #[test]
    fn mount_adapter_uses_zero_capability_receive_and_exact_reply() {
        use mrml_interface_storage_filesystem_v3::{
            BorrowedReadView, MountResponse, OpaqueHandle, encode_mount_request,
            encode_mount_response,
        };

        let request = encode_mount_request(
            OpaqueHandle::new(3, 8).unwrap(),
            BorrowedReadView::within(0, 0, 0).unwrap(),
        )
        .unwrap();
        let raw = MountRaw {
            request,
            response: [0; MOUNT_RESPONSE_BYTES],
            operations: [0; 2],
            count: 0,
            reported_capabilities: 0,
        };
        let mut adapter = Fat32MountUserspaceSyscalls::new(raw, 12, 13).unwrap();
        let mut received = [0; MOUNT_REQUEST_BYTES];
        assert_eq!(
            adapter.receive_mount(&mut received),
            Ok(ReceivedFat32MountEnvelope {
                payload_length: MOUNT_REQUEST_BYTES,
                capability_count: 0,
            })
        );
        assert_eq!(received, request);
        let response = encode_mount_response(Ok(MountResponse {
            generation: 1,
            root: OpaqueHandle::new(0, 1).unwrap(),
        }));
        adapter.send_mount_response(&response).unwrap();
        let raw = adapter.into_raw();
        assert_eq!(raw.operations, [RECEIVE_BUFFER, SEND_BUFFER]);
        assert_eq!(raw.response, response);
    }

    #[test]
    fn mount_adapter_rejects_kernel_reported_capability_transfer() {
        let raw = MountRaw {
            request: [0; MOUNT_REQUEST_BYTES],
            response: [0; MOUNT_RESPONSE_BYTES],
            operations: [0; 2],
            count: 0,
            reported_capabilities: 1,
        };
        let mut adapter = Fat32MountUserspaceSyscalls::new(raw, 12, 13).unwrap();
        assert_eq!(
            adapter.receive_mount(&mut [0; MOUNT_REQUEST_BYTES]),
            Err(Fat32UserspaceSyscallError::Range)
        );
        assert_eq!(adapter.into_raw().count, 1);
    }

    struct OpenRaw {
        request: [u8; OPEN_REQUEST_BYTES],
        response: [u8; OPEN_RESPONSE_BYTES],
        operations: [u64; 2],
        count: usize,
        reported_capabilities: u64,
    }

    unsafe impl Fat32RawSyscall for OpenRaw {
        unsafe fn invoke(&mut self, frame: &mut Fat32SyscallFrame) {
            self.operations[self.count] = frame.rax;
            self.count += 1;
            match frame.rax {
                RECEIVE_BUFFER => unsafe {
                    assert_eq!((frame.rdx, frame.r10), (0, 0));
                    core::ptr::copy_nonoverlapping(
                        self.request.as_ptr(),
                        frame.rdi as *mut u8,
                        self.request.len(),
                    );
                    frame.rdx = OPEN_REQUEST_BYTES as u64;
                    frame.r10 = self.reported_capabilities;
                },
                SEND_BUFFER => unsafe {
                    core::ptr::copy_nonoverlapping(
                        frame.rdx as *const u8,
                        self.response.as_mut_ptr(),
                        frame.r10 as usize,
                    );
                },
                _ => panic!("unexpected open syscall"),
            }
            frame.rax = 0;
        }
    }

    #[test]
    fn open_adapter_uses_zero_capability_receive_and_exact_reply() {
        use mrml_interface_storage_filesystem_v3::{
            OpaqueHandle, encode_open_request, encode_open_response,
        };

        let request = encode_open_request(
            OpaqueHandle::new(3, 8).unwrap(),
            7,
            OpaqueHandle::new(4, 9).unwrap(),
            12,
        )
        .unwrap();
        let raw = OpenRaw {
            request,
            response: [0; OPEN_RESPONSE_BYTES],
            operations: [0; 2],
            count: 0,
            reported_capabilities: 0,
        };
        let mut adapter = Fat32OpenUserspaceSyscalls::new(raw, 12, 13).unwrap();
        let mut received = [0; OPEN_REQUEST_BYTES];
        assert_eq!(
            adapter.receive_open(&mut received),
            Ok(ReceivedFat32OpenEnvelope {
                payload_length: OPEN_REQUEST_BYTES,
                capability_count: 0,
            })
        );
        assert_eq!(received, request);
        let response = encode_open_response(Ok(OpaqueHandle::new(5, 10).unwrap()));
        adapter.send_open_response(&response).unwrap();
        let raw = adapter.into_raw();
        assert_eq!(raw.operations, [RECEIVE_BUFFER, SEND_BUFFER]);
        assert_eq!(raw.response, response);
    }

    #[test]
    fn open_adapter_rejects_kernel_reported_capability_transfer() {
        let raw = OpenRaw {
            request: [0; OPEN_REQUEST_BYTES],
            response: [0; OPEN_RESPONSE_BYTES],
            operations: [0; 2],
            count: 0,
            reported_capabilities: 1,
        };
        let mut adapter = Fat32OpenUserspaceSyscalls::new(raw, 12, 13).unwrap();
        assert_eq!(
            adapter.receive_open(&mut [0; OPEN_REQUEST_BYTES]),
            Err(Fat32UserspaceSyscallError::Range)
        );
        assert_eq!(adapter.into_raw().count, 1);
    }

    struct ReadRaw {
        request: [u8; READ_REQUEST_BYTES],
        response: [u8; READ_RESPONSE_BYTES],
        shared: [u8; 16],
        operations: [u64; 4],
        count: usize,
        reported_capabilities: u64,
    }

    unsafe impl Fat32RawSyscall for ReadRaw {
        unsafe fn invoke(&mut self, frame: &mut Fat32SyscallFrame) {
            self.operations[self.count] = frame.rax;
            self.count += 1;
            match frame.rax {
                RECEIVE_BUFFER => unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.request.as_ptr(),
                        frame.rdi as *mut u8,
                        self.request.len(),
                    );
                    *(frame.rdx as *mut u64) = TOKEN;
                    frame.rdx = READ_REQUEST_BYTES as u64;
                    frame.r10 = self.reported_capabilities;
                },
                WRITE_SHARED_BUFFER => unsafe {
                    assert_eq!(frame.rdi, TOKEN);
                    let start = frame.rsi as usize;
                    core::ptr::copy_nonoverlapping(
                        frame.rdx as *const u8,
                        self.shared[start..].as_mut_ptr(),
                        frame.r10 as usize,
                    );
                },
                RELEASE_CAPABILITY => assert_eq!(frame.rdi, TOKEN),
                SEND_BUFFER => unsafe {
                    core::ptr::copy_nonoverlapping(
                        frame.rdx as *const u8,
                        self.response.as_mut_ptr(),
                        frame.r10 as usize,
                    );
                },
                _ => panic!("unexpected read syscall"),
            }
            frame.rax = 0;
        }
    }

    #[test]
    fn read_adapter_preserves_receive_write_release_reply_register_order() {
        use mrml_interface_storage_filesystem_v3::{
            BorrowedWriteView, OpaqueHandle, encode_read_request, encode_read_response,
        };

        let request = encode_read_request(
            OpaqueHandle::new(3, 8).unwrap(),
            7,
            OpaqueHandle::new(4, 9).unwrap(),
            2,
            BorrowedWriteView::within(4, 8, 16).unwrap(),
        )
        .unwrap();
        let raw = ReadRaw {
            request,
            response: [0; READ_RESPONSE_BYTES],
            shared: [0xcc; 16],
            operations: [0; 4],
            count: 0,
            reported_capabilities: 1,
        };
        let mut adapter = Fat32ReadUserspaceSyscalls::new(raw, 12, 13).unwrap();
        let mut received = [0; READ_REQUEST_BYTES];
        let mut tokens = [0; 1];
        assert_eq!(
            adapter.receive_read(&mut received, &mut tokens),
            Ok(ReceivedFat32ReadEnvelope {
                payload_length: READ_REQUEST_BYTES,
                capability_count: 1,
            })
        );
        assert_eq!(received, request);
        assert_eq!(tokens, [TOKEN]);
        let capability = Capability::from_token(TOKEN);
        adapter.write_shared(capability, 4, &[1, 2, 3, 4]).unwrap();
        adapter.release_received(capability).unwrap();
        let response = encode_read_response(Ok(4));
        adapter.send_read_response(&response).unwrap();
        let raw = adapter.into_raw();
        assert_eq!(
            raw.operations,
            [
                RECEIVE_BUFFER,
                WRITE_SHARED_BUFFER,
                RELEASE_CAPABILITY,
                SEND_BUFFER,
            ]
        );
        assert_eq!(&raw.shared[4..8], &[1, 2, 3, 4]);
        assert_eq!(raw.response, response);
    }

    #[test]
    fn read_adapter_rejects_kernel_capability_over_count() {
        let raw = ReadRaw {
            request: [0; READ_REQUEST_BYTES],
            response: [0; READ_RESPONSE_BYTES],
            shared: [0; 16],
            operations: [0; 4],
            count: 0,
            reported_capabilities: 2,
        };
        let mut adapter = Fat32ReadUserspaceSyscalls::new(raw, 12, 13).unwrap();
        assert_eq!(
            adapter.receive_read(&mut [0; READ_REQUEST_BYTES], &mut [0; 1]),
            Err(Fat32UserspaceSyscallError::Range)
        );
        assert_eq!(adapter.into_raw().count, 1);
    }

    struct UnmountRaw {
        request: [u8; UNMOUNT_REQUEST_BYTES],
        response: [u8; UNMOUNT_RESPONSE_BYTES],
        operations: [u64; 2],
        count: usize,
        reported_capabilities: u64,
    }

    unsafe impl Fat32RawSyscall for UnmountRaw {
        unsafe fn invoke(&mut self, frame: &mut Fat32SyscallFrame) {
            self.operations[self.count] = frame.rax;
            self.count += 1;
            match frame.rax {
                RECEIVE_BUFFER => unsafe {
                    assert_eq!((frame.rdx, frame.r10), (0, 0));
                    core::ptr::copy_nonoverlapping(
                        self.request.as_ptr(),
                        frame.rdi as *mut u8,
                        self.request.len(),
                    );
                    frame.rdx = UNMOUNT_REQUEST_BYTES as u64;
                    frame.r10 = self.reported_capabilities;
                },
                SEND_BUFFER => unsafe {
                    core::ptr::copy_nonoverlapping(
                        frame.rdx as *const u8,
                        self.response.as_mut_ptr(),
                        frame.r10 as usize,
                    );
                },
                _ => panic!("unexpected unmount syscall"),
            }
            frame.rax = 0;
        }
    }

    #[test]
    fn unmount_adapter_uses_zero_capability_receive_and_exact_reply() {
        use mrml_interface_storage_filesystem_v3::{
            OpaqueHandle, encode_unmount_request, encode_unmount_response,
        };

        let request = encode_unmount_request(OpaqueHandle::new(3, 8).unwrap(), 12).unwrap();
        let raw = UnmountRaw {
            request,
            response: [0; UNMOUNT_RESPONSE_BYTES],
            operations: [0; 2],
            count: 0,
            reported_capabilities: 0,
        };
        let mut adapter = Fat32UnmountUserspaceSyscalls::new(raw, 12, 13).unwrap();
        let mut received = [0; UNMOUNT_REQUEST_BYTES];
        assert_eq!(
            adapter.receive_unmount(&mut received),
            Ok(ReceivedFat32UnmountEnvelope {
                payload_length: UNMOUNT_REQUEST_BYTES,
                capability_count: 0,
            })
        );
        assert_eq!(received, request);
        let response = encode_unmount_response(Ok(17));
        adapter.send_unmount_response(&response).unwrap();
        let raw = adapter.into_raw();
        assert_eq!(raw.operations, [RECEIVE_BUFFER, SEND_BUFFER]);
        assert_eq!(raw.response, response);
    }

    #[test]
    fn unmount_adapter_rejects_kernel_reported_capability_transfer() {
        let raw = UnmountRaw {
            request: [0; UNMOUNT_REQUEST_BYTES],
            response: [0; UNMOUNT_RESPONSE_BYTES],
            operations: [0; 2],
            count: 0,
            reported_capabilities: 1,
        };
        let mut adapter = Fat32UnmountUserspaceSyscalls::new(raw, 12, 13).unwrap();
        assert_eq!(
            adapter.receive_unmount(&mut [0; UNMOUNT_REQUEST_BYTES]),
            Err(Fat32UserspaceSyscallError::Range)
        );
        assert_eq!(adapter.into_raw().count, 1);
    }

    struct LookupRaw {
        request: [u8; LOOKUP_REQUEST_BYTES],
        shared: [u8; 16],
        response: [u8; LOOKUP_RESPONSE_BYTES],
        operations: [u64; 4],
        count: usize,
        reported_capabilities: u64,
    }

    unsafe impl Fat32RawSyscall for LookupRaw {
        unsafe fn invoke(&mut self, frame: &mut Fat32SyscallFrame) {
            self.operations[self.count] = frame.rax;
            self.count += 1;
            match frame.rax {
                RECEIVE_BUFFER => unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.request.as_ptr(),
                        frame.rdi as *mut u8,
                        self.request.len(),
                    );
                    (frame.rdx as *mut u64).write(TOKEN);
                    frame.rdx = LOOKUP_REQUEST_BYTES as u64;
                    frame.r10 = self.reported_capabilities;
                },
                READ_SHARED_BUFFER => unsafe {
                    assert_eq!(frame.rdi, TOKEN);
                    core::ptr::copy_nonoverlapping(
                        self.shared.as_ptr().add(frame.rsi as usize),
                        frame.rdx as *mut u8,
                        frame.r10 as usize,
                    );
                },
                RELEASE_CAPABILITY => assert_eq!(frame.rdi, TOKEN),
                SEND_BUFFER => unsafe {
                    core::ptr::copy_nonoverlapping(
                        frame.rdx as *const u8,
                        self.response.as_mut_ptr(),
                        frame.r10 as usize,
                    );
                },
                _ => panic!("unexpected lookup syscall"),
            }
            frame.rax = 0;
        }
    }

    #[test]
    fn lookup_adapter_preserves_receive_read_release_reply_register_order() {
        use mrml_interface_storage_filesystem_v3::{
            BorrowedReadView, OpaqueHandle, encode_lookup_request, encode_lookup_response,
        };

        let request = encode_lookup_request(
            OpaqueHandle::new(3, 8).unwrap(),
            12,
            OpaqueHandle::new(0, 1).unwrap(),
            BorrowedReadView::within(2, 10, 16).unwrap(),
        )
        .unwrap();
        let mut shared = [0; 16];
        shared[2..12].copy_from_slice(b"KERNEL.MRP");
        let raw = LookupRaw {
            request,
            shared,
            response: [0; LOOKUP_RESPONSE_BYTES],
            operations: [0; 4],
            count: 0,
            reported_capabilities: 1,
        };
        let mut adapter = Fat32LookupUserspaceSyscalls::new(raw, 12, 13).unwrap();
        let mut received = [0; LOOKUP_REQUEST_BYTES];
        let mut tokens = [0; 1];
        assert_eq!(
            adapter.receive_lookup(&mut received, &mut tokens),
            Ok(ReceivedFat32LookupEnvelope {
                payload_length: LOOKUP_REQUEST_BYTES,
                capability_count: 1,
            })
        );
        let mut name = [0; 10];
        adapter
            .read_shared(Capability::from_token(TOKEN), 2, &mut name)
            .unwrap();
        assert_eq!(&name, b"KERNEL.MRP");
        adapter
            .release_received(Capability::from_token(TOKEN))
            .unwrap();
        let response = encode_lookup_response(Ok(7));
        adapter.send_lookup_response(&response).unwrap();
        let raw = adapter.into_raw();
        assert_eq!(
            raw.operations,
            [
                RECEIVE_BUFFER,
                READ_SHARED_BUFFER,
                RELEASE_CAPABILITY,
                SEND_BUFFER
            ]
        );
        assert_eq!(raw.response, response);
    }

    #[test]
    fn lookup_adapter_rejects_kernel_capability_over_count() {
        let raw = LookupRaw {
            request: [0; LOOKUP_REQUEST_BYTES],
            shared: [0; 16],
            response: [0; LOOKUP_RESPONSE_BYTES],
            operations: [0; 4],
            count: 0,
            reported_capabilities: 2,
        };
        let mut adapter = Fat32LookupUserspaceSyscalls::new(raw, 12, 13).unwrap();
        assert_eq!(
            adapter.receive_lookup(&mut [0; LOOKUP_REQUEST_BYTES], &mut [0; 1]),
            Err(Fat32UserspaceSyscallError::Range)
        );
        assert_eq!(adapter.into_raw().count, 1);
    }

    struct DispatchRaw {
        sender: u64,
        payload_length: usize,
        fail_release: bool,
        request: [u8; crate::FAT32_DISPATCH_REQUEST_BYTES],
        response: [u8; crate::FAT32_DISPATCH_RESPONSE_BYTES],
        operations: [u64; 5],
        count: usize,
    }

    unsafe impl Fat32RawSyscall for DispatchRaw {
        unsafe fn invoke(&mut self, frame: &mut Fat32SyscallFrame) {
            self.operations[self.count] = frame.rax;
            self.count += 1;
            match frame.rax {
                RECEIVE_BUFFER => unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.request.as_ptr(),
                        frame.rdi as *mut u8,
                        self.request.len(),
                    );
                    (frame.rdx as *mut u64).write(TOKEN);
                    frame.rdx = self.payload_length as u64;
                    frame.r10 = 1;
                    frame.r8 = self.sender;
                },
                READ_SHARED_BUFFER => unsafe {
                    assert_eq!((frame.rsi, frame.r10), (2, 4));
                    core::ptr::write_bytes(frame.rdx as *mut u8, 0x5a, frame.r10 as usize);
                },
                WRITE_SHARED_BUFFER => assert_eq!((frame.rsi, frame.r10), (2, 4)),
                RELEASE_CAPABILITY => {
                    assert_eq!(frame.rdi, TOKEN);
                    if core::mem::take(&mut self.fail_release) {
                        frame.rax = 1;
                        return;
                    }
                }
                SEND_BUFFER => unsafe {
                    core::ptr::copy_nonoverlapping(
                        frame.rdx as *const u8,
                        self.response.as_mut_ptr(),
                        frame.r10 as usize,
                    );
                },
                _ => panic!("unexpected dispatch syscall"),
            }
            frame.rax = 0;
        }
    }

    pub(crate) fn expect_registered_write_refusal<T: BlockProviderReadTransport>(
        service: &mut crate::Fat32DispatchService<'_, '_, '_, T, 1, 2, 1>,
        request: mrml_interface_storage_filesystem_v3::WriteRequest,
        expected: mrml_interface_storage_filesystem_v3::WriteError,
    ) {
        use mrml_interface_storage_filesystem_v3 as fs;
        let wire = fs::encode_write_request(request.volume, request.generation,
            request.file, request.offset, request.input).unwrap();
        let caller = (3 << 32) | 13;
        let mut raw = DispatchRaw {
            sender: caller, payload_length: wire.len(), fail_release: false,
            request: [0; crate::FAT32_DISPATCH_REQUEST_BYTES],
            response: [0; crate::FAT32_DISPATCH_RESPONSE_BYTES], operations: [0; 5], count: 0,
        };
        raw.request[..wire.len()].copy_from_slice(&wire);
        let mut adapter = Fat32DispatchUserspaceSyscalls::new(raw, 12, caller).unwrap();
        service.serve_one(&mut adapter, &mut [0; crate::FAT32_DISPATCH_REQUEST_BYTES],
            &mut [0; 1], &mut [], &mut [0; crate::FAT32_DISPATCH_RESPONSE_BYTES]).unwrap();
        let raw = adapter.into_raw();
        let reply = raw.response[..fs::WRITE_RESPONSE_BYTES].try_into().unwrap();
        assert_eq!(fs::decode_write_response(reply, request.input.length()), Ok(Err(expected)));
        assert_eq!(&raw.operations[..raw.count], &[RECEIVE_BUFFER, RELEASE_CAPABILITY, SEND_BUFFER]);
    }

    #[test]
    fn dispatch_adapter_uses_only_the_received_leaf_range_until_release() {
        use mrml_interface_storage_filesystem_v3 as fs;
        let volume = OpaqueHandle::new(0, 7).unwrap();
        let file = OpaqueHandle::new(1, 8).unwrap();
        let read = fs::encode_read_request(volume, 3, file, 17,
            fs::BorrowedWriteView::within(2, 4, 10).unwrap()).unwrap();
        let write = fs::encode_write_request(volume, 3, file, 17,
            BorrowedReadView::within(2, 4, 10).unwrap()).unwrap();
        let caller = (3 << 32) | 13;
        for (wire, shared_operation) in [
            (read.as_slice(), WRITE_SHARED_BUFFER), (write.as_slice(), READ_SHARED_BUFFER),
        ] {
            let mut raw = DispatchRaw {
                sender: caller, payload_length: wire.len(), fail_release: true,
                request: [0; crate::FAT32_DISPATCH_REQUEST_BYTES],
                response: [0; crate::FAT32_DISPATCH_RESPONSE_BYTES],
                operations: [0; 5], count: 0,
            };
            raw.request[..wire.len()].copy_from_slice(wire);
            let mut adapter = Fat32DispatchUserspaceSyscalls::new(raw, 12, caller).unwrap();
            let mut request = [0; crate::FAT32_DISPATCH_REQUEST_BYTES];
            let mut tokens = [0; 1];
            let envelope = adapter.receive_dispatch(&mut request, &mut tokens).unwrap();
            assert_eq!((envelope.payload_length, envelope.capability_count), (wire.len(), 1));
            assert_eq!(&request[..wire.len()], wire);
            let leaf = Capability::from_token(tokens[0]);
            let other = Capability::from_token(TOKEN + (1 << 32));
            let denied = Err(Fat32UserspaceSyscallError::Range);
            let access = |adapter: &mut Fat32DispatchUserspaceSyscalls<DispatchRaw>, cap, offset| {
                if shared_operation == READ_SHARED_BUFFER {
                    let mut bytes = [0; 4];
                    adapter.read_shared(cap, offset, &mut bytes)?;
                    assert_eq!(bytes, [0x5a; 4]);
                    Ok(())
                } else {
                    adapter.write_shared(cap, offset, &[7; 4])
                }
            };
            assert_eq!(access(&mut adapter, other, 2), denied);
            for offset in [1, 3, u64::MAX] {
                assert_eq!(access(&mut adapter, leaf, offset), denied);
            }
            if shared_operation == READ_SHARED_BUFFER {
                assert_eq!(adapter.write_shared(leaf, 2, &[7; 4]), denied);
            } else {
                assert_eq!(adapter.read_shared(leaf, 2, &mut [0; 4]), denied);
            }
            assert_eq!(adapter.send_dispatch_response(&[1]), denied);
            assert_eq!(adapter.receive_dispatch(&mut request, &mut tokens), Err(Fat32UserspaceSyscallError::Range));
            access(&mut adapter, leaf, 2).unwrap();
            assert_eq!(adapter.release_received(other), denied);
            assert_eq!(adapter.release_received(leaf), Err(Fat32UserspaceSyscallError::Kernel(1)));
            assert_eq!(access(&mut adapter, leaf, 2), denied);
            assert_eq!(adapter.send_dispatch_response(&[1]), denied);
            adapter.release_received(leaf).unwrap();
            assert_eq!(access(&mut adapter, leaf, 2), denied);
            assert_eq!(adapter.release_received(leaf), denied);
            adapter.send_dispatch_response(&[7; OPEN_RESPONSE_BYTES]).unwrap();
            assert_eq!(adapter.send_dispatch_response(&[1]), denied);
            let raw = adapter.into_raw();
            assert_eq!(raw.operations, [RECEIVE_BUFFER, shared_operation, RELEASE_CAPABILITY, RELEASE_CAPABILITY, SEND_BUFFER]);
            assert_eq!(&raw.response[..OPEN_RESPONSE_BYTES], &[7; OPEN_RESPONSE_BYTES]);
        }
    }

    #[test]
    fn dispatch_discards_wrong_sender_before_reading_or_replying() {
        let caller = (3_u64 << 32) | 13;
        for sender in [0, (2_u64 << 32) | 13, caller + 1] {
            let raw = DispatchRaw {
                sender,
                payload_length: OPEN_REQUEST_BYTES,
                fail_release: false,
                request: [0x33; crate::FAT32_DISPATCH_REQUEST_BYTES],
                response: [0; crate::FAT32_DISPATCH_RESPONSE_BYTES],
                operations: [0; 5],
                count: 0,
            };
            let mut adapter = Fat32DispatchUserspaceSyscalls::new(raw, 12, caller).unwrap();
            let mut request = [0; crate::FAT32_DISPATCH_REQUEST_BYTES];
            let mut tokens = [0; 1];
            assert_eq!(adapter.receive_dispatch(&mut request, &mut tokens),
                Err(Fat32UserspaceSyscallError::UnexpectedSender));
            assert_eq!(tokens, [0]);
            assert_eq!(request, [0; crate::FAT32_DISPATCH_REQUEST_BYTES]);
            let raw = adapter.into_raw();
            assert_eq!(&raw.operations[..raw.count], &[RECEIVE_BUFFER, RELEASE_CAPABILITY]);
        }
    }

    struct BlockReadRaw {
        reply_sender: u64,
        response: [u8; BLOCK_READ_RESPONSE_BYTES],
        operations: [u64; 3],
        count: usize,
        endpoint: u64,
        provider_task: u64,
        transferred: u64,
        transferred_rights: u16,
    }

    unsafe impl Fat32RawSyscall for BlockReadRaw {
        unsafe fn invoke(&mut self, frame: &mut Fat32SyscallFrame) {
            self.operations[self.count] = frame.rax;
            self.count += 1;
            match frame.rax {
                SEND_BUFFER => unsafe {
                    self.endpoint = frame.rdi;
                    self.provider_task = frame.rsi;
                    assert_eq!(frame.r10, BLOCK_READ_REQUEST_BYTES as u64);
                    assert_eq!(frame.r9, 1);
                    let descriptor = core::slice::from_raw_parts(
                        frame.r8 as *const u8,
                        CAPABILITY_TRANSFER_DESCRIPTOR_BYTES,
                    );
                    self.transferred = u64::from_le_bytes(descriptor[..8].try_into().unwrap());
                    self.transferred_rights =
                        u16::from_le_bytes(descriptor[8..10].try_into().unwrap());
                    assert_eq!(descriptor[10..], [0; 6]);
                },
                RECEIVE_BUFFER => unsafe {
                    assert_eq!(frame.rsi, BLOCK_READ_RESPONSE_BYTES as u64);
                    assert_eq!((frame.rdx, frame.r10), (0, 0));
                    core::ptr::copy_nonoverlapping(
                        self.response.as_ptr(),
                        frame.rdi as *mut u8,
                        self.response.len(),
                    );
                    frame.rdx = self.response.len() as u64;
                    frame.r10 = 0;
                    frame.r8 = self.reply_sender;
                },
                READ_SHARED_BUFFER => unsafe {
                    assert_eq!(frame.rsi, 16);
                    core::ptr::write_bytes(frame.rdx as *mut u8, 0x5a, frame.r10 as usize);
                },
                _ => panic!("unexpected block client syscall"),
            }
            frame.rax = 0;
        }
    }

    fn block_read_transport(
        response: [u8; BLOCK_READ_RESPONSE_BYTES],
    ) -> Fat32BlockReadUserspaceTransport<BlockReadRaw> {
        unsafe {
            Fat32BlockReadUserspaceTransport::from_installed_projection(
                BlockReadRaw {
                    reply_sender: (8_u64 << 32) | 2,
                    response,
                    operations: [0; 3],
                    count: 0,
                    endpoint: 0,
                    provider_task: 0,
                    transferred: 0,
                    transferred_rights: 0,
                },
                Capability::from_token((7_u64 << 32) | 1),
                (8_u64 << 32) | 2,
                Capability::from_token((9_u64 << 32) | 3),
                Capability::from_token((10_u64 << 32) | 4),
                4096,
            )
        }
        .unwrap()
    }

    #[test]
    fn block_read_client_transfers_only_write_then_reads_exact_completed_view() {
        use mrml_interface_storage_block_provider_v1::{
            BorrowedWriteView, OpaqueHandle as BlockHandle, encode_read_request,
            encode_read_response,
        };

        let request = encode_read_request(
            BlockHandle::new(3, 4).unwrap(),
            7,
            1,
            BorrowedWriteView::within(16, 512, 544).unwrap(),
        )
        .unwrap();
        let mut transport = block_read_transport(encode_read_response(Ok(256)));
        let mut memory = [0xff; 544];
        let response = transport.read(&request, &mut memory).unwrap();
        assert_eq!(decode_block_read_response(&response, 512), Ok(Ok(256)));
        assert_eq!(&memory[..16], &[0; 16]);
        assert_eq!(&memory[16..272], &[0x5a; 256]);
        assert_eq!(&memory[272..], &[0; 272]);
        let raw = transport.into_raw();
        assert_eq!(
            &raw.operations[..raw.count],
            &[SEND_BUFFER, RECEIVE_BUFFER, READ_SHARED_BUFFER]
        );
        assert_eq!(raw.endpoint, (7_u64 << 32) | 1);
        assert_eq!(raw.provider_task, (8_u64 << 32) | 2);
        assert_eq!(raw.transferred, (10_u64 << 32) | 4);
        assert_eq!(
            raw.transferred_rights,
            Rights::MAP.union(Rights::WRITE).bits()
        );
    }

    #[test]
    fn block_read_client_rejects_missing_and_previous_generation_reply_sender() {
        use mrml_interface_storage_block_provider_v1::{
            BorrowedWriteView, OpaqueHandle as BlockHandle, encode_read_request,
            encode_read_response,
        };

        let request = encode_read_request(
            BlockHandle::new(3, 4).unwrap(),
            7,
            1,
            BorrowedWriteView::within(16, 512, 544).unwrap(),
        )
        .unwrap();
        for sender in [0, (7_u64 << 32) | 2, (8_u64 << 32) | 3] {
            let mut transport = block_read_transport(encode_read_response(Ok(512)));
            transport.raw.reply_sender = sender;
            let mut memory = [0xff; 544];
            assert_eq!(transport.read(&request, &mut memory), Err(BlockProtocolError::Transport));
            assert_eq!(memory, [0; 544]);
            let raw = transport.into_raw();
            assert_eq!(&raw.operations[..raw.count], &[SEND_BUFFER, RECEIVE_BUFFER]);
        }
    }

    #[test]
    fn block_read_client_does_not_copy_shared_memory_after_provider_error() {
        use mrml_interface_storage_block_provider_v1::{
            BorrowedWriteView, OpaqueHandle as BlockHandle, ReadError, encode_read_request,
            encode_read_response,
        };

        let request = encode_read_request(
            BlockHandle::new(3, 4).unwrap(),
            7,
            1,
            BorrowedWriteView::within(0, 512, 512).unwrap(),
        )
        .unwrap();
        let mut transport = block_read_transport(encode_read_response(Err(ReadError::StaleObject)));
        let mut memory = [0xff; 512];
        let response = transport.read(&request, &mut memory).unwrap();
        assert_eq!(
            decode_block_read_response(&response, 512),
            Ok(Err(ReadError::StaleObject))
        );
        assert_eq!(memory, [0; 512]);
        let raw = transport.into_raw();
        assert_eq!(&raw.operations[..raw.count], &[SEND_BUFFER, RECEIVE_BUFFER]);
    }
}
