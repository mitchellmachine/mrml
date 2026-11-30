use crate::{
    Capability, CapabilityError, CapabilitySpace, GuestMemory, HostResourceHandle, ObjectId,
    Rights, SharedAccess, SharedBindingError, SharedBindingId, SharedEndpoint,
    SharedMemoryBindings, SharedWriteCopyBindingId, SharedWriteCopyBindings, TaskId, VmId,
};

pub const MAX_INLINE_PAYLOAD: usize = 4096;
pub const MAX_CAPABILITIES: usize = 8;
pub const WIRE_HEADER_LENGTH: usize = 24;
pub const MAX_WIRE_MESSAGE: usize = WIRE_HEADER_LENGTH + MAX_CAPABILITIES * 8 + MAX_INLINE_PAYLOAD;
const WIRE_MAGIC: [u8; 4] = *b"MRIP";
const WIRE_VERSION: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpcError {
    PayloadTooLarge,
    TooManyCapabilities,
    Unauthorized,
    SequenceExhausted,
    InvalidSequencePlan,
    BufferTooSmall,
    Malformed,
    Replay,
    CapabilityShape,
}

impl From<CapabilityError> for IpcError {
    fn from(_: CapabilityError) -> Self {
        Self::Unauthorized
    }
}

pub struct Message {
    payload: [u8; MAX_INLINE_PAYLOAD],
    payload_length: u16,
    capabilities: [Option<Capability>; MAX_CAPABILITIES],
    capability_count: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizedIpcCapability {
    capability: Capability,
    object: ObjectId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizedSharedIpcBuffer {
    authority: AuthorizedIpcCapability,
    binding: SharedBindingId,
    handle: HostResourceHandle,
}

impl AuthorizedSharedIpcBuffer {
    pub const fn authority(self) -> AuthorizedIpcCapability {
        self.authority
    }

    pub const fn binding(self) -> SharedBindingId {
        self.binding
    }

    pub const fn handle(self) -> HostResourceHandle {
        self.handle
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpcSharedBufferError {
    Ipc(IpcError),
    AccessMismatch,
    Binding(SharedBindingError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpcSharedBufferIoError<E> {
    Authorization(IpcSharedBufferError),
    Empty,
    OutOfRange,
    AccessDenied,
    Backend(E),
}

/// Performs bounded I/O against an opaque resource selected by the kernel.
///
/// # Safety
///
/// Implementations must associate each handle with only its kernel-selected
/// resource, perform the complete requested transfer or return an error, and
/// return an error for stale, short, or otherwise indeterminate transfers.
/// They must not redirect a handle or expose host addresses to the caller.
pub unsafe trait IpcSharedBufferBackend {
    type Error;

    fn read(
        &mut self,
        handle: HostResourceHandle,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), Self::Error>;

    fn write(
        &mut self,
        handle: HostResourceHandle,
        offset: u64,
        input: &[u8],
    ) -> Result<(), Self::Error>;
}

impl AuthorizedIpcCapability {
    pub const fn capability(self) -> Capability {
        self.capability
    }

    pub const fn object(self) -> ObjectId {
        self.object
    }
}

impl Message {
    pub(crate) fn validate_shape(
        payload_length: usize,
        capability_count: usize,
    ) -> Result<(), IpcError> {
        if payload_length > MAX_INLINE_PAYLOAD {
            return Err(IpcError::PayloadTooLarge);
        }
        if capability_count > MAX_CAPABILITIES {
            return Err(IpcError::TooManyCapabilities);
        }
        Ok(())
    }

    pub fn new(payload: &[u8], capabilities: &[Capability]) -> Result<Self, IpcError> {
        Self::validate_shape(payload.len(), capabilities.len())?;
        let mut message = Self {
            payload: [0; MAX_INLINE_PAYLOAD],
            payload_length: payload.len() as u16,
            capabilities: [None; MAX_CAPABILITIES],
            capability_count: capabilities.len() as u8,
        };
        message.payload[..payload.len()].copy_from_slice(payload);
        for (slot, capability) in message.capabilities.iter_mut().zip(capabilities) {
            *slot = Some(*capability);
        }
        Ok(message)
    }

    /// Atomically derives attenuated capabilities into the receiver's space.
    /// Every source and destination slot is preflighted before any authority is
    /// published.
    pub fn transfer<const S: usize, const D: usize>(
        payload: &[u8],
        requested: &[(Capability, Rights)],
        source: &CapabilitySpace<S>,
        destination: &mut CapabilitySpace<D>,
    ) -> Result<Self, IpcError> {
        Self::validate_shape(payload.len(), requested.len())?;
        let mut derived = [None; MAX_CAPABILITIES];
        source
            .derive_batch(requested, destination, &mut derived[..requested.len()])
            .map_err(IpcError::from)?;
        let mut message = Self::new(payload, &[])?;
        message.capabilities = derived;
        message.capability_count = requested.len() as u8;
        Ok(message)
    }

    pub(crate) fn from_derived_capabilities(
        capabilities: &[Option<Capability>],
    ) -> Result<Self, IpcError> {
        Self::validate_shape(0, capabilities.len())?;
        if capabilities.iter().any(Option::is_none) {
            return Err(IpcError::CapabilityShape);
        }
        let mut message = Self::new(&[], &[])?;
        message.capabilities[..capabilities.len()].copy_from_slice(capabilities);
        message.capability_count = capabilities.len() as u8;
        Ok(message)
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload[..self.payload_length as usize]
    }

    pub fn capabilities(&self) -> impl Iterator<Item = Capability> + '_ {
        self.capabilities[..self.capability_count as usize]
            .iter()
            .flatten()
            .copied()
    }

    pub const fn capability_count(&self) -> usize {
        self.capability_count as usize
    }

    pub fn authorize_no_capabilities(&self) -> Result<(), IpcError> {
        if self.capability_count != 0 {
            return Err(IpcError::CapabilityShape);
        }
        Ok(())
    }

    /// Requires exactly one already-transferred receiver capability with the
    /// supplied service-side rights. The opaque token is revalidated in the
    /// receiver's capability space before its object identity is returned.
    pub fn authorize_single_capability<const N: usize>(
        &self,
        receiver_space: &CapabilitySpace<N>,
        required: Rights,
    ) -> Result<AuthorizedIpcCapability, IpcError> {
        if self.capability_count != 1 {
            return Err(IpcError::CapabilityShape);
        }
        let capability = self.capabilities[0].ok_or(IpcError::CapabilityShape)?;
        let object = receiver_space.authorize_exact(capability, required)?;
        Ok(AuthorizedIpcCapability { capability, object })
    }

    /// Resolves the one exact transferred capability against one exact live
    /// shared-memory endpoint and returns only its opaque host resource handle.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_single_shared_buffer<
        const CAPS: usize,
        const MAPPINGS: usize,
        const BINDINGS: usize,
    >(
        &self,
        receiver_space: &CapabilitySpace<CAPS>,
        required: Rights,
        bindings: &SharedMemoryBindings<BINDINGS>,
        binding: SharedBindingId,
        memory: &GuestMemory<MAPPINGS>,
        endpoint: SharedEndpoint,
    ) -> Result<AuthorizedSharedIpcBuffer, IpcSharedBufferError> {
        if required != endpoint.access().rights() {
            return Err(IpcSharedBufferError::AccessMismatch);
        }
        let (authority, resource) = self.resolve_single_shared_resource(
            receiver_space,
            required,
            bindings,
            binding,
            memory,
            endpoint,
        )?;
        Ok(AuthorizedSharedIpcBuffer {
            authority,
            binding,
            handle: resource.handle(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read_single_shared_buffer<
        const CAPS: usize,
        const MAPPINGS: usize,
        const BINDINGS: usize,
        B: IpcSharedBufferBackend,
    >(
        &self,
        receiver_space: &CapabilitySpace<CAPS>,
        required: Rights,
        bindings: &SharedMemoryBindings<BINDINGS>,
        binding: SharedBindingId,
        memory: &GuestMemory<MAPPINGS>,
        endpoint: SharedEndpoint,
        offset: u64,
        output: &mut [u8],
        backend: &mut B,
    ) -> Result<(), IpcSharedBufferIoError<B::Error>> {
        let (_, resource) = self
            .resolve_single_shared_resource(
                receiver_space,
                required,
                bindings,
                binding,
                memory,
                endpoint,
            )
            .map_err(IpcSharedBufferIoError::Authorization)?;
        validate_buffer_range(resource.bytes(), offset, output.len())?;
        backend
            .read(resource.handle(), offset, output)
            .map_err(IpcSharedBufferIoError::Backend)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn write_single_shared_buffer<
        const CAPS: usize,
        const MAPPINGS: usize,
        const BINDINGS: usize,
        B: IpcSharedBufferBackend,
    >(
        &self,
        receiver_space: &CapabilitySpace<CAPS>,
        required: Rights,
        bindings: &SharedMemoryBindings<BINDINGS>,
        binding: SharedBindingId,
        memory: &GuestMemory<MAPPINGS>,
        endpoint: SharedEndpoint,
        offset: u64,
        input: &[u8],
        backend: &mut B,
    ) -> Result<(), IpcSharedBufferIoError<B::Error>> {
        let (_, resource) = self
            .resolve_single_shared_resource(
                receiver_space,
                required,
                bindings,
                binding,
                memory,
                endpoint,
            )
            .map_err(IpcSharedBufferIoError::Authorization)?;
        if resource.access() != SharedAccess::ReadWrite {
            return Err(IpcSharedBufferIoError::AccessDenied);
        }
        validate_buffer_range(resource.bytes(), offset, input.len())?;
        backend
            .write(resource.handle(), offset, input)
            .map_err(IpcSharedBufferIoError::Backend)
    }

    /// Writes through one exact task-bound copy projection without requiring
    /// a writable provider mapping.
    #[allow(clippy::too_many_arguments)]
    pub fn write_single_shared_copy<
        const CAPS: usize,
        const MAPPINGS: usize,
        const SOURCE_BINDINGS: usize,
        const COPY_BINDINGS: usize,
        B: IpcSharedBufferBackend,
    >(
        &self,
        receiver_space: &CapabilitySpace<CAPS>,
        source_bindings: &SharedMemoryBindings<SOURCE_BINDINGS>,
        copy_bindings: &SharedWriteCopyBindings<COPY_BINDINGS>,
        copy_binding: SharedWriteCopyBindingId,
        memory: &GuestMemory<MAPPINGS>,
        vm: VmId,
        task: TaskId,
        offset: u64,
        input: &[u8],
        backend: &mut B,
    ) -> Result<(), IpcSharedBufferIoError<B::Error>> {
        let required = Rights::MAP.union(Rights::WRITE);
        let authority = self
            .authorize_single_capability(receiver_space, required)
            .map_err(IpcSharedBufferError::Ipc)
            .map_err(IpcSharedBufferIoError::Authorization)?;
        let resource = copy_bindings
            .resolve(
                copy_binding,
                source_bindings,
                receiver_space,
                authority.capability(),
                memory,
                vm,
                task,
            )
            .map_err(IpcSharedBufferError::Binding)
            .map_err(IpcSharedBufferIoError::Authorization)?;
        validate_buffer_range(resource.bytes(), offset, input.len())?;
        backend
            .write(resource.handle(), offset, input)
            .map_err(IpcSharedBufferIoError::Backend)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn resolve_selected_shared_buffer<
        const CAPS: usize,
        const MAPPINGS: usize,
        const BINDINGS: usize,
    >(
        &self,
        receiver_space: &CapabilitySpace<CAPS>,
        required: Rights,
        bindings: &SharedMemoryBindings<BINDINGS>,
        memory: &GuestMemory<MAPPINGS>,
        vm: VmId,
        task: TaskId,
    ) -> Result<AuthorizedSharedIpcBuffer, IpcSharedBufferError> {
        let (authority, binding, resource) = self.select_single_shared_resource(
            receiver_space,
            required,
            bindings,
            memory,
            vm,
            task,
        )?;
        Ok(AuthorizedSharedIpcBuffer {
            authority,
            binding,
            handle: resource.handle(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read_selected_shared_buffer<
        const CAPS: usize,
        const MAPPINGS: usize,
        const BINDINGS: usize,
        B: IpcSharedBufferBackend,
    >(
        &self,
        receiver_space: &CapabilitySpace<CAPS>,
        required: Rights,
        bindings: &SharedMemoryBindings<BINDINGS>,
        memory: &GuestMemory<MAPPINGS>,
        vm: VmId,
        task: TaskId,
        offset: u64,
        output: &mut [u8],
        backend: &mut B,
    ) -> Result<(), IpcSharedBufferIoError<B::Error>> {
        let (_, _, resource) = self
            .select_single_shared_resource(receiver_space, required, bindings, memory, vm, task)
            .map_err(IpcSharedBufferIoError::Authorization)?;
        validate_buffer_range(resource.bytes(), offset, output.len())?;
        backend
            .read(resource.handle(), offset, output)
            .map_err(IpcSharedBufferIoError::Backend)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn write_selected_shared_buffer<
        const CAPS: usize,
        const MAPPINGS: usize,
        const BINDINGS: usize,
        B: IpcSharedBufferBackend,
    >(
        &self,
        receiver_space: &CapabilitySpace<CAPS>,
        required: Rights,
        bindings: &SharedMemoryBindings<BINDINGS>,
        memory: &GuestMemory<MAPPINGS>,
        vm: VmId,
        task: TaskId,
        offset: u64,
        input: &[u8],
        backend: &mut B,
    ) -> Result<(), IpcSharedBufferIoError<B::Error>> {
        let (_, _, resource) = self
            .select_single_shared_resource(receiver_space, required, bindings, memory, vm, task)
            .map_err(IpcSharedBufferIoError::Authorization)?;
        if resource.access() != SharedAccess::ReadWrite {
            return Err(IpcSharedBufferIoError::AccessDenied);
        }
        validate_buffer_range(resource.bytes(), offset, input.len())?;
        backend
            .write(resource.handle(), offset, input)
            .map_err(IpcSharedBufferIoError::Backend)
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_single_shared_resource<
        const CAPS: usize,
        const MAPPINGS: usize,
        const BINDINGS: usize,
    >(
        &self,
        receiver_space: &CapabilitySpace<CAPS>,
        required: Rights,
        bindings: &SharedMemoryBindings<BINDINGS>,
        binding: SharedBindingId,
        memory: &GuestMemory<MAPPINGS>,
        endpoint: SharedEndpoint,
    ) -> Result<
        (
            AuthorizedIpcCapability,
            crate::shared_memory::ResolvedSharedBinding,
        ),
        IpcSharedBufferError,
    > {
        if required != endpoint.access().rights() {
            return Err(IpcSharedBufferError::AccessMismatch);
        }
        let authority = self
            .authorize_single_capability(receiver_space, required)
            .map_err(IpcSharedBufferError::Ipc)?;
        let resource = bindings
            .resolve_resource(
                binding,
                receiver_space,
                authority.capability(),
                memory,
                endpoint,
            )
            .map_err(IpcSharedBufferError::Binding)?;
        Ok((authority, resource))
    }

    fn select_single_shared_resource<
        const CAPS: usize,
        const MAPPINGS: usize,
        const BINDINGS: usize,
    >(
        &self,
        receiver_space: &CapabilitySpace<CAPS>,
        required: Rights,
        bindings: &SharedMemoryBindings<BINDINGS>,
        memory: &GuestMemory<MAPPINGS>,
        vm: VmId,
        task: TaskId,
    ) -> Result<
        (
            AuthorizedIpcCapability,
            SharedBindingId,
            crate::shared_memory::ResolvedSharedBinding,
        ),
        IpcSharedBufferError,
    > {
        let access =
            SharedAccess::from_rights(required).ok_or(IpcSharedBufferError::AccessMismatch)?;
        let authority = self
            .authorize_single_capability(receiver_space, required)
            .map_err(IpcSharedBufferError::Ipc)?;
        let (binding, resource) = bindings
            .select_resource(
                receiver_space,
                authority.capability(),
                memory,
                vm,
                task,
                access,
            )
            .map_err(IpcSharedBufferError::Binding)?;
        Ok((authority, binding, resource))
    }

    /// Encodes without allocation. Tokens only have meaning in a
    /// kernel-created capability space and are never authority by themselves.
    pub fn encode(&self, sequence: u64, output: &mut [u8]) -> Result<usize, IpcError> {
        if sequence == 0 {
            return Err(IpcError::Malformed);
        }
        let capability_bytes = self.capability_count as usize * 8;
        let required = WIRE_HEADER_LENGTH + capability_bytes + self.payload_length as usize;
        if output.len() < required {
            return Err(IpcError::BufferTooSmall);
        }
        output[..4].copy_from_slice(&WIRE_MAGIC);
        output[4] = WIRE_VERSION;
        output[5] = 0;
        output[6] = self.capability_count;
        output[7] = 0;
        output[8..16].copy_from_slice(&sequence.to_le_bytes());
        output[16..18].copy_from_slice(&self.payload_length.to_le_bytes());
        output[18..24].fill(0);
        let mut offset = WIRE_HEADER_LENGTH;
        for capability in self.capabilities() {
            output[offset..offset + 8].copy_from_slice(&capability.token().to_le_bytes());
            offset += 8;
        }
        output[offset..required].copy_from_slice(self.payload());
        Ok(required)
    }

    pub fn decode(input: &[u8]) -> Result<(u64, Self), IpcError> {
        if input.len() < WIRE_HEADER_LENGTH
            || input[..4] != WIRE_MAGIC
            || input[4] != WIRE_VERSION
            || input[5] != 0
            || input[7] != 0
            || input[18..24].iter().any(|byte| *byte != 0)
        {
            return Err(IpcError::Malformed);
        }
        let capability_count = input[6] as usize;
        if capability_count > MAX_CAPABILITIES {
            return Err(IpcError::TooManyCapabilities);
        }
        let sequence = read_u64(&input[8..16]);
        if sequence == 0 {
            return Err(IpcError::Malformed);
        }
        let payload_length = u16::from_le_bytes([input[16], input[17]]) as usize;
        if payload_length > MAX_INLINE_PAYLOAD {
            return Err(IpcError::PayloadTooLarge);
        }
        let required = WIRE_HEADER_LENGTH
            .checked_add(capability_count.checked_mul(8).ok_or(IpcError::Malformed)?)
            .and_then(|length| length.checked_add(payload_length))
            .ok_or(IpcError::Malformed)?;
        if input.len() != required {
            return Err(IpcError::Malformed);
        }
        let mut capabilities = [None; MAX_CAPABILITIES];
        let mut offset = WIRE_HEADER_LENGTH;
        for slot in &mut capabilities[..capability_count] {
            let token = read_u64(&input[offset..offset + 8]);
            if token == 0 || token >> 32 == 0 {
                return Err(IpcError::Malformed);
            }
            *slot = Some(Capability::from_token(token));
            offset += 8;
        }
        let base = Self::new(&input[offset..], &[])?;
        Ok((
            sequence,
            Self {
                capabilities,
                capability_count: capability_count as u8,
                ..base
            },
        ))
    }
}

fn validate_buffer_range<E>(
    bytes: u64,
    offset: u64,
    length: usize,
) -> Result<(), IpcSharedBufferIoError<E>> {
    if length == 0 {
        return Err(IpcSharedBufferIoError::Empty);
    }
    let length = u64::try_from(length).map_err(|_| IpcSharedBufferIoError::OutOfRange)?;
    let end = offset
        .checked_add(length)
        .ok_or(IpcSharedBufferIoError::OutOfRange)?;
    if end > bytes {
        return Err(IpcSharedBufferIoError::OutOfRange);
    }
    Ok(())
}

fn read_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("fixed-size wire field"))
}

pub struct Endpoint {
    object: ObjectId,
    next_sequence: u64,
}

pub(crate) struct EndpointSendPlan {
    object: ObjectId,
    authority: Capability,
    sequence: u64,
    next_sequence: u64,
}

impl Endpoint {
    pub const fn new(object: ObjectId) -> Self {
        Self {
            object,
            next_sequence: 1,
        }
    }

    pub(crate) const fn object(&self) -> ObjectId {
        self.object
    }

    pub fn authorize_send<const N: usize>(
        &mut self,
        sender_space: &CapabilitySpace<N>,
        endpoint: Capability,
        _message: &Message,
    ) -> Result<u64, IpcError> {
        let plan = self.prepare_send(sender_space, endpoint)?;
        self.commit_send(plan, endpoint)
    }

    pub(crate) fn prepare_send<const N: usize>(
        &self,
        sender_space: &CapabilitySpace<N>,
        endpoint: Capability,
    ) -> Result<EndpointSendPlan, IpcError> {
        if sender_space.authorize(endpoint, Rights::SIGNAL)? != self.object {
            return Err(IpcError::Unauthorized);
        }
        let sequence = self.next_sequence;
        let next_sequence = sequence.checked_add(1).ok_or(IpcError::SequenceExhausted)?;
        Ok(EndpointSendPlan {
            object: self.object,
            authority: endpoint,
            sequence,
            next_sequence,
        })
    }

    pub(crate) fn commit_send(
        &mut self,
        plan: EndpointSendPlan,
        endpoint: Capability,
    ) -> Result<u64, IpcError> {
        self.commit_send_with(plan, endpoint, || Ok(()))
            .map(|(sequence, ())| sequence)
    }

    pub(crate) fn commit_send_with<T, F>(
        &mut self,
        plan: EndpointSendPlan,
        endpoint: Capability,
        publish: F,
    ) -> Result<(u64, T), IpcError>
    where
        F: FnOnce() -> Result<T, IpcError>,
    {
        if plan.object != self.object
            || plan.authority != endpoint
            || plan.sequence != self.next_sequence
        {
            return Err(IpcError::InvalidSequencePlan);
        }
        let value = publish()?;
        // The endpoint remains exclusively borrowed across publication, so
        // the validated object and sequence cannot change before commit.
        self.next_sequence = plan.next_sequence;
        Ok((plan.sequence, value))
    }

    pub(crate) fn authorize_member<const N: usize>(
        &self,
        space: &CapabilitySpace<N>,
        capability: Capability,
    ) -> Result<(), IpcError> {
        if space.authorize(capability, Rights::SIGNAL)? != self.object {
            return Err(IpcError::Unauthorized);
        }
        Ok(())
    }
}

pub struct Receiver {
    next_sequence: u64,
}

impl Receiver {
    pub const fn new() -> Self {
        Self { next_sequence: 1 }
    }

    pub fn decode(&mut self, input: &[u8]) -> Result<Message, IpcError> {
        let (sequence, message) = Message::decode(input)?;
        if sequence != self.next_sequence {
            return Err(IpcError::Replay);
        }
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(IpcError::SequenceExhausted)?;
        Ok(message)
    }
}

impl Default for Receiver {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_requires_authority_and_sequences_messages() {
        let mut space = CapabilitySpace::<2>::new();
        let allowed = space.insert(ObjectId(9), Rights::SIGNAL).unwrap();
        let wrong = space.insert(ObjectId(10), Rights::SIGNAL).unwrap();
        let message = Message::new(b"run", &[]).unwrap();
        let mut endpoint = Endpoint::new(ObjectId(9));
        assert_eq!(endpoint.authorize_send(&space, allowed, &message), Ok(1));
        assert_eq!(endpoint.authorize_send(&space, allowed, &message), Ok(2));
        assert_eq!(
            endpoint.authorize_send(&space, wrong, &message),
            Err(IpcError::Unauthorized)
        );
    }

    #[test]
    fn endpoint_send_plans_fail_closed_without_consuming_sequence() {
        let mut space = CapabilitySpace::<2>::new();
        let allowed = space.insert(ObjectId(9), Rights::SIGNAL).unwrap();
        let wrong = space.insert(ObjectId(10), Rights::SIGNAL).unwrap();
        let mut endpoint = Endpoint::new(ObjectId(9));

        assert!(matches!(
            endpoint.prepare_send(&space, wrong),
            Err(IpcError::Unauthorized)
        ));
        let first = endpoint.prepare_send(&space, allowed).unwrap();
        let stale = endpoint.prepare_send(&space, allowed).unwrap();
        assert_eq!(endpoint.commit_send(first, allowed), Ok(1));
        assert_eq!(
            endpoint.commit_send(stale, allowed),
            Err(IpcError::InvalidSequencePlan)
        );
        assert_eq!(
            endpoint.commit_send(endpoint.prepare_send(&space, allowed).unwrap(), allowed),
            Ok(2)
        );
        assert_eq!(
            endpoint.commit_send(endpoint.prepare_send(&space, allowed).unwrap(), wrong),
            Err(IpcError::InvalidSequencePlan)
        );
        assert_eq!(
            endpoint.commit_send(endpoint.prepare_send(&space, allowed).unwrap(), allowed),
            Ok(3)
        );

        endpoint.next_sequence = u64::MAX;
        assert!(matches!(
            endpoint.prepare_send(&space, allowed),
            Err(IpcError::SequenceExhausted)
        ));
        assert_eq!(endpoint.next_sequence, u64::MAX);
    }

    #[test]
    fn endpoint_sequence_commits_only_after_publication_succeeds() {
        let mut space = CapabilitySpace::<1>::new();
        let allowed = space.insert(ObjectId(11), Rights::SIGNAL).unwrap();
        let mut endpoint = Endpoint::new(ObjectId(11));
        let plan = endpoint.prepare_send(&space, allowed).unwrap();

        assert_eq!(
            endpoint.commit_send_with(plan, allowed, || Err::<(), _>(IpcError::Malformed)),
            Err(IpcError::Malformed)
        );
        assert_eq!(
            endpoint.authorize_send(&space, allowed, &Message::new(b"next", &[]).unwrap()),
            Ok(1)
        );
    }

    #[test]
    fn message_size_and_capability_count_are_bounded() {
        let payload = [0u8; MAX_INLINE_PAYLOAD + 1];
        assert!(matches!(
            Message::new(&payload, &[]),
            Err(IpcError::PayloadTooLarge)
        ));
        let mut space = CapabilitySpace::<9>::new();
        let capabilities: [Capability; 9] = core::array::from_fn(|index| {
            space.insert(ObjectId(index as u64), Rights::READ).unwrap()
        });
        assert!(matches!(
            Message::new(&[], &capabilities),
            Err(IpcError::TooManyCapabilities)
        ));
    }

    #[test]
    fn wire_encoding_is_exact_bounded_and_replay_checked() {
        let mut space = CapabilitySpace::<1>::new();
        let capability = space.insert(ObjectId(3), Rights::READ).unwrap();
        let message = Message::new(b"abc", &[capability]).unwrap();
        let mut wire = [0u8; MAX_WIRE_MESSAGE];
        let length = message.encode(1, &mut wire).unwrap();
        assert_eq!(length, WIRE_HEADER_LENGTH + 8 + 3);
        let mut receiver = Receiver::new();
        let decoded = receiver.decode(&wire[..length]).unwrap();
        assert_eq!(decoded.payload(), b"abc");
        assert_eq!(decoded.capabilities().next(), Some(capability));
        assert_eq!(
            receiver.decode(&wire[..length]).err(),
            Some(IpcError::Replay)
        );
        assert_eq!(
            Message::decode(&wire[..length - 1]).err(),
            Some(IpcError::Malformed)
        );
        wire[18] = 1;
        assert_eq!(
            Message::decode(&wire[..length]).err(),
            Some(IpcError::Malformed)
        );
    }

    #[test]
    fn transfer_attenuates_rights_and_preflights_complete_batch() {
        let mut source = CapabilitySpace::<3>::new();
        let delegated = source
            .insert(ObjectId(7), Rights::READ.union(Rights::DELEGATE))
            .unwrap();
        let plain = source.insert(ObjectId(8), Rights::READ).unwrap();
        let second_delegated = source
            .insert(ObjectId(9), Rights::READ.union(Rights::DELEGATE))
            .unwrap();
        let mut destination = CapabilitySpace::<2>::new();
        let message = Message::transfer(
            b"read",
            &[(delegated, Rights::READ)],
            &source,
            &mut destination,
        )
        .unwrap();
        let received = message.capabilities().next().unwrap();
        assert_eq!(
            destination.authorize(received, Rights::READ),
            Ok(ObjectId(7))
        );
        assert_eq!(
            destination.authorize(received, Rights::WRITE),
            Err(CapabilityError::PermissionDenied)
        );

        let mut denied_destination = CapabilitySpace::<2>::new();
        assert_eq!(
            Message::transfer(
                b"fail",
                &[(delegated, Rights::READ), (plain, Rights::READ)],
                &source,
                &mut denied_destination,
            )
            .err(),
            Some(IpcError::Unauthorized)
        );
        assert!(denied_destination.insert(ObjectId(1), Rights::READ).is_ok());
        assert!(denied_destination.insert(ObjectId(2), Rights::READ).is_ok());

        let mut full_destination = CapabilitySpace::<1>::new();
        assert_eq!(
            Message::transfer(
                b"full",
                &[(delegated, Rights::READ), (second_delegated, Rights::READ),],
                &source,
                &mut full_destination,
            )
            .err(),
            Some(IpcError::Unauthorized)
        );
        assert!(full_destination.insert(ObjectId(3), Rights::READ).is_ok());
    }

    #[test]
    fn transfer_rejects_zero_rights_without_destination_mutation() {
        let mut source = CapabilitySpace::<1>::new();
        let delegated = source
            .insert(ObjectId(10), Rights::READ.union(Rights::DELEGATE))
            .unwrap();
        let mut destination = CapabilitySpace::<1>::new();

        assert_eq!(
            Message::transfer(
                b"zero",
                &[(delegated, Rights::NONE)],
                &source,
                &mut destination,
            )
            .err(),
            Some(IpcError::Unauthorized)
        );
        assert!(destination.insert(ObjectId(11), Rights::READ).is_ok());
    }

    #[test]
    fn receiver_authorizes_exact_transferred_capability_shape_and_live_rights() {
        let mut source = CapabilitySpace::<2>::new();
        let shared = source
            .insert(
                ObjectId(44),
                Rights::MAP
                    .union(Rights::READ)
                    .union(Rights::WRITE)
                    .union(Rights::DELEGATE),
            )
            .unwrap();
        let mut receiver = CapabilitySpace::<3>::new();
        let message = Message::transfer(
            b"block-write",
            &[(shared, Rights::MAP.union(Rights::READ))],
            &source,
            &mut receiver,
        )
        .unwrap();
        assert_eq!(
            message.authorize_no_capabilities(),
            Err(IpcError::CapabilityShape)
        );
        let authorized = message
            .authorize_single_capability(&receiver, Rights::MAP.union(Rights::READ))
            .unwrap();
        assert_eq!(authorized.object(), ObjectId(44));
        assert_eq!(
            message.authorize_single_capability(&receiver, Rights::WRITE),
            Err(IpcError::Unauthorized)
        );
        receiver.revoke(authorized.capability()).unwrap();
        assert_eq!(
            message.authorize_single_capability(&receiver, Rights::READ),
            Err(IpcError::Unauthorized)
        );

        let empty = Message::new(b"flush", &[]).unwrap();
        assert_eq!(empty.authorize_no_capabilities(), Ok(()));
        assert_eq!(
            empty.authorize_single_capability(&receiver, Rights::READ),
            Err(IpcError::CapabilityShape)
        );

        let excessive = receiver
            .insert(ObjectId(9), Rights::READ.union(Rights::WRITE))
            .unwrap();
        let excessive_message = Message::new(b"excessive", &[excessive]).unwrap();
        assert_eq!(
            excessive_message.authorize_single_capability(&receiver, Rights::READ),
            Err(IpcError::Unauthorized)
        );
        receiver.revoke(excessive).unwrap();

        let first = receiver.insert(ObjectId(1), Rights::READ).unwrap();
        let second = receiver.insert(ObjectId(2), Rights::READ).unwrap();
        let multiple = Message::new(b"invalid", &[first, second]).unwrap();
        assert_eq!(
            multiple.authorize_single_capability(&receiver, Rights::READ),
            Err(IpcError::CapabilityShape)
        );
    }
}
