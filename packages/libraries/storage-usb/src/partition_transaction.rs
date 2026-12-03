//! Local controller custody for one registered MBR partition. The controller
//! installs the identity and capability space while it owns the entire disk.
//! This object has no guest constructor or ordinary block WRITE dispatcher.
use super::*;
use core::cell::{Cell, RefCell, RefMut};
use core::ops::Range;
use mrml_kernel::{Capability, CapabilitySpace, ObjectId, Rights};

pub struct PartitionRegistration {
    pub object: ObjectId,
    pub session: OpaqueHandle,
    pub first_lba: u32,
    pub sectors: u32,
}

#[derive(Debug, Eq, PartialEq)]
pub enum PartitionTransactionError {
    Busy,
    Unavailable,
    InvalidPartition,
    Device,
}

pub struct RegisteredPartition<'a, T: BulkTransport, const C: usize> {
    medium: RefCell<Option<ControllerWriteMedium<T>>>,
    partition: PartitionRegistration,
    space: &'a RefCell<CapabilitySpace<C>>,
    capability: Capability,
    withdrawn: Cell<bool>,
}

impl<'a, T: BulkTransport, const C: usize> RegisteredPartition<'a, T, C> {
    /// The controller assigns this sole partition object to its original disk.
    /// All later operations consult this same principal's table and capability.
    /// Invalid assignments cannot start I/O, and the owner can still clean up.
    pub fn new(
        medium: ControllerWriteMedium<T>,
        partition: PartitionRegistration,
        space: &'a RefCell<CapabilitySpace<C>>,
        capability: Capability,
    ) -> Self {
        Self {
            medium: RefCell::new(Some(medium)),
            partition,
            space,
            capability,
            withdrawn: Cell::new(false),
        }
    }

    fn live(&self) -> bool {
        !self.withdrawn.get()
            && self.partition.object.0 != 0
            && self.space.try_borrow().is_ok_and(|space| {
                space.authorize(self.capability, Rights::READ.union(Rights::WRITE))
                    == Ok(self.partition.object)
            })
    }

    pub fn begin(
        &self,
        session: OpaqueHandle,
        generation: NonZeroU64,
    ) -> Result<PartitionTransaction<'_, 'a, T, C>, PartitionTransactionError> {
        self.begin_while(session, generation, &|| true)
    }

    /// The allocation owner can additionally cancel when its original file
    /// grant or mount route ceases to be live. This predicate can only narrow
    /// the controller's retained partition authority.
    pub fn begin_while<'p>(
        &'p self,
        session: OpaqueHandle,
        generation: NonZeroU64,
        file_live: &'p dyn Fn() -> bool,
    ) -> Result<PartitionTransaction<'p, 'a, T, C>, PartitionTransactionError> {
        use PartitionTransactionError::*;
        let borrowed = self.medium.try_borrow_mut().map_err(|_| Busy)?;
        let mut medium = RefMut::filter_map(borrowed, Option::as_mut).map_err(|_| Unavailable)?;
        let p = &self.partition;
        let device = medium.provider.device;
        if !file_live()
            || !self.live()
            || p.session != session
            || p.session == device.session
            || !medium
                .provider
                .session_is_live(device.session, generation.get())
            || medium.provider.disk.faulted
        {
            return Err(Unavailable);
        }
        if p.first_lba == 0
            || p.sectors == 0
            || u64::from(p.first_lba) + u64::from(p.sectors) > device.logical_block_count
        {
            return Err(InvalidPartition);
        }
        let mut mbr = [0; SECTOR_BYTES];
        medium
            .provider
            .disk
            .read_sector_while(0, &mut mbr, &|| file_live() && self.live())
            .map_err(|_| Device)?;
        if !crate::diagnostic_partition::matches_mbr(&mbr, p.first_lba, p.sectors) {
            return Err(InvalidPartition);
        }
        Ok(PartitionTransaction {
            owner: self,
            medium,
            generation,
            file_live,
            cancelled: Cell::new(false),
            spent: false,
        })
    }

    pub fn withdraw(&self) {
        self.withdrawn.set(true);
    }

    /// Stop I/O immediately. Teardown cannot take the disk until its active
    /// borrow has returned, including after revocation or an uncertain write.
    pub fn cleanup(&self) -> Result<UsbReadProvider<T>, PartitionTransactionError> {
        self.withdraw();
        let mut slot = self
            .medium
            .try_borrow_mut()
            .map_err(|_| PartitionTransactionError::Busy)?;
        let mut medium = slot.take().ok_or(PartitionTransactionError::Unavailable)?;
        medium.retire();
        Ok(medium.into_read_provider())
    }
}

pub struct PartitionTransaction<'p, 'a, T: BulkTransport, const C: usize> {
    owner: &'p RegisteredPartition<'a, T, C>,
    medium: RefMut<'p, ControllerWriteMedium<T>>,
    generation: NonZeroU64,
    file_live: &'p dyn Fn() -> bool,
    cancelled: Cell<bool>,
    spent: bool,
}

fn still_live(cancelled: &Cell<bool>, check: impl FnOnce() -> bool) -> bool {
    if cancelled.get() {
        return false;
    }
    if check() {
        return true;
    }
    cancelled.set(true);
    false
}

impl<T: BulkTransport, const C: usize> PartitionTransaction<'_, '_, T, C> {
    fn available(&self) -> bool {
        !self.spent
            && !self.medium.provider.disk.faulted
            && still_live(&self.cancelled, || (self.file_live)() && self.owner.live())
    }
}
impl<T: BulkTransport, const C: usize>
    mrml_interface_storage_block_provider_v1::ExclusivePartitionUpdate
    for PartitionTransaction<'_, '_, T, C>
{
    type Error = SectorWriteError<T::Error>;
    type Completion<'b>
        = SectorWriteCompletion<'b, T>
    where
        Self: 'b;

    /// Controller-local commit for its independently authorized allocation
    /// owner. Only the selected partition is addressable. A failed attempt
    /// spends the transaction. No wire request can select this operation.
    fn replace_once(
        &mut self,
        sector: u32,
        bytes: Range<usize>,
        before: &[u8],
        after: &[u8],
    ) -> Result<SectorWriteCompletion<'_, T>, SectorWriteError<T::Error>> {
        if !self.available() {
            return Err(SectorWriteError::Device(Error::Faulted));
        }
        self.spent = true;
        let owner = self.owner;
        let live = || still_live(&self.cancelled, || (self.file_live)() && owner.live());
        if sector >= owner.partition.sectors {
            return Err(SectorWriteError::Length);
        }
        let absolute = u64::from(owner.partition.first_lba) + u64::from(sector);
        let session = self.medium.provider.device.session;
        self.medium
            .sector_writer(session, self.generation, absolute, bytes)
            .ok_or(SectorWriteError::Length)?
            .replace_while(before, after, &live)
    }
}

impl<T: BulkTransport, const C: usize> BlockProviderTransport
    for PartitionTransaction<'_, '_, T, C>
{
    fn enumerate(
        &mut self,
        wire: &[u8; ENUMERATE_REQUEST_BYTES],
        memory: &mut [u8],
    ) -> Result<[u8; ENUMERATE_RESPONSE_BYTES], ProtocolError> {
        let request = decode_enumerate_request(wire, memory.len() as u64)?;
        let device = BlockProviderDevice {
            session: self.owner.partition.session,
            logical_block_count: u64::from(self.owner.partition.sectors),
            ..self.medium.provider.device
        };
        let records = if self.available() {
            core::slice::from_ref(&device)
        } else {
            &[]
        };
        Ok(encode_enumerate_response(
            encode_block_device_catalog(records, request.output, memory)
                .map_err(|_| EnumerateError::InvalidRequest),
        ))
    }
}

impl<T: BulkTransport, const C: usize> BlockProviderReadTransport
    for PartitionTransaction<'_, '_, T, C>
{
    fn read(
        &mut self,
        wire: &[u8; READ_REQUEST_BYTES],
        memory: &mut [u8],
    ) -> Result<[u8; READ_RESPONSE_BYTES], ProtocolError> {
        let request = decode_read_request(wire, memory.len() as u64)?;
        let owner = self.owner;
        let live = || still_live(&self.cancelled, || (self.file_live)() && owner.live());
        if !self.available() || request.session != owner.partition.session {
            return Ok(encode_read_response(Err(ReadError::StaleObject)));
        }
        if request.sector_count != 1
            || request.output.length() != SECTOR_BYTES as u64
            || request.lba >= u64::from(owner.partition.sectors)
        {
            return Ok(encode_read_response(Err(ReadError::InvalidRequest)));
        }
        let start =
            usize::try_from(request.output.offset()).map_err(|_| ProtocolError::InvalidRequest)?;
        let end = start
            .checked_add(SECTOR_BYTES)
            .ok_or(ProtocolError::InvalidRequest)?;
        let output: &mut [u8; SECTOR_BYTES] = memory
            .get_mut(start..end)
            .and_then(|s| s.try_into().ok())
            .ok_or(ProtocolError::InvalidRequest)?;
        let sector = u64::from(owner.partition.first_lba) + request.lba;
        Ok(encode_read_response(
            self.medium
                .provider
                .disk
                .read_sector_while(sector, output, &live)
                .map(|()| SECTOR_BYTES as u64)
                .map_err(|_| ReadError::IoFailure),
        ))
    }
}
