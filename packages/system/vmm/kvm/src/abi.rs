use mrml_kernel::{HandoffError, PAGE_SIZE, PeError, VmExit};

pub const KVM_API_VERSION: i32 = 12;
pub const MRML_KVM_HYPERCALL: u64 = 0x4d52_4d4c;
pub const KVM_MEMORY_REGION_BYTES: usize = 32;
pub const MAX_KVM_MEMORY_SLOTS: u32 = 32;

const UNION: usize = 32;
const EXIT_UNKNOWN: u32 = 0;
const EXIT_EXCEPTION: u32 = 1;
const EXIT_IO: u32 = 2;
const EXIT_HYPERCALL: u32 = 3;
const EXIT_HLT: u32 = 5;
const EXIT_MMIO: u32 = 6;
const EXIT_SHUTDOWN: u32 = 8;
const EXIT_INTR: u32 = 10;
const MEMORY_READONLY: u32 = 1 << 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KvmError {
    TruncatedRun,
    MalformedExit,
    UnsupportedExit(u32),
    UnalignedMemory,
    EmptyMemory,
    MemoryOverflow,
    InvalidSlot,
    SystemCall,
    ApiVersion,
    UnsupportedCapability(u32),
    InsufficientMemorySlots(i32),
    InvalidRunSize(i32),
    MemoryTableFull,
    MemoryOverlap,
    UnmappedMemory,
    ReadOnlyMemory,
    InvalidVcpu,
    InvalidDeadline,
    InvalidAffinity,
    InvalidPriority,
    InvalidRegisterState,
    Pe(PeError),
    InvalidMapping,
    MappingStateUncertain,
    PageTable,
    Handoff(HandoffError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KvmMemoryRegion {
    slot: u32,
    flags: u32,
    guest_address: u64,
    size: u64,
    userspace_address: u64,
}

impl KvmMemoryRegion {
    pub fn removal(slot: u32) -> Result<Self, KvmError> {
        if slot >= MAX_KVM_MEMORY_SLOTS {
            return Err(KvmError::InvalidSlot);
        }
        Ok(Self {
            slot,
            flags: 0,
            guest_address: 0,
            size: 0,
            userspace_address: 0,
        })
    }

    pub fn new(
        slot: u32,
        guest_address: u64,
        size: u64,
        userspace_address: u64,
        readonly: bool,
    ) -> Result<Self, KvmError> {
        if slot >= MAX_KVM_MEMORY_SLOTS {
            return Err(KvmError::InvalidSlot);
        }
        if size == 0 {
            return Err(KvmError::EmptyMemory);
        }
        if !guest_address.is_multiple_of(PAGE_SIZE)
            || !size.is_multiple_of(PAGE_SIZE)
            || !userspace_address.is_multiple_of(PAGE_SIZE)
        {
            return Err(KvmError::UnalignedMemory);
        }
        guest_address
            .checked_add(size)
            .ok_or(KvmError::MemoryOverflow)?;
        userspace_address
            .checked_add(size)
            .ok_or(KvmError::MemoryOverflow)?;
        Ok(Self {
            slot,
            flags: if readonly { MEMORY_READONLY } else { 0 },
            guest_address,
            size,
            userspace_address,
        })
    }

    /// Only a present read-only normal slot may be mirrored into the SMM bank.
    pub(crate) fn readonly_smm_view(self) -> Result<Self, KvmError> {
        if self.flags != MEMORY_READONLY || self.size == 0 || self.slot >= MAX_KVM_MEMORY_SLOTS {
            return Err(KvmError::InvalidMapping);
        }
        Ok(Self { slot: self.slot | (1 << 16), ..self })
    }

    /// The constructor already checked each nonempty range for overflow.
    pub(crate) fn conflicts_with_reservation(self, reserved: Self) -> bool {
        let overlaps = |start, reserved_start| {
            start < reserved_start + reserved.size && reserved_start < start + self.size
        };
        self.slot == reserved.slot || (self.size != 0
            && (overlaps(self.guest_address, reserved.guest_address)
                || overlaps(self.userspace_address, reserved.userspace_address)))
    }

    pub fn encode(self) -> [u8; KVM_MEMORY_REGION_BYTES] {
        let mut output = [0u8; KVM_MEMORY_REGION_BYTES];
        output[0..4].copy_from_slice(&self.slot.to_ne_bytes());
        output[4..8].copy_from_slice(&self.flags.to_ne_bytes());
        output[8..16].copy_from_slice(&self.guest_address.to_ne_bytes());
        output[16..24].copy_from_slice(&self.size.to_ne_bytes());
        output[24..32].copy_from_slice(&self.userspace_address.to_ne_bytes());
        output
    }
}

/// Decodes a kernel-owned `kvm_run` page as bytes, avoiding references to its C union.
pub fn decode_run_page(run: &[u8]) -> Result<VmExit, KvmError> {
    if run.len() < UNION {
        return Err(KvmError::TruncatedRun);
    }
    validate_run_header(run)?;
    let reason = u32_at(run, 8)?;
    match reason {
        EXIT_UNKNOWN => Ok(VmExit::Unknown {
            reason: u64_at(run, UNION)?,
        }),
        EXIT_EXCEPTION => {
            let exception = u32_at(run, UNION)?;
            if exception >= 32 {
                return Err(KvmError::MalformedExit);
            }
            Ok(VmExit::Unknown {
                reason: (reason as u64) << 32 | exception as u64,
            })
        }
        EXIT_IO => decode_io(run),
        EXIT_HYPERCALL => decode_hypercall(run),
        EXIT_HLT => Ok(VmExit::Halted),
        EXIT_MMIO => decode_mmio(run),
        EXIT_SHUTDOWN => Ok(VmExit::Unknown {
            reason: EXIT_SHUTDOWN as u64,
        }),
        EXIT_INTR => Ok(VmExit::Interrupted),
        _ => Err(KvmError::UnsupportedExit(reason)),
    }
}

/// Completes one exact pending `KVM_EXIT_IO` input in the kernel-owned run
/// page. Every header, direction, tuple, count, offset, and range check occurs
/// before the selected bytes are mutated.
pub fn complete_io_read(run: &mut [u8], port: u16, size: u8, value: u32) -> Result<(), KvmError> {
    validate_run_header(run)?;
    if u32_at(run, 8)? != EXIT_IO
        || byte(run, 32)? != 0
        || byte(run, 33)? != size
        || u16_at(run, 34)? != port
        || u32_at(run, 36)? != 1
        || !matches!(size, 1 | 2 | 4)
    {
        return Err(KvmError::MalformedExit);
    }
    let offset = usize::try_from(u64_at(run, 40)?).map_err(|_| KvmError::MalformedExit)?;
    if offset < 48 {
        return Err(KvmError::MalformedExit);
    }
    let end = offset
        .checked_add(usize::from(size))
        .ok_or(KvmError::MalformedExit)?;
    let output = run.get_mut(offset..end).ok_or(KvmError::TruncatedRun)?;
    output.copy_from_slice(&value.to_ne_bytes()[..usize::from(size)]);
    Ok(())
}

fn decode_io(run: &[u8]) -> Result<VmExit, KvmError> {
    let direction = byte(run, 32)?;
    let size = byte(run, 33)?;
    let port = u16_at(run, 34)?;
    let count = u32_at(run, 36)?;
    let offset = usize::try_from(u64_at(run, 40)?).map_err(|_| KvmError::MalformedExit)?;
    if !matches!(direction, 0 | 1) || !matches!(size, 1 | 2 | 4) || count != 1 || offset < 48 {
        return Err(KvmError::MalformedExit);
    }
    let end = offset
        .checked_add(size as usize)
        .ok_or(KvmError::MalformedExit)?;
    let data = run.get(offset..end).ok_or(KvmError::TruncatedRun)?;
    let mut value = [0u8; 4];
    value[..size as usize].copy_from_slice(data);
    Ok(VmExit::Io {
        port,
        size,
        write: direction == 1,
        value: u32::from_ne_bytes(value),
    })
}

fn decode_hypercall(run: &[u8]) -> Result<VmExit, KvmError> {
    if u64_at(run, 32)? != MRML_KVM_HYPERCALL {
        return Err(KvmError::UnsupportedExit(EXIT_HYPERCALL));
    }
    let descriptor_address = u64_at(run, 40)?;
    for at in [48, 56, 64, 72, 80] {
        if u64_at(run, at)? != 0 {
            return Err(KvmError::MalformedExit);
        }
    }
    if u64_at(run, 88)? != 0
        || byte(run, 96)? != 1
        || run
            .get(97..100)
            .ok_or(KvmError::TruncatedRun)?
            .iter()
            .any(|byte| *byte != 0)
    {
        return Err(KvmError::MalformedExit);
    }
    Ok(VmExit::Hypercall { descriptor_address })
}

fn decode_mmio(run: &[u8]) -> Result<VmExit, KvmError> {
    let guest_address = u64_at(run, 32)?;
    let size = u32_at(run, 48)?;
    let write = byte(run, 52)?;
    if !matches!(size, 1 | 2 | 4 | 8)
        || !matches!(write, 0 | 1)
        || run
            .get(53..56)
            .ok_or(KvmError::TruncatedRun)?
            .iter()
            .any(|byte| *byte != 0)
    {
        return Err(KvmError::MalformedExit);
    }
    let data = run.get(40..48).ok_or(KvmError::TruncatedRun)?;
    let mut value = [0u8; 8];
    value[..size as usize].copy_from_slice(&data[..size as usize]);
    Ok(VmExit::Mmio {
        guest_address,
        size: size as u8,
        write: write == 1,
        value: u64::from_ne_bytes(value),
    })
}

fn validate_run_header(run: &[u8]) -> Result<(), KvmError> {
    if run
        .get(2..8)
        .ok_or(KvmError::TruncatedRun)?
        .iter()
        .any(|byte| *byte != 0)
        || !matches!(byte(run, 12)?, 0 | 1)
        || !matches!(byte(run, 13)?, 0 | 1)
        || u16_at(run, 14)? & !1 != 0
        || u64_at(run, 16)? > 15
    {
        return Err(KvmError::MalformedExit);
    }
    Ok(())
}

fn byte(input: &[u8], at: usize) -> Result<u8, KvmError> {
    input.get(at).copied().ok_or(KvmError::TruncatedRun)
}
fn u16_at(input: &[u8], at: usize) -> Result<u16, KvmError> {
    Ok(u16::from_ne_bytes(
        input
            .get(at..at + 2)
            .ok_or(KvmError::TruncatedRun)?
            .try_into()
            .unwrap(),
    ))
}
fn u32_at(input: &[u8], at: usize) -> Result<u32, KvmError> {
    Ok(u32::from_ne_bytes(
        input
            .get(at..at + 4)
            .ok_or(KvmError::TruncatedRun)?
            .try_into()
            .unwrap(),
    ))
}
fn u64_at(input: &[u8], at: usize) -> Result<u64, KvmError> {
    Ok(u64::from_ne_bytes(
        input
            .get(at..at + 8)
            .ok_or(KvmError::TruncatedRun)?
            .try_into()
            .unwrap(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_slot_excludes_crossings_and_aliases_in_both_views() {
        let region = |slot,gpa,bytes,host| KvmMemoryRegion::new(slot,gpa,bytes,host,true).unwrap();
        let reserved = region(4,0x8000,0x4000,0x18000).readonly_smm_view().unwrap();
        for (gpa, bytes, host, conflict) in [
            (0x7000,0x1000,0x17000,false), (0xc000,0x1000,0x1c000,false),
            (0x7000,0x2000,0x20000,true), (0xb000,0x2000,0x20000,true),
            (0x20000,0x2000,0x17000,true), (0x20000,0x2000,0x1b000,true),
        ] {
            let ordinary = region(3,gpa,bytes,host);
            assert_eq!(ordinary.conflicts_with_reservation(reserved), conflict);
            assert_eq!(ordinary.readonly_smm_view().unwrap().conflicts_with_reservation(reserved), conflict);
        }
        assert!(region(4,0x20000,0x1000,0x30000).readonly_smm_view().unwrap()
            .conflicts_with_reservation(reserved));
    }

    #[test]
    fn readonly_views_differ_only_in_address_space() {
        let normal = KvmMemoryRegion::new(3, 0x2000, 4096, 0x8000, true).unwrap();
        let smm = normal.readonly_smm_view().unwrap();
        assert_eq!(smm.slot, (1 << 16) | 3);
        assert_eq!(&normal.encode()[4..], &smm.encode()[4..]);
        assert!(smm.readonly_smm_view().is_err());
        assert!(KvmMemoryRegion::removal(3).unwrap().readonly_smm_view().is_err());
        assert!(KvmMemoryRegion::new(3, 0x2000, 4096, 0x8000, false)
            .unwrap().readonly_smm_view().is_err());
    }

    #[test]
    fn memory_regions_are_aligned_bounded_and_canonical() {
        let encoded = KvmMemoryRegion::new(3, 0x2000, 0x4000, 0x8000, true)
            .unwrap()
            .encode();
        assert_eq!(u32::from_ne_bytes(encoded[0..4].try_into().unwrap()), 3);
        assert_eq!(
            u32::from_ne_bytes(encoded[4..8].try_into().unwrap()),
            MEMORY_READONLY
        );
        assert_eq!(
            KvmMemoryRegion::new(32, 0, 0x1000, 0x1000, false),
            Err(KvmError::InvalidSlot)
        );
        assert_eq!(
            KvmMemoryRegion::new(0, 1, 0x1000, 0x1000, false),
            Err(KvmError::UnalignedMemory)
        );
        let removal = KvmMemoryRegion::removal(3).unwrap().encode();
        assert_eq!(u32::from_ne_bytes(removal[0..4].try_into().unwrap()), 3);
        assert!(removal[4..].iter().all(|byte| *byte == 0));
        assert_eq!(
            KvmMemoryRegion::removal(MAX_KVM_MEMORY_SLOTS),
            Err(KvmError::InvalidSlot)
        );
    }

    #[test]
    fn io_exit_requires_one_bounded_scalar_transfer() {
        let mut run = [0u8; 128];
        run[8..12].copy_from_slice(&EXIT_IO.to_ne_bytes());
        run[32] = 1;
        run[33] = 2;
        run[34..36].copy_from_slice(&0x3f8u16.to_ne_bytes());
        run[36..40].copy_from_slice(&1u32.to_ne_bytes());
        run[40..48].copy_from_slice(&96u64.to_ne_bytes());
        run[96..98].copy_from_slice(&0x1234u16.to_ne_bytes());
        assert_eq!(
            decode_run_page(&run),
            Ok(VmExit::Io {
                port: 0x3f8,
                size: 2,
                write: true,
                value: 0x1234
            })
        );
        run[36..40].copy_from_slice(&2u32.to_ne_bytes());
        assert_eq!(decode_run_page(&run), Err(KvmError::MalformedExit));
        run[36..40].copy_from_slice(&1u32.to_ne_bytes());
        run[40..48].copy_from_slice(&40u64.to_ne_bytes());
        assert_eq!(decode_run_page(&run), Err(KvmError::MalformedExit));
    }

    #[test]
    fn io_input_completion_is_exact_and_transactional() {
        let mut run = [0u8; 128];
        run[8..12].copy_from_slice(&EXIT_IO.to_ne_bytes());
        run[32] = 0;
        run[33] = 2;
        run[34..36].copy_from_slice(&0xcfcu16.to_ne_bytes());
        run[36..40].copy_from_slice(&1u32.to_ne_bytes());
        run[40..48].copy_from_slice(&96u64.to_ne_bytes());
        run[96..100].copy_from_slice(&[0xa5; 4]);
        complete_io_read(&mut run, 0xcfc, 2, 0x1234_5678).unwrap();
        assert_eq!(&run[96..100], &[0x78, 0x56, 0xa5, 0xa5]);

        for (port, size) in [(0xcfdu16, 2u8), (0xcfcu16, 1u8), (0xcfcu16, 4u8)] {
            let before = run;
            assert_eq!(
                complete_io_read(&mut run, port, size, u32::MAX),
                Err(KvmError::MalformedExit)
            );
            assert_eq!(run, before);
        }
        run[32] = 1;
        let before = run;
        assert_eq!(
            complete_io_read(&mut run, 0xcfc, 2, 0),
            Err(KvmError::MalformedExit)
        );
        assert_eq!(run, before);
    }

    #[test]
    fn hypercall_requires_number_and_zero_unused_arguments() {
        let mut run = [0u8; 104];
        run[8..12].copy_from_slice(&EXIT_HYPERCALL.to_ne_bytes());
        run[32..40].copy_from_slice(&MRML_KVM_HYPERCALL.to_ne_bytes());
        run[40..48].copy_from_slice(&0x4000u64.to_ne_bytes());
        run[96] = 1;
        assert_eq!(
            decode_run_page(&run),
            Ok(VmExit::Hypercall {
                descriptor_address: 0x4000
            })
        );
        run[80] = 1;
        assert_eq!(decode_run_page(&run), Err(KvmError::MalformedExit));
        run[80] = 0;
        run[96] = 0;
        assert_eq!(decode_run_page(&run), Err(KvmError::MalformedExit));
    }

    #[test]
    fn mmio_and_truncation_are_strictly_decoded() {
        let mut run = [0u8; 64];
        run[8..12].copy_from_slice(&EXIT_MMIO.to_ne_bytes());
        run[32..40].copy_from_slice(&0xfee0_0000u64.to_ne_bytes());
        run[40..44].copy_from_slice(&7u32.to_ne_bytes());
        run[48..52].copy_from_slice(&4u32.to_ne_bytes());
        run[52] = 1;
        assert_eq!(
            decode_run_page(&run),
            Ok(VmExit::Mmio {
                guest_address: 0xfee0_0000,
                size: 4,
                write: true,
                value: 7
            })
        );
        assert_eq!(decode_run_page(&run[..35]), Err(KvmError::TruncatedRun));
        run[53] = 1;
        assert_eq!(decode_run_page(&run), Err(KvmError::MalformedExit));
    }

    #[test]
    fn run_header_and_exception_vector_are_bounded() {
        let mut run = [0u8; 48];
        run[8..12].copy_from_slice(&EXIT_EXCEPTION.to_ne_bytes());
        run[32..36].copy_from_slice(&13u32.to_ne_bytes());
        assert_eq!(
            decode_run_page(&run),
            Ok(VmExit::Unknown {
                reason: (EXIT_EXCEPTION as u64) << 32 | 13,
            })
        );
        run[32..36].copy_from_slice(&32u32.to_ne_bytes());
        assert_eq!(decode_run_page(&run), Err(KvmError::MalformedExit));
        run[32..36].copy_from_slice(&13u32.to_ne_bytes());
        run[2] = 1;
        assert_eq!(decode_run_page(&run), Err(KvmError::MalformedExit));
        run[2] = 0;
        run[16..24].copy_from_slice(&16u64.to_ne_bytes());
        assert_eq!(decode_run_page(&run), Err(KvmError::MalformedExit));
    }

    #[test]
    fn unsupported_exit_preserves_the_kernel_reason() {
        let mut run = [0u8; 48];
        run[8..12].copy_from_slice(&9u32.to_ne_bytes());
        assert_eq!(decode_run_page(&run), Err(KvmError::UnsupportedExit(9)));
    }
}
