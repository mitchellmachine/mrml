use core::ffi::{c_char, c_int, c_ulong, c_void};
use core::ptr::NonNull;
use core::slice;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use core::time::Duration;
use mrml_kernel::arch::x86_64::{
    AddressSpace, CetCapabilities, Mapping, PagePermissions, PageTableBuildError, PageTableBuilder, PageTableStore,
    VirtAddr,
};
use mrml_kernel::{
    AffinityDeadlineVmBackend, BootHandoff, DeadlineVmBackend, IoReadCompleter, MAX_PE_SECTIONS,
    MmioWriteCompleter, PAGE_SIZE, PeImage, PhysAddr, RevocableVmBackend,
    ScheduledDeadlineVmBackend, ScheduledSmpVmBackend, ScheduledVcpuOutcome, VerifiedExecutable,
    VmBackend, VmDeadlineOutcome, VmExit,
};

use crate::{KVM_API_VERSION, KvmError, KvmMemoryRegion, complete_io_read, decode_run_page};

mod launch;
pub use launch::{
    KvmLaunchLayout, KvmPageWalk, KvmPeerPageError, KvmPeerPagePrepareFailure, KvmServiceEraser,
    PreparedKvmGuest, PreparedKvmPeerPage,
};

const FIRMWARE_TOP: u64 = 0x1_0000_0000;
const FIRMWARE_RAM_BYTES: usize = 64 * 1024 * 1024;
const TSEG_BYTES: usize = 8 * 1024 * 1024;
const TSEG_BASE: usize = FIRMWARE_RAM_BYTES - TSEG_BYTES;

const O_RDWR: c_int = 2;
const O_CLOEXEC: c_int = 0x80000;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 1;
const MAP_PRIVATE: c_int = 2;
const MAP_ANONYMOUS: c_int = 0x20;
const MAP_FAILED: *mut c_void = usize::MAX as *mut c_void;
const KVM_GET_API_VERSION: c_ulong = 0xae00;
const KVM_CREATE_VM: c_ulong = 0xae01;
const KVM_CHECK_EXTENSION: c_ulong = 0xae03;
const KVM_GET_VCPU_MMAP_SIZE: c_ulong = 0xae04;
const KVM_GET_SUPPORTED_CPUID: c_ulong = 0xc008_ae05;
const KVM_CREATE_VCPU: c_ulong = 0xae41;
const KVM_CREATE_IRQCHIP: c_ulong = 0xae60;
const KVM_SET_USER_MEMORY_REGION: c_ulong = 0x4020_ae46;
const KVM_RUN: c_ulong = 0xae80;
const KVM_GET_REGS: c_ulong = 0x8090_ae81;
const KVM_GET_SREGS: c_ulong = 0x8138_ae83;
const KVM_GET_MSRS: c_ulong = 0xc008_ae88;
const KVM_SET_REGS: c_ulong = 0x4090_ae82;
const KVM_SET_SREGS: c_ulong = 0x4138_ae84;
const KVM_SET_MSRS: c_ulong = 0x4008_ae89;
const KVM_INTERRUPT: c_ulong = 0x4004_ae86;
const KVM_SET_CPUID2: c_ulong = 0x4008_ae90;
const KVM_GET_CPUID2: c_ulong = 0xc008_ae91;
const KVM_GET_LAPIC: c_ulong = 0x8400_ae8e;
const KVM_GET_MP_STATE: c_ulong = 0x8004_ae98;
const KVM_SET_MP_STATE: c_ulong = 0x4004_ae99;
const KVM_MP_STATE_UNINITIALIZED: u32 = 1;
const IA32_PAT: u32 = 0x277;
const RESET_PAT: u64 = 0x0007_0406_0007_0406;
const MIN_RUN_BYTES: usize = 88;
const MAX_RUN_BYTES: usize = 1024 * 1024;
const KVM_CAP_USER_MEMORY: u32 = 3;
const KVM_CAP_NR_MEMSLOTS: u32 = 10;
const KVM_CAP_READONLY_MEM: u32 = 81;
const KVM_CAP_X86_SMM: u32 = 117;
const KVM_CAP_MULTI_ADDRESS_SPACE: u32 = 118;
const REQUIRED_MEMORY_SLOTS: i32 = 5;
const MAX_CPUID_ENTRIES: usize = 128;
const KVM_KICK_SIGNAL: c_int = 10;
const SIGNAL_UNINITIALIZED: u8 = 0;
const SIGNAL_INSTALLING: u8 = 1;
const SIGNAL_INSTALLED: u8 = 2;
const SIGNAL_UNAVAILABLE: u8 = 3;
static KVM_KICK_SIGNAL_STATE: AtomicU8 = AtomicU8::new(SIGNAL_UNINITIALIZED);

#[derive(Clone, Copy)]
#[repr(C)]
struct KvmCpuidEntry2 {
    function: u32,
    index: u32,
    flags: u32,
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
    padding: [u32; 3],
}

const EMPTY_CPUID_ENTRY: KvmCpuidEntry2 = KvmCpuidEntry2 {
    function: 0,
    index: 0,
    flags: 0,
    eax: 0,
    ebx: 0,
    ecx: 0,
    edx: 0,
    padding: [0; 3],
};

#[derive(Clone, Copy)]
#[repr(C)]
struct KvmCpuidSet {
    count: u32,
    padding: u32,
    entries: [KvmCpuidEntry2; MAX_CPUID_ENTRIES],
}

impl KvmCpuidSet {
    fn cet_capabilities(&self) -> Result<CetCapabilities, KvmError> {
        let entries = self.entries.get(..self.count as usize)
            .ok_or(KvmError::InvalidRegisterState)?;
        let leaf = |function| {
            let mut matching = entries.iter()
                .filter(|entry| entry.function == function && entry.index == 0);
            let first = matching.next();
            if matching.next().is_some() {
                return Err(KvmError::InvalidRegisterState);
            }
            Ok(first)
        };
        let basic = leaf(0)?.ok_or(KvmError::InvalidRegisterState)?;
        if basic.eax < 7 {
            return Ok(CetCapabilities::default());
        }
        let leaf7 = leaf(7)?.ok_or(KvmError::InvalidRegisterState)?;
        Ok(CetCapabilities::from_leaf7(leaf7.ecx, leaf7.edx))
    }
}

#[cfg(test)]
#[test]
fn cet_report_requires_a_unique_advertised_leaf() {
    let mut cpuid = KvmCpuidSet {
        count: 2,
        padding: 0,
        entries: [EMPTY_CPUID_ENTRY; MAX_CPUID_ENTRIES],
    };
    cpuid.entries[0].eax = 7;
    cpuid.entries[1].function = 7;
    cpuid.entries[1].ecx = 1 << 7;
    assert!(cpuid.cet_capabilities().unwrap().shadow_stack);
    assert!(!cpuid.cet_capabilities().unwrap().indirect_branch_tracking);
    cpuid.entries[1].ecx = 0;
    cpuid.entries[1].edx = 1 << 20;
    assert!(cpuid.cet_capabilities().unwrap().indirect_branch_tracking);
    assert!(!cpuid.cet_capabilities().unwrap().shadow_stack);
    cpuid.entries[1].index = 1;
    assert!(cpuid.cet_capabilities().is_err());
    cpuid.entries[1].index = 0;
    cpuid.entries[2] = cpuid.entries[1];
    cpuid.count = 3;
    assert!(cpuid.cet_capabilities().is_err());
    cpuid.entries[0].eax = 6;
    assert_eq!(cpuid.cet_capabilities().unwrap(), CetCapabilities::default());
    cpuid.count = MAX_CPUID_ENTRIES as u32 + 1;
    assert!(cpuid.cet_capabilities().is_err());
}

#[repr(C)]
struct KvmMpState {
    state: u32,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct KvmMsrEntry {
    index: u32,
    reserved: u32,
    data: u64,
}

#[repr(C)]
struct KvmMsrsOne {
    count: u32,
    padding: u32,
    entries: [KvmMsrEntry; 1],
}

impl KvmMsrsOne {
    const fn pat(data: u64) -> Self {
        Self {
            count: 1,
            padding: 0,
            entries: [KvmMsrEntry {
                index: IA32_PAT,
                reserved: 0,
                data,
            }],
        }
    }
}

#[repr(C)]
struct KvmLapicState {
    registers: [u8; 1024],
}

#[link(name = "c")]
unsafe extern "C" {
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn close(file: c_int) -> c_int;
    fn ioctl(file: c_int, request: c_ulong, ...) -> c_int;
    fn mmap(
        address: *mut c_void,
        length: usize,
        protection: c_int,
        flags: c_int,
        file: c_int,
        offset: isize,
    ) -> *mut c_void;
    fn munmap(address: *mut c_void, length: usize) -> c_int;
    fn pthread_self() -> usize;
    fn pthread_kill(thread: usize, signal: c_int) -> c_int;
    fn pthread_getaffinity_np(thread: usize, set_size: usize, set: *mut CpuSet) -> c_int;
    fn pthread_setaffinity_np(thread: usize, set_size: usize, set: *const CpuSet) -> c_int;
    fn pthread_getschedparam(
        thread: usize,
        policy: *mut c_int,
        parameter: *mut SchedParam,
    ) -> c_int;
    fn pthread_setschedparam(thread: usize, policy: c_int, parameter: *const SchedParam) -> c_int;
    fn pthread_sigmask(how: c_int, set: *const SigSet, previous: *mut SigSet) -> c_int;
    fn sigaction(signal: c_int, action: *const SigAction, previous: *mut SigAction) -> c_int;
}

#[derive(Clone, Copy)]
#[repr(C)]
struct CpuSet {
    words: [u64; 16],
}

#[derive(Clone, Copy)]
#[repr(C)]
struct SchedParam {
    sched_priority: c_int,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct SigSet {
    words: [u64; 16],
}

#[derive(Clone, Copy)]
#[repr(C)]
struct SigAction {
    handler: usize,
    mask: SigSet,
    flags: c_int,
    restorer: usize,
}

const SCHED_OTHER: c_int = 0;

pub(crate) fn current_thread_priority() -> Result<(c_int, c_int), KvmError> {
    let mut policy = -1;
    let mut parameter = SchedParam { sched_priority: -1 };
    if unsafe { pthread_getschedparam(pthread_self(), &mut policy, &mut parameter) } != 0 {
        return Err(KvmError::InvalidPriority);
    }
    Ok((policy, parameter.sched_priority))
}

struct ThreadPriorityGuard {
    thread: usize,
    previous_policy: c_int,
    previous_parameter: SchedParam,
    restored: bool,
}

impl ThreadPriorityGuard {
    fn bind(priority: u8) -> Result<Self, KvmError> {
        if priority != 0 {
            return Err(KvmError::InvalidPriority);
        }
        let thread = unsafe { pthread_self() };
        let (previous_policy, previous_priority) = current_thread_priority()?;
        if previous_policy != SCHED_OTHER || previous_priority != 0 {
            return Err(KvmError::InvalidPriority);
        }
        let normal = SchedParam { sched_priority: 0 };
        if unsafe { pthread_setschedparam(thread, SCHED_OTHER, &normal) } != 0
            || current_thread_priority()? != (SCHED_OTHER, 0)
        {
            return Err(KvmError::InvalidPriority);
        }
        Ok(Self {
            thread,
            previous_policy,
            previous_parameter: SchedParam {
                sched_priority: previous_priority,
            },
            restored: false,
        })
    }

    fn restore(mut self) -> Result<(), KvmError> {
        if unsafe {
            pthread_setschedparam(self.thread, self.previous_policy, &self.previous_parameter)
        } != 0
            || current_thread_priority()?
                != (self.previous_policy, self.previous_parameter.sched_priority)
        {
            return Err(KvmError::InvalidPriority);
        }
        self.restored = true;
        Ok(())
    }
}

impl Drop for ThreadPriorityGuard {
    fn drop(&mut self) {
        if !self.restored {
            let _ = unsafe {
                pthread_setschedparam(self.thread, self.previous_policy, &self.previous_parameter)
            };
        }
    }
}

pub(crate) fn current_thread_affinity() -> Result<[u64; 16], KvmError> {
    let mut affinity = CpuSet { words: [0; 16] };
    if unsafe {
        pthread_getaffinity_np(
            pthread_self(),
            core::mem::size_of::<CpuSet>(),
            &mut affinity,
        )
    } != 0
        || affinity.words.iter().all(|word| *word == 0)
    {
        return Err(KvmError::InvalidAffinity);
    }
    Ok(affinity.words)
}

struct ThreadAffinityGuard {
    thread: usize,
    previous: CpuSet,
    restored: bool,
}

impl ThreadAffinityGuard {
    fn bind(logical_cpu: u8) -> Result<Self, KvmError> {
        if logical_cpu >= 64 {
            return Err(KvmError::InvalidAffinity);
        }
        let thread = unsafe { pthread_self() };
        let previous = CpuSet {
            words: current_thread_affinity()?,
        };
        let mut selected = CpuSet { words: [0; 16] };
        let index = usize::from(logical_cpu);
        selected.words[index / 64] = 1_u64 << (index % 64);
        if unsafe { pthread_setaffinity_np(thread, core::mem::size_of::<CpuSet>(), &selected) } != 0
        {
            return Err(KvmError::InvalidAffinity);
        }
        Ok(Self {
            thread,
            previous,
            restored: false,
        })
    }

    fn restore(mut self) -> Result<(), KvmError> {
        if unsafe {
            pthread_setaffinity_np(self.thread, core::mem::size_of::<CpuSet>(), &self.previous)
        } != 0
        {
            return Err(KvmError::InvalidAffinity);
        }
        self.restored = true;
        Ok(())
    }
}

impl Drop for ThreadAffinityGuard {
    fn drop(&mut self) {
        if !self.restored {
            let _ = unsafe {
                pthread_setaffinity_np(self.thread, core::mem::size_of::<CpuSet>(), &self.previous)
            };
        }
    }
}

unsafe extern "C" fn kvm_kick_signal_handler(_signal: c_int) {}

fn kvm_kick_signal_unblocked() -> bool {
    let mut current = SigSet { words: [0; 16] };
    if unsafe { pthread_sigmask(0, core::ptr::null(), &mut current) } != 0 {
        return false;
    }
    let bit = usize::try_from(KVM_KICK_SIGNAL - 1).unwrap_or(usize::MAX);
    bit < current.words.len() * 64 && current.words[bit / 64] & (1_u64 << (bit % 64)) == 0
}

fn install_kvm_kick_signal() -> Result<(), KvmError> {
    loop {
        match KVM_KICK_SIGNAL_STATE.load(Ordering::Acquire) {
            SIGNAL_INSTALLED => return Ok(()),
            SIGNAL_UNAVAILABLE => return Err(KvmError::SystemCall),
            SIGNAL_UNINITIALIZED => {
                if KVM_KICK_SIGNAL_STATE
                    .compare_exchange(
                        SIGNAL_UNINITIALIZED,
                        SIGNAL_INSTALLING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    continue;
                }
                let handler = kvm_kick_signal_handler as *const () as usize;
                let action = SigAction {
                    handler,
                    mask: SigSet { words: [0; 16] },
                    flags: 0,
                    restorer: 0,
                };
                let mut previous = SigAction {
                    handler: 0,
                    mask: SigSet { words: [0; 16] },
                    flags: 0,
                    restorer: 0,
                };
                if unsafe { sigaction(KVM_KICK_SIGNAL, &action, &mut previous) } != 0
                    || previous.handler != 0 && previous.handler != handler
                {
                    if previous.handler != 0 {
                        let _ =
                            unsafe { sigaction(KVM_KICK_SIGNAL, &previous, core::ptr::null_mut()) };
                    }
                    KVM_KICK_SIGNAL_STATE.store(SIGNAL_UNAVAILABLE, Ordering::Release);
                    return Err(KvmError::SystemCall);
                }
                KVM_KICK_SIGNAL_STATE.store(SIGNAL_INSTALLED, Ordering::Release);
                return Ok(());
            }
            SIGNAL_INSTALLING => mrml_runtime::yield_now(),
            _ => return Err(KvmError::SystemCall),
        }
    }
}

struct OwnedFd(c_int);

impl Drop for OwnedFd {
    fn drop(&mut self) {
        unsafe {
            close(self.0);
        }
    }
}

pub struct KvmSystem {
    file: OwnedFd,
    run_bytes: usize,
    cpuid: KvmCpuidSet,
}

mod private_image;
mod stopped_service_pair;
#[cfg(feature = "hosted-network-refusal-fixture")]
pub use stopped_service_pair::{check_registered_image_refusal, check_slot_zero_pair_refusal};
pub use stopped_service_pair::{PreparedStoppedWorkloads, PreparedWorkloadSlots, RetainedWorkloadSlots, StoppedWorkloadTransferError, StoppedKvmService, StoppedServiceBinding, StoppedServicePairError};
pub use private_image::PrivateKvmImage;

impl KvmSystem {
    /// Prepares one x86 bootstrap processor at the architectural reset vector.
    /// The caller supplies an exact, page-aligned firmware image which is mapped
    /// guest-read-only at the top of the 32-bit physical address space. KVM's
    /// memory-slot API does not express execute-only/NX permissions.
    pub fn prepare_firmware_probe(&self, firmware: &[u8]) -> Result<PreparedKvmFirmware, KvmError> {
        let layout = FirmwareProbeLayout::new(firmware.len()).ok_or(KvmError::InvalidMapping)?;
        let mut vm = self.create_vm()?;
        // No ordinary slots exist yet. Install the SMM reservation first.
        for (fd, cap, required) in [
            (&vm.file, KVM_CAP_X86_SMM, 1),
            (&self.file, KVM_CAP_MULTI_ADDRESS_SPACE, 2),
            (&self.file, KVM_CAP_READONLY_MEM, 1),
        ] {
            if Self::extension(fd, cap) < required { return Err(KvmError::UnsupportedCapability(cap)); }
        }
        let backing = HostRegion::allocate(4, TSEG_BASE as u64, TSEG_BYTES, true)?;
        let smm = KvmMemoryRegion::new(backing.slot, backing.guest_address, backing.bytes as u64,
            backing.host.as_ptr() as u64, true)?.readonly_smm_view()?;
        vm.register_memory(smm)?;
        vm.reserved_tseg = Some((smm, backing));
        let mut backend = self.backend_with_vm::<2>(vm, 0)?;
        backend.map_memory(0, TSEG_BASE, false)?;
        backend.map_memory(layout.firmware_base, firmware.len(), true)?;
        backend
            .memory
            .write_service(layout.firmware_base, firmware)?;
        backend.vcpu.configure_reset_vector()?;
        Ok(PreparedKvmFirmware { backend, layout, stop: FirmwareProbeStop::BeforeRun })
    }

    fn virtual_cpuid(&self, apic_id: u32, cpus: u8) -> Result<KvmCpuidSet, KvmError> {
        let apic_id = u8::try_from(apic_id)
            .ok()
            .filter(|id| *id < cpus)
            .ok_or(KvmError::InvalidVcpu)?;
        let mut cpuid = self.cpuid;
        for entry in &mut cpuid.entries[..cpuid.count as usize] {
            match entry.function {
                1 => {
                    entry.ebx = (entry.ebx & 0x0000_ffff)
                        | (u32::from(cpus) << 16)
                        | (u32::from(apic_id) << 24);
                }
                0x0b | 0x1f => entry.edx = u32::from(apic_id),
                _ => {}
            }
        }
        Ok(cpuid)
    }

    /// Read the installed vCPU model without running a guest or changing CET state.
    pub fn guest_cet_capabilities(&self) -> Result<CetCapabilities, KvmError> {
        let backend = self.create_backend::<2>(0)?;
        let mut cpuid = KvmCpuidSet {
            count: MAX_CPUID_ENTRIES as u32,
            padding: 0,
            entries: [EMPTY_CPUID_ENTRY; MAX_CPUID_ENTRIES],
        };
        // SAFETY: cpuid has capacity for count entries and the vCPU is live.
        if unsafe { ioctl(backend.vcpu.file.0, KVM_GET_CPUID2, &mut cpuid) } < 0 {
            return Err(KvmError::SystemCall);
        }
        cpuid.cet_capabilities()
    }

    fn extension(fd: &OwnedFd, capability: u32) -> c_int {
        // SAFETY: the descriptor is live and KVM_CHECK_EXTENSION takes an integer.
        unsafe { ioctl(fd.0, KVM_CHECK_EXTENSION, capability as c_ulong) }
    }

    /// Terminal registration observation. No vCPU, device, or other memory
    /// slot exists in this VM. Its fd is dropped before the backing goes away,
    /// including on failure of the second registration.
    pub fn observe_readonly_views(&self, release: &[u8; 64], payload: &[u8; 64]) -> Result<(), KvmError> {
        #[repr(align(4096))]
        struct ObservationPage([u8; 4096]);
        let mut page = ObservationPage([0; 4096]);
        page.0[..64].copy_from_slice(release);
        page.0[64..128].copy_from_slice(payload);
        let vm = self.create_vm()?;
        for (fd, cap, minimum) in [(&self.file, KVM_CAP_READONLY_MEM, 1),
            (&vm.file, KVM_CAP_X86_SMM, 1), (&self.file, KVM_CAP_MULTI_ADDRESS_SPACE, 2)] {
            if Self::extension(fd, cap) < minimum { return Err(KvmError::UnsupportedCapability(cap)); }
        }
        let normal = KvmMemoryRegion::new(0, 0x100000, PAGE_SIZE, page.0.as_ptr() as u64, true)?;
        vm.register_memory(normal)?;
        vm.register_memory(normal.readonly_smm_view()?)?;
        drop(vm);
        core::hint::black_box(&page);
        Ok(())
    }

    pub fn open() -> Result<Self, KvmError> {
        let file = unsafe { open(c"/dev/kvm".as_ptr(), O_RDWR | O_CLOEXEC) };
        if file < 0 {
            return Err(KvmError::SystemCall);
        }
        let file = OwnedFd(file);
        if unsafe { ioctl(file.0, KVM_GET_API_VERSION, 0 as c_ulong) } != KVM_API_VERSION {
            return Err(KvmError::ApiVersion);
        }
        let user_memory =
            Self::extension(&file, KVM_CAP_USER_MEMORY);
        let memory_slots =
            Self::extension(&file, KVM_CAP_NR_MEMSLOTS);
        validate_capabilities(user_memory, memory_slots)?;
        let run_bytes = unsafe { ioctl(file.0, KVM_GET_VCPU_MMAP_SIZE, 0 as c_ulong) };
        if run_bytes < 0 {
            return Err(KvmError::SystemCall);
        }
        if run_bytes < MIN_RUN_BYTES as c_int || run_bytes as usize > MAX_RUN_BYTES {
            return Err(KvmError::InvalidRunSize(run_bytes));
        }
        let mut cpuid = KvmCpuidSet {
            count: MAX_CPUID_ENTRIES as u32,
            padding: 0,
            entries: [EMPTY_CPUID_ENTRY; MAX_CPUID_ENTRIES],
        };
        if unsafe { ioctl(file.0, KVM_GET_SUPPORTED_CPUID, &mut cpuid) } < 0
            || cpuid.count == 0
            || cpuid.count as usize > MAX_CPUID_ENTRIES
        {
            return Err(KvmError::SystemCall);
        }
        Ok(Self {
            file,
            run_bytes: run_bytes as usize,
            cpuid,
        })
    }

    pub(crate) fn create_vm(&self) -> Result<KvmVm, KvmError> {
        let file = unsafe { ioctl(self.file.0, KVM_CREATE_VM, 0 as c_ulong) };
        if file < 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(KvmVm {
            file: OwnedFd(file),
            run_bytes: self.run_bytes,
            reserved_tseg: None,
            stopped_image: None,
        })
    }

    pub(crate) fn create_backend<const N: usize>(
        &self,
        vcpu_id: u32,
    ) -> Result<KvmBackend<N>, KvmError> {
        self.backend_with_vm(self.create_vm()?, vcpu_id)
    }

    fn backend_with_vm<const N: usize>(&self, vm: KvmVm, vcpu_id: u32) -> Result<KvmBackend<N>, KvmError> {
        let cpuid = self.virtual_cpuid(vcpu_id, 1)?;
        let vcpu = vm.create_vcpu(vcpu_id)?;
        // KVM validates long-mode register state against the guest CPUID,
        // including its physical address width, even without an IRQ chip.
        vcpu.set_cpuid(&cpuid)?;
        Ok(KvmBackend {
            vcpu,
            secondary: None,
            memory: KvmGuestMemory::new(),
            vm,
            vcpu_id,
            mapping_poisoned: false,
        })
    }

    pub(crate) fn create_apic_backend<const N: usize>(
        &self,
        vcpu_id: u32,
    ) -> Result<KvmBackend<N>, KvmError> {
        let vm = self.create_vm()?;
        vm.create_irqchip()?;
        let vcpu = vm.create_vcpu(vcpu_id)?;
        vcpu.set_cpuid(&self.virtual_cpuid(vcpu_id, 1)?)?;
        Ok(KvmBackend {
            vcpu,
            secondary: None,
            memory: KvmGuestMemory::new(),
            vm,
            vcpu_id,
            mapping_poisoned: false,
        })
    }

    pub(crate) fn create_smp_backend<const N: usize>(&self) -> Result<KvmBackend<N>, KvmError> {
        let vm = self.create_vm()?;
        vm.create_irqchip()?;
        let vcpu = vm.create_vcpu(0)?;
        vcpu.set_cpuid(&self.virtual_cpuid(0, 2)?)?;
        let secondary = vm.create_vcpu(1)?;
        secondary.set_cpuid(&self.virtual_cpuid(1, 2)?)?;
        secondary.set_uninitialized()?;
        let bootstrap_id = vcpu.lapic_id()?;
        let application_id = secondary.lapic_id()?;
        let application_state = secondary.mp_state()?;
        mrml_runtime::mrml_println!(
            "KVM_SMP_SETUP bsp_apic={} ap_apic={} ap_state={}",
            bootstrap_id,
            application_id,
            application_state
        );
        if bootstrap_id != 0
            || application_id != 1
            || application_state != KVM_MP_STATE_UNINITIALIZED
        {
            return Err(KvmError::InvalidVcpu);
        }
        Ok(KvmBackend {
            vcpu,
            secondary: Some(secondary),
            memory: KvmGuestMemory::new(),
            vm,
            vcpu_id: 0,
            mapping_poisoned: false,
        })
    }
}

fn validate_capabilities(user_memory: c_int, memory_slots: c_int) -> Result<(), KvmError> {
    if user_memory <= 0 {
        return Err(KvmError::UnsupportedCapability(KVM_CAP_USER_MEMORY));
    }
    if memory_slots < REQUIRED_MEMORY_SLOTS {
        return Err(KvmError::InsufficientMemorySlots(memory_slots));
    }
    Ok(())
}

pub(crate) struct KvmVm {
    file: OwnedFd,
    run_bytes: usize,
    // Fields drop in declaration order: the VM fd closes before its backing.
    reserved_tseg: Option<(KvmMemoryRegion, HostRegion)>,
    stopped_image: Option<stopped_service_pair::RegisteredImage>,
}

impl KvmVm {
    pub(crate) fn create_irqchip(&self) -> Result<(), KvmError> {
        if unsafe { ioctl(self.file.0, KVM_CREATE_IRQCHIP, 0 as c_ulong) } < 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(())
    }

    pub(crate) fn register_memory(&self, region: KvmMemoryRegion) -> Result<(), KvmError> {
        if self.reserved_tseg.as_ref().is_some_and(|(smm, _)| region.conflicts_with_reservation(*smm))
            || self.stopped_image.as_ref().is_some_and(|image| image.conflicts(region))
        {
            return Err(KvmError::MemoryOverlap);
        }
        let encoded = region.encode();
        if unsafe { ioctl(self.file.0, KVM_SET_USER_MEMORY_REGION, encoded.as_ptr()) } < 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(())
    }

    fn stopped_vcpu_fd(&self, id: u32) -> Result<OwnedFd, KvmError> {
        if self.stopped_image.is_some() {
            return Err(KvmError::InvalidVcpu);
        }
        // SAFETY: CREATE_VCPU on this live VM takes the numeric vCPU index and returns an owned fd.
        let file = unsafe { ioctl(self.file.0, KVM_CREATE_VCPU, id as c_ulong) };
        if file < 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(OwnedFd(file))
    }

    pub(crate) fn create_vcpu(&self, id: u32) -> Result<KvmVcpu, KvmError> {
        let file = self.stopped_vcpu_fd(id)?;
        let run = unsafe {
            mmap(
                core::ptr::null_mut(),
                self.run_bytes,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                file.0,
                0,
            )
        };
        if run == MAP_FAILED {
            return Err(KvmError::SystemCall);
        }
        let run = NonNull::new(run.cast()).ok_or(KvmError::SystemCall)?;
        Ok(KvmVcpu {
            file,
            run,
            run_bytes: self.run_bytes,
            pending_io_read: None,
            pending_mmio_write: None,
        })
    }
}

pub(crate) struct KvmVcpu {
    file: OwnedFd,
    run: NonNull<u8>,
    run_bytes: usize,
    pending_io_read: Option<(u16, u8)>,
    pending_mmio_write: Option<(u64, u8, u64)>,
}

// SAFETY: the descriptor and run mapping have one owner. Moving them to a
// single runner thread creates no aliases, and VM setup is complete first.
unsafe impl Send for KvmVcpu {}

#[derive(Clone, Copy)]
struct KvmRunCancellation(NonNull<u8>);

// SAFETY: KVM defines byte one of the shared run page as `immediate_exit`, an
// asynchronously writable cancellation byte. This handle exposes only it.
unsafe impl Send for KvmRunCancellation {}
unsafe impl Sync for KvmRunCancellation {}

impl KvmRunCancellation {
    fn request(self) {
        unsafe { self.0.as_ptr().add(1).write_volatile(1) };
    }

    fn request_and_kick(self, thread: usize) -> Result<(), KvmError> {
        // Re-validate the process-wide disposition at the final send boundary.
        // This makes every present and future kick caller fail closed even if
        // it bypasses a higher-level run setup check.
        install_kvm_kick_signal()?;
        self.request();
        if unsafe { pthread_kill(thread, KVM_KICK_SIGNAL) } != 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(())
    }

    fn clear(self) {
        unsafe { self.0.as_ptr().add(1).write_volatile(0) };
    }
}

impl KvmVcpu {
    fn set_reset_pat(&self) -> Result<(), KvmError> {
        let configured = KvmMsrsOne::pat(RESET_PAT);
        let set = unsafe { ioctl(self.file.0, KVM_SET_MSRS, &configured) };
        if set < 0 {
            return Err(KvmError::SystemCall);
        }
        if set != 1 {
            return Err(KvmError::InvalidRegisterState);
        }
        let mut observed = KvmMsrsOne::pat(0);
        let get = unsafe { ioctl(self.file.0, KVM_GET_MSRS, &mut observed) };
        if get < 0 {
            return Err(KvmError::SystemCall);
        }
        if get != 1
            || observed.count != 1
            || observed.padding != 0
            || observed.entries[0].index != IA32_PAT
            || observed.entries[0].reserved != 0
            || observed.entries[0].data != RESET_PAT
        {
            return Err(KvmError::InvalidRegisterState);
        }
        Ok(())
    }

    fn configure_reset_vector(&mut self) -> Result<(), KvmError> {
        let mut special = KvmSpecialRegisters::zeroed();
        if unsafe { ioctl(self.file.0, KVM_GET_SREGS, &mut special) } < 0 {
            return Err(KvmError::SystemCall);
        }
        special.cs = KvmSegment::reset_code();
        if unsafe { ioctl(self.file.0, KVM_SET_SREGS, &special) } < 0 {
            return Err(KvmError::SystemCall);
        }
        let registers = KvmRegisters::initial(0xfff0, 0, 0, 0, 0, 0);
        if unsafe { ioctl(self.file.0, KVM_SET_REGS, &registers) } < 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(())
    }

    fn reload_exact_page_table_root(&mut self, expected: u64) -> Result<(), KvmError> {
        const CR4_PCIDE: u64 = 1 << 17;
        if self.pending_io_read.is_some()
            || self.pending_mmio_write.is_some()
            || !expected.is_multiple_of(PAGE_SIZE)
        {
            return Err(KvmError::InvalidRegisterState);
        }
        let mut special = KvmSpecialRegisters::zeroed();
        if unsafe { ioctl(self.file.0, KVM_GET_SREGS, &mut special) } < 0 {
            return Err(KvmError::SystemCall);
        }
        if special.cr3 != expected || special.cr4 & CR4_PCIDE != 0 {
            return Err(KvmError::InvalidRegisterState);
        }
        if unsafe { ioctl(self.file.0, KVM_SET_SREGS, &special) } < 0 {
            return Err(KvmError::SystemCall);
        }
        let mut observed = KvmSpecialRegisters::zeroed();
        if unsafe { ioctl(self.file.0, KVM_GET_SREGS, &mut observed) } < 0 {
            return Err(KvmError::SystemCall);
        }
        if observed.cr3 != expected || observed.cr4 & CR4_PCIDE != 0 {
            return Err(KvmError::InvalidRegisterState);
        }
        Ok(())
    }

    fn lapic_id(&self) -> Result<u8, KvmError> {
        let mut state = KvmLapicState {
            registers: [0; 1024],
        };
        if unsafe { ioctl(self.file.0, KVM_GET_LAPIC, &mut state) } < 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(state.registers[0x23])
    }

    fn mp_state(&self) -> Result<u32, KvmError> {
        let mut state = KvmMpState { state: 0 };
        if unsafe { ioctl(self.file.0, KVM_GET_MP_STATE, &mut state) } < 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(state.state)
    }
    fn set_uninitialized(&self) -> Result<(), KvmError> {
        let state = KvmMpState {
            state: KVM_MP_STATE_UNINITIALIZED,
        };
        if unsafe { ioctl(self.file.0, KVM_SET_MP_STATE, &state) } < 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(())
    }
    fn cancellation(&self) -> KvmRunCancellation {
        KvmRunCancellation(self.run)
    }
    fn set_cpuid(&self, cpuid: &KvmCpuidSet) -> Result<(), KvmError> {
        if cpuid.count == 0 || cpuid.count as usize > MAX_CPUID_ENTRIES {
            return Err(KvmError::InvalidRegisterState);
        }
        if unsafe { ioctl(self.file.0, KVM_SET_CPUID2, cpuid) } < 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(())
    }

    pub(crate) fn run(&mut self) -> Result<VmExit, KvmError> {
        if self.pending_io_read.is_some() || self.pending_mmio_write.is_some() {
            return Err(KvmError::InvalidRegisterState);
        }
        if unsafe { ioctl(self.file.0, KVM_RUN, 0 as c_ulong) } < 0 {
            return Err(KvmError::SystemCall);
        }
        let bytes = unsafe { slice::from_raw_parts(self.run.as_ptr(), self.run_bytes) };
        let exit = decode_run_page(bytes)?;
        if let VmExit::Io {
            port,
            size,
            write: false,
            ..
        } = exit
        {
            self.pending_io_read = Some((port, size));
        } else if let VmExit::Mmio {
            guest_address,
            size,
            write: true,
            value,
        } = exit
        {
            self.pending_mmio_write = Some((guest_address, size, value));
        }
        Ok(exit)
    }

    fn run_with_deadline(&mut self, maximum_micros: u32) -> Result<VmDeadlineOutcome, KvmError> {
        if maximum_micros == 0 {
            return Err(KvmError::InvalidDeadline);
        }
        if self.pending_io_read.is_some() || self.pending_mmio_write.is_some() {
            return Err(KvmError::InvalidRegisterState);
        }
        install_kvm_kick_signal()?;
        if !kvm_kick_signal_unblocked() {
            return Err(KvmError::SystemCall);
        }
        const ARMED: u8 = 0;
        const RETURNED: u8 = 1;
        const EXPIRED: u8 = 2;
        const CANCEL_FAILED: u8 = 3;
        let phase = mrml_runtime::Shared::new(AtomicU8::new(ARMED));
        let retired = mrml_runtime::Shared::new(AtomicBool::new(false));
        let worker_phase = phase.clone();
        let worker_retired = retired.clone();
        let cancellation = self.cancellation();
        let runner_thread = unsafe { pthread_self() };
        let watchdog = mrml_runtime::spawn_joinable(move || {
            let started = mrml_runtime::Instant::now();
            loop {
                if worker_phase.load(Ordering::Acquire) != ARMED {
                    break;
                }
                if started.elapsed() >= Duration::from_micros(u64::from(maximum_micros)) {
                    if worker_phase
                        .compare_exchange(ARMED, EXPIRED, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                        && cancellation.request_and_kick(runner_thread).is_err()
                    {
                        worker_phase.store(CANCEL_FAILED, Ordering::Release);
                    }
                    break;
                }
                mrml_runtime::yield_now();
            }
            worker_retired.store(true, Ordering::Release);
        })
        .map_err(|_| KvmError::SystemCall)?;

        let result = self.run();
        let _ = phase.compare_exchange(ARMED, RETURNED, Ordering::AcqRel, Ordering::Acquire);
        if !watchdog.join() {
            return Err(KvmError::SystemCall);
        }
        debug_assert!(retired.load(Ordering::Acquire));
        cancellation.clear();
        match phase.load(Ordering::Acquire) {
            RETURNED => result.map(VmDeadlineOutcome::Exit),
            EXPIRED => Ok(VmDeadlineOutcome::Expired),
            CANCEL_FAILED => Err(KvmError::SystemCall),
            _ => Err(KvmError::InvalidRegisterState),
        }
    }

    fn complete_mmio_write(
        &mut self,
        guest_address: u64,
        size: u8,
        value: u64,
    ) -> Result<(), KvmError> {
        if self.pending_mmio_write != Some((guest_address, size, value)) {
            return Err(KvmError::InvalidRegisterState);
        }
        let bytes = unsafe { slice::from_raw_parts(self.run.as_ptr(), self.run_bytes) };
        if decode_run_page(bytes)?
            != (VmExit::Mmio {
                guest_address,
                size,
                write: true,
                value,
            })
        {
            return Err(KvmError::InvalidRegisterState);
        }
        self.pending_mmio_write = None;
        Ok(())
    }

    fn complete_io_read(&mut self, port: u16, size: u8, value: u32) -> Result<(), KvmError> {
        if self.pending_io_read != Some((port, size)) {
            return Err(KvmError::InvalidRegisterState);
        }
        let bytes = unsafe { slice::from_raw_parts_mut(self.run.as_ptr(), self.run_bytes) };
        complete_io_read(bytes, port, size, value)?;
        self.pending_io_read = None;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn configure_long_mode_entry(
        &mut self,
        entry: u64,
        stack: u64,
        cr3: u64,
        argument0: u64,
        argument1: u64,
        argument2: u64,
        argument3: u64,
    ) -> Result<(), KvmError> {
        if !canonical(entry) || !canonical(stack) || !cr3.is_multiple_of(PAGE_SIZE) {
            return Err(KvmError::InvalidRegisterState);
        }
        let mut special = KvmSpecialRegisters::zeroed();
        if unsafe { ioctl(self.file.0, KVM_GET_SREGS, &mut special) } < 0 {
            return Err(KvmError::SystemCall);
        }
        special.cs = KvmSegment::code64();
        let data = KvmSegment::data64();
        special.ds = data;
        special.es = data;
        special.fs = data;
        special.gs = data;
        special.ss = data;
        special.cr0 |= (1 << 0) | (1 << 5) | (1 << 16) | (1 << 31);
        special.cr3 = cr3;
        special.cr4 |= 1 << 5;
        special.efer |= (1 << 8) | (1 << 10) | (1 << 11);
        self.set_reset_pat()?;
        if unsafe { ioctl(self.file.0, KVM_SET_SREGS, &special) } < 0 {
            return Err(KvmError::SystemCall);
        }
        let registers =
            KvmRegisters::initial(entry, stack, argument0, argument1, argument2, argument3);
        if unsafe { ioctl(self.file.0, KVM_SET_REGS, &registers) } < 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(())
    }

    fn snapshot(&self) -> Result<KvmVcpuSnapshot, KvmError> {
        let mut registers = KvmRegisters::zeroed();
        if unsafe { ioctl(self.file.0, KVM_GET_REGS, &mut registers) } < 0 {
            return Err(KvmError::SystemCall);
        }
        let mut special = KvmSpecialRegisters::zeroed();
        if unsafe { ioctl(self.file.0, KVM_GET_SREGS, &mut special) } < 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(KvmVcpuSnapshot {
            instruction_pointer: registers.rip,
            stack_pointer: registers.rsp,
            flags: registers.rflags,
            fault_address: special.cr2,
            page_table_root: special.cr3,
            code_selector: special.cs.selector,
            gdt_base: special.gdt.base,
            gdt_limit: special.gdt.limit,
            idt_base: special.idt.base,
            idt_limit: special.idt.limit,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KvmVcpuSnapshot {
    instruction_pointer: u64,
    stack_pointer: u64,
    flags: u64,
    fault_address: u64,
    page_table_root: u64,
    code_selector: u16,
    gdt_base: u64,
    gdt_limit: u16,
    idt_base: u64,
    idt_limit: u16,
}

impl KvmVcpuSnapshot {
    pub const fn instruction_pointer(self) -> u64 {
        self.instruction_pointer
    }
    pub const fn stack_pointer(self) -> u64 {
        self.stack_pointer
    }
    pub const fn flags(self) -> u64 {
        self.flags
    }
    pub const fn fault_address(self) -> u64 {
        self.fault_address
    }
    pub const fn page_table_root(self) -> u64 {
        self.page_table_root
    }
    pub const fn code_selector(self) -> u16 {
        self.code_selector
    }
    pub const fn gdt_base(self) -> u64 {
        self.gdt_base
    }
    pub const fn gdt_limit(self) -> u16 {
        self.gdt_limit
    }
    pub const fn idt_base(self) -> u64 {
        self.idt_base
    }
    pub const fn idt_limit(self) -> u16 {
        self.idt_limit
    }
}

#[repr(C)]
struct KvmRegisters {
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    rsp: u64,
    rbp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rflags: u64,
}

impl KvmRegisters {
    const fn zeroed() -> Self {
        Self::initial(0, 0, 0, 0, 0, 0)
    }
    const fn initial(
        entry: u64,
        stack: u64,
        argument0: u64,
        argument1: u64,
        argument2: u64,
        argument3: u64,
    ) -> Self {
        Self {
            rax: 0,
            rbx: 0,
            rcx: argument0,
            rdx: argument1,
            rsi: 0,
            rdi: 0,
            rsp: stack,
            rbp: 0,
            r8: argument2,
            r9: argument3,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip: entry,
            rflags: 2,
        }
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
struct KvmSegment {
    base: u64,
    limit: u32,
    selector: u16,
    kind: u8,
    present: u8,
    dpl: u8,
    default_operand: u8,
    system: u8,
    long: u8,
    granularity: u8,
    available: u8,
    unusable: u8,
    padding: u8,
}

impl KvmSegment {
    const fn reset_code() -> Self {
        Self {
            base: 0xffff_0000,
            limit: 0xffff,
            selector: 0xf000,
            kind: 11,
            present: 1,
            dpl: 0,
            default_operand: 0,
            system: 1,
            long: 0,
            granularity: 0,
            available: 0,
            unusable: 0,
            padding: 0,
        }
    }

    const fn code64() -> Self {
        Self {
            base: 0,
            limit: u32::MAX,
            selector: 8,
            kind: 11,
            present: 1,
            dpl: 0,
            default_operand: 0,
            system: 1,
            long: 1,
            granularity: 1,
            available: 0,
            unusable: 0,
            padding: 0,
        }
    }
    const fn data64() -> Self {
        Self {
            base: 0,
            limit: u32::MAX,
            selector: 16,
            kind: 3,
            present: 1,
            dpl: 0,
            default_operand: 1,
            system: 1,
            long: 0,
            granularity: 1,
            available: 0,
            unusable: 0,
            padding: 0,
        }
    }
    const fn zeroed() -> Self {
        Self {
            base: 0,
            limit: 0,
            selector: 0,
            kind: 0,
            present: 0,
            dpl: 0,
            default_operand: 0,
            system: 0,
            long: 0,
            granularity: 0,
            available: 0,
            unusable: 0,
            padding: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirmwareProbeLayout {
    firmware_base: u64,
    firmware_bytes: u64,
    reset_vector: u64,
}

impl FirmwareProbeLayout {
    pub const fn new(bytes: usize) -> Option<Self> {
        if bytes == 0 || bytes > 16 * 1024 * 1024 || bytes % PAGE_SIZE as usize != 0 {
            return None;
        }
        let firmware_bytes = bytes as u64;
        Some(Self {
            firmware_base: FIRMWARE_TOP - firmware_bytes,
            firmware_bytes,
            reset_vector: FIRMWARE_TOP - 16,
        })
    }

    pub const fn firmware_base(self) -> u64 {
        self.firmware_base
    }
    pub const fn firmware_bytes(self) -> u64 {
        self.firmware_bytes
    }
    pub const fn reset_vector(self) -> u64 {
        self.reset_vector
    }
}

enum FirmwareProbeStop {
    BeforeRun,
    First(VmExit),
    Unavailable,
}

pub struct PreparedKvmFirmware {
    backend: KvmBackend<2>,
    layout: FirmwareProbeLayout,
    stop: FirmwareProbeStop,
}

/// A read-only borrow of the probe whose sole BSP produced this first exit.
/// It carries no loader measurement or authority to act on another VM.
pub struct FirmwareFirstStop<'vm> {
    owner: &'vm PreparedKvmFirmware,
    exit: VmExit,
    registers: KvmVcpuSnapshot,
}

impl FirmwareFirstStop<'_> {
    pub fn exit(&self) -> VmExit { self.exit }
    pub fn registers(&self) -> KvmVcpuSnapshot { self.registers }

    /// Read only the fixed reset-vector page of the monitor-owned firmware.
    /// The saved RIP can describe post-instruction state; it does not select
    /// this address or establish which instruction caused the exit.
    pub fn read_reset_page(&self, page: &mut [u8; 4096]) -> Result<(), KvmError> {
        let address = self.owner.layout.reset_vector() & !(PAGE_SIZE - 1);
        let memory = &self.owner.backend.memory;
        let (region, _) = memory.locate(address, page.len())?;
        if !region.owned || !region.readonly
            || region.guest_address != self.owner.layout.firmware_base()
            || region.bytes as u64 != self.owner.layout.firmware_bytes() {
            return Err(KvmError::InvalidMapping);
        }
        memory.read(address, page)
    }
}

impl PreparedKvmFirmware {
    pub const fn layout(&self) -> FirmwareProbeLayout {
        self.layout
    }
    pub fn run(&mut self) -> Result<VmExit, KvmError> {
        let first = matches!(self.stop, FirmwareProbeStop::BeforeRun);
        self.stop = FirmwareProbeStop::Unavailable;
        let exit = self.backend.vcpu.run()?;
        if first {
            self.stop = FirmwareProbeStop::First(exit);
        }
        Ok(exit)
    }
    pub fn snapshot(&self) -> Result<KvmVcpuSnapshot, KvmError> {
        self.backend.snapshot()
    }

    pub fn first_output_stop(&self) -> Result<FirmwareFirstStop<'_>, KvmError> {
        let FirmwareProbeStop::First(exit @ VmExit::Io { write: true, .. }) = self.stop else {
            return Err(KvmError::InvalidRegisterState);
        };
        if self.backend.vcpu_id != 0 || self.backend.secondary.is_some() || self.backend.mapping_poisoned {
            return Err(KvmError::InvalidRegisterState);
        }
        Ok(FirmwareFirstStop { owner: self, exit, registers: self.snapshot()? })
    }
}

#[repr(C)]
struct KvmDescriptorTable {
    base: u64,
    limit: u16,
    padding: [u16; 3],
}

impl KvmDescriptorTable {
    const fn zeroed() -> Self {
        Self {
            base: 0,
            limit: 0,
            padding: [0; 3],
        }
    }
}

#[repr(C)]
struct KvmSpecialRegisters {
    cs: KvmSegment,
    ds: KvmSegment,
    es: KvmSegment,
    fs: KvmSegment,
    gs: KvmSegment,
    ss: KvmSegment,
    tr: KvmSegment,
    ldt: KvmSegment,
    gdt: KvmDescriptorTable,
    idt: KvmDescriptorTable,
    cr0: u64,
    cr2: u64,
    cr3: u64,
    cr4: u64,
    cr8: u64,
    efer: u64,
    apic_base: u64,
    interrupt_bitmap: [u64; 4],
}

impl KvmSpecialRegisters {
    const fn zeroed() -> Self {
        Self {
            cs: KvmSegment::zeroed(),
            ds: KvmSegment::zeroed(),
            es: KvmSegment::zeroed(),
            fs: KvmSegment::zeroed(),
            gs: KvmSegment::zeroed(),
            ss: KvmSegment::zeroed(),
            tr: KvmSegment::zeroed(),
            ldt: KvmSegment::zeroed(),
            gdt: KvmDescriptorTable::zeroed(),
            idt: KvmDescriptorTable::zeroed(),
            cr0: 0,
            cr2: 0,
            cr3: 0,
            cr4: 0,
            cr8: 0,
            efer: 0,
            apic_base: 0,
            interrupt_bitmap: [0; 4],
        }
    }
}

const fn canonical(address: u64) -> bool {
    ((address << 16) as i64 >> 16) as u64 == address
}

impl Drop for KvmVcpu {
    fn drop(&mut self) {
        unsafe {
            munmap(self.run.as_ptr().cast(), self.run_bytes);
        }
    }
}

struct HostRegion {
    slot: u32,
    guest_address: u64,
    bytes: usize,
    host: NonNull<u8>,
    readonly: bool,
    owned: bool,
}

impl HostRegion {
    fn allocate(
        slot: u32,
        guest_address: u64,
        bytes: usize,
        readonly: bool,
    ) -> Result<Self, KvmError> {
        let bytes_u64 = u64::try_from(bytes).map_err(|_| KvmError::MemoryOverflow)?;
        KvmMemoryRegion::new(slot, guest_address, bytes_u64, PAGE_SIZE, readonly)?;
        let host = unsafe {
            mmap(
                core::ptr::null_mut(),
                bytes,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if host == MAP_FAILED {
            return Err(KvmError::SystemCall);
        }
        Ok(Self {
            slot,
            guest_address,
            bytes,
            host: NonNull::new(host.cast()).ok_or(KvmError::SystemCall)?,
            readonly,
            owned: true,
        })
    }

    fn external(
        slot: u32,
        guest_address: u64,
        host: NonNull<u8>,
        readonly: bool,
    ) -> Result<Self, KvmError> {
        if !(host.as_ptr() as usize).is_multiple_of(PAGE_SIZE as usize) {
            return Err(KvmError::UnalignedMemory);
        }
        KvmMemoryRegion::new(
            slot,
            guest_address,
            PAGE_SIZE,
            host.as_ptr() as u64,
            readonly,
        )?;
        Ok(Self {
            slot,
            guest_address,
            bytes: PAGE_SIZE as usize,
            host,
            readonly,
            owned: false,
        })
    }

    fn end(&self) -> u64 {
        self.guest_address + self.bytes as u64
    }
}

impl Drop for HostRegion {
    fn drop(&mut self) {
        if self.owned {
            unsafe {
                munmap(self.host.as_ptr().cast(), self.bytes);
            }
        }
    }
}

pub(crate) struct KvmPeerHostPage {
    host: NonNull<u8>,
}

impl KvmPeerHostPage {
    pub(crate) fn allocate() -> Result<Self, KvmError> {
        let host = unsafe {
            mmap(
                core::ptr::null_mut(),
                PAGE_SIZE as usize,
                PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if host == MAP_FAILED {
            return Err(KvmError::SystemCall);
        }
        let host = NonNull::new(host.cast()).ok_or(KvmError::SystemCall)?;
        unsafe {
            core::ptr::write_bytes(host.as_ptr(), 0, PAGE_SIZE as usize);
        }
        Ok(Self { host })
    }

    pub(crate) const fn host(&self) -> NonNull<u8> {
        self.host
    }
}

impl Drop for KvmPeerHostPage {
    fn drop(&mut self) {
        unsafe {
            munmap(self.host.as_ptr().cast(), PAGE_SIZE as usize);
        }
    }
}

pub struct KvmGuestMemory<const N: usize> {
    regions: [Option<HostRegion>; N],
    count: usize,
}

impl<const N: usize> KvmGuestMemory<N> {
    pub const fn new() -> Self {
        Self {
            regions: [const { None }; N],
            count: 0,
        }
    }

    fn allocate(
        &mut self,
        guest_address: u64,
        bytes: usize,
        readonly: bool,
    ) -> Result<(u32, u64), KvmError> {
        if self.count == N || self.count >= crate::MAX_KVM_MEMORY_SLOTS as usize {
            return Err(KvmError::MemoryTableFull);
        }
        let slot = self
            .regions
            .iter()
            .position(Option::is_none)
            .ok_or(KvmError::MemoryTableFull)?;
        let region = HostRegion::allocate(slot as u32, guest_address, bytes, readonly)?;
        if self
            .regions
            .iter()
            .flatten()
            .any(|existing| guest_address < existing.end() && existing.guest_address < region.end())
        {
            return Err(KvmError::MemoryOverlap);
        }
        let host = region.host.as_ptr() as u64;
        self.regions[slot] = Some(region);
        self.count += 1;
        Ok((slot as u32, host))
    }

    fn remove_slot(&mut self, slot: u32) -> Result<HostRegion, KvmError> {
        let region = self
            .regions
            .get_mut(slot as usize)
            .and_then(Option::take)
            .ok_or(KvmError::UnmappedMemory)?;
        self.count -= 1;
        Ok(region)
    }

    fn insert_external_peer_page(
        &mut self,
        guest_address: u64,
        host: NonNull<u8>,
    ) -> Result<u32, KvmError> {
        if self.count == N || self.count >= crate::MAX_KVM_MEMORY_SLOTS as usize {
            return Err(KvmError::MemoryTableFull);
        }
        let slot = self
            .regions
            .iter()
            .position(Option::is_none)
            .ok_or(KvmError::MemoryTableFull)?;
        let region = HostRegion::external(slot as u32, guest_address, host, false)?;
        if self
            .regions
            .iter()
            .flatten()
            .any(|existing| guest_address < existing.end() && existing.guest_address < region.end())
        {
            return Err(KvmError::MemoryOverlap);
        }
        self.regions[slot] = Some(region);
        self.count += 1;
        Ok(slot as u32)
    }

    fn exact_external_peer_slot(
        &self,
        guest_address: u64,
        host: NonNull<u8>,
    ) -> Result<u32, KvmError> {
        self.regions
            .iter()
            .flatten()
            .find(|region| {
                !region.owned
                    && region.guest_address == guest_address
                    && region.bytes as u64 == PAGE_SIZE
                    && region.host == host
            })
            .map(|region| region.slot)
            .ok_or(KvmError::UnmappedMemory)
    }

    fn exact_slot(&self, guest_address: u64, bytes: u64) -> Result<u32, KvmError> {
        self.regions
            .iter()
            .flatten()
            .find(|region| region.guest_address == guest_address && region.bytes as u64 == bytes)
            .map(|region| region.slot)
            .ok_or(KvmError::UnmappedMemory)
    }

    pub fn read(&self, guest_address: u64, output: &mut [u8]) -> Result<(), KvmError> {
        let (region, offset) = self.locate(guest_address, output.len())?;
        unsafe {
            core::ptr::copy_nonoverlapping(
                region.host.as_ptr().add(offset),
                output.as_mut_ptr(),
                output.len(),
            )
        };
        Ok(())
    }

    pub fn write(&mut self, guest_address: u64, input: &[u8]) -> Result<(), KvmError> {
        let (region, offset) = self.locate(guest_address, input.len())?;
        if region.readonly {
            return Err(KvmError::ReadOnlyMemory);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                input.as_ptr(),
                region.host.as_ptr().add(offset),
                input.len(),
            )
        };
        Ok(())
    }

    /// Writes through the host-owned backing even when KVM denies guest writes
    /// to the slot. Callers must hold the isolated service authority for the
    /// target shared-memory protocol.
    pub(crate) fn write_service(
        &mut self,
        guest_address: u64,
        input: &[u8],
    ) -> Result<(), KvmError> {
        let (region, offset) = self.locate(guest_address, input.len())?;
        unsafe {
            core::ptr::copy_nonoverlapping(
                input.as_ptr(),
                region.host.as_ptr().add(offset),
                input.len(),
            )
        };
        Ok(())
    }

    pub fn load_verified_executable(
        &mut self,
        executable: &VerifiedExecutable<'_>,
        guest_physical_base: u64,
        virtual_base: u64,
    ) -> Result<KvmLoadedImage, KvmError> {
        self.load_pe(executable.image(), guest_physical_base, virtual_base)
    }

    pub fn load_boot_handoff(
        &mut self,
        encoded: &[u8],
        guest_physical_address: u64,
    ) -> Result<KvmLoadedHandoff, KvmError> {
        if !guest_physical_address.is_multiple_of(PAGE_SIZE) {
            return Err(KvmError::UnalignedMemory);
        }
        BootHandoff::decode(encoded, |_| {}).map_err(KvmError::Handoff)?;
        let pages = (encoded.len() as u64)
            .checked_add(PAGE_SIZE - 1)
            .ok_or(KvmError::MemoryOverflow)?
            / PAGE_SIZE;
        let allocation_bytes = pages
            .checked_mul(PAGE_SIZE)
            .ok_or(KvmError::MemoryOverflow)?;
        let allocation_bytes =
            usize::try_from(allocation_bytes).map_err(|_| KvmError::MemoryOverflow)?;
        let (host, offset, readonly) = {
            let (region, offset) = self.locate(guest_physical_address, allocation_bytes)?;
            (region.host, offset, region.readonly)
        };
        if readonly {
            return Err(KvmError::ReadOnlyMemory);
        }
        let destination =
            unsafe { slice::from_raw_parts_mut(host.as_ptr().add(offset), allocation_bytes) };
        destination.fill(0);
        destination[..encoded.len()].copy_from_slice(encoded);
        Ok(KvmLoadedHandoff {
            physical_address: guest_physical_address,
            bytes: encoded.len() as u32,
            pages: pages as u32,
        })
    }

    fn load_pe(
        &mut self,
        image: &PeImage<'_>,
        guest_physical_base: u64,
        virtual_base: u64,
    ) -> Result<KvmLoadedImage, KvmError> {
        let image_bytes = image.image_size() as usize;
        let (host, offset, readonly) = {
            let (region, offset) = self.locate(guest_physical_base, image_bytes)?;
            (region.host, offset, region.readonly)
        };
        if readonly {
            return Err(KvmError::ReadOnlyMemory);
        }
        let destination =
            unsafe { slice::from_raw_parts_mut(host.as_ptr().add(offset), image_bytes) };
        let entry = image
            .materialize_at(destination, virtual_base)
            .map_err(KvmError::Pe)?;
        Ok(KvmLoadedImage {
            entry,
            virtual_base,
            physical_base: guest_physical_base,
            image_bytes: image.image_size(),
        })
    }

    fn locate(&self, guest_address: u64, bytes: usize) -> Result<(&HostRegion, usize), KvmError> {
        if bytes == 0 {
            return Err(KvmError::UnmappedMemory);
        }
        let end = guest_address
            .checked_add(bytes as u64)
            .ok_or(KvmError::MemoryOverflow)?;
        let region = self
            .regions
            .iter()
            .flatten()
            .find(|region| guest_address >= region.guest_address && end <= region.end())
            .ok_or(KvmError::UnmappedMemory)?;
        Ok((region, (guest_address - region.guest_address) as usize))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KvmLoadedImage {
    entry: u64,
    virtual_base: u64,
    physical_base: u64,
    image_bytes: u32,
}

impl KvmLoadedImage {
    pub const fn entry(self) -> u64 {
        self.entry
    }
    pub const fn virtual_base(self) -> u64 {
        self.virtual_base
    }
    pub const fn physical_base(self) -> u64 {
        self.physical_base
    }
    pub const fn image_bytes(self) -> u32 {
        self.image_bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KvmLoadedHandoff {
    physical_address: u64,
    bytes: u32,
    pages: u32,
}

impl KvmLoadedHandoff {
    pub const fn physical_address(self) -> u64 {
        self.physical_address
    }
    pub const fn bytes(self) -> u32 {
        self.bytes
    }
    pub const fn pages(self) -> u32 {
        self.pages
    }
}

pub fn map_loaded_handoff<S: PageTableStore>(
    tables: &mut PageTableBuilder<S>,
    handoff: KvmLoadedHandoff,
    virtual_address: u64,
    user: bool,
) -> Result<(), KvmError> {
    let permissions = if user {
        PagePermissions::USER_READ
    } else {
        PagePermissions::KERNEL_READ
    };
    let mapping = Mapping::new(
        VirtAddr::new(virtual_address).map_err(|_| KvmError::InvalidMapping)?,
        PhysAddr::new(handoff.physical_address).map_err(|_| KvmError::InvalidMapping)?,
        handoff.pages as u64,
        permissions,
    )
    .map_err(|_| KvmError::InvalidMapping)?;
    tables.map(mapping).map_err(|_| KvmError::PageTable)
}

pub fn map_loaded_pe<S: PageTableStore>(
    tables: &mut PageTableBuilder<S>,
    executable: &VerifiedExecutable<'_>,
    loaded: KvmLoadedImage,
    user: bool,
) -> Result<(), KvmError> {
    map_pe(tables, executable.image(), loaded, user)
}

fn map_pe<S: PageTableStore>(
    tables: &mut PageTableBuilder<S>,
    image: &PeImage<'_>,
    loaded: KvmLoadedImage,
    user: bool,
) -> Result<(), KvmError> {
    if loaded.image_bytes != image.image_size() {
        return Err(KvmError::InvalidMapping);
    }
    let mut validated = AddressSpace::<{ MAX_PE_SECTIONS + 1 }>::new();
    for index in 0..image.load_region_count() {
        validated
            .map(pe_mapping(image, loaded, index, user)?)
            .map_err(|_| KvmError::InvalidMapping)?;
    }
    for index in 0..image.load_region_count() {
        tables
            .map(pe_mapping(image, loaded, index, user)?)
            .map_err(|_| KvmError::PageTable)?;
    }
    Ok(())
}

fn pe_mapping(
    image: &PeImage<'_>,
    loaded: KvmLoadedImage,
    index: usize,
    user: bool,
) -> Result<Mapping, KvmError> {
    let region = image.load_region(index).map_err(KvmError::Pe)?;
    let offset = region.virtual_address() as u64;
    let virtual_address = loaded
        .virtual_base
        .checked_add(offset)
        .ok_or(KvmError::InvalidMapping)?;
    let physical_address = loaded
        .physical_base
        .checked_add(offset)
        .ok_or(KvmError::InvalidMapping)?;
    let permissions = match (user, region.writable(), region.executable()) {
        (true, true, false) => PagePermissions::USER_READ_WRITE,
        (true, false, true) => PagePermissions::USER_READ_EXECUTE,
        (true, false, false) => PagePermissions::USER_READ,
        (false, true, false) => PagePermissions::KERNEL_READ_WRITE,
        (false, false, true) => PagePermissions::KERNEL_READ_EXECUTE,
        (false, false, false) => PagePermissions::KERNEL_READ,
        (_, true, true) => return Err(KvmError::InvalidMapping),
    };
    Mapping::new(
        VirtAddr::new(virtual_address).map_err(|_| KvmError::InvalidMapping)?,
        PhysAddr::new(physical_address).map_err(|_| KvmError::InvalidMapping)?,
        region.pages() as u64,
        permissions,
    )
    .map_err(|_| KvmError::InvalidMapping)
}

impl<const N: usize> Default for KvmGuestMemory<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Page-table frame arena inside an existing writable guest-RAM region.
/// Only frames returned by `allocate_zeroed` may subsequently be accessed.
pub struct KvmPageTableStore<'a, const N: usize> {
    memory: &'a mut KvmGuestMemory<N>,
    start: u64,
    next: u64,
    end: u64,
}

impl<'a, const N: usize> KvmPageTableStore<'a, N> {
    pub fn new(
        memory: &'a mut KvmGuestMemory<N>,
        guest_start: u64,
        pages: u64,
    ) -> Result<Self, KvmError> {
        if pages == 0 || !guest_start.is_multiple_of(PAGE_SIZE) {
            return Err(KvmError::UnalignedMemory);
        }
        let bytes = pages
            .checked_mul(PAGE_SIZE)
            .ok_or(KvmError::MemoryOverflow)?;
        let bytes_usize = usize::try_from(bytes).map_err(|_| KvmError::MemoryOverflow)?;
        let (region, _) = memory.locate(guest_start, bytes_usize)?;
        if region.readonly {
            return Err(KvmError::ReadOnlyMemory);
        }
        let end = guest_start
            .checked_add(bytes)
            .ok_or(KvmError::MemoryOverflow)?;
        Ok(Self {
            memory,
            start: guest_start,
            next: guest_start,
            end,
        })
    }

    /// Opens a fully constructed arena for bounded mutation of an existing
    /// root. Allocation is deliberately exhausted so a leaf-only operation
    /// can never overwrite or extend the established hierarchy.
    pub(crate) fn open_existing(
        memory: &'a mut KvmGuestMemory<N>,
        guest_start: u64,
        pages: u64,
    ) -> Result<Self, KvmError> {
        let mut store = Self::new(memory, guest_start, pages)?;
        store.next = store.end;
        Ok(store)
    }

    fn allocated_entry(&self, table: PhysAddr, index: usize) -> Result<u64, PageTableBuildError> {
        if index >= 512
            || table.get() < self.start
            || table.get() >= self.next
            || !table.get().is_multiple_of(PAGE_SIZE)
        {
            return Err(PageTableBuildError::Storage);
        }
        table
            .get()
            .checked_add((index as u64) * 8)
            .ok_or(PageTableBuildError::AddressOverflow)
    }

    pub(crate) const fn allocated_pages(&self) -> u64 {
        (self.next - self.start) / PAGE_SIZE
    }

    pub(crate) fn allocated_frame(&self, index: u64) -> Option<PhysAddr> {
        (index < self.allocated_pages())
            .then(|| self.start + index * PAGE_SIZE)
            .and_then(|address| PhysAddr::new(address).ok())
    }
}

impl<const N: usize> PageTableStore for KvmPageTableStore<'_, N> {
    fn allocate_zeroed(&mut self) -> Result<PhysAddr, PageTableBuildError> {
        let next = self
            .next
            .checked_add(PAGE_SIZE)
            .ok_or(PageTableBuildError::AddressOverflow)?;
        if next > self.end {
            return Err(PageTableBuildError::Storage);
        }
        let frame = PhysAddr::new(self.next).map_err(|_| PageTableBuildError::Storage)?;
        let zero = [0u8; PAGE_SIZE as usize];
        self.memory
            .write(self.next, &zero)
            .map_err(|_| PageTableBuildError::Storage)?;
        self.next = next;
        Ok(frame)
    }

    fn read(&self, table: PhysAddr, index: usize) -> Result<u64, PageTableBuildError> {
        let address = self.allocated_entry(table, index)?;
        let mut encoded = [0u8; 8];
        self.memory
            .read(address, &mut encoded)
            .map_err(|_| PageTableBuildError::Storage)?;
        Ok(u64::from_le_bytes(encoded))
    }

    fn write(
        &mut self,
        table: PhysAddr,
        index: usize,
        value: u64,
    ) -> Result<(), PageTableBuildError> {
        let address = self.allocated_entry(table, index)?;
        self.memory
            .write(address, &value.to_le_bytes())
            .map_err(|_| PageTableBuildError::Storage)
    }
}

pub(crate) struct KvmBackend<const N: usize, Cpu = KvmVcpu> {
    vcpu: Cpu,
    secondary: Option<KvmVcpu>,
    // Drop both vCPUs and the VM registration before freeing private slot RAM.
    vm: KvmVm,
    memory: KvmGuestMemory<N>,
    vcpu_id: u32,
    mapping_poisoned: bool,
}

impl<const N: usize> KvmBackend<N> {
    pub(crate) fn reload_exact_page_table_root(&mut self, expected: u64) -> Result<(), KvmError> {
        if self.mapping_poisoned || self.secondary.is_some() {
            return Err(KvmError::InvalidRegisterState);
        }
        self.vcpu.reload_exact_page_table_root(expected)
    }

    pub(crate) fn run_smp(&mut self) -> Result<(VmExit, VmExit), KvmError> {
        if self.mapping_poisoned {
            return Err(KvmError::MappingStateUncertain);
        }
        install_kvm_kick_signal()?;
        if !kvm_kick_signal_unblocked() {
            return Err(KvmError::SystemCall);
        }
        let application = self.secondary.take().ok_or(KvmError::InvalidVcpu)?;
        let cancellation = application.cancellation();
        let result = mrml_runtime::Shared::new(mrml_runtime::SpinMutex::new(None));
        let worker_result = result.clone();
        let application_owner =
            mrml_runtime::Shared::new(mrml_runtime::SpinMutex::new(Some(application)));
        let worker_application = application_owner.clone();
        let worker_thread = mrml_runtime::Shared::new(AtomicUsize::new(0));
        let published_thread = worker_thread.clone();
        let worker = match mrml_runtime::spawn_joinable(move || {
            let mut application = worker_application
                .lock()
                .take()
                .expect("KVM secondary owner missing at worker start");
            if install_kvm_kick_signal().is_err() || !kvm_kick_signal_unblocked() {
                *worker_result.lock() = Some(Err(KvmError::SystemCall));
                *worker_application.lock() = Some(application);
                return;
            }
            published_thread.store(unsafe { pthread_self() }, Ordering::Release);
            let deadline = mrml_runtime::Instant::now();
            let exit = loop {
                match application.mp_state() {
                    Ok(KVM_MP_STATE_UNINITIALIZED)
                        if deadline.elapsed() < Duration::from_secs(2) =>
                    {
                        mrml_runtime::yield_now();
                    }
                    Ok(KVM_MP_STATE_UNINITIALIZED) => break Err(KvmError::InvalidVcpu),
                    Ok(_) => {
                        let exit = loop {
                            let exit = match application.run() {
                                Ok(exit) => exit,
                                Err(error) => break Err(error),
                            };
                            if let VmExit::Io {
                                port: 0x00e9,
                                size: 1,
                                write: true,
                                value,
                            } = exit
                            {
                                mrml_runtime::mrml_println!("KVM_SMP_TRACE stage={:#04x}", value);
                                continue;
                            }
                            if matches!(
                                exit,
                                VmExit::Io {
                                    port: 0x4d5e | 0x4d60,
                                    size: 4,
                                    write: true,
                                    ..
                                }
                            ) {
                                continue;
                            }
                            break Ok(exit);
                        };
                        break exit;
                    }
                    Err(error) => break Err(error),
                }
            };
            *worker_result.lock() = Some(exit);
            *worker_application.lock() = Some(application);
        }) {
            Ok(worker) => worker,
            Err(_) => {
                self.secondary = application_owner.lock().take();
                return Err(KvmError::SystemCall);
            }
        };

        let bootstrap = loop {
            let exit = match self.vcpu.run() {
                Ok(exit) => exit,
                Err(error) => break Err(error),
            };
            if let VmExit::Io {
                port: 0x00e9,
                size: 1,
                write: true,
                value,
            } = exit
            {
                mrml_runtime::mrml_println!("KVM_SMP_TRACE stage={:#04x}", value);
                continue;
            }
            break Ok(exit);
        };
        let deadline = mrml_runtime::Instant::now();
        while result.lock().is_none() && deadline.elapsed() < Duration::from_secs(2) {
            mrml_runtime::yield_now();
        }
        let mut cancellation_error = None;
        if result.lock().is_none() || bootstrap.is_err() {
            let thread = worker_thread.load(Ordering::Acquire);
            if thread == 0 || cancellation.request_and_kick(thread).is_err() {
                self.mapping_poisoned = true;
                cancellation_error = Some(KvmError::SystemCall);
            }
        }
        if !worker.join() {
            self.mapping_poisoned = true;
            return Err(KvmError::SystemCall);
        }
        cancellation.clear();
        let secondary = result.lock().take().ok_or_else(|| {
            self.mapping_poisoned = true;
            KvmError::SystemCall
        })?;
        self.secondary = application_owner.lock().take();
        if self.secondary.is_none() {
            self.mapping_poisoned = true;
            return Err(KvmError::SystemCall);
        }
        if let Some(error) = cancellation_error {
            return Err(error);
        }
        Ok((bootstrap?, secondary?))
    }

    pub(crate) fn run_smp_with_scheduling_deadlines(
        &mut self,
        logical_cpus: [u8; 2],
        priorities: [u8; 2],
        maximum_micros: [u32; 2],
    ) -> Result<[ScheduledVcpuOutcome; 2], KvmError> {
        if self.mapping_poisoned {
            return Err(KvmError::MappingStateUncertain);
        }
        install_kvm_kick_signal()?;
        if !kvm_kick_signal_unblocked() {
            return Err(KvmError::SystemCall);
        }
        if logical_cpus[0] == logical_cpus[1] {
            return Err(KvmError::InvalidVcpu);
        }
        if logical_cpus.iter().any(|cpu| *cpu >= 64) {
            return Err(KvmError::InvalidAffinity);
        }
        if priorities != [0, 0] {
            return Err(KvmError::InvalidPriority);
        }
        if maximum_micros.contains(&0) {
            return Err(KvmError::InvalidDeadline);
        }
        let application = self.secondary.take().ok_or(KvmError::InvalidVcpu)?;
        let application_cancellation = application.cancellation();
        let application_owner =
            mrml_runtime::Shared::new(mrml_runtime::SpinMutex::new(Some(application)));
        let worker_application = application_owner.clone();
        let worker_thread = mrml_runtime::Shared::new(AtomicUsize::new(0));
        let published_thread = worker_thread.clone();
        let bootstrap_priority = match ThreadPriorityGuard::bind(priorities[0]) {
            Ok(guard) => guard,
            Err(error) => {
                self.secondary = application_owner.lock().take();
                return Err(error);
            }
        };
        let bootstrap_affinity = match ThreadAffinityGuard::bind(logical_cpus[0]) {
            Ok(guard) => guard,
            Err(error) => {
                self.secondary = application_owner.lock().take();
                return bootstrap_priority.restore().and(Err(error));
            }
        };
        let bootstrap_started = mrml_runtime::Instant::now();
        let result = mrml_runtime::Shared::new(mrml_runtime::SpinMutex::new(None));
        let worker_result = result.clone();
        let worker = match mrml_runtime::spawn_joinable(move || {
            let mut application = worker_application
                .lock()
                .take()
                .expect("KVM scheduled secondary owner missing at worker start");
            if install_kvm_kick_signal().is_err() || !kvm_kick_signal_unblocked() {
                *worker_result.lock() = Some(Err(KvmError::SystemCall));
                *worker_application.lock() = Some(application);
                return;
            }
            published_thread.store(unsafe { pthread_self() }, Ordering::Release);
            let priority = match ThreadPriorityGuard::bind(priorities[1]) {
                Ok(guard) => guard,
                Err(error) => {
                    *worker_result.lock() = Some(Err(error));
                    *worker_application.lock() = Some(application);
                    return;
                }
            };
            let affinity = match ThreadAffinityGuard::bind(logical_cpus[1]) {
                Ok(guard) => guard,
                Err(error) => {
                    *worker_result.lock() = Some(priority.restore().and(Err(error)));
                    *worker_application.lock() = Some(application);
                    return;
                }
            };
            let started = mrml_runtime::Instant::now();
            let run = (|| {
                loop {
                    match application.mp_state()? {
                        KVM_MP_STATE_UNINITIALIZED => {
                            if remaining_smp_runtime(&started, maximum_micros[1]).is_err() {
                                break Ok(VmDeadlineOutcome::Expired);
                            }
                            mrml_runtime::yield_now();
                        }
                        _ => {
                            let outcome = loop {
                                let remaining =
                                    match remaining_smp_runtime(&started, maximum_micros[1]) {
                                        Ok(remaining) => remaining,
                                        Err(()) => break VmDeadlineOutcome::Expired,
                                    };
                                let outcome = application.run_with_deadline(remaining)?;
                                let VmDeadlineOutcome::Exit(exit) = outcome else {
                                    break outcome;
                                };
                                if let VmExit::Io {
                                    port: 0x00e9,
                                    size: 1,
                                    write: true,
                                    value,
                                } = exit
                                {
                                    mrml_runtime::mrml_println!(
                                        "KVM_SMP_TRACE stage={:#04x}",
                                        value
                                    );
                                    continue;
                                }
                                if matches!(
                                    exit,
                                    VmExit::Io {
                                        port: 0x4d5e | 0x4d60,
                                        size: 4,
                                        write: true,
                                        ..
                                    }
                                ) {
                                    continue;
                                }
                                break VmDeadlineOutcome::Exit(exit);
                            };
                            break Ok(outcome);
                        }
                    }
                }
            })();
            let elapsed = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            let affinity_restored = affinity.restore();
            let priority_restored = priority.restore();
            let restored = affinity_restored.and(priority_restored);
            *worker_result.lock() = Some(
                restored
                    .and(run)
                    .map(|outcome| ScheduledVcpuOutcome::new(outcome, elapsed)),
            );
            *worker_application.lock() = Some(application);
        }) {
            Ok(worker) => worker,
            Err(_) => {
                self.secondary = application_owner.lock().take();
                let affinity_restored = bootstrap_affinity.restore();
                let priority_restored = bootstrap_priority.restore();
                affinity_restored.and(priority_restored)?;
                return Err(KvmError::SystemCall);
            }
        };

        let bootstrap_run = (|| {
            loop {
                let remaining = match remaining_smp_runtime(&bootstrap_started, maximum_micros[0]) {
                    Ok(remaining) => remaining,
                    Err(()) => break Ok(VmDeadlineOutcome::Expired),
                };
                let outcome = self.vcpu.run_with_deadline(remaining)?;
                let VmDeadlineOutcome::Exit(exit) = outcome else {
                    break Ok(outcome);
                };
                if let VmExit::Io {
                    port: 0x00e9,
                    size: 1,
                    write: true,
                    value,
                } = exit
                {
                    mrml_runtime::mrml_println!("KVM_SMP_TRACE stage={:#04x}", value);
                    continue;
                }
                break Ok(VmDeadlineOutcome::Exit(exit));
            }
        })();
        let bootstrap_elapsed =
            u64::try_from(bootstrap_started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let bootstrap_affinity_restored = bootstrap_affinity.restore();
        let bootstrap_priority_restored = bootstrap_priority.restore();
        let bootstrap_restored = bootstrap_affinity_restored.and(bootstrap_priority_restored);
        if bootstrap_run.is_err() {
            let thread = worker_thread.load(Ordering::Acquire);
            if thread == 0 || application_cancellation.request_and_kick(thread).is_err() {
                self.mapping_poisoned = true;
            }
        }
        if !worker.join() {
            self.mapping_poisoned = true;
            return Err(KvmError::SystemCall);
        }
        self.secondary = application_owner.lock().take();
        if self.secondary.is_none() {
            self.mapping_poisoned = true;
            return Err(KvmError::SystemCall);
        }
        let application_run = result.lock().take().ok_or(KvmError::SystemCall)?;
        bootstrap_restored?;
        let bootstrap = ScheduledVcpuOutcome::new(bootstrap_run?, bootstrap_elapsed);
        let application = application_run?;
        Ok([bootstrap, application])
    }
    pub fn map_memory(
        &mut self,
        guest_address: u64,
        bytes: usize,
        readonly: bool,
    ) -> Result<(), KvmError> {
        let (slot, host) = self.memory.allocate(guest_address, bytes, readonly)?;
        let region = KvmMemoryRegion::new(slot, guest_address, bytes as u64, host, readonly)?;
        if let Err(error) = self.vm.register_memory(region) {
            let _ = self.memory.remove_slot(slot);
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn map_external_peer_page(
        &mut self,
        guest_address: u64,
        host: NonNull<u8>,
    ) -> Result<(), KvmError> {
        let slot = self.memory.insert_external_peer_page(guest_address, host)?;
        let region =
            KvmMemoryRegion::new(slot, guest_address, PAGE_SIZE, host.as_ptr() as u64, false)?;
        if let Err(error) = self.vm.register_memory(region) {
            let _ = self.memory.remove_slot(slot);
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn unmap_external_peer_page(
        &mut self,
        guest_address: u64,
        host: NonNull<u8>,
    ) -> Result<(), KvmError> {
        let slot = self.memory.exact_external_peer_slot(guest_address, host)?;
        if let Err(error) = self.vm.register_memory(KvmMemoryRegion::removal(slot)?) {
            self.mapping_poisoned = true;
            return Err(error);
        }
        let _ = self.memory.remove_slot(slot)?;
        Ok(())
    }

    pub fn page_tables(
        &mut self,
        guest_start: u64,
        pages: u64,
    ) -> Result<PageTableBuilder<KvmPageTableStore<'_, N>>, KvmError> {
        let store = KvmPageTableStore::new(&mut self.memory, guest_start, pages)?;
        PageTableBuilder::new(store).map_err(|_| KvmError::InvalidRegisterState)
    }

    pub(crate) fn snapshot(&self) -> Result<KvmVcpuSnapshot, KvmError> {
        self.vcpu.snapshot()
    }
}

fn remaining_smp_runtime(started: &mrml_runtime::Instant, maximum_micros: u32) -> Result<u32, ()> {
    let elapsed = started.elapsed().as_micros();
    let remaining = u128::from(maximum_micros).checked_sub(elapsed).ok_or(())?;
    u32::try_from(remaining)
        .ok()
        .filter(|value| *value != 0)
        .ok_or(())
}

impl<const N: usize> VmBackend for KvmBackend<N> {
    type Error = KvmError;

    fn run(&mut self, vcpu: u32) -> Result<VmExit, Self::Error> {
        if self.mapping_poisoned {
            return Err(KvmError::MappingStateUncertain);
        }
        if vcpu != self.vcpu_id {
            return Err(KvmError::InvalidVcpu);
        }
        self.vcpu.run()
    }

    fn read_guest(&self, guest_address: u64, output: &mut [u8]) -> Result<(), Self::Error> {
        self.memory.read(guest_address, output)
    }

    fn write_guest(&mut self, guest_address: u64, input: &[u8]) -> Result<(), Self::Error> {
        self.memory.write(guest_address, input)
    }

    fn inject_interrupt(&mut self, vcpu: u32, vector: u8) -> Result<(), Self::Error> {
        if vcpu != self.vcpu_id {
            return Err(KvmError::InvalidVcpu);
        }
        let interrupt = u32::from(vector);
        if unsafe { ioctl(self.vcpu.file.0, KVM_INTERRUPT, &interrupt) } < 0 {
            return Err(KvmError::SystemCall);
        }
        Ok(())
    }
}

impl<const N: usize> DeadlineVmBackend for KvmBackend<N> {
    fn run_with_deadline(
        &mut self,
        vcpu: u32,
        maximum_micros: u32,
    ) -> Result<VmDeadlineOutcome, Self::Error> {
        if self.mapping_poisoned {
            return Err(KvmError::MappingStateUncertain);
        }
        if vcpu != self.vcpu_id {
            return Err(KvmError::InvalidVcpu);
        }
        self.vcpu.run_with_deadline(maximum_micros)
    }
}

impl<const N: usize> AffinityDeadlineVmBackend for KvmBackend<N> {
    fn run_with_affinity_deadline(
        &mut self,
        vcpu: u32,
        logical_cpu: u8,
        maximum_micros: u32,
    ) -> Result<VmDeadlineOutcome, Self::Error> {
        if self.mapping_poisoned {
            return Err(KvmError::MappingStateUncertain);
        }
        if vcpu != self.vcpu_id {
            return Err(KvmError::InvalidVcpu);
        }
        let affinity = ThreadAffinityGuard::bind(logical_cpu)?;
        let result = self.vcpu.run_with_deadline(maximum_micros);
        affinity.restore()?;
        result
    }
}

impl<const N: usize> ScheduledDeadlineVmBackend for KvmBackend<N> {
    fn run_with_scheduling_deadline(
        &mut self,
        vcpu: u32,
        logical_cpu: u8,
        priority: u8,
        maximum_micros: u32,
    ) -> Result<VmDeadlineOutcome, Self::Error> {
        if self.mapping_poisoned {
            return Err(KvmError::MappingStateUncertain);
        }
        if vcpu != self.vcpu_id {
            return Err(KvmError::InvalidVcpu);
        }
        let priority = ThreadPriorityGuard::bind(priority)?;
        let result = self.run_with_affinity_deadline(vcpu, logical_cpu, maximum_micros);
        priority.restore()?;
        result
    }
}

impl<const N: usize> ScheduledSmpVmBackend for KvmBackend<N> {
    fn run_smp_with_scheduling_deadlines(
        &mut self,
        logical_cpus: [u8; 2],
        priorities: [u8; 2],
        maximum_micros: [u32; 2],
    ) -> Result<[ScheduledVcpuOutcome; 2], Self::Error> {
        KvmBackend::run_smp_with_scheduling_deadlines(
            self,
            logical_cpus,
            priorities,
            maximum_micros,
        )
    }
}

impl<const N: usize> RevocableVmBackend for KvmBackend<N> {
    fn revoke_guest_mapping(&mut self, guest_address: u64, bytes: u64) -> Result<(), Self::Error> {
        let slot = self.memory.exact_slot(guest_address, bytes)?;
        if let Err(error) = self.vm.register_memory(KvmMemoryRegion::removal(slot)?) {
            self.mapping_poisoned = true;
            return Err(error);
        }
        let _ = self.memory.remove_slot(slot)?;
        Ok(())
    }
}

impl<const N: usize> IoReadCompleter for KvmBackend<N> {
    fn complete_io_read(
        &mut self,
        vcpu: u32,
        port: u16,
        size: u8,
        value: u32,
    ) -> Result<(), Self::Error> {
        if vcpu != self.vcpu_id {
            return Err(KvmError::InvalidVcpu);
        }
        self.vcpu.complete_io_read(port, size, value)
    }
}

impl<const N: usize> MmioWriteCompleter for KvmBackend<N> {
    fn complete_mmio_write(
        &mut self,
        vcpu: u32,
        guest_address: u64,
        size: u8,
        value: u64,
    ) -> Result<(), Self::Error> {
        if vcpu != self.vcpu_id {
            return Err(KvmError::InvalidVcpu);
        }
        self.vcpu.complete_mmio_write(guest_address, size, value)
    }
}

#[cfg(test)]
mod tests {
    mod checked_teardown;

    use super::*;
    use mrml_runtime::{Instant, mrml_println};

    fn valid_pe() -> [u8; 1024] {
        let mut pe = [0u8; 1024];
        pe[0..2].copy_from_slice(&0x5a4du16.to_le_bytes());
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(&0x0000_4550u32.to_le_bytes());
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        pe[0x96..0x98].copy_from_slice(&2u16.to_le_bytes());
        let optional = 0x98;
        pe[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[optional + 24..optional + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
        pe[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
        pe[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
        pe[optional + 70..optional + 72].copy_from_slice(&0x100u16.to_le_bytes());
        let section = optional + 240;
        pe[section..section + 5].copy_from_slice(b".text");
        pe[section + 8..section + 12].copy_from_slice(&0x20u32.to_le_bytes());
        pe[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe[section + 36..section + 40].copy_from_slice(&0x6000_0000u32.to_le_bytes());
        pe[0x200] = 0xcc;
        pe
    }

    #[test]
    fn live_non_apic_vcpu_accepts_long_mode_state() {
        let system = match KvmSystem::open() {
            Ok(system) => system,
            Err(KvmError::SystemCall) => return,
            Err(error) => panic!("available KVM failed validation: {error:?}"),
        };
        assert_eq!(
            system.create_backend::<1>(1).err(),
            Some(KvmError::InvalidVcpu)
        );
        let mut backend = system.create_backend::<1>(0).unwrap();
        let root = 0x10_0000;
        backend.map_memory(root, PAGE_SIZE as usize, false).unwrap();
        backend
            .vcpu
            .configure_long_mode_entry(
                0xffff_8000_0000_1000,
                0xffff_8000_0000_2000,
                root,
                0,
                0,
                0,
                0,
            )
            .unwrap();
    }

    #[test]
    #[ignore = "manual live KVM mapping performance gate"]
    fn live_map_revoke_lifecycle_budget() {
        const ITERATIONS: u64 = 10_000;
        let system = KvmSystem::open().unwrap();
        let mut backend = system.create_backend::<1>(0).unwrap();
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            backend
                .map_memory(0x10_0000, PAGE_SIZE as usize, false)
                .unwrap();
            backend.revoke_guest_mapping(0x10_0000, PAGE_SIZE).unwrap();
        }
        let elapsed = start.elapsed().as_nanos();
        mrml_println!(
            "MRML_KVM_BENCH live_map_revoke_lifecycle_total_ns={} live_map_revoke_lifecycle_ns={} iterations={}",
            elapsed,
            elapsed / ITERATIONS as u128,
            ITERATIONS,
        );
        assert!(elapsed / (ITERATIONS as u128) < 1_000_000);
    }

    fn valid_handoff() -> [u8; 240] {
        let mut encoded = [0u8; 240];
        encoded[..16].copy_from_slice(b"MRML-HANDOFF-v1\0");
        encoded[16..20].copy_from_slice(&240u32.to_le_bytes());
        encoded[20..22].copy_from_slice(&3u16.to_le_bytes());
        encoded[22..24].copy_from_slice(&7u16.to_le_bytes());
        encoded[24..32].copy_from_slice(&7u64.to_le_bytes());
        encoded[32..64].fill(1);
        encoded[64..128].fill(2);
        encoded[128..136].copy_from_slice(&0x9000u64.to_le_bytes());
        encoded[136..144].copy_from_slice(&0xa0000u64.to_le_bytes());
        encoded[144..152].copy_from_slice(&0x1000u64.to_le_bytes());
        encoded[152..156].copy_from_slice(&16u32.to_le_bytes());
        encoded[156..160].copy_from_slice(&16u32.to_le_bytes());
        encoded[160..164].copy_from_slice(&16u32.to_le_bytes());
        encoded[164] = 1;
        encoded[168..176].copy_from_slice(&0x1000u64.to_le_bytes());
        encoded[176..184].copy_from_slice(&2u64.to_le_bytes());
        encoded[184] = 0;
        encoded[192..200].copy_from_slice(&0x3000u64.to_le_bytes());
        encoded[200..208].copy_from_slice(&1u64.to_le_bytes());
        encoded[208] = 1;
        encoded[216..224].copy_from_slice(&0xa0000u64.to_le_bytes());
        encoded[224..232].copy_from_slice(&1u64.to_le_bytes());
        encoded[232] = 3;
        encoded
    }

    #[test]
    fn ioctl_numbers_match_x86_64_kvm_uapi() {
        assert_eq!(KVM_GET_API_VERSION, 0xae00);
        assert_eq!(KVM_CREATE_VM, 0xae01);
        assert_eq!(KVM_CHECK_EXTENSION, 0xae03);
        assert_eq!(KVM_GET_SUPPORTED_CPUID, 0xc008_ae05);
        assert_eq!(KVM_SET_USER_MEMORY_REGION, 0x4020_ae46);
        assert_eq!(KVM_CREATE_VCPU, 0xae41);
        assert_eq!(KVM_SET_MP_STATE, 0x4004_ae99);
        assert_eq!(KVM_CREATE_IRQCHIP, 0xae60);
        assert_eq!(KVM_RUN, 0xae80);
        assert_eq!(KVM_GET_REGS, 0x8090_ae81);
        assert_eq!(KVM_GET_SREGS, 0x8138_ae83);
        assert_eq!(KVM_GET_MSRS, 0xc008_ae88);
        assert_eq!(KVM_SET_REGS, 0x4090_ae82);
        assert_eq!(KVM_SET_SREGS, 0x4138_ae84);
        assert_eq!(KVM_SET_MSRS, 0x4008_ae89);
        assert_eq!(KVM_SET_CPUID2, 0x4008_ae90);
        assert_eq!(KVM_GET_CPUID2, 0xc008_ae91);
        assert_eq!(core::mem::size_of::<KvmCpuidEntry2>(), 40);
        assert_eq!(core::mem::size_of::<KvmCpuidSet>(), 5_128);
        assert_eq!(core::mem::size_of::<KvmRegisters>(), 144);
        assert_eq!(core::mem::size_of::<KvmSegment>(), 24);
        assert_eq!(core::mem::size_of::<KvmSpecialRegisters>(), 312);
        assert_eq!(core::mem::size_of::<KvmMsrEntry>(), 16);
        assert_eq!(core::mem::size_of::<KvmMsrsOne>(), 24);
        assert_eq!(core::mem::offset_of!(KvmMsrsOne, entries), 8);
        let pat = KvmMsrsOne::pat(RESET_PAT);
        assert_eq!(pat.count, 1);
        assert_eq!(pat.padding, 0);
        assert_eq!(pat.entries[0].index, IA32_PAT);
        assert_eq!(pat.entries[0].reserved, 0);
        assert_eq!(pat.entries[0].data, RESET_PAT);
        assert_eq!(core::mem::align_of::<KvmRegisters>(), 8);
        assert_eq!(core::mem::offset_of!(KvmRegisters, rip), 128);
        assert_eq!(core::mem::offset_of!(KvmSpecialRegisters, cr3), 240);
        assert_eq!(core::mem::size_of::<SigSet>(), 128);
        assert_eq!(core::mem::size_of::<SigAction>(), 152);
        assert_eq!(core::mem::align_of::<SigAction>(), 8);
        assert_eq!(core::mem::offset_of!(SigAction, mask), 8);
        assert_eq!(core::mem::offset_of!(SigAction, flags), 136);
        assert_eq!(core::mem::offset_of!(SigAction, restorer), 144);
    }

    #[test]
    fn required_capabilities_fail_closed_before_vm_creation() {
        assert_eq!(
            validate_capabilities(0, 32),
            Err(KvmError::UnsupportedCapability(KVM_CAP_USER_MEMORY))
        );
        assert_eq!(
            validate_capabilities(1, 4),
            Err(KvmError::InsufficientMemorySlots(4))
        );
        assert_eq!(validate_capabilities(1, 5), Ok(()));
    }

    #[test]
    fn live_api_version_when_kvm_is_available() {
        match KvmSystem::open() {
            Ok(system) => assert!((MIN_RUN_BYTES..=MAX_RUN_BYTES).contains(&system.run_bytes)),
            Err(KvmError::SystemCall) => {}
            Err(error) => panic!("available KVM failed validation: {error:?}"),
        }
    }

    #[test]
    fn owned_guest_memory_is_bounded_and_readonly() {
        let mut memory = KvmGuestMemory::<2>::new();
        memory.allocate(0x1000, 0x2000, false).unwrap();
        memory.write(0x1fff, &[1, 2]).unwrap();
        let mut output = [0u8; 2];
        memory.read(0x1fff, &mut output).unwrap();
        assert_eq!(output, [1, 2]);
        assert_eq!(
            memory.read(0x2fff, &mut output),
            Err(KvmError::UnmappedMemory)
        );
        assert_eq!(
            memory.allocate(0x2000, 0x1000, false),
            Err(KvmError::MemoryOverlap)
        );
        memory.allocate(0x4000, 0x1000, true).unwrap();
        assert_eq!(memory.write(0x4000, &[1]), Err(KvmError::ReadOnlyMemory));
    }

    #[test]
    fn initial_register_state_enables_hardened_long_mode() {
        let registers =
            KvmRegisters::initial(0x20_0000, 0x40_0000, 0x50_0000, 240, 0x60_0000, 0x70_0000);
        assert_eq!(registers.rip, 0x20_0000);
        assert_eq!(registers.rsp, 0x40_0000);
        assert_eq!(registers.rflags, 2);
        assert_eq!((registers.rcx, registers.rdx), (0x50_0000, 240));
        assert_eq!((registers.r8, registers.r9), (0x60_0000, 0x70_0000));
        assert!(canonical(0xffff_8000_0000_0000));
        assert!(!canonical(0x0001_0000_0000_0000));
        let code = KvmSegment::code64();
        assert_eq!(
            (code.present, code.long, code.system, code.default_operand),
            (1, 1, 1, 0)
        );
    }

    #[test]
    fn firmware_probe_layout_ends_at_reset_vector_window() {
        assert_eq!(FirmwareProbeLayout::new(0), None);
        assert_eq!(FirmwareProbeLayout::new(4097), None);
        assert_eq!(FirmwareProbeLayout::new(16 * 1024 * 1024 + 4096), None);
        let layout = FirmwareProbeLayout::new(4 * 1024 * 1024).unwrap();
        assert_eq!(layout.firmware_base(), 0xffc0_0000);
        assert_eq!(
            layout.firmware_base() + layout.firmware_bytes(),
            FIRMWARE_TOP
        );
        assert_eq!(layout.reset_vector(), 0xffff_fff0);
        let reset = KvmSegment::reset_code();
        assert_eq!(
            (reset.selector, reset.base, reset.limit),
            (0xf000, 0xffff_0000, 0xffff)
        );
        assert_eq!(
            (reset.long, reset.default_operand, reset.granularity),
            (0, 0, 0)
        );
    }

    #[test]
    fn live_firmware_reset_vector_executes_when_kvm_is_available() {
        let system = match KvmSystem::open() {
            Ok(system) => system,
            Err(error) => {
                assert!(mrml_runtime::environment_variable("MRML_REQUIRE_KVM_RESET_CONTROL").is_none(),
                    "required disposable KVM control unavailable: {error:?}");
                return;
            }
        };
        let mut firmware = [0u8; 4096];
        firmware[4080..4085].copy_from_slice(&[0xb0, 0x5a, 0xe6, 0xe9, 0xf4]);
        let mut first = system.prepare_firmware_probe(&firmware).unwrap();
        let base = TSEG_BASE as u64;
        let (smm, backing) = first.backend.vm.reserved_tseg.as_ref().unwrap();
        let host = backing.host.as_ptr() as u64;
        let normal = KvmMemoryRegion::new(4, base, TSEG_BYTES as u64, host, true).unwrap();
        assert_eq!(*smm, normal.readonly_smm_view().unwrap());
        let memory = &first.backend.memory;
        assert!(memory.locate(base - 1, 1).is_ok());
        assert!(memory.locate(base - 1, 2).is_err());
        assert!(memory.locate(base, 1).is_err());
        assert!(memory.locate(FIRMWARE_RAM_BYTES as u64 - 1, 1).is_err());
        assert!(memory.locate(FIRMWARE_RAM_BYTES as u64, 1).is_err());
        // Registration refuses both an ordinary view of the range and a
        // disjoint GPA reusing the backing. No guest write is attempted.
        assert_eq!(first.backend.vm.register_memory(normal), Err(KvmError::MemoryOverlap));
        let alias = KvmMemoryRegion::new(3, 0x8000_0000, PAGE_SIZE, host, false).unwrap();
        assert_eq!(first.backend.vm.register_memory(alias), Err(KvmError::MemoryOverlap));
        let mut other_image = firmware;
        other_image[0] = 0xa5;
        let mut other = system.prepare_firmware_probe(&other_image).unwrap();
        let expected = VmExit::Io { port: 0xe9, size: 1, write: true, value: 0x5a };
        assert!(first.first_output_stop().is_err());
        assert_eq!(first.run().unwrap(), expected);
        let stop = first.first_output_stop().unwrap();
        assert!(other.first_output_stop().is_err());
        assert_eq!(other.run().unwrap(), expected);
        assert_eq!(stop.exit(), expected);
        assert_eq!(stop.registers().code_selector(), 0xf000);
        assert_eq!(stop.registers().page_table_root(), 0);
        let mut page = [0; 4096];
        stop.read_reset_page(&mut page).unwrap();
        assert_eq!(page, firmware);
        let other_stop = other.first_output_stop().unwrap();
        other_stop.read_reset_page(&mut page).unwrap();
        assert_eq!(page, other_image);
        assert_eq!(first.run().unwrap(), VmExit::Halted);
        assert!(first.first_output_stop().is_err());
        other_stop.read_reset_page(&mut page).unwrap();
        assert_eq!(page, other_image);
    }

    #[test]
    fn guest_page_table_store_bounds_frames_and_builds_wx_entries() {
        use mrml_kernel::arch::x86_64::{PagePermissions, VirtAddr};

        let mut memory = KvmGuestMemory::<1>::new();
        memory.allocate(0x10_0000, 0x8000, false).unwrap();
        let store = KvmPageTableStore::new(&mut memory, 0x10_0000, 8).unwrap();
        let mut tables = PageTableBuilder::new(store).unwrap();
        tables
            .map_page(
                VirtAddr::new(0x20_0000).unwrap(),
                PhysAddr::new(0x30_0000).unwrap(),
                PagePermissions::KERNEL_READ_EXECUTE,
            )
            .unwrap();
        assert_eq!(tables.root().get(), 0x10_0000);
        assert_eq!(
            tables.store().read(PhysAddr::new(0x10_7000).unwrap(), 0),
            Err(PageTableBuildError::Storage)
        );
    }

    #[test]
    fn pe_is_materialized_then_mapped_with_validated_permissions() {
        let encoded = valid_pe();
        let image = PeImage::parse(&encoded).unwrap();
        let mut memory = KvmGuestMemory::<2>::new();
        memory.allocate(0x10_0000, 0x8000, false).unwrap();
        memory.allocate(0x20_0000, 0x2000, false).unwrap();
        let loaded = memory
            .load_pe(&image, 0x20_0000, image.image_base())
            .unwrap();
        assert_eq!(loaded.entry(), image.image_base() + 0x1000);
        let mut opcode = [0u8; 1];
        memory.read(0x20_1000, &mut opcode).unwrap();
        assert_eq!(opcode, [0xcc]);
        let store = KvmPageTableStore::new(&mut memory, 0x10_0000, 8).unwrap();
        let mut tables = PageTableBuilder::new(store).unwrap();
        map_pe(&mut tables, &image, loaded, true).unwrap();
    }

    #[test]
    fn handoff_is_validated_before_copy_and_mapped_read_only() {
        let mut memory = KvmGuestMemory::<2>::new();
        memory.allocate(0x10_0000, 0x8000, false).unwrap();
        memory.allocate(0x20_0000, 0x1000, false).unwrap();
        memory.write(0x20_0000, &[0xaa]).unwrap();
        let mut malformed = valid_handoff();
        malformed[0] = 0;
        assert!(matches!(
            memory.load_boot_handoff(&malformed, 0x20_0000),
            Err(KvmError::Handoff(_))
        ));
        let mut marker = [0u8; 1];
        memory.read(0x20_0000, &mut marker).unwrap();
        assert_eq!(marker, [0xaa]);

        let encoded = valid_handoff();
        let loaded = memory.load_boot_handoff(&encoded, 0x20_0000).unwrap();
        assert_eq!((loaded.bytes(), loaded.pages()), (240, 1));
        let mut tail = [1u8; 1];
        memory.read(0x20_0fff, &mut tail).unwrap();
        assert_eq!(tail, [0]);
        let store = KvmPageTableStore::new(&mut memory, 0x10_0000, 8).unwrap();
        let mut tables = PageTableBuilder::new(store).unwrap();
        map_loaded_handoff(&mut tables, loaded, 0x40_0000, true).unwrap();
    }
}
