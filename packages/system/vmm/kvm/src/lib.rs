#![no_std]

mod abi;
#[cfg(target_os = "linux")]
mod native;

#[cfg(all(target_os = "linux", feature = "hosted-network-refusal-fixture"))]
pub use native::{check_registered_image_refusal, check_slot_zero_pair_refusal};

pub use abi::{
    KVM_API_VERSION, KVM_MEMORY_REGION_BYTES, KvmError, KvmMemoryRegion, MAX_KVM_MEMORY_SLOTS,
    MRML_KVM_HYPERCALL, complete_io_read, decode_run_page,
};
#[cfg(target_os = "linux")]
pub use native::{
    FirmwareFirstStop, FirmwareProbeLayout, KvmGuestMemory, KvmLaunchLayout, KvmLoadedHandoff, KvmLoadedImage,
    KvmPageTableStore, KvmPageWalk, KvmPeerPageError, KvmPeerPagePrepareFailure,
    KvmServiceEraser, KvmSystem, KvmVcpuSnapshot, PreparedKvmFirmware, PreparedKvmGuest,
    PreparedKvmPeerPage, PrivateKvmImage, PreparedStoppedWorkloads, PreparedWorkloadSlots, RetainedWorkloadSlots, StoppedWorkloadTransferError, StoppedKvmService, StoppedServiceBinding, StoppedServicePairError, map_loaded_handoff, map_loaded_pe,
};
