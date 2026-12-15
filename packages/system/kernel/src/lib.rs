#![no_std]

//! Security primitives shared by the MRML Gigakernel and its host VMMs.
//! This crate deliberately contains policy data structures, not privileged
//! machine code. Architecture and hypervisor implementations sit behind these
//! narrow types so their unsafe boundaries can be reviewed independently.

mod application_artifact;
#[cfg(not(target_os = "uefi"))]
mod application_lifecycle;
mod application_microvm;
pub mod arch;
mod artifact;
mod boot;
mod boot_table_abi_v5;
mod boot_service;
mod boot_recovery;
mod boot_recovery_syscall;
mod build_receipt;
mod capability;
mod component_memory;
mod component_queue;
mod cpu_resource;
mod deadline_receive_syscall;
mod device_service;
mod early;
mod framebuffer;
mod grant;
mod graphics;
mod handoff;
mod host_resource;
mod installed_recovery;
mod ipc;
mod isolation;
mod isolation_monitor;
mod isolation_release_inventory;
mod isolation_total_runtime;
mod memory;
mod memory_resource;
mod microvm_projection;
mod pe;
mod platform;
mod policy;
mod protected_channel;
mod protected_execution;
mod protected_monitor;
mod scheduler;
mod service_lifecycle;
mod shared_buffer_syscall;
mod shared_memory;
mod syscall;
mod task_runtime;
mod virtual_block;
mod virtual_gpu;
mod virtual_pci;
mod vm;
mod vm_dispatch;
mod vm_interrupt;

pub use application_artifact::{
    ApplicationArtifactBindingError, VerifiedApplicationImage, bind_verified_application_image,
};
#[cfg(not(target_os = "uefi"))]
pub use application_lifecycle::{
    NativeApplicationBackend, NativeApplicationEndpoint, NativeApplicationError,
};
pub use application_microvm::{
    AdmittedApplicationGuestError, AdmittedApplicationGuestFactory, ApplicationMicrovmAccessError,
    ApplicationMicrovmEndpoint, ApplicationMicrovmError, ApplicationMicrovmFactory,
    PreparedMicrovmApplicationBackend, RetiredApplicationMicrovm,
};
pub use artifact::{
    ArtifactError, ArtifactKind, BOOTSTRAP_STATE_BYTES, BootstrapState, ExecutableArtifactError,
    MAX_APPLICATION_IMAGE_BYTES, MAX_CUDA_KERNEL_BUNDLE_BYTES, MAX_KERNEL_IMAGE_BYTES,
    MAX_LAUNCH_POLICY_BYTES, MAX_SERVICE_IMAGE_BYTES, MAX_VM_IMAGE_BYTES, MonotonicStateStore,
    KernelEntryCheckError, KernelEntryObservation, PendingBootRelease, RELEASE_MANIFEST_BYTES, ReleaseManifest, SIGNED_ARTIFACT_HEADER_BYTES,
    SIGNED_ARTIFACT_OVERHEAD_BYTES, SignedArtifact, TrustRoot, VerifiedArtifact,
    VerifiedExecutable, VerifiedRelease, artifact_statement, executable_image_limit,
};
pub use boot::{BootEvidence, BootPolicy, BootValidationError, ValidatedBoot};
pub use boot_table_abi_v5::{
    CARRIER_V5_BYTES, KERNEL_V5_IMAGE_MARKER, PassiveV5Carrier, PassiveV5Error,
    check_authenticated_kernel_v5_marker, check_passive_v5_carrier,
};
pub use boot_service::{
    BOOT_SUPERVISOR_SELECTION_BYTES, BootServiceImage, BootServiceImageError, BootSupervisorError,
    BootSupervisorImageTables, BootSupervisorMemoryError, BootSupervisorSelection,
    ReservedBootSupervisorImage,
    InactiveSupervisorMemory, InstalledSupervisorHostWindow, ReservedSupervisorBootstrap, ReservedSupervisorMemory,
    SelectedBootSupervisor, StagedBootSupervisor, SupervisorBackingViews,
    SupervisorBootstrapError, SupervisorHostMappings, SupervisorLinearState,
};
pub use boot_recovery::{
    BOOT_RECOVERY_ENVELOPE_BYTES, BootRecoveryDelivery, BootRecoveryDeliveryError,
    BootRecoveryEnvelope, BootRecoveryEnvelopeError,
};
pub use boot_recovery_syscall::{
    BOOT_RECOVERY_SYSCALL_OPERATION, BootRecoverySyscallError, BootRecoverySyscallExecutor,
    BootRecoverySyscallRequest,
};
pub use build_receipt::{
    BUILD_RECEIPT_MAX_BYTES, BuildInputIdentity, BuildReceipt, BuildReceiptError,
};
pub use capability::{Capability, CapabilityError, CapabilitySpace, ObjectId, Rights};
pub use component_memory::{
    AccountedComponentImage, ActiveMicrovmGuestRam, ComponentExecutablePages,
    ComponentImageAccountingError, ComponentImagePageClass, ComponentImagePagePlan,
    ComponentImageReleaseSummary, MAX_COMPONENT_IMAGE_REGIONS, MicrovmControlMemory,
    MicrovmGuestRam, MicrovmGuestRamError, MicrovmPageProjection, MicrovmPageProjectionKind,
    MicrovmPeerPageIdentity, MicrovmPeerPageProjection, MicrovmPeerPageRetirement,
    MicrovmPeerProjectionReleaseFailure, PreparedMicrovmGuestRam,
    account_component_executable, component_image_page_plan, prepare_microvm_guest_ram,
    prepare_microvm_guest_ram_recoverable, release_component_image, release_microvm_control_memory,
    release_microvm_guest_ram, release_microvm_peer_page_projection,
    reserve_component_executable_mapping, reserve_component_image, reserve_microvm_control_memory,
    reserve_microvm_guest_ram, reserve_microvm_page_projection,
    reserve_microvm_peer_page_projection,
};
pub use component_queue::{
    MICROVM_INTERFACE_QUEUE_MAX_PAYLOAD, MICROVM_INTERFACE_QUEUE_MAX_READY_ITEMS,
    MicrovmInterfaceQueueConsumer, MicrovmInterfaceQueueError, MicrovmInterfaceQueueIdentity,
    MicrovmInterfaceQueuePair, MicrovmInterfaceQueueProvider, MicrovmInterfaceRequestNotification,
    MicrovmInterfaceResponseNotification,
};
pub use cpu_resource::{
    CpuBudgetId, CpuBudgetSpec, CpuBudgetTable, CpuBudgetUsage, CpuResourceError,
    CpuRuntimeReconciliation, CpuRuntimeSlice, MAX_CPU_BUDGET_VCPUS, VcpuReservationId,
    VcpuReservationInfo,
};
pub use deadline_receive_syscall::{
    DeadlineReceiveCancellation, DeadlineReceiveCancellationEscrow, DeadlineReceiveStart,
    DeadlineReceiveSyscallError, DeadlineReceiveSyscallExecutor,
};
pub use device_service::{
    DeviceDmaProjection, DeviceServiceAuthority, DeviceServiceLaunchAttachment,
    DeviceServiceLaunchAttachmentError, MAX_NATIVE_DEVICE_SERVICE_AUTHORITIES,
    NativeDeviceServiceActivationError, NativeDeviceServiceEntry, NativeDeviceServiceEntryError,
    NativeDeviceServiceRetirement, NativeDeviceServiceRetirementError, NativeDeviceServiceTask,
    NativeDeviceServiceTaskError, prepare_native_device_service_task,
    retire_current_native_device_service_task,
};
pub use early::{EarlyKernelContext, EarlyKernelError};
pub use framebuffer::{
    Color, FramebufferError, FramebufferInfo, FramebufferLayout, FramebufferSurface, PixelFormat,
};
pub use grant::{DirectoryGrant, GrantError, GrantMode, MAX_HOST_PATH};
pub use graphics::{
    AdmittedSurfaceCommit, DisplayOutputIdentity, GraphicsBufferDescriptor, GraphicsFormat,
    GraphicsProtocolError, LogicalRect, LogicalScale, MAX_SURFACE_DAMAGE_RECTS, PhysicalExtent,
    SurfaceDamage, SurfaceDataPlaneBinding, SurfaceIdentity, SurfaceObjectResolver,
    admit_surface_interface_commit, authorize_surface_commit,
};
pub use handoff::{
    ApplicationLaunch, BootDxeDiagnostic, BootHandoff, BootIsolationOverride, BootKernelPlacement,
    HANDOFF_APPLICATION_BYTES,
    HANDOFF_HEADER_BYTES, HANDOFF_RECOVERY_STATE_BYTES, HANDOFF_REGION_BYTES,
    HANDOFF_SERVICE_BYTES, HandoffError, MAX_HANDOFF_BYTES, MAX_HANDOFF_DMA_ACPI_TABLE_BYTES,
    MAX_HANDOFF_MADT_BYTES, MAX_HANDOFF_REGIONS, RecoveryStateMetadata, RetainedBootEnvelope,
    ServiceLaunch,
    BOOT_USB_PCI_RECORD_BYTES, PASSIVE_DXE_RECORD_BYTES, append_boot_dma_acpi,
    append_boot_dxe_diagnostic, append_boot_kernel_placement, append_boot_supervisor_inventory, append_boot_supervisor_selection, append_boot_usb_pci_record,
    encode_handoff, encode_normal_boot_handoff,
    encode_handoff_with_application, encode_handoff_with_service, encode_handoff_with_madt, encode_handoff_with_recovery,
    encode_handoff_with_recovery_and_isolation,
    encode_handoff_with_recovery_isolation_and_installed,
    encode_handoff_with_recovery_isolation_installed_and_sata_route, encode_handoff_with_smp,
    encode_handoff_with_smp_and_application, encode_handoff_with_smp_and_service,
    encode_handoff_with_smp_recovery_and_isolation,
    encode_handoff_with_smp_recovery_isolation_and_installed,
    encode_handoff_with_smp_service_and_recovery,
    encode_handoff_with_smp_service_application_and_recovery,
    encode_handoff_with_smp_service_recovery_and_isolation,
    encode_handoff_with_smp_service_recovery_isolation_and_installed,
    encode_handoff_with_smp_service_recovery_isolation_installed_and_sata_route,
};
pub use host_resource::{
    DirectHostResourceError, DirectHostResourceMemory, HostResourceIoError, HostResourceMemory,
    HostResourceRetireError, HostResourceTable, HostResourceTableError,
};
pub use installed_recovery::{
    INSTALLED_RECOVERY_BOOT_IDENTITY_BYTES, INSTALLED_RECOVERY_SATA_ROUTE_BYTES,
    InstalledRecoveryBootIdentity, InstalledRecoveryBootIdentityError,
    InstalledRecoveryHardDriveMedia, InstalledRecoveryPciHop, InstalledRecoverySataRoute,
    InstalledRecoverySataRouteError, InstalledRecoverySource, MAX_INSTALLED_RECOVERY_PCI_HOPS,
};
pub use ipc::{
    AuthorizedIpcCapability, AuthorizedSharedIpcBuffer, Endpoint, IpcError, IpcSharedBufferBackend,
    IpcSharedBufferError, IpcSharedBufferIoError, MAX_CAPABILITIES, MAX_INLINE_PAYLOAD,
    MAX_WIRE_MESSAGE, Message, Receiver, WIRE_HEADER_LENGTH,
};
pub use isolation::{
    ComponentServiceArtifactError, ComponentServiceHandoffError, ComponentServiceLaunchAttachment,
    ComponentServiceLaunchAttachmentError, ComponentServiceLaunchError,
    ComponentServiceReadTransferAttachment, ComponentServiceReadTransferAttachmentError,
    ComponentServiceReadTransferBackingError, ComponentServiceReadTransferCopyTaskBinding,
    ComponentServiceReadTransferLocalMapping, ComponentServiceReadTransferLocalMappingError,
    ComponentServiceReadTransferMappingError, ComponentServiceReadTransferMappings,
    ComponentServiceReadTransferMemoryError, ComponentServiceReadTransferMemoryRoot,
    ComponentServiceReadTransferPreparationError, ComponentServiceReadTransferTaskBinding,
    ComponentServiceReadTransferTaskBindingError, HostSubstrateReason, IsolationAdmissionTable,
    IsolationApplicationBackend, IsolationApplicationRouteError, IsolationApplicationSpec,
    IsolationApplicationSpecError, IsolationAttachedServiceBackend, IsolationBackendFailure,
    IsolationLaunchError, IsolationLaunchEvidence, IsolationLaunchRequest, IsolationMode,
    IsolationPlacement, IsolationServiceBackend, IsolationServiceRouteError, IsolationServiceSpec,
    IsolationServiceSpecError, IsolationUnavailableReason, IsolationVcpuReservationError,
    NativeComponentServiceCopyReadTransferActiveRetirementError,
    NativeComponentServiceCopyReadTransferError, NativeComponentServiceCopyReadTransferRetirement,
    NativeComponentServiceCopyReadTransferRetirementError,
    NativeComponentServiceCopyReadTransferRetirementMappingError,
    NativeComponentServiceCopyReadTransferTask, NativeComponentServiceCopyReadTransferTeardown,
    NativeComponentServiceCopyReadTransferTeardownError, NativeComponentServiceEntry,
    NativeComponentServiceEntryError, NativeComponentServiceMappedReadTransferError,
    NativeComponentServiceMappedReadTransferTask, NativeComponentServiceMappedReadTransferTeardown,
    NativeComponentServiceMappedReadTransferTeardownError,
    NativeComponentServiceReadTransferRootError, NativeComponentServiceReadTransferTask,
    NativeComponentServiceTask, NativeComponentServiceTaskError,
    PreparedAttachedComponentServiceRouteError, PreparedComponentServiceLaunch,
    PreparedComponentServiceRouteError, PreparedIsolationApplicationRoute, PreparedIsolationLaunch,
    PreparedIsolationServiceRoute, ReservedIsolationVcpus, RoutedIsolationApplication,
    RoutedIsolationService, RunningIsolationDomain, TotalMicrovmClass, TotalMicrovmReport,
    UnavailableIsolationDomain, VerifiedComponentServiceLaunch, bind_component_service_handoff,
    bind_component_service_read_transfer_backing, bind_component_service_read_transfer_copy_tasks,
    bind_component_service_read_transfer_tasks,
    install_component_service_read_transfer_local_mapping,
    install_component_service_read_transfer_mappings, launch_prepared_component_service,
    launch_prepared_component_service_with_attachment, launch_prepared_isolation_application_route,
    launch_prepared_isolation_service_route, prepare_component_service_handoff,
    prepare_component_service_read_transfer_attachment, prepare_isolation_application_route,
    prepare_isolation_service_route, prepare_native_component_service_task,
    prepare_native_component_service_task_from_copy_read_transfer_attachment,
    prepare_native_component_service_task_from_mapped_read_transfer,
    prepare_native_component_service_task_from_mapped_read_transfer_attachment,
    prepare_native_component_service_task_from_read_transfer_root,
    prepare_native_component_service_task_with_read_transfer,
    reserve_component_service_read_transfer_memory, reserve_isolation_vcpus,
    resume_native_component_service_copy_read_transfer_mapping_revocation,
    resume_native_component_service_copy_read_transfer_mapping_revocation_on_active_x86_64,
    retire_current_native_component_service_copy_read_transfer,
    retire_current_native_component_service_copy_read_transfer_on_active_x86_64,
    retire_current_native_component_service_copy_read_transfer_with_mapping_revocation,
    route_isolation_application, route_isolation_service,
    teardown_native_component_service_copy_read_transfer,
    teardown_native_component_service_mapped_read_transfer,
};
pub use isolation_monitor::{
    HostSubstrateCounts, IsolationMonitorError, IsolationStatusSnapshot,
    IsolationUnavailableCounts, TotalMicrovmState, inspect_isolation_status,
};
pub use isolation_release_inventory::{
    ActivatedReleaseTotalMicrovmInventory, ReleaseInventoryError, ReleaseTotalMicrovmInventory,
    RuntimeDomainAssignment, RuntimeDomainAssignmentPlan, RuntimeDomainBinding,
    RuntimeDomainPolicyAssignmentError, total_inventory_from_system_release,
    total_inventory_from_system_release_assignments,
};
pub use isolation_total_runtime::{
    TotalMicrovmInventoryEntry, TotalMicrovmRuntimeError, TotalMicrovmRuntimeProof,
};
pub use memory::{
    BootDmaReservation, FrameAllocator, InactiveTableReservation, MemoryError, MemoryKind,
    MemoryMap, MemoryRegion, OwnedInactiveTableReservation, PAGE_SIZE, PhysAddr,
};
pub use memory_resource::{
    MemoryBackingBackendRequest, MemoryBackingKind, MemoryBackingOperationError, MemoryMapping,
    MemoryMappingBackend, MemoryMappingBackendRequest, MemoryMappingId,
    MemoryMappingOperationError, MemoryMappingPair, MemoryMappingPairOperationError,
    MemoryMappingPairRemovalError, MemoryMappingPairRemovalState, MemoryMappingRevocationBackend,
    MemoryObjectBackingBackend, MemoryObjectId, MemoryPhysicalBacking, MemoryPoolId,
    MemoryPoolTable, MemoryResourceError, MemoryRevocationSummary, MemoryUsage,
};
pub use microvm_projection::{
    ActiveMicrovmProjectionPlan, MicrovmProjectionDescriptor, MicrovmProjectionError,
    MicrovmProjectionFailure, MicrovmProjectionIdentity, MicrovmProjectionKind,
    MicrovmProjectionPlan, MicrovmProjectionRequirements, admit_microvm_projection,
};
pub use pe::{
    MAX_PE_IMAGE_BYTES, MAX_PE_RELOCATIONS, MAX_PE_SECTIONS, PeAllocatedRegion, PeAllocationError,
    PeError, PeFileInspection, PeFileSection, PeImage, PeLoadRegion, PeSection,
};
pub use platform::{Architecture, Hypervisor, IsolationClass, VmRole};
pub use policy::{
    DeviceAddress, DeviceGrant, HostDevice, IommuTopology, MAX_VM_NAME, PolicyError, SystemPolicy,
    VmName, VmPolicy,
};
pub use protected_channel::{
    AUTHORITY_RECEIPT_BYTES, AuthenticatedProtectionAdmission, AuthenticatedProtectionMode,
    AuthorityReceipt, LAUNCH_REQUEST_BYTES, LaunchRequest, ProtectedChannelError,
    UnverifiedVbsAttestationReport, VBS_ATTESTATION_CHALLENGE_BYTES, VBS_ATTESTATION_DATA_BYTES,
    VBS_ATTESTATION_ENVELOPE_BYTES, VBS_ATTESTATION_REPORT_MAX_BYTES, VBS_AUTHORITY_CONTEXT_BYTES,
    VBS_ENCLAVE_IDENTITY_BYTES, VBS_RECEIPT_VERIFICATION_INPUT_BYTES,
    VBS_REPORT_PACKAGE_HEADER_BYTES, VBS_REPORT_SIGNED_STATEMENT_BYTES,
    VBS_SEALED_KEY_BLOB_MAX_BYTES, VBS_SEALED_KEY_CONFIRMATION_BYTES,
    VBS_SEALED_KEY_ENVELOPE_BYTES, VBS_WORKLOAD_CHALLENGE_BYTES, VBS_WORKLOAD_RESULT_BYTES,
    VBS_WORKLOAD_SECRET_REQUEST_BYTES, VbsAttestationData, VbsAttestationEnvelope,
    VbsAttestationExpectation, VbsAuthorityContext, VbsAuthorityOperation, VbsSealedKeyEnvelope,
};
pub use protected_execution::{
    PROTECTION_POLICY_BYTES, PROTECTION_REPORT_BYTES, ProtectionAdmission, ProtectionBackend,
    ProtectionClaims, ProtectionError, ProtectionEvidenceSource, ProtectionPolicy,
    ProtectionReport, ProtectionSession,
};
pub use protected_monitor::{
    DomainId, DomainState, GranuleHardware, GranuleHardwareOutcome, GranuleId, GranuleState,
    GranuleTransition, GranuleTransitionKind, MonitorError, ProtectedMonitor,
};
pub use scheduler::{
    BalanceOutcome, BalancePolicyError, BalanceTarget, DetachedTask, KernelScheduleError,
    KernelScheduler, MigrationMailbox, MigrationMailboxError, OwnershipMailbox,
    OwnershipMailboxError, PeriodicBalancer, Priority, ScheduleOutcome, Scheduler, SchedulerError,
    SchedulerLoad, TaskAttachError, TaskId, TaskMigration, TaskState,
};
pub use service_lifecycle::{
    AccountedServiceSupervisor, AccountedServiceSupervisorError,
    CleanedSupervisedConstructedService, CleanedSupervisedConstructedServiceFault,
    CleanedSupervisedConstructedServiceViolation, RestartPolicy,
    ServiceAddressSpaceEraser, ServiceCleanupError, ServiceCleanupTicket,
    ServiceDeadlineCancellationError, ServiceError, ServiceFault, ServiceId, ServiceRecovery,
    ServiceRecoveryError, ServiceRegistrationPlan, ServiceRestartCommit, ServiceRetirement,
    ServiceState, ServiceStatusSnapshot, ServiceSupervisor, ServiceViolation,
    SupervisedConstructedServiceCleanupFailure,
    SupervisedConstructedServiceDispatchFailure, SupervisedConstructedServiceFault,
    SupervisedConstructedServiceFaultCleanupFailure,
    SupervisedConstructedServiceFaultDispatchFailure, SupervisedConstructedServiceRetirement,
    SupervisedConstructedServiceViolation, SupervisedConstructedServiceViolationCleanupFailure,
    SupervisedConstructedServiceViolationDispatchFailure,
    SupervisedNativeDeviceServiceDispatch, SupervisedNativeDeviceServiceDispatchError,
    SupervisedNativeDeviceServiceFreeze, SupervisedNativeDeviceServiceFrozenRetirementError,
    SupervisedNativeDeviceServiceRetirement, SupervisedNativeDeviceServiceRetirementError,
    SupervisedServiceTask,
};
pub use shared_buffer_syscall::{
    SharedBufferSyscallError, SharedBufferSyscallExecutor, SharedBufferUserAccess,
    SharedBufferUserCopy, SharedWriteCopySyscallError, SharedWriteCopySyscallExecutor,
};
pub use shared_memory::{
    HostResourceHandle, HostResourceRetirer, ServiceResourceCleanupError, ServiceResourceEraser,
    SharedAccess, SharedBindingError, SharedBindingId, SharedCleanupError, SharedCleanupReport,
    SharedEndpoint, SharedEndpointRequest, SharedMemoryBindings, SharedRevocation,
    SharedWriteCopyBindingId, SharedWriteCopyBindings, SharedWriteCopyResource,
    revoke_task_shared_bindings_before_resume,
};
pub use syscall::{
    BufferCompletion, CAPABILITY_TRANSFER_DESCRIPTOR_BYTES, CapabilityTransferDescriptor,
    MAX_SHARED_BUFFER_SYSCALL_BYTES, MAX_SYSCALL_INLINE_PAYLOAD, RECEIVED_CAPABILITY_TOKEN_BYTES,
    SyscallCompletionStatus, SyscallError, SyscallRequest, UserCallDecodeError, UserCallFrame,
    UserReturnError, X86_USER_CALL_VECTOR, decode_capability_transfers,
};
pub use task_runtime::{
    AccountedTaskRuntime, AccountedTaskRuntimeError, BlockedReceive, ControlEvent, DeadlineReceive,
    DetachedTaskDomain, DomainBalanceError, DomainBalanceOutcome, ExpiredReceive, FaultRetirement,
    FixedPeerBinding, FixedPeerDelivery, FixedPeerDirection, FixedPeerError, FixedPeerReceipt, FixedPeerRouteId, FixedPeerRouteSnapshot, LauncherReceiptRoute,
    IpcDeliveryObservation, MAX_TASK_DELEGATIONS, NetworkPacketDispatcher, PeerDeath, PeerDeathReason, PeriodicDomainBalancer,
    QueuedMessageShape, ReceiveDeadline, ReceiveDeadlineTick, ReceiveTimeout, ReceivedMessage,
    TASK_CONTROL_PEERS, TASK_INBOX_MESSAGES, TaskProtocolViolation, TaskRuntime, TaskRuntimeError,
    TaskTermination, TaskTerminationDispatch, TaskTerminationDispatchError, TaskTerminationIdle,
    TaskViolationRetirement, TimerDomainBalanceOutcome,
};
pub use virtual_block::{
    AdmittedVirtualBlockRequest, CapabilitySelectedVirtualBlockBackend,
    MAX_VIRTUAL_BLOCK_QUEUE_SLOTS, MAX_VIRTUAL_BLOCK_TRANSFER_BYTES,
    VIRTUAL_BLOCK_COMPLETION_ACK_PORT, VIRTUAL_BLOCK_COMPLETION_ACK_VALUE,
    VIRTUAL_BLOCK_COMPLETION_BYTES, VIRTUAL_BLOCK_CONFIGURATION_BYTES, VIRTUAL_BLOCK_DOORBELL_PORT,
    VIRTUAL_BLOCK_DOORBELL_VALUE, VIRTUAL_BLOCK_FEATURE_FLUSH,
    VIRTUAL_BLOCK_MMIO_COMPLETION_ACK_OFFSET, VIRTUAL_BLOCK_MMIO_DOORBELL_OFFSET,
    VIRTUAL_BLOCK_REQUEST_BYTES, VIRTUAL_BLOCK_RESUME_STATE_BYTES, VirtualBlockAuthorityError,
    VirtualBlockBackend, VirtualBlockBackendAuthority, VirtualBlockCapabilityError,
    VirtualBlockCompletion, VirtualBlockCompletionAckError, VirtualBlockCompletionAckResult,
    VirtualBlockCompletionAckRunError, VirtualBlockCompletionAckRunResult,
    VirtualBlockCompletionStatus, VirtualBlockConfiguration, VirtualBlockConfigurationPage,
    VirtualBlockDevice, VirtualBlockDeviceState, VirtualBlockDoorbellError,
    VirtualBlockDoorbellResult, VirtualBlockError, VirtualBlockExecutionError,
    VirtualBlockExecutionOutcome, VirtualBlockExecutionResult, VirtualBlockGuestCompletion,
    VirtualBlockGuestCompletionTicket, VirtualBlockGuestDriver, VirtualBlockGuestNotification,
    VirtualBlockGuestQueueTransport, VirtualBlockGuestQueueTransportError,
    VirtualBlockGuestSubmission, VirtualBlockGuestTerminalReason, VirtualBlockLostExecution,
    VirtualBlockMutationError, VirtualBlockOperation, VirtualBlockPciAttachment,
    VirtualBlockPciAttachmentState, VirtualBlockPciCleanupError, VirtualBlockPciCleanupMode,
    VirtualBlockPciCleanupRecord, VirtualBlockPciError, VirtualBlockPciFunctionRevoker,
    VirtualBlockPciGuestMemoryMapper, VirtualBlockPciGuestWindowBackend,
    VirtualBlockPciMemoryMapper, VirtualBlockPciResourceRevoker, VirtualBlockPciWindowBackend,
    VirtualBlockProcessError, VirtualBlockProcessOutcome, VirtualBlockProcessResult,
    VirtualBlockQueueBridge, VirtualBlockQueueError, VirtualBlockQueueLayout, VirtualBlockRequest,
    VirtualBlockRestartImage, VirtualBlockResumePage, VirtualBlockResumeState,
    VirtualBlockRunError, VirtualBlockRunResult, VirtualBlockTicket,
    VirtualBlockTransactionOutcome, VirtualBlockTransactionRunError,
    VirtualBlockTransactionRunResult, VirtualBlockTransport, VirtualBlockVmmMemory,
    execute_virtual_block_request, process_virtual_block_completion_ack,
    process_virtual_block_doorbell, process_virtual_block_mmio_completion_ack,
    process_virtual_block_mmio_doorbell, process_virtual_block_request,
    run_virtual_block_completion_ack_once, run_virtual_block_doorbell_once,
    run_virtual_block_mmio_transaction_once, run_virtual_block_transaction_once,
};
pub use virtual_gpu::{
    BatchedDispatch, BufferAccess, BufferId, BufferMode, ControlBufferId, ControlBufferTable,
    Dispatch, DispatchId, DispatchTable, GPU_DOORBELL_PORT, GPU_QUEUE_MESSAGE_BYTES,
    GpuBatchExecutor, GpuCommandRing, GpuCommandServiceError, GpuCompletion, GpuCompletionReceiver,
    GpuCompletionRing, GpuCompletionSender, GpuCompletionStatus, GpuControlPlaneAuthority,
    GpuDataPlaneBinding, GpuDispatchBatch, GpuError, GpuGuestCommandPublisher, GpuHostBackend,
    GpuLifecycleError, GpuQueueIdentity, GpuQueueReceiver, GpuQueueSender, GpuResourceBackend,
    GpuResourceOutcome, GpuResourceResponse, GpuResourceResponseReceiver,
    GpuResourceResponseSender, GpuRingConsumer, GpuRingProducer, GpuRingTicket,
    GpuSharedQueueLayout, GpuSharedRingIndices, GpuSubmitError, GpuVmmMemory, GpuVmmQueueBridge,
    GpuVmmQueueError, KernelId, MAX_ACTIVE_EXPERTS, MAX_BATCH_DISPATCHES, MAX_DISPATCH_BUFFERS,
    MAX_DISPATCH_SCALARS, MAX_GPU_BENCHMARK_ELEMENTS, MAX_GPU_BENCHMARK_ITERATIONS,
    MAX_GPU_CONTROL_BYTES, MAX_GPU_QUEUE_SLOTS, MediatedGpuExecutor, PreparedGpuBatch,
    PreparedGpuDispatch, ResourceCommand, ScalarArg, ScalarKind, ValidatedExpertSelection,
    ValidatedGpuBatch, ValidatedKernelLaunch, ValidatedMoeKernelLaunch, VerifiedGpuKernelBundle,
    VirtualGpuSession, process_gpu_resource_command, process_gpu_resource_command_with_response,
    submit_gpu_batch, submit_gpu_batch_to_completion_ring, submit_gpu_batch_with_completions,
    submit_gpu_control_batch, verify_gpu_kernel_bundle,
};
pub use virtual_pci::{
    MAX_VIRTUAL_PCI_FUNCTIONS, PCI_COMMAND_INTERRUPT_DISABLE, PCI_COMMAND_MEMORY_SPACE,
    PCI_CONFIGURATION_ADDRESS_PORT, PCI_CONFIGURATION_DATA_PORT, PCI_CONFIGURATION_IO_RULES,
    PCI_TYPE0_CONFIGURATION_BYTES, VirtualPciAttachedFunction, VirtualPciAttachedResources,
    VirtualPciAttachmentId, VirtualPciBackendMemoryMapper, VirtualPciConfigurationMechanismOne,
    VirtualPciConfigurationRouter, VirtualPciError, VirtualPciFunctionRevoker, VirtualPciIdentity,
    VirtualPciIoOutcome, VirtualPciLocation, VirtualPciMemoryBar, VirtualPciMemoryMapper,
    VirtualPciMmioWindow, VirtualPciNativeResourceError, VirtualPciResetError, VirtualPciRunError,
    VirtualPciType0Function, VirtualPciWriteOutcome, run_pci_configuration_once,
    run_pci_configuration_once_with_backend_mapper, run_pci_configuration_once_with_mapper,
};
pub use vm::{
    AffinityDeadlineVmBackend, DeadlineVmBackend, ExecutionPoisonReason, GuestAccess,
    GuestMappedRange, GuestMappingId, GuestMappingRevoker, GuestMemory, GuestRegion,
    HYPERCALL_BYTES, Hypercall, HypercallOperation, HypercallRouter, IoReadCompleter,
    MAX_GUEST_REGIONS, MappingRevocationError, MmioWriteCompleter, RevocableVmBackend,
    RoutedHypercall, ScheduledDeadlineVmBackend, ScheduledSmpVmBackend, ScheduledVcpuOutcome,
    VmBackend, VmDeadlineOutcome, VmError, VmExit, VmId, VmRunError, VmState, VmTable,
    decode_hypercall_exit, revoke_mapping_before_resume, revoke_tracked_mapping_before_resume,
};
pub use vm_dispatch::{
    ExitDisposition, IoDirection, IoPortPolicy, IoPortRule, MAX_IO_PORT_RULES, dispatch_vm_exit,
    run_vm_once, run_vm_once_for_mmio,
};
pub use vm_interrupt::{
    InterruptPolicy, MicrovmInterfaceInterruptError, MicrovmInterfaceRequestInterrupt,
    MicrovmInterfaceResponseInterrupt, VirtualBlockInterruptError,
    deliver_microvm_interface_request_interrupt, deliver_microvm_interface_response_interrupt,
    inject_virtual_block_interrupt, inject_vm_interrupt,
};
