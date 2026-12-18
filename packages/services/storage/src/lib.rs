#![no_std]

//! Capability-native stable object and metadata foundation for MRML storage.
//!
//! Names and stable object IDs identify resources but never authorize access.
//! The storage service owns bounded generational handles, canonical metadata,
//! COW transactions, and a capability-controlled exact-block service boundary.
//! Physical device drivers and durability evidence remain later layers.

mod allocation;
mod authority;
mod authority_checkpoint;
mod block;
mod block_protocol;
mod block_provider_health;
mod block_service;
mod cow;
mod create;
mod decode_record;
mod directory;
mod extent;
mod file;
mod filesystem_mount;
mod filesystem_open;
#[cfg(not(target_os = "uefi"))]
mod filesystem_provider_launch;
mod format;
mod gigafs_image_reader;
mod identity;
mod kernel_transport;
mod microvm_block_read;
mod object_id_allocator;
mod read_only_block_image;
mod offline_image;
mod provider_owned_generation;
mod recovery;
mod recovery_journal;
mod release_journal;
mod session_volume_open;
mod service_loop;
mod storage_module;
#[cfg(not(target_os = "uefi"))]
mod supervised_mount;
#[cfg(not(target_os = "uefi"))]
pub use supervised_mount::{
    FilesystemInboxMessage, FilesystemMountParent, MountRegistrationError, SupervisedFileOpen, SupervisedMountEndpoint,
};
mod transaction;

pub use decode_record::{DecodeRecordError, decode_exact_record};
pub use read_only_block_image::{ReadOnlyBlockDispatchError, ReadOnlyBlockImage};

pub use allocation::{
    ALLOCATION_IMAGE_HEADER_BYTES, ALLOCATION_RECORD_BYTES, AllocationChange, AllocationError,
    AllocationImage, AllocationIndex, AllocationKind, AllocationRecord, AllocationUpdateError,
    AllocationWriteBackend, MAX_ALLOCATION_BLOCKS, PreparedAllocationUpdate,
};
pub use authority::{
    StorageAuthorityError, StorageAuthorityReservation, StorageAuthorityTable, StorageHandle,
    StorageObjectKind, StoragePrincipal, StorageRights,
};
pub use authority_checkpoint::{
    AUTHORITY_CHECKPOINT_GRANT_BYTES, AUTHORITY_CHECKPOINT_HEADER_BYTES,
    AUTHORITY_RECOVERY_STATE_BYTES, AuthenticatedAuthorityCheckpoint,
    AuthenticatedAuthorityRecoveryState, AuthorityCheckpoint, AuthorityCheckpointError,
    AuthorityCheckpointProofIssuer, AuthorityRecoveryCommitError, AuthorityRecoveryCommitFailure,
    AuthorityRecoveryGuard, AuthorityRecoveryStateStore, AuthorityRecoveryValidationError,
    AuthorityRecoveryValidationResult, AuthorityRecoveryValidator, AuthorityStorageError,
    BootBoundRecoveryStateStore, BootRecoveryAdmission, BootRecoveryStateError,
    CanonicalAuthorityRecoveryState, CommittedRecoveredStorageAuthorities,
    OwnerApprovedAuthorityCheckpoint, PendingAuthorityResolutionError,
    PendingRecoveredStorageAuthorities, PendingValidatedStorageAuthorities,
    PreparedStableAuthorities, RecoveredStorageAuthorities, StableAuthorities,
    StorageRecoveryGrant, authority_checkpoint_digest, decode_canonical_authority_recovery_state,
    encode_authority_checkpoint, prepare_stable_authorities, recover_selected_stable_authorities,
    recover_selected_stable_authorities_and_commit,
    recover_selected_validate_and_commit_stable_authorities, recover_stable_authorities,
    recover_stable_authorities_and_commit, recover_validate_and_commit_stable_authorities,
    validate_authenticated_authority_recovery_state,
};
pub use block::{BlockFileSession, BlockVolume, BlockVolumeError, StorageBlockDevice};
pub use block_protocol::{
    BLOCK_PROTOCOL_VERSION, BLOCK_REQUEST_BYTES, BLOCK_RESPONSE_BYTES, BlockBufferAccess,
    BlockDispatchBuffer, BlockOpcode, BlockProtocolDispatcher, BlockProtocolError, BlockRequest,
    BlockResponse, BlockStatus, MAX_BLOCK_TRANSFER_BYTES,
};
pub use block_provider_health::{
    BlockProviderHealthError, BlockProviderHealthReceipt, BlockProviderModuleSupervisor,
    ValidatedBlockProviderBackend, healthcheck_block_provider,
};
pub use block_service::{
    BlockDeviceDescriptor, BlockDeviceId, BlockRights, BlockService, BlockServiceBackend,
    BlockServiceError, BlockSessionGrant, BlockSessionHandle, CanonicalUefiBlockDevicePathError,
    CanonicalUefiHardDriveMedia, CanonicalUefiPciHop, CanonicalUefiSataBlockRoute,
    CanonicalUefiSataRouteError, ExactNativeBlockCorrelationError,
    ExactNativeBlockCorrelationVerifier, InstalledRecoveryBlockSession,
    InstalledRecoverySessionError, MAX_CANONICAL_UEFI_BLOCK_DEVICE_PATH_BYTES,
    MAX_CANONICAL_UEFI_PCI_HOPS, NativeBlockCorrelationError, NativeBlockCorrelationVerifier,
    NativeSataBlockRoute, NativeSataRouteError, OwnedCowCheckedExtent, OwnedCowCheckedOpenError, OwnedCowExtentError, OwnedCowFileError,
    OwnedCowOpenError, OwnedCowRecoveredImage, OwnedMemoryCowBlock, OwnedMemoryCowBlocks,
    OwnedMemoryCowBlocksRead, OwnedMemoryCowError,
    OwnedMemoryCowRead, PlatformBlockDeviceDescriptor,
    PlatformBlockDeviceIdentity, PlatformBlockTransport, SataNativeBlockCorrelationError,
    SataNativeBlockCorrelationVerifier, ServicedBlockDevice, canonical_uefi_block_stable_id,
    parse_canonical_uefi_sata_block_route,
};
pub use cow::{
    CowMetadataImage, CowMetadataWrite, CowPlanError, CowPublicationBackend, CowPublicationPlan,
    CowPublishError,
};
pub use create::{
    CommittedCreate, CreateCommitError, InitialDirectoryState, InitialObjectState, PreparedCreate,
    PreparedCreateError, PreparedInitialObject,
};
pub use directory::{
    CommittedDirectoryMovePlan, DIRECTORY_IMAGE_HEADER_BYTES, DirectoryAncestryBackend,
    DirectoryAncestryError, DirectoryAncestryProof, DirectoryClosureError, DirectoryError,
    DirectoryImage, DirectoryImageError, DirectoryMoveStageError, DirectoryMoveSuccessor,
    DirectoryMoveSuccessorPlan, DirectoryMutationProof, DirectoryMutationSuccessorPlan,
    DirectoryState, DirectorySuccessorBackend, DirectorySuccessorClosure, DirectorySuccessorError,
    DirectorySuccessorLayout, DirectoryUpdateError, DirectoryWriteBackend,
    GigaFsChildSummary, GigaFsDepthCounts, GigaFsInventory, GigaFsLocatedInventory, GigaFsModel, GigaFsModelError,
    GigaFsNestedModel, GigaFsPageCursor, PreparedDirectoryMovePlan, PreparedDirectoryUpdate,
    PreparedInitialDirectory,
    StorageObjectAllocator, prepare_initial_directory, prove_directory_move_ancestry,
    prove_directory_mutation_ancestry,
};
pub use directory::{GigaFsPosixProfile, GigaFsProfileLookup, GigaFsProfileMetadata, GigaFsProfilePresence};
pub use extent::{
    EXTENT_IMAGE_HEADER_BYTES, EXTENT_RECORD_BYTES, ExtentError, ExtentImage, ExtentKind,
    ExtentLocation, ExtentMap, ExtentRecord, LogicalExtent, LogicalExtentRangeError, MAX_EXTENT_BLOCKS,
};
pub use file::{
    FileReadBackend, FileReadError, FileState, FileStateError, FileWriteBackend,
    FileWriteCommitError, FileWriteError, FileWritePublishError, InitialFileError,
    InitialFileWriteBackend, MAX_FILE_READ_BYTES, MAX_FILE_WRITE_BYTES,
    MAX_PROTECTED_METADATA_RANGES, PreparedFileWrite, PreparedInitialFile, prepare_initial_file,
};
pub use filesystem_mount::{
    FILESYSTEM_BOOT_SECTOR_BYTES, FilesystemBootSectorError, FilesystemBootSectorReader,
    SessionBackedFilesystemBootstrap,
};
pub use filesystem_open::{
    ApplicationFileProtocol, ApplicationFileRead, ApplicationFileReadError, ApplicationFileRecipient,
    ApplicationReadNames, CheckedApplicationReadBackend, CheckedOpenedFileSnapshot, OwnedApplicationFile, RetainedFileVersion,
    MAX_APPLICATION_FILE_READ,
    AuthenticatedFilesystemLookup, FilesystemOpenBroker, FilesystemOpenError, FilesystemOpenKind,
    FilesystemOpenReservation,
};
#[cfg(not(target_os = "uefi"))]
pub use filesystem_provider_launch::{
    ActiveNativeFilesystemProvider, CleanedFaultedNativeFilesystemProvider,
    CleanedNativeFilesystemProviderFaultDispatchFailure,
    CleanedNativeFilesystemProviderRetirementDispatchFailure,
    CleanedNativeFilesystemProviderViolationDispatchFailure,
    CleanedRetiredNativeFilesystemProvider, CleanedViolatingNativeFilesystemProvider,
    DispatchedFaultedNativeFilesystemProvider, DispatchedRetiredNativeFilesystemProvider,
    DispatchedViolatingNativeFilesystemProvider, FaultedNativeFilesystemProvider,
    FaultedNativeFilesystemProviderTeardownFailure, FilesystemProviderLaunchBackend,
    FilesystemProviderLaunchError, FilesystemProviderLaunchReceipt,
    FilesystemProviderTeardownBackend, FilesystemProviderTeardownError,
    NativeFilesystemProviderActivationError, NativeFilesystemProviderActivationFailure,
    NativeFilesystemProviderActiveRetirementError, NativeFilesystemProviderInstance,
    NativeFilesystemProviderLaunchError, NativeFilesystemProviderLaunchPreflightError,
    NativeFilesystemProviderLaunchSpec, NativeFilesystemProviderLaunchSpecError,
    NativeFilesystemProviderReadyError, NativeFilesystemProviderReadyFailure,
    NativeFilesystemProviderRestartError, NativeFilesystemProviderRestartFailure,
    NativeFilesystemProviderRetirement, NativeFilesystemProviderRetirementError,
    NativeFilesystemProviderStopCause,
    NativeFilesystemProviderSupervisedFaultFailure,
    NativeFilesystemProviderSupervisedRetirementFailure,
    NativeFilesystemProviderSupervisedViolationFailure, NativeFilesystemProviderTeardownBackend,
    ResourceReleasedFaultedNativeFilesystemProvider,
    ResourceReleasedNativeFilesystemProviderFaultCleanupFailure,
    ResourceReleasedNativeFilesystemProviderRetirementCleanupFailure,
    ResourceReleasedNativeFilesystemProviderViolationCleanupFailure,
    ResourceReleasedRetiredNativeFilesystemProvider,
    ResourceReleasedViolatingNativeFilesystemProvider, RestartableStoppedNativeFilesystemProvider,
    RestartedNativeFilesystemProvider, RetiredNativeFilesystemProvider,
    RetiredNativeFilesystemProviderTeardownFailure, ViolatingNativeFilesystemProvider,
    ViolatingNativeFilesystemProviderTeardownFailure, ReadyNativeFilesystemProvider,
    accept_native_filesystem_provider_ready, activate_native_filesystem_provider,
    complete_resource_released_native_filesystem_provider_fault_cleanup,
    complete_resource_released_native_filesystem_provider_retirement_cleanup,
    complete_resource_released_native_filesystem_provider_violation_cleanup,
    dispatch_cleaned_native_filesystem_provider_fault,
    dispatch_cleaned_native_filesystem_provider_retirement,
    dispatch_cleaned_native_filesystem_provider_violation,
    fault_current_supervised_native_filesystem_provider, launch_filesystem_provider,
    launch_native_filesystem_provider, restart_and_activate_native_filesystem_provider,
    retire_current_native_filesystem_provider,
    retire_current_native_filesystem_provider_on_active_x86_64,
    retire_current_supervised_native_filesystem_provider,
    teardown_faulted_native_filesystem_provider, teardown_filesystem_provider,
    teardown_retired_native_filesystem_provider, teardown_violating_native_filesystem_provider,
    violate_current_supervised_native_filesystem_provider,
};
pub use format::{
    DIRECTORY_ENTRY_BYTES, DIRECTORY_METADATA_BYTES, DirectoryEntry, DirectoryMetadata,
    FILE_METADATA_BYTES, FileMetadata, GigaFsImageMetadataReport, GigaFsImageReadError, GigaFsImageView,
    GigaFsSuperblockReport, MAX_METADATA_BLOCKS, MAX_STORAGE_NAME_BYTES, MetadataError,
    MetadataPointer, SUPERBLOCK_BYTES, StorageName, Superblock, VOLUME_HEADER_BYTES, VolumeHeader,
};
pub use gigafs_image_reader::{GigaFsImageReader, GigaFsReadAt, GigaFsReadAtError, GigaFsRootEntriesError};
pub use identity::{StorageIdentityError, StorageObjectId, VolumeId};
pub use kernel_transport::{BlockKernelTransport, BlockKernelTransportError};
pub use microvm_block_read::{
    MICROVM_BLOCK_READ_BYTES, MicrovmBlockReadConsumer, MicrovmBlockReadError,
    MicrovmBlockReadProvider, bind_microvm_block_read,
};
pub use object_id_allocator::{
    OBJECT_ID_ALLOCATOR_HEADER_BYTES, ObjectIdAllocatorError, ObjectIdAllocatorImage,
    ObjectIdAllocatorUpdateError, ObjectIdAllocatorWriteBackend, PreparedObjectIdReservation,
};
pub use offline_image::{BOOT_VOLUME_SNAPSHOT_BYTES, MAX_OFFLINE_IMAGE_BYTES, OfflineBackingError, OfflineFileReadError, OfflineGigaFsImage, OfflineImageError, OfflineSelectedFile, OwnedOfflineImage, OwnedOfflineRead, OwnedOfflineReadError};
pub use recovery::{
    CandidateValidationError, CowRecoveryValidator, ProvisionalBootMemberObservation,
    ProvisionalBootPairError, ReachableFileSelection, MAX_PROVISIONAL_BOOT_MEMBER_BYTES,
    ReachableRecoveryValidator, RecoveredReachableState, RecoveredSuperblock, RecoveryError,
    RecoveryMetadataBackend, recover_reachable_state, recover_reachable_superblock,
    recover_superblock,
};
pub use recovery_journal::{
    AuthenticatedRecoveryJournal, RECOVERY_JOURNAL_SLOT_BYTES, RecoveryJournalBackend,
    RecoveryJournalError,
};
pub use session_volume_open::{
    SessionFileBorrow, SessionFileBorrowError, SessionVolumeOpenError, SessionVolumeOpenScratch,
    SessionVolumeOwner, SessionVolumeReadError,
};
pub use release_journal::{
    AuthenticatedReleaseStateJournal, RELEASE_STATE_JOURNAL_SLOT_BYTES, ReleaseStateJournalBackend,
    ReleaseStateJournalError, encode_release_genesis_slot,
};
pub use service_loop::{
    BlockServiceLoop, BlockServiceLoopError, BlockServiceSyscalls, ReceivedBlockEnvelope,
};
pub use storage_module::{
    FILESYSTEM_BLOCK_ASSOCIATION_HANDOFF_BYTES, FilesystemBlockAssociation,
    FilesystemBlockAssociationError, FilesystemBlockAssociationHandoff,
    FilesystemBlockAssociationHandoffError, StorageModuleBackend, StorageModuleBinding,
    StorageModuleClass, StorageModuleError, StorageModuleRegistry, StorageModuleState,
};
pub use transaction::{
    StorageTransaction, StorageTransactionId, TransactionError, TransactionParticipant,
    TransactionPublishError, TransactionReceipt, TransactionResource,
};
