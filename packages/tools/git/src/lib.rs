#![no_std]

use mrml_runtime::{Text, Vector};

#[cfg(test)]
mod adversarial;
mod arrival_pack;
mod git_file_root;
mod audit_receipt;
mod authority_candidate;
mod authority_client;
mod authority_generation_record;
mod authority_wire;
mod backup_inventory;
mod backup_stream;
mod cache_pack;
mod cache_pack_file;
mod compaction;
mod compaction_file;
#[cfg(test)]
mod compression_oracle_tests;
#[cfg(target_os = "linux")]
mod credential_agent_unix;
mod detached_commit_proof;
mod detached_commit_proof_file;
mod diff;
mod gitd_core;
mod https_credential;
mod https_pack;
mod https_remote;
mod hybrid_signing;
mod index;
mod local_repack;
mod openpgp_provider;
mod pack_file;
#[cfg(any(test, feature = "gitd_intake_fixture", feature = "gitd_offline_graph_fixture"))]
mod scratch_extents;
#[cfg(feature = "gitd_offline_graph_fixture")]
pub use scratch_extents::RetainedFixturePack;
mod pack_set;
mod pending_protected_push;
mod protected_push;
#[cfg(target_os = "linux")]
mod protected_signer_unix;
mod quarantine;
mod receive_backend;
mod receive_journal;
mod receive_journal_file;
mod receive_pack_core;
mod receive_store;
mod ref_state;
mod ref_state_file;
mod remote;
mod repository;
mod repository_view;
mod signed_audit_receipt;
mod smart_protocol;
mod transport;
mod trust_policy;
mod trust_policy_file;
mod verification;

pub use arrival_pack::{ArrivalPackReadStatisticsSnapshot, ArrivalPackStore};
pub use audit_receipt::{
    AuditReceiptDirectory, AuditReceiptError, MAX_AUDIT_RECEIPT_BYTES, encode_audit_receipt,
    parse_audit_receipt,
};
pub use authority_candidate::{
    AuthorityCandidateContext, AuthorityCandidateRecord, AuthorityCandidateStatus,
    candidate_activation_digest, candidate_arrival_pack_digest, candidate_proof_set_digest,
    candidate_ref_update_digest,
};
pub use authority_client::{
    AUTHORITY_OP_ABORT_CANDIDATE, AUTHORITY_OP_AUTHORIZE_CANDIDATE, AUTHORITY_OP_AUTHORIZE_RECEIVE,
    AUTHORITY_OP_AUTHORIZE_REF_TRANSACTION, AUTHORITY_OP_BEGIN_CANDIDATE,
    AUTHORITY_OP_COMMIT_CANDIDATE, AUTHORITY_OP_COMPLETE_CANDIDATE,
    AUTHORITY_OP_INSTALL_CANDIDATE_PROOF, AUTHORITY_OP_INSTALL_PROOF,
    AUTHORITY_OP_PERSIST_CANDIDATE_RECEIPT, AUTHORITY_OP_QUERY_CANDIDATE,
    AUTHORITY_OP_QUERY_CANDIDATE_BY_ID, AUTHORITY_OP_QUERY_GENERATIONS,
    AUTHORITY_OP_SEAL_CANDIDATE_PROOF_SET, AUTHORITY_OP_SIGN_RECEIPT,
    AUTHORITY_OP_START_CANDIDATE_ACTIVATION, AUTHORITY_OP_VERIFY_COMMIT,
    AUTHORITY_OP_VERIFY_RECEIPT, ProtectedAuthorityRpc, RemoteProtectedReceiveAuthority,
};
pub use authority_generation_record::{
    AUTHORITY_GENERATION_RECORD_MAX_BYTES, AuthorityGenerationRecordError,
    authority_generation_record_name, encode_authority_generation_record,
    parse_authority_generation_record,
};
pub use authority_wire::{
    AuthorityCandidateLookup, AuthorityCandidateProofRequest, AuthorityCandidateStatusResult,
    AuthorityCommitRequest, AuthorityProofInstallRequest, AuthorityReceiptRequest,
    AuthorityRefTransactionRequest, MAX_AUTHORITY_COMMIT_BYTES,
    MAX_AUTHORITY_RECEIPT_TRANSCRIPT_BYTES, encode_authority_candidate,
    encode_authority_candidate_lookup, encode_authority_candidate_proof,
    encode_authority_candidate_record, encode_authority_candidate_status_result,
    encode_authority_commit, encode_authority_generation_query, encode_authority_generation_result,
    encode_authority_proof_install, encode_authority_receipt, encode_authority_receive,
    encode_authority_ref_transaction, parse_authority_candidate, parse_authority_candidate_lookup,
    parse_authority_candidate_proof, parse_authority_candidate_record,
    parse_authority_candidate_status_result, parse_authority_commit,
    parse_authority_generation_query, parse_authority_generation_result,
    parse_authority_proof_install, parse_authority_receipt, parse_authority_receive,
    parse_authority_ref_transaction,
};
pub use backup_inventory::{
    BACKUP_VOLUME_MASK, BackupInventory, BackupInventoryEntry, BackupInventoryError,
    BackupInventoryFileKind, BackupRepositoryGeneration, BackupVolume, MAX_BACKUP_INVENTORY_BYTES,
    MAX_BACKUP_INVENTORY_ENTRIES, encode_backup_inventory, parse_backup_inventory,
};
pub use backup_stream::{
    BACKUP_FRAME_OVERHEAD, BACKUP_STREAM_HEADER_BYTES, BackupStreamError, BackupStreamHeader,
    encode_backup_stream_header, open_backup_frame, parse_backup_stream_header, seal_backup_frame,
};
pub use cache_pack::{
    ImmutablePackCache, MAX_CACHED_PACK_BYTES, MAX_PACK_CACHE_ENTRIES, MAX_PACK_CACHE_KEY_BYTES,
    MAX_PACK_CACHE_OBJECTS_PER_SIDE, PackCacheError, PackCacheKey,
};
pub use cache_pack_file::{ImmutablePackCacheDirectory, PackCacheFileError};
pub use compaction::{
    COMPACTION_DEFLATE_LEVEL, COMPACTION_DELTA_WINDOW, COMPACTION_FREE_RESERVE_BYTES,
    COMPACTION_MAX_DELTA_DEPTH, COMPACTION_MEMORY_LIMIT_BYTES, COMPACTION_WORKERS, CompactionError,
    CompactionJournal, CompactionPhase, CompactionProfile, CompactionResources, CompactionResult,
    CompactionSnapshot, CrashOutcome, compact_reachable,
};
#[cfg(target_os = "linux")]
pub use credential_agent_unix::{
    CredentialAgentCapability, CredentialAgentError, CredentialAgentPeer, CredentialAgentRequest,
    CredentialAgentSession, UnixHttpsCredentialProvider, decode_credential_agent_hello,
    decode_credential_agent_request, encode_credential_agent_hello,
    encode_credential_agent_request, encode_credential_agent_response,
};
pub use detached_commit_proof::{
    DetachedCommitProofRecord, DetachedCommitProofStore, DetachedHybridCommitVerifier,
    DurableDetachedHybridCommitVerifier, MAX_DETACHED_COMMIT_PROOFS,
};
pub use detached_commit_proof_file::{
    DetachedCommitProofFileError, DurableDetachedCommitProofDirectory,
};
pub use diff::{FileDiff, MAX_DIFF_OUTPUT};
pub use gitd_core::{
    AnnotatedTagDetails, AnnotatedTagPage, BlobPage, BoundedRead, BoundedWrite,
    CandidateRefTransaction, CandidateRefUpdate, CommitDetails, CommitPage, FullRefName,
    GitdCoreBackend, GitdCoreError, ImmutablePackDescriptor, MAX_REFS_PER_TRANSACTION,
    PackGeneration, QueryLimits, ReadmeCandidate, RepositoryEvent, RepositoryEventCursor,
    RepositoryEventPage, RepositoryGeneration, RepositoryIdentity, RepositoryPath,
    RepositorySummary, RevocationGeneration, SignaturePurpose, SmartGitOperation, SmartGitRequest,
    SmartGitResponse, TreePage, TrustGeneration, VerificationSummary, VerifiedMetadataDescriptor,
    VerifiedRefTransaction, VerifiedRefUpdate, WorkBudget, build_verified_fast_forward_transaction,
};
pub use https_credential::{
    HttpsCredentialAction, HttpsCredentialError, HttpsCredentialProvider, HttpsCredentialScope,
    ScopedBearerCredential,
};
pub use https_pack::{FilePackOutput, HttpsPackError, PackOutput, V2PackResponseDecoder};
pub use https_remote::{
    HttpsDiscovery, HttpsRefAdvertisement, HttpsRemote, HttpsRemoteError, HttpsTransport, HttpsUploadSession,
    MAX_FETCH_HAVES_PER_REQUEST, MAX_FETCH_WANTS_PER_REQUEST, SmartGitService,
};
pub use hybrid_signing::{sign_ml_dsa_65_git_payload, verify_ml_dsa_65_git_payload};
pub use index::{Index, IndexEntry, IndexError};
pub use local_repack::LocalRepackResult;
pub use mrml_openpgp::{
    DigestAlgorithm as OpenPgpDigestAlgorithm, Error as OpenPgpError,
    Fingerprint as OpenPgpFingerprint, PublicKey as OpenPgpPublicKey,
    SigningKey as OpenPgpSigningKey, VerificationPolicy as OpenPgpVerificationPolicy,
    VerifiedSignature as VerifiedOpenPgpSignature, parse_public_key_ascii, sign_detached_ascii,
    verify_detached_ascii, verify_detached_ascii_with_public_key,
};
pub use mrml_git_core::{
    Commit, Object, ObjectError, ObjectKind, TreeEntry, decode_loose_object, encode_loose_object,
    encode_loose_object_with_format, parse_tree, parse_tree_with_format,
};
pub use openpgp_provider::{
    OpenPgpServiceError, describe_public_key_via_interface, sign_git_payload_via_interface,
};
pub use mrml_git_core::{
    PackError, PackObject, PackStreamEncoder, PackStreamOutput, encode_pack,
    encode_pack_with_format, parse_pack, parse_pack_with_format, parse_pack_with_index,
    write_pack_without_deltas,
};
pub use mrml_git_core::{
    DEFAULT_MAX_PACK_INDEX_OBJECTS, PackIndex, PackIndexEntry, PackIndexError, build_pack_index_v2,
    parse_pack_index_v2,
};
pub use pack_set::{
    MAX_PACK_SET_MANIFEST_BYTES, PackSetEntry, PackSetError, PackSetLimits, PackSetManifest,
    encode_pack_set_manifest, parse_pack_set_manifest,
};
pub use protected_push::{
    CapabilityVerifiedProofSigner, HybridCommitSignatures, HybridCommitSigningProvider,
    ProtectedCommitProofSigner, ProtectedCommitSigningRequest, ProtectedSignerGenerationAdvancer,
    sign_protected_introduced_history,
};
#[cfg(target_os = "linux")]
pub use protected_signer_unix::{
    OP_ADVANCE_GENERATION, OP_HEALTH, ProtectedSignerAdvanceRequest, ProtectedSignerCapability,
    ProtectedSignerHealthRequest, ProtectedSignerPeer, ProtectedSignerRequest,
    ProtectedSignerSession, UnixProtectedCommitSigningProvider, UnixProtectedSignerError,
    decode_advance_request, decode_health_request, decode_health_response,
    decode_protected_signer_hello, decode_protected_signer_request, encode_advance_response,
    encode_health_request, encode_health_response, encode_protected_signer_hello,
    encode_protected_signer_response, protected_signer_operation,
};
pub use quarantine::{
    ActivationSnapshot, AuditReceipt, DEFAULT_MAX_EXPANDED_OBJECT_BYTES,
    DEFAULT_MAX_INCOMING_PACK_BYTES, DEFAULT_MAX_INDIVIDUAL_OBJECT_BYTES,
    DEFAULT_MAX_OBJECTS_PER_PUSH, DEFAULT_MINIMUM_FREE_SPACE_BYTES, DurableFailure,
    DurableReceiveError, DurableReceiveStore, PushDiskReservation, PushStorageForecast,
    QuarantineError, QuarantineLimits, QuarantinePhase, QuarantineTransaction,
    QuarantineTransactionId, durably_activate_verified_receive, expected_audit_receipt,
    reserve_push_disk, reserve_push_disk_before_body,
};
pub use receive_backend::{
    PreparedProtectedReceive, ProtectedCommitVerifier, activate_prepared_protected_receive,
    finish_prepared_conventional_receive, finish_prepared_protected_receive,
    prepare_conventional_receive, prepare_policy_classified_receive, prepare_protected_receive,
};
pub use receive_journal::{
    JournalRefUpdate, MAX_RECEIVE_JOURNAL_BYTES, ReceiveJournalError, ReceiveJournalRecord,
    RecoveryAction, classify_receive_recovery, encode_receive_journal, parse_receive_journal,
};
pub use receive_journal_file::ReceiveJournalDirectory;
pub use receive_pack_core::{
    ProtectedReceiveAuthority, ProtectedReceiveAuthorization, ReceivePackCore,
};
pub use receive_store::LinuxDurableReceiveStore;
pub use ref_state::{
    ActiveRefState, ActiveRefStateError, MAX_ACTIVE_REF_STATE_BYTES, MAX_ACTIVE_REFS,
    apply_authority_generation_transition, apply_verified_ref_transaction,
    apply_verified_ref_transaction_with_pack_set, encode_active_ref_state, parse_active_ref_state,
};
pub use ref_state_file::ActiveRefFile;
pub use remote::{
    FetchError, FetchResult, PushError, PushResult, RemoteInfo, check_ssh, fetch_dual_https,
    fetch_https, fetch_https_authenticated, fetch_mirror_objects, fetch_ssh, inspect_ssh,
    publish_dual_https, push_https_authenticated, push_https_protected_authenticated, push_ssh,
};
#[cfg(feature = "gitd_intake_fixture")]
pub use repository::{CheckedFilePackImport, FixtureGraphLimits, FixtureGraphWork};
pub use repository::{
    BlameLine, DUAL_COMMIT_DOMAIN, DUAL_NOTE_HEADER, FetchPackLimits, GitSignatureFormat,
    LocalCommitVerification, MergeOutcome, NativeChange, NativeChangeKind, RebaseOutcome,
    Repository, RepositoryError, StatusUntracked, dual_commit_binding,
};
pub use repository::{CheckpointPlan, LocalClonePlan, PlannedCheckpointObject, mailbox, migration};
#[cfg(all(target_os = "linux", feature = "tor_readback_fixture"))]
pub use repository::{
    InitialFetchMetadata, InitialFetchReadbackError, InitialFetchReadbackEvidence,
    verify_initial_fetch_fixture,
};
#[cfg(target_os = "linux")]
pub use repository_view::ImmutableUploadRepository;
pub use repository_view::{
    FilesystemRepositoryView, MAX_VERIFICATION_SUMMARY_EVIDENCE,
    PRODUCTION_FULL_PACK_CACHE_ENABLED, VerificationSummaryEvidence, VerificationSummaryStore,
};
pub use mrml_git_core::{ObjectFormat, ObjectId, Sha1};
pub use signed_audit_receipt::{
    AuditReceiptAuthority, AuthenticatedAuditReceipt, AuthenticatedAuditReceiptDirectory,
    AuthenticatedReceiveStore, MAX_AUTHENTICATED_AUDIT_RECEIPT_BYTES,
    authenticated_audit_receipt_transcript, authority_receipt_signature_transcript,
    encode_authenticated_audit_receipt, parse_authenticated_audit_receipt,
    parse_authenticated_audit_receipt_transcript, verify_signer_generation_advancement,
};
pub use smart_protocol::{
    MAX_PKT_LINE_BYTES, MAX_V2_ARGUMENTS, MAX_V2_REF_PREFIXES, PktLine, ProtocolBudget,
    ProtocolV2Request, ReceivePackRequest, ReceiveRefStatus, read_pkt_line,
    read_receive_pack_commands, read_v2_request, write_pkt_line, write_receive_pack_report,
    write_v2_capability_advertisement, write_v2_protected_receive_capability_advertisement,
    write_v2_receive_capability_advertisement,
};
pub use transport::{
    Advertisement, RemoteRef, TransportError, decode_packets, encode_flush, encode_packet,
    extract_pack_response, fetch_request, parse_advertisement, parse_protected_push_response_mode,
    parse_push_response, parse_push_response_mode, push_request, push_request_mode,
    push_request_mode_negotiated,
};
pub use transport::{protected_push_command_prefix, protected_push_command_with_proofs};
pub use trust_policy::{
    AuthorizedHybridPair, EmergencyRecoveryAuthority, EmergencyRecoveryAuthorization,
    EmergencyRecoveryTransition, GitObjectType, HYBRID_PROFILE_NAME, HybridPolicyError,
    HybridTrustPolicy, HybridVerificationRequest, KeyRevocationStatement, LegacyV4KeyStatus,
    MAX_EMERGENCY_AUTHORITY_BYTES, MAX_EMERGENCY_TRANSITION_BYTES, MAX_ENCODED_TRUST_POLICY_BYTES,
    MAX_HYBRID_PAYLOAD_BYTES, MAX_KEY_REVOCATION_REASON_BYTES, MAX_KEY_REVOCATION_STATEMENT_BYTES,
    MAX_POLICY_LEGACY_V4_KEYS, MAX_POLICY_PAIRS, MAX_POLICY_PROTECTED_REFS,
    MAX_POLICY_REVOKED_KEYS, PolicyPairStatus, TrustPolicyCandidate, TrustPolicyState,
    VerifiedHybridSignature, authorize_emergency_recovery, bind_verified_commit_proof,
    bind_verified_git_object_proof, bind_verified_legacy_commit_proof, canonical_hybrid_transcript,
    encode_emergency_recovery_authority, encode_emergency_recovery_transition,
    encode_key_revocation_statement, encode_trust_policy, encode_trust_policy_candidate,
    key_revocation_statement_digest, parse_emergency_recovery_authority,
    parse_emergency_recovery_transition, parse_key_revocation_statement, parse_trust_policy,
    verify_hybrid_signature,
};
pub use trust_policy_file::{LinuxDurableTrustPolicyStore, TrustPolicyFileError};
#[cfg(test)]
pub(crate) use verification::verify_introduced_history;
pub use verification::{
    DEFAULT_MAX_INTRODUCED_COMMITS, HistoryVerificationError, HistoryVerificationLimits,
    ProtectedHistoryContext, VerifiedCommitProof, VerifiedCommitRange, VerifiedGitObjectProof,
    VerifiedLegacyCommitProof, verify_conventional_introduced_history,
    verify_policy_classified_history, verify_protected_introduced_history,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Cli {
    pub repository: Option<Text>,
    pub command: Text,
    pub arguments: Vector<Text>,
}

impl Cli {
    pub fn parse<I, S>(arguments: I) -> core::result::Result<Self, Text>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let all = arguments
            .into_iter()
            .map(|value| Text::from(value.as_ref()))
            .collect::<Vector<_>>();
        let mut repository = None;
        let mut index = 1;
        while index < all.len() {
            match all[index].as_str() {
                "-C" | "--repo" => {
                    index += 1;
                    repository = Some(
                        all.get(index)
                            .ok_or_else(|| Text::from("-C/--repo requires a path"))?
                            .clone(),
                    );
                    index += 1;
                }
                value if value.starts_with("--repo=") => {
                    repository = Some(value[7..].into());
                    index += 1;
                }
                _ => break,
            }
        }
        let command = all.get(index).cloned().unwrap_or_else(|| "status".into());
        let arguments = all
            .get(index + 1..)
            .unwrap_or(&[])
            .iter()
            .cloned()
            .collect();
        Ok(Self {
            repository,
            command,
            arguments,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileState {
    Added,
    Modified,
    Deleted,
    Renamed,
    Copied,
    Unmerged,
    Untracked,
    Ignored,
    Other,
}

impl FileState {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::Renamed => "renamed",
            Self::Copied => "copied",
            Self::Unmerged => "conflict",
            Self::Untracked => "untracked",
            Self::Ignored => "ignored",
            Self::Other => "changed",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Change {
    pub index: char,
    pub worktree: char,
    pub path: Text,
    pub original_path: Option<Text>,
}

impl Change {
    pub fn conflicted(&self) -> bool {
        matches!(
            (self.index, self.worktree),
            ('D', 'D')
                | ('A', 'U')
                | ('U', 'D')
                | ('U', 'A')
                | ('D', 'U')
                | ('A', 'A')
                | ('U', 'U')
        )
    }

    pub fn staged(&self) -> bool {
        !matches!(self.index, ' ' | '?' | '!')
    }

    pub fn unstaged(&self) -> bool {
        !matches!(self.worktree, ' ' | '!')
    }

    pub fn state(&self) -> FileState {
        if self.conflicted() {
            return FileState::Unmerged;
        }
        let code = if self.worktree != ' ' {
            self.worktree
        } else {
            self.index
        };
        match code {
            'A' => FileState::Added,
            'M' => FileState::Modified,
            'D' => FileState::Deleted,
            'R' => FileState::Renamed,
            'C' => FileState::Copied,
            'U' => FileState::Unmerged,
            '?' => FileState::Untracked,
            '!' => FileState::Ignored,
            _ => FileState::Other,
        }
    }
}

/// Parse `git status --porcelain=v1 -z`. Rename/copy records consume two NUL fields.
pub fn parse_porcelain(source: &[u8]) -> Vector<Change> {
    let fields = source.split(|byte| *byte == 0).collect::<Vector<_>>();
    let mut changes = Vector::new();
    let mut index = 0;
    while index < fields.len() {
        let field = fields[index];
        if field.len() < 4 {
            index += 1;
            continue;
        }
        let x = field[0] as char;
        let y = field[1] as char;
        let path = Text::from_utf8_lossy(&field[3..]);
        let rename = matches!(x, 'R' | 'C') || matches!(y, 'R' | 'C');
        let original_path = if rename && index + 1 < fields.len() && !fields[index + 1].is_empty() {
            index += 1;
            Some(Text::from_utf8_lossy(fields[index]))
        } else {
            None
        };
        changes.push(Change {
            index: x,
            worktree: y,
            path,
            original_path,
        });
        index += 1;
    }
    changes
}

pub fn validate_positional(values: &[Text]) -> core::result::Result<(), Text> {
    if let Some(value) = values.iter().find(|value| {
        value.starts_with('-') || value.chars().any(|character| character.is_control())
    }) {
        Err(mrml_runtime::mrml_format!(
            "option-like value '{}' is not allowed here",
            value
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_staged_unstaged_untracked_and_spaces() {
        let parsed = parse_porcelain(b"M  src/lib.rs\0 M notes with spaces.md\0?? new.txt\0");
        assert_eq!(parsed.len(), 3);
        assert!(parsed[0].staged());
        assert!(!parsed[0].unstaged());
        assert!(!parsed[1].staged());
        assert!(parsed[1].unstaged());
        assert_eq!(parsed[1].path, "notes with spaces.md");
        assert_eq!(parsed[2].state(), FileState::Untracked);
    }

    #[test]
    fn consumes_rename_pair_without_phantom_change() {
        let parsed = parse_porcelain(b"R  new name.rs\0old name.rs\0 M next.rs\0");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].path, "new name.rs");
        assert_eq!(parsed[0].original_path.as_deref(), Some("old name.rs"));
        assert_eq!(parsed[1].path, "next.rs");
    }

    #[test]
    fn recognizes_every_porcelain_v1_conflict_pair() {
        for pair in ["DD", "AU", "UD", "UA", "DU", "AA", "UU"] {
            let record = mrml_runtime::mrml_format!("{} conflict.rs\0", pair);
            let parsed = parse_porcelain(record.as_bytes());
            assert_eq!(parsed[0].state(), FileState::Unmerged, "pair {pair}");
            assert!(parsed[0].conflicted());
        }
    }

    #[test]
    fn cli_parses_repository_before_command() {
        let cli = Cli::parse(["mrml-git", "-C", "other repo", "diff", "--staged"]).unwrap();
        assert_eq!(cli.repository.as_deref(), Some("other repo"));
        assert_eq!(cli.command, "diff");
        assert_eq!(cli.arguments[0], "--staged");
    }

    #[test]
    fn cli_rejects_missing_repository_path() {
        assert_eq!(
            Cli::parse(["mrml-git", "--repo"]).unwrap_err(),
            "-C/--repo requires a path"
        );
    }

    #[test]
    fn positional_validation_blocks_option_injection() {
        assert!(validate_positional(&Vector::from([Text::from("origin")])).is_ok());
        assert!(validate_positional(&Vector::from([Text::from("--force")])).is_err());
        assert!(validate_positional(&Vector::from([Text::from("key\ncommand")])).is_err());
    }
}

#[cfg(target_os = "linux")]
pub mod offline_release;

#[cfg(test)]
mod owner_approval_tests;

mod ustar;
