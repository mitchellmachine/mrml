# Mounted application-file generation: producer contract

The hosted immutable-image guard demonstrates a bounded read from bytes owned by
one offline provider. It does not establish an immutable generation of a mounted
file. `SessionVolumeOwner` retains the original admitted block session and
recovered reachable root, but `SessionFileBorrow::copy_bounded` currently clears
the destination and returns `ImmutableBackingUnavailable`. Keep that refusal
until the mounted provider can enforce the contract below.

## Current producer boundary

| Boundary | Existing fact | Missing fact |
| --- | --- | --- |
| `BlockService::grant_installed_recovery_read_session`, `session_descriptor`, and `read_blocks` | Correlated device and authorized READ, checked on each operation | A generation retained against all writers and media replacement across multiple reads |
| `BlockServiceBackend` and block protocol v1 | Read, write, flush, replace-superblock operations; authenticated session and request admission | Issue, use, and release of a provider-owned immutable read generation |
| Block-provider interface v1 and USB/AHCI adapters | Session and media-generation checks; USB can invalidate its session; AHCI checks the generation before a command | A lock, COW pin, or equivalent immutable backing held for the entire borrow. A read-only flag or matching generation is not such a pin |
| `SessionBackedFilesystemBootstrap` and `SessionVolumeOwner` | One original session reads the volume header and recovered root, then retains the graph | Every subsequent file read translated through the same pinned generation |
| `AuthenticatedFilesystemLookup` and `FilesystemOpenBroker::checked_opened_file` | Runtime-proven mount/object mapping is required for the open; the broker checks the original file READ authority | A non-test issuer of that lookup and a `FileState`/backend pair derived from the pinned recovered file, not separately supplied values |
| Deployment `prepare_application_image_loan` | Active signed member and full SHA3-512 of collected bytes are checked, then the original checked open is retained | Authenticated association of that member with the mounted selected file and a provider-backed immutable read through preparation and seal |

The recovery checkpoint and Config's verified installed service-file pair
authenticate their own records and select READ grants. They do not pin mounted
media or establish an application member-to-file association. The hosted
`CheckedOpenedFileSnapshot` accepts a borrowed `FileState` and backend; the
caller-side combination alone cannot prove that both came from the mounted
provider. Numeric file IDs, `media_generation`, matching bytes, and a digest
computed from the staged bytes are observations, not lease issuers.

## Smallest enforceable extension

1. **Issue at the admitted provider.** The provider that owns the original
   block session must accept an authenticated, live session and its current
   mounted generation. It must atomically acquire a noncopyable read lease over
   the relevant immutable generation. It may retain an actual COW/snapshot
   generation and route *all* reads through it, or privately stage a bounded
   immutable image from the original session under a proven stable source.
   Merely copying mutable blocks and checking them later is insufficient.
   When no backend can enforce either form, issuance returns an unsupported
   refusal before exposing file bytes. The v1 block protocols have no such
   operation; a compatible versioned provider operation and Storage backend
   method are required rather than a public `is_pinned` flag.
   The proposed provider operation is `begin_immutable_read(session)` returning
   an opaque, owner-retained lease, not a generation number. A leased read
   names that lease internally and never falls back to ordinary `Read`; an
   owner-only `end_immutable_read` consumes it and reports confirmed release
   or returns cleanup custody. These are proposed versioned operations, not
   current callable APIs. The Storage service must bind them to its original
   authorized `BlockSessionHandle` and principal before forwarding to the
   admitted provider. A backend that cannot freeze or COW its source must
   return unsupported without issuing a lease.
2. **Select under that lease.** Storage recovers and validates the volume/root
   through the leased view and derives the selected file object, file
   generation, extents, and bounded length from that same view. The mounted
   provider must issue the runtime-authenticated lookup from its own live
   mount/parent/object result. The broker then checks the original open and
   READ grant; it must not accept caller-created `FileState` or a separately
   chosen backend on this path. The lease remains borrowed through Deployment's
   active-member digest verification and private bounded copy. No launch or
   guest grant is produced by the lease itself.
3. **Retire through the same owner.** The original provider consumes the lease
   once all borrowed readers end and confirms release of its snapshot/pin.
   Media withdrawal, reset, revoked grant, or uncertain release leaves the
   original provider responsible for cleanup and prevents reuse as a new
   generation. A session number or successful read cannot stand in for this
   release acknowledgement.

The provider must serialize competing writes, reset, unmount, and media-change
handling with issuance and release. A COW backend may permit later writes only
when it can prove the pinned generation remains immutable and all reads stay on
that generation. A raw removable disk with only per-request generation checks
cannot make this guarantee. Native integration remains disabled by default
until one actual backend supplies these semantics and the authenticated
member-to-file installation association exists.

## Shared positional lease seam for Launcher and Gitd

The lease must be issued **before** `SessionVolumeOwner::open` reads block zero
and the recovery roots. Issuing it inside `SessionFileBorrow` would leave those
earlier reads outside the retained generation. The following is a proposed
private owner API, not a current trait implementation or a version-one wire
message:

```rust
// BlockService issues this only from its original live BlockSessionHandle,
// StoragePrincipal and authorized READ descriptor. Its fields and constructor
// stay private; a provider-session number is not an admission witness.
struct AdmittedGenerationRead<'service> { /* original session and device */ }

// Private issuer; the sole implementation belongs to BlockService.
trait AdmittedGenerationIssuer {
    fn admitted_generation_read(
        &self,
        session: BlockSessionHandle,
        principal: StoragePrincipal,
    ) -> Result<AdmittedGenerationRead<'_>, BlockServiceError<core::convert::Infallible>>;
}

// Created inside the one controller/medium owner after it has proved that all
// enabled writes, reset, replacement and retirement pass through its COW
// journal. Neither media_generation nor the block catalog constructs it.
struct ProviderGenerationLease<'owner, 'service> {
    /* retained original admission and COW slot */
}

fn begin_immutable_read<'owner, 'service>(
    owner: &'owner MediumOwner,
    admitted: AdmittedGenerationRead<'service>,
) -> Result<ProviderGenerationLease<'owner, 'service>, IssueFailure>;

impl ProviderGenerationLease<'_, '_> {
    fn read_blocks(&mut self, block: u64, output: &mut [u8])
        -> Result<(), PinnedReadFailure>;
    fn end(self) -> Result<ConfirmedRelease, PendingProviderRelease>;
}
```

`MediumOwner`, `AdmittedGenerationRead` and the return types name missing
owner-side states, not constructible APIs today. `end` consumes the exact
lease. On incomplete release, `PendingProviderRelease` keeps its original
owner and slot; it is not a retryable numeric handle or a success receipt.
Every pinned read must recheck the original block READ session and principal;
retained bytes preserve content, not permission after revocation.
Acquisition must refuse before recovery unless the controller manager can
prove the original single command writer and medium epoch. The current
`AhciCommandBlockBackend::new` accepts a media-generation value, and its
`execute` path dispatches both `ReadDmaExt` and `WriteDmaExt`; its active port
and reset checks do not retain historical extents. The hosted inert writer
model and `OwnedMemoryCowBlocks` prove separate in-process mechanics, not that
the installed AHCI or USB stack controls every writer. USB's read-only catalog
flag likewise does not pin media against external change. No native backend
currently qualifies for `begin_immutable_read`.

The Storage adapter would lend only a **pin-backed block reader** to
`SessionVolumeOwner::open`; that same lease must supply recovery, selected
`FileState`, full-extent verification and bounded copying. It must not fall
back to `BlockServiceBackend::read_blocks` or reacquire the latest generation
after a write. The normal original file READ grant remains independently
required by `CheckedOpenedFileSnapshot::read_at`. A provider-supplied generation
is necessary but does not by itself authenticate the mounted file lookup or
the signed Deployment member-to-file association.

Both consumers need checked positional reads through that one pin. Launcher
may collect only the selected file within `MAX_APPLICATION_FILE_READ`. Gitd
also binds the exact approved base object, kind, length, backing subrange and
attempt/reservation identity *outside* the pin; those values restrict the
borrow but cannot issue it. Its logical offset and output length must be
checked before I/O against the granted subrange, the 65,536-byte Storage
per-call limit and Gitd's existing phase budget. A short read, overflow,
revocation, stale generation, digest mismatch or uncertain provider release
clears the destination and returns no trusted bytes. The provider reports
actual full-extent verification and copy work to the approved ledger: a short
requested copy can cause a larger physical verified read.

The first executable acceptance boundary is a private adapter using a real
owner-issued in-process COW pin: recover and select through that pin, publish
an overlapping successor write through the *same* owner, then verify the old
selection and a bounded crossing positional read without switching pins. A
fresh admission sees the successor. Wrong session/principal, exhausted COW
retention, reset/withdrawal, missing file association and incomplete release
must refuse before output while leaving the original cleanup owner intact.
This hosted acceptance cannot enable native issuance; the versioned provider
transport and controller-manager ownership proof remain separate reviews.

The handoff is linear: admitted session owner → provider-held lease → borrowed
recovery and file selection → checked open and member verification → provider
release. If issuing, recovering, authorizing, or verifying fails, no byte loan
is published and the same owner retains the session and any acquired lease for
confirmed cleanup. If release status is unknown, the owner must retain a retry
record; dropping a numeric handle must not be interpreted as a completed
release. Existing v1 clients continue to receive the current unsupported
refusal for mounted application-file borrowing.

## Acceptance sequence

1. In a benign hosted provider implementing the new operation, acquire from
   the original admitted session, recover and select the file through the
   leased view, check the original READ grant, verify against an independently
   authenticated signed member, copy bounded bytes, and release through the
   same provider. Show that one immutable generation supplies verification and
   copy, with no read from unleased backing.
2. Before any output, refuse a wrong principal/session, stale mount or media
   generation, unsupported pin, missing lookup or association, wrong recovered
   object, revoked READ, changed file generation, and wrong signed content.
   Retain the original owner and clear private output on each refusal.
3. Exercise ordinary media withdrawal and incomplete release: the provider
   retains cleanup custody and cannot issue a replacement lease until release
   is confirmed. A later independently admitted generation uses its own
   session and owner.
4. Review version negotiation and the native provider's actual locking/COW
   implementation before any installed test. Compile-only integration and
   hosted controls cannot prove a physical device obeys the pin; installed
   launch, guest execution, and backing-retirement claims remain separate.

Source: [block service](../../packages/services/storage/src/block_service.rs),
[block protocol](../../packages/services/storage/src/block_protocol.rs),
[block-provider interface](../../packages/interfaces/org.mrml.interface.storage.block-provider/1.mri),
[kernel transport](../../packages/services/storage/src/kernel_transport.rs),
[session volume](../../packages/services/storage/src/session_volume_open.rs),
[mounted bootstrap](../../packages/services/storage/src/filesystem_mount.rs),
[open broker](../../packages/services/storage/src/filesystem_open.rs),
[checked application read](../../packages/services/storage/src/filesystem_open/application_read.rs),
[Deployment image loan](../../packages/services/deployment/src/application_file.rs),
[USB provider](../../packages/libraries/storage-usb/src/block_provider.rs),
[AHCI provider](../../packages/libraries/storage-ahci/src/command_block_backend.rs),
[boot recovery checkpoint](../../packages/services/storage/src/authority_checkpoint.rs),
[Config installed service reads](../../packages/services/config/src/config/installed_service_images.rs).
