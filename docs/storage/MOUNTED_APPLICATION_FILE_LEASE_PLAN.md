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
