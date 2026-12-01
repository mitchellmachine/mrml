# Private reads for one admitted application

The storage owner can prepare a bounded read from one active filesystem open for one running application incarnation. This is the storage side of the documented single-file share. The application launch and IPC handoff remain pending. [File share contract](../PARAVIRTUAL_DEVICES.md) · [Owner implementation](../../packages/services/storage/src/filesystem_open/application_read.rs)

## Owner contract

The owner calls `FilesystemOpenBroker::prepare_application_read` with its original authority table, the active handle, the owner principal, an immutable borrow of the selected COW file generation and its verified extent backend. The broker checks its active record. The authority table must authorize both `READ` and `DELEGATE` on that exact file. The operation retains the snapshot and backend and exposes bounded read staging only. It allocates no capability-table slot. A directory path, package identity or transport handle cannot select another file. [Broker](../../packages/services/storage/src/filesystem_open.rs) · [Verified extent reads](../../packages/services/storage/src/file.rs)

The supervisor supplies the routed application, its original admission table and the backend that owns its active guest. Each call checks the exact endpoint incarnation, route liveness and backend state. Those states stay borrowed through the operation. Each data read reauthorizes the opened file in the original storage table. The destination stays in owner-private memory. Requests above 65,536 bytes return before touching the destination. Other errors clear the bounded destination. Dropping the operation releases its borrows. The source handle remains under its existing owner's control.

A caching consumer must call `checked_len` from its backing's `byte_len` method and `stage_extent` from `read_at`. Both receive the trusted recipient endpoint. The model reader rechecks length and liveness even before serving a resident page. This prevents the cache from extending a withdrawn read permission. [Reader](../../packages/libraries/model-cpu/src/extent.rs)

## Verification scope

The Windows and Arch Oracle 5 release tests exercise the real open broker, authority table, immutable file state and verified model reader. The deterministic COW file consists of 4,096 bytes of A, a 4,096-byte hole and 100 bytes of B. Reads across both boundaries matched. The tests rejected a sibling launch of the same spec, another principal, another object, a file opened without delegation, and a handle outside the broker. The recipient uses a hosted regression admission and a unit backend payload. The test supplies the provider lookup evidence and independently hashes the expected fixture. [Tests](../../packages/services/storage/src/filesystem_open/application_read_tests.rs)

For each of mount revocation, admission retirement and backend retirement, the reader verified the full fixture and fetched its first resident page. A second read at offset 8,192 succeeded from that page. After retirement the same read failed, cleared all eight output bytes and left the total backing fetch count at two. Dropping the reader cleared the 65,536-byte scratch page. The hosted test allocates that page on its heap and uses one 32-byte index entry. The production storage library compiles for the native MRML target. These tests ran on the hosts.

## Native handoff and scratch

The ordinary WHP and KVM launchers on this base project only the application interface signal. A guest read still needs a supervisor-authorized `FilePortal` association for this opened file, authenticated IPC from the bound recipient and bounded private delivery with coordinated teardown. The storage slice supplies none of those guest rights. [Launcher trace](../gpu/graphics-api/SMOLLM2_STREAMED_CPU.md)

At the storage-owner checkpoint, the fixed development layout left only eight pages between the image and private stack. A later signed application verified the required disjoint zero-fill reader workspace on both WHP and KVM. [Native scratch reservation and accounting](NATIVE_READER_SCRATCH.md)

The first external model check after grant delivery should use the exact 259,335-byte original English INT8 Zipformer joiner. It needs four verification pages over the backing, one resident 65,536-byte page and 128 bytes of private digests, plus operator inputs, workspace and output. Mixed 1 must compare all 500 outputs against its existing ONNX Runtime oracle, with maximum absolute error at most 0.0001, RMS at most 0.00002 and top ID 314. [Exact joiner and oracle](../gpu/graphics-api/MODEL_EXTENTS_AND_JOINER.md)

## Filesystem READ binding

The storage owner can consume its prepared file grant in `ApplicationFileProtocol::bind` and serve generation-three filesystem READ requests. Each binding issues fresh owner-local wire names for one volume and one file. The active broker record supplies the mount generation. The wire names carry no storage right. The calling supervisor must supply the independently authenticated application endpoint with each call. The protocol checks the requested names and uses only the pinned snapshot and backing. Dropping the binding releases its borrows. Reopening issues distinct names. [Owner implementation](../../packages/services/storage/src/filesystem_open/read_protocol.rs)

The owner supplies at most 65,536 bytes of private reply staging. On success the reply callback receives the canonical byte count and only the requested view while admission, backend and authority table remain borrowed. A failed operation delivers no file bytes. Staging within the bound is erased when the call ends, including decode errors. An oversized buffer is rejected before access. There is no guest address or mapping in this operation. [Contract and model tests](../../packages/services/storage/src/filesystem_open/protocol_tests.rs)

### Hosted original joiner

The opt-in test reads the original 259,335-byte ONNX file from the host into a deterministic, block-padded COW test backing. It verifies the six-case 12,000-byte ONNX Runtime oracle against its pinned hash. A real storage broker opens this one file, and the hosted admission uses a unit guest payload. The test supplies the provider lookup and application endpoint. The model reader verifies the file's pinned SHA-256 through the READ protocol before using the original operators. Four READs authenticate the entire backing, four fetch pages for the forward pass, and one refetches the bias page. The repeat read from that resident page fails immediately after mount revocation. The test verifies erasure of owner staging, the private reader page, and its digest index. [Pinned identities, Mixed 1 inputs and thresholds](../gpu/graphics-api/MODEL_EXTENTS_AND_JOINER.md)

| Host, Oracle 5 release | Mixed 1 logits | Maximum absolute error | RMS error | MRML / reference top ID |
| --- | ---: | ---: | ---: | ---: |
| Windows x86-64 | 500 | 0.000000953674 | 0.000000205658 | 314 / 314 |
| Arch Linux x86-64 | 500 | 0.000000953674 | 0.000000205658 | 314 / 314 |

To reproduce, build the release host harness with `mrml test org.mrml.service.storage --target windows --release` or the corresponding Linux target. Set `MRML_ZIPFORMER_JOINER` and `MRML_ZIPFORMER_ORACLE` to the two external files. Run the generated `mrml_storage_tests` executable with `--ignored original_mixed_one_through_owner_read_protocol --nocapture` and the package test stack setting `RUST_MIN_STACK=67108864`.

The logical backing is 259,335 bytes. The hosted fixture pads its extent to 262,144 bytes and places it after ten 4,096-byte blocks. Its in-memory block store totals 303,104 bytes. Separate buffers account for 65,536 owner staging bytes, 65,536 reader page bytes and 128 private digest bytes. These are buffer sizes, excluding operator workspace, stack overhead, reference data and transient host fixture construction.

### Native delivery prerequisite

On the signed scratch base, the ordinary application boot path constructs `TaskRuntime::<1, 0>`, starts its one task and enters the installed application. The existing interface signal and diagnostic stage port do not establish the sender for storage. The next native step requires launcher custody of the actual opened snapshot, a receiver able to authenticate the scheduled task as that admitted application, bounded reply delivery to its existing private scratch, and teardown of that same association. The original joiner has run through this protocol on the hosts only. [Application entry](../../packages/system/bootloader/src/main.rs) · [Signed native scratch evidence](NATIVE_READER_SCRATCH.md)

Patent review: **NOT_TRIGGERED**. This slice composes existing file reads, generation checks and admission lifetimes. [Review scope](../patents/REVIEW_LOG.md)
