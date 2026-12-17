# Private reads for one admitted application

The storage owner can prepare a bounded read from one active filesystem open for one running application incarnation. This is the storage side of the documented single-file share. The application launch and IPC handoff remain pending. [File share contract](../PARAVIRTUAL_DEVICES.md) · [Owner implementation](../../packages/services/storage/src/filesystem_open/application_read.rs)

## Owner contract

The owner calls `FilesystemOpenBroker::prepare_application_read` with its original authority table, the active handle, the owner principal, an immutable borrow of the selected COW file generation and its verified extent backend. The broker checks its active record. The authority table must authorize both `READ` and `DELEGATE` on that exact file. The operation retains the snapshot and backend and exposes bounded read staging only. It allocates no capability-table slot. A directory path, package identity or transport handle cannot select another file. [Broker](../../packages/services/storage/src/filesystem_open.rs) · [Verified extent reads](../../packages/services/storage/src/file.rs)

The supervisor supplies the routed application, its original admission table and the backend that owns its active guest. Each call checks the exact endpoint incarnation, route liveness and backend state. Those states stay borrowed through the operation. Each data read reauthorizes the opened file in the original storage table. The destination stays in owner-private memory. Requests above 65,536 bytes return before touching the destination. Other errors clear the bounded destination. Dropping the operation releases its borrows. The source handle remains under its existing owner's control.

A caching consumer must call `checked_len` from its backing's `byte_len` method and `stage_extent` from `read_at`. Both receive the trusted recipient endpoint. The model reader rechecks length and liveness even before serving a resident page. This prevents the cache from extending a withdrawn read permission. [Reader](../../packages/libraries/model-cpu/src/extent.rs)

## Verification scope

The Windows and Arch Oracle 5 release tests exercise the real open broker, authority table, immutable file state and verified model reader. The deterministic COW file consists of 4,096 bytes of A, a 4,096-byte hole and 100 bytes of B. Reads across both boundaries matched. The tests rejected a sibling launch of the same spec, another principal, another object, a file opened without delegation, and a handle outside the broker. The recipient uses a hosted regression admission and a unit backend payload. The test supplies the provider lookup evidence and independently hashes the expected fixture. [Tests](../../packages/services/storage/src/filesystem_open/application_read_tests.rs)

For each of mount revocation, admission retirement and backend retirement, the reader verified the full fixture and fetched its first resident page. A second read at offset 8,192 succeeded from that page. After retirement the same read failed, cleared all eight output bytes and left the total backing fetch count at two. Dropping the reader cleared the 65,536-byte scratch page. The hosted test allocates that page on its heap and uses one 32-byte index entry. The production storage library compiles for the native MRML target. These tests ran on the hosts.

## Checked file reads on an owned offline COW image

The offline COW provider can open a named file in its recovered root under
an independently admitted directory capability. LOOKUP and OPEN_CHILD
are both required. The provider derives the original file READ from the
directory and supplies the file state and verified extent reader from its
retained recovery. Callers cannot supply a replacement graph, file state
or backing. The checked read stays within the provider's callback and
does not keep the derived grant alive after it returns.

Before each read and version observation the provider rechecks the
original block session as well as the file open. Verification checks the
complete extent before exposing its requested subrange. Revocation
makes subsequent observations fail even while another pin or later
generation remains available.

Oracle 6 r2 tests passed on Windows and non-root Debian: an independent
directory grant allowed the scoped read, a simultaneous successor changed
only the new pin, and wrong principals, missing OPEN_CHILD and revoked
block sessions were refused. The derived file READ was retired when the
callback ended. This is an offline Storage issuance path. Deployment
still needs its signed-member integration test. Mounted storage and
installed Launcher are unchanged.

## Native handoff and scratch

The ordinary WHP and KVM launchers on this base project only the application interface signal. A guest read still needs a supervisor-authorized `FilePortal` association for this opened file, authenticated IPC from the bound recipient and bounded private delivery with coordinated teardown. The storage slice supplies none of those guest rights. [Launcher trace](../gpu/graphics-api/SMOLLM2_STREAMED_CPU.md)

At the storage-owner checkpoint, the fixed development layout left only eight pages between the image and private stack. A later signed application verified the required disjoint zero-fill reader workspace on both WHP and KVM. [Native scratch reservation and accounting](NATIVE_READER_SCRATCH.md)

The first external model check after grant delivery should use the exact 259,335-byte original English INT8 Zipformer joiner. It needs four verification pages over the backing, one resident 65,536-byte page and 128 bytes of private digests, plus operator inputs, workspace and output. Mixed 1 must compare all 500 outputs against its existing ONNX Runtime oracle, with maximum absolute error at most 0.0001, RMS at most 0.00002 and top ID 314. [Exact joiner and oracle](../gpu/graphics-api/MODEL_EXTENTS_AND_JOINER.md)

## Filesystem READ binding

The storage owner can consume its prepared file grant in `ApplicationFileProtocol::bind` and serve generation-three filesystem READ requests. Each binding issues fresh owner-local wire names for one volume and one file. The active broker record supplies the mount generation. The wire names carry no storage right. The calling supervisor must supply the independently authenticated application endpoint with each call. The protocol checks the requested names and uses only the pinned snapshot and backing. Dropping the binding releases its borrows. Reopening issues distinct names. [Owner implementation](../../packages/services/storage/src/filesystem_open/read_protocol.rs)

The owner supplies at most 65,536 bytes of private reply staging. On success the reply callback receives the canonical byte count and only the requested view while admission, backend and authority table remain borrowed. A failed operation delivers no file bytes. Staging within the bound is erased when the call ends, including decode errors. An oversized buffer is rejected before access. There is no guest address or mapping in this operation. [Contract and model tests](../../packages/services/storage/src/filesystem_open/protocol_tests.rs)

### Hosted original joiner

The opt-in test reads the original 259,335-byte ONNX file from the host into a deterministic, block-padded COW test backing. It verifies the six-case 12,000-byte ONNX Runtime oracle against its pinned hash. A real storage broker opens this one file, and the hosted admission uses a unit guest payload. The test supplies the provider lookup and application endpoint. The model reader verifies the file's pinned SHA-256 through the READ protocol before using the original operators. Four READs authenticate the entire backing, four fetch pages for the forward pass, and one refetches the bias page. A second consumer opens the same binding, fetches the bias page and confirms that mount revocation blocks its repeated resident read without further backing access. The test verifies erasure of owner staging, the private reader page, and its digest index. [Pinned identities, Mixed 1 inputs and thresholds](../gpu/graphics-api/MODEL_EXTENTS_AND_JOINER.md)

| Host, Oracle 5 release | Mixed 1 logits | Maximum absolute error | RMS error | MRML / reference top ID |
| --- | ---: | ---: | ---: | ---: |
| Windows x86-64 | 500 | 0.000000953674 | 0.000000205658 | 314 / 314 |
| Arch Linux x86-64 | 500 | 0.000000953674 | 0.000000205658 | 314 / 314 |

To reproduce, build the release host harness with `mrml test org.mrml.service.storage --target windows --release` or the corresponding Linux target. Set `MRML_ZIPFORMER_JOINER` and `MRML_ZIPFORMER_ORACLE` to the two external files. Run the generated `mrml_storage_tests` executable with `--ignored original_mixed_one_through_owner_read_protocol --nocapture` and the package test stack setting `RUST_MIN_STACK=67108864`.

The logical backing is 259,335 bytes. The hosted fixture pads its extent to 262,144 bytes and places it after ten 4,096-byte blocks. Its in-memory block store totals 303,104 bytes. Separate buffers account for 65,536 owner staging bytes, 65,536 reader page bytes and 128 private digest bytes. These are buffer sizes, excluding operator workspace, stack overhead, reference data and transient host fixture construction.

### Freestanding Mixed 1 diagnostic

The opt-in `original_joiner` profile links the complete evaluator and numerical check into the ordinary isolation-probe application. Its local Rust entry accepts a borrowed read backing. The caller keeps ownership and provides bounded reads and liveness, including on resident-page hits. The verified reader requires the exact 259,335-byte original ONNX identity. The binary builds with only the independent oracle as an external input. It retains the 2,000-byte synthetic Mixed 1 vector, whose SHA-256 is `5e96f603bea5c4137e7e1df2be6bf5229c7e2d4923bf6ed89be51633f9c3907f`. The check verifies that digest and evaluates all 500 finite logits against the existing absolute, RMS and top-ID limits. No model bytes are embedded. [Application entry](../../packages/apps/isolation-probe/src/mixed_one.rs) · [Numerical check](../../packages/libraries/model-cpu/src/mixed_one.rs)

Build with Oracle 5 using `mrml build org.mrml.app.isolation-probe --target native --release --feature-profile original_joiner --compile-env MRML_ZIPFORMER_ORACLE=ABSOLUTE_PATH_TO_ORIGINAL.f32le`. The inspected AMD64 PE was 20,992 bytes, SHA-256 `880c5bb6312c6e5cd0fe58908da7b8f110134c2475e97bebcb5c8a37e71fcaaf`, with a 106,496-byte mapped image and an empty import table. Its read-only data contained the Mixed 1 vector. None of the other five complete oracle vectors appeared in the file.

| Application-private workspace | Bytes |
| --- | ---: |
| Resident verification page and four digests | 65,664 |
| Activations, integer sums, weight row and bias bytes | 6,548 |
| All output logits | 2,000 |
| Total zero-fill workspace | 74,212 |

The PE declares the workspace as a writable, non-executable section with zero file bytes at RVA `0x6000`. It spans 19 image pages. The entry passes this image address to the Rust check, with the optional file handoff set to absent. Only a successful comparison reaches the passing exit. This is static evidence from the linked PE. No guest ran this profile. [Image entry](../../packages/apps/isolation-probe/src/main.rs)

On Windows and Arch the same freestanding Rust check ran through the existing owner READ protocol. Each host made nine data reads and produced the 500-logit result above. Reusing the workspace with the withdrawn file failed before another data read. The hosted regression also checks missing handoff, a wrong reference and independent rejection under the maximum and RMS thresholds. The 65,536-byte owner staging area remains separate from the application's workspace. [Hosted protocol harness](../../packages/services/storage/src/filesystem_open/protocol_tests.rs)

Both hosts passed the five model CPU tests, the 176 default storage tests and the opt-in owner-backed diagnostic. The existing six-case joiner comparator also passed on both hosts. The workspace-wide build-input audit stopped at the inherited undeclared self-spawn in the hosted runtime stdin test, fingerprint `fnv1a64:a7911a4d7fb5a317`. The runtime test and its manifest match source base `6daea7aa`. [Runtime test](../../packages/libraries/runtime/src/stdin.rs)

### Native delivery prerequisite

On the signed scratch base, the ordinary application boot path constructs `TaskRuntime::<1, 0>`, starts its one task and enters the installed application. The existing interface signal and diagnostic stage port do not establish the sender for storage. The next native step requires launcher custody of the actual opened snapshot, a receiver able to authenticate the scheduled task as that admitted application, bounded reply delivery to its existing private scratch, and teardown of that same association. The original joiner has run through this protocol on the hosts only. [Application entry](../../packages/system/bootloader/src/main.rs) · [Signed native scratch evidence](NATIVE_READER_SCRATCH.md)

Patent review: **NOT_TRIGGERED**. This slice composes existing file reads, generation checks and admission lifetimes. [Review scope](../patents/REVIEW_LOG.md)
