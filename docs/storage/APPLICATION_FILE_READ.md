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

The fixed development layouts start the application image at guest physical `0x00a20000` and its eight-page stack at `0x00a28000`. Only 32,768 bytes separate the two starts. ASLR changes virtual placement and preserves these physical locations. A 65,536-byte reader page placed in either the existing stack or an enlarged static application image exceeds this layout. The guest still needs an admitted, disjoint private reservation through its image or allocation contract. No such reservation was made in the host tests. [WHP layout](../../packages/tools/vmm/whp-run/src/main.rs) · [KVM layout](../../packages/tools/vmm/kvm-run/src/main.rs) · [Typed launch](../../packages/system/kernel/src/handoff.rs)

The first external model check after grant delivery and private reservation should use the exact 259,335-byte original English INT8 Zipformer joiner. It needs four verification pages over the backing, one resident 65,536-byte page and 128 bytes of private digests, plus operator inputs, workspace and output. Mixed 1 must compare all 500 outputs against its existing ONNX Runtime oracle, with maximum absolute error at most 0.0001, RMS at most 0.00002 and top ID 314. [Exact joiner and oracle](../gpu/graphics-api/MODEL_EXTENTS_AND_JOINER.md)

Patent review: **NOT_TRIGGERED**. This slice composes existing file reads, generation checks and admission lifetimes. [Review scope](../patents/REVIEW_LOG.md)
