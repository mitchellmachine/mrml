# Hosted WHP worker-return model

`whp-worker-return-hosted.rs` uses the shared `mrml_runtime::spawn_joinable`
and `JoinHandle::join` with an ordinary inert worker. Its private, noncopyable
cancellation view must be relinquished before a successful join can issue a
model `StoppedWorker`. The test first refuses while that view remains, then
relinquishes it, joins the worker and observes its return. No WHP partition,
virtual processor, native cancellation, or cleanup operation runs.

The real WHP `WhpRunCancellation` in `packages/system/vmm/whp/src/native.rs`
is `Clone, Copy` and contains a partition pointer, API table and VP index.
`PreparedWhpGuest::run_smp` and its scheduled variant create that view beside
a spawned secondary runner. They check `worker.join()`, but do not transfer a
noncopyable cancellation-view owner or a stopped token to
`PreparedWhpPartition`. The deadline watchdog paths also clone cancellation
views and join their watchdog. This model therefore proves only the ordering
mechanics; it cannot authorize native unmap or certify that all copies of a
real cancellation view have returned.

The next real API step is an owner-confined cancellation view whose copies
cannot outlive its join scope, followed by a partition borrow issued only
after the original worker handle reports a successful join and all views are
relinquished. A failed or unobserved join must issue no stopped borrow.
The consuming `JoinHandle::join` returns a bool; on Windows its native handle
uses fail-stop Drop retry after a false result, which is not a positive receipt.

## Hosted evidence

On non-root Debian `q`, with pinned Oracle 6 r2 and the retained normal
runtime provider:

```sh
/home/q/.local/opt/mrml-oracle-6-r2/bin/rustc --edition 2024 -D warnings -C panic=abort -L dependency=target/mrml-native/linux/release --extern mrml_runtime=target/mrml-native/linux/release/libmrml_runtime.rlib tools/ci/whp-worker-return-hosted.rs -o target/launcher-whp-worker-return/whp-worker-return-hosted_linux
target/launcher-whp-worker-return/whp-worker-return-hosted_linux
```

Exit 0: `hosted_worker=returned cancellation=relinquished stopped_model=available whp_partition=unverified`.
SHA-256 source `BB14B4AC5EC97856F1B37C2F1AD0117A2645FA15796BF7E7E1156C0E693AD48F`;
Debian executable `0CFE9C4D9DCDFB5B95181868B59D5A4966F13AABD5AD1EACEEAA0434E2E639EB`;
linked Debian runtime rlib `9367DF594E4B8FAA2A36BD58A14974F86A33B05781883A1AAA793A0EC28C2FC3`.

The matching Windows compile was attempted with `-D warnings -C panic=abort`
but failed with `E0460`: the retained `mrml_runtime` rlib requires a different
`mrml_windows` crate version than the one currently in the retained provider
directory. No Windows executable or result is claimed for that pair. No provider was rebuilt
for this private model, and no native runtime or default behavior changed.

## Windows archive identity and next native boundary

This worktree retains only one `libmrml_runtime.rlib` and one
`libmrml_windows.rlib` for Windows under `target/mrml-native/windows/release`.
Their SHA-256 values are respectively
`1F2EDCAED012AAB229F70E0982C2DDCF60B01D12ECA9C846801B46D3FA9EA48E`
and `1D45AFF50BCF12991718213912A7216A3C1C1A5094C03362B3302C0BDFB38523`.
Their UTC write times are `2026-12-17T21:08:31.8123096Z` and
`2026-12-17T21:21:11.7388931Z`. The pinned compiler is Oracle 6 r2,
`rustc` commit `725c06fe9f32c87125361fadd06faa19be82ee0a`.
`runtime/src/thread.rs`, `windows/src/lib.rs` and the selected WHP worker
sources have no source diff between the prior b97d2820 base and the local
`origin/main` inspected here; that fact does not make the two retained rlibs
mutually linkable. A coherent normal Windows Runtime/Windows archive pair with
recorded exact compile inputs must arrive before this hosted fixture can be
qualified on Windows with that pair. No provider build was attempted.

The concrete native method boundary is the `PendingSecondaryRun` implied by
`PreparedWhpGuest::run_smp` and `run_smp_with_scheduling_deadlines` in
`packages/system/vmm/whp/src/native/launch.rs`. It must own both the original
`mrml_runtime::JoinHandle` and every `WhpRunCancellation` view derived for that
secondary VP. Today the view is `Clone, Copy`, is constructed beside the
worker at lines 1416 and 1589, and can also be moved into deadline watchdogs
in `native.rs`; successful `worker.join()` at lines 1510 and 1648 returns only
a bool. A future owner method may return a private, noncopyable
`ReturnedSecondaryWorker` only after successful join **and** disposition of
all cancellation views. It must return no token on failed or unobserved join.
The original partition owner, not a copied partition pointer or VP index, must
retain and consume that value before any stopped-partition cleanup API opens.
This is an API precondition, not a native implementation or release receipt.

## Windows qualification with the retained peer pair

The read-only `chat-gigafs/target/mrml-native/windows/release` directory has a
distinct Runtime/Windows pair. Runtime SHA-256 is
`0FE67DE95F8185204C1A8A53080A898BECA0C916B7351995960CFF26B2E5D98B`
and Windows SHA-256 is
`98C3EDAA7D23682839E1F1A1EBE2C341BA5AC48807867C3C56160D5D9B78FEEA`.
They were written at `2026-12-17T21:49:31.6563398Z` and
`2026-12-17T21:49:30.7789923Z`. The peer worktree was clean at
`a5b4ef8febc2a7384c1769bebf536e602a19368a`; both worktrees have the
same tracked blobs for `runtime/src/thread.rs`
(`194ab097d052324be43fbcab085847e2b4170f02`) and `windows/src/lib.rs`
(`c44fe6ed28dc8d9d8ea8a550a7fe0c472cbd53a0`). These source checks and
an empty package-wide diff for `packages/libraries/runtime` and
`packages/libraries/windows` between the two committed worktree heads, plus
the pair's common release directory support using it for this hosted fixture;
the successful link confirms crate-metadata compatibility. They are not a
fresh normal provider qualification.

The pinned Windows Oracle 6 r2 compiler linked the unchanged source once with
`--edition 2024 -D warnings -C panic=abort`, `-L dependency` set to that peer
release directory, and `--extern mrml_runtime` set to its Runtime rlib. The
output stayed in `chat-launcher/target/launcher-whp-worker-return`.
Execution returned exit 0 and the same hosted line as Debian:
`hosted_worker=returned cancellation=relinquished stopped_model=available whp_partition=unverified`.
Windows executable SHA-256:
`35CAC54FE706BC49BE163723229D7E97F68534DCB8AADE32905E608EA033524A`.
The original `chat-launcher` archive mismatch remains recorded above; no
provider was rebuilt or peer file changed.
