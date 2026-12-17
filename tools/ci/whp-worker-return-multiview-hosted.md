# Hosted WHP worker-return follow-on

This follow-on extends the private model in `whp-worker-return-hosted.rs`.
The primary cancellation view returns first; a retained watchdog view still
prevents `StoppedWorker`. Only after both views are relinquished does the
ordinary inert worker join allow the token. A second worker is actually joined
and reaped, but its join observation is deliberately marked unconfirmed; that
branch issues no token. This is a hosted status-model control, not an induced
native join failure or evidence of partition teardown.

Both builds used pinned Oracle 6 r2, `--edition 2024 -D warnings -C panic=abort`,
and the original `mrml_runtime` provider inputs. The Windows
Runtime/Windows pair was read only from
`chat-gigafs/target/mrml-native/windows/release`; its respective SHA-256 hashes
were `0FE67DE95F8185204C1A8A53080A898BECA0C916B7351995960CFF26B2E5D98B`
and `98C3EDAA7D23682839E1F1A1EBE2C341BA5AC48807867C3C56160D5D9B78FEEA`.
The non-root Debian `q` build used the retained Runtime rlib under
`target/mrml-native/linux/release`, SHA-256
`9367DF594E4B8FAA2A36BD58A14974F86A33B05781883A1AAA793A0EC28C2FC3`.

Focused source SHA-256:
`7E6DD0A0744EA0F5CB94AA257CA67A000ED225AF19D5DC4D7703D23167C2F053`.

Windows compile and execution:

```powershell
rustc --edition 2024 -D warnings -C panic=abort -L dependency=C:/Users/Mitchell/Documents/MRML/chat-gigafs/target/mrml-native/windows/release --extern mrml_runtime=C:/Users/Mitchell/Documents/MRML/chat-gigafs/target/mrml-native/windows/release/libmrml_runtime.rlib tools/ci/whp-worker-return-hosted.rs -o target/launcher-whp-worker-return/whp-worker-return-multiview.exe
target/launcher-whp-worker-return/whp-worker-return-multiview.exe
```

Exit 0, executable SHA-256
`6690278E739936C735CF34918705B0CCE21C4AC486A6F03DF4BF7948BA1A1E78`.

Debian `q` compile and execution from this worktree:

```sh
/home/q/.local/opt/mrml-oracle-6-r2/bin/rustc --edition 2024 -D warnings -C panic=abort -L dependency=target/mrml-native/linux/release --extern mrml_runtime=target/mrml-native/linux/release/libmrml_runtime.rlib tools/ci/whp-worker-return-hosted.rs -o target/launcher-whp-worker-return/whp-worker-return-multiview_linux
target/launcher-whp-worker-return/whp-worker-return-multiview_linux
```

Exit 0, executable SHA-256
`48B1DE12F6BAC9BCF46A35BF9C28874DE4FFDFDCC7CB2507763A27CDE2F150C1`.
Both printed:

```text
hosted_worker=returned watchdog=held_after_primary_return unconfirmed_join=refused stopped_model=available whp_partition=unverified
```

The remaining native requirement is a single owner of every real
`WhpRunCancellation` view, including deadline watchdog copies, and the original
worker handle. The current native view remains `Clone, Copy`; successful
`JoinHandle::join` alone cannot establish that every view returned. No native
method, unsafe boundary, default behavior, or guest execution changed here.
