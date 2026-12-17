# Hosted Storage result endpoint fixture

`hosted-storage-result-endpoint.rs` is a separate opt-in runner-side developer
fixture. It uses the real in-memory `TaskRuntime` IPC delivery and control
envelope APIs. Three synthetic hosted tasks represent a receiver, a Storage
producer and an unrelated desktop producer. They are not guests, installed
tasks, or sources of native authority.

The fixture gives the Storage producer its own SIGNAL capability and endpoint.
The receiver checks that task sender, endpoint, sequence and absence of
delegated capabilities before accepting the exact 12-byte `MRMLCOW` v1 record.
A second, consecutive message from the same producer and endpoint must carry
the one-byte hosted terminal marker. Until that message arrives, the record
remains local and no result is returned. Completion revokes the producer's
signal capability and cannot be consumed twice. A desktop snapshot, another
endpoint, a missing completion, and an overlong record all refuse. An
independent later hosted run succeeds.

The one-byte marker is only this fixture's local protocol completion. It is
not an authenticated guest exit, route closure, checked WHP/KVM teardown, or
backing release. Nothing changes the desktop 0x506/0x507 protocol or installs
a Storage result producer. GigaFS must separately supply a reviewed producer
and the real runner must retain its admitted endpoint with the exact guest.

## Reproduce

From the repository root, use Oracle 6 r2 and the retained
normal Kernel provider for each host. The `panic=abort` setting matches those
providers. The fixture accepts no command-line input.

```powershell
New-Item -ItemType Directory -Force 'target/launcher-hosted-storage-result' | Out-Null
rustc --edition 2024 -D warnings -C panic=abort -L dependency=target/mrml-native/windows/release --extern mrml_kernel=target/mrml-native/windows/release/libmrml_kernel.rlib tools/ci/hosted-storage-result-endpoint.rs -o target/launcher-hosted-storage-result/hosted-storage-result-endpoint.exe
& target/launcher-hosted-storage-result/hosted-storage-result-endpoint.exe
```

On non-root Debian, set MRML_ORACLE6_ROOT to the pinned installation:

```sh
mkdir -p target/launcher-hosted-storage-result
"$MRML_ORACLE6_ROOT/bin/rustc" --edition 2024 -D warnings -C panic=abort -L dependency=target/mrml-native/linux/release --extern mrml_kernel=target/mrml-native/linux/release/libmrml_kernel.rlib tools/ci/hosted-storage-result-endpoint.rs -o target/launcher-hosted-storage-result/hosted-storage-result-endpoint_linux
target/launcher-hosted-storage-result/hosted-storage-result-endpoint_linux
```

Both hosts returned exit 0 and exactly:

```text
hosted_storage_result=complete desktop=refused wrong_endpoint=refused missing_completion=refused overlong=refused later_run=complete native_teardown=not_checked
```

Oracle rustc commit: `725c06fe9f32c87125361fadd06faa19be82ee0a`.
SHA-256 source `005AB8B0DD946ACB61681290CB451FE289F11C49445A5DFBB0398DBE49839B2B`;
Windows executable `BD97802D03067A97B4032C33C19FB6975C32691139E6036BEDCAE2491A4338BE`;
Debian executable `313AAF759FFFC632488577BB9CA183924DD4F358FA9EF6A726CB054566E3F7C3`;
Windows Kernel rlib `F4AE2CC8F0DDF17FE4AD1F798F29DC927BFAFBDB2D55F39FE7A60A29F1CF0FD6`;
Debian Kernel rlib `54ACC060988A79DBCCD1B500D3171E327B38BBB4EAC6BA44743A7D3E068A6EA4`.
The selected `task_runtime.rs` and Kernel `lib.rs` source are unchanged between
this worktree's parent and current local `origin/main`; these hashes scope the
provider artifacts actually linked, not a new Kernel release qualification.
