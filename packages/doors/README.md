# MRML Doors

Doors is MRML's first-party Rust project for running selected Windows
applications in an isolated guest. The console and termination core and its
standalone Windows reference fixture have hosted qualification. Guest
execution remains unverified on native Gigakernel, Linux KVM, and Windows
WHPX. [Console evidence and replay commands](../../docs/WINE_CONSOLE_CHECKPOINT.md)

## Source layout

| Component | Source home |
| --- | --- |
| Portable Windows-facing core | [core](core/mrml.toml) owns named imports, guest-local console state and exit semantics. Its Rust tests and reference fixture live beside the core. |
| Offline PE inspection and import planning | Doors owns the Windows profile and its import rules. The future planner belongs in this subtree and can call the shared, format-generic [PE layout parser](../system/kernel/src/pe.rs). |
| Windows ABI and API families | The [x64 console adapter](core/src/x64/mod.rs) translates checked callee frames into guest-local typed operations. [ABI and replay](../../docs/WINE_X64_CALL_ADAPTER.md). |
| Application results | Doors owns the bounded console and exit result. Live result publication requires authenticated ingress, exact guest teardown, and matching capability projection retirement. |
| Platform adapters | Put Doors-specific native Gigakernel, KVM, and WHPX adapters here when they exist. Generic VM primitives, [KVM](../system/vmm/kvm), [WHP](../system/vmm/whp), and capability services stay in their shared owners. |

All three adapters will run one common Doors guest. The host remains
responsible for platform handles, mappings and retiring projected authority.
[Architecture and admission gates](../../docs/WINE_MICROVM.md)

Git tracks the Rust API-family source and tiny fixture sources. Generated
DLLs and EXEs belong under `target/`. User applications and private guest
volumes stay outside Git. The hosted test entry point is
`mrml test org.mrml.library.windows-compat --target windows --release`.
Use `--target linux` for the non-root Debian replay.
