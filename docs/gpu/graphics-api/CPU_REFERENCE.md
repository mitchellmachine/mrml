# CPU reference backend

**PARTIALLY IMPLEMENTED.** The [graphics service package](../../../packages/services/graphics/mrml.toml) contains a synchronous, safe Rust executor for private views of memory. It can fill or copy bytes, replace an opaque rectangle, and evaluate bounded, lane-local integer programs. It accepts Rust borrows after resolution. A future broker must authorize those views before passing them to this executor. The service manifest permits only microVM placement and records ordinary service launch as blocked pending admission and client transport.

| Entry point | Implemented behavior |
| --- | --- |
| `fill` / `copy` | Nonempty views, at most 4 MiB per operation. Copy requires equal lengths. Rust borrows require disjoint read and write views. |
| `ImageMut::new` / `replace_opaque` | Accept exact backing, whole-pixel byte stride and the existing RGBA8-sRGB or BGRA8-sRGB surface format. Validate the entire physical rectangle before mutation. Reuse MRML's safe private-buffer renderer, set covered alpha to 255 and preserve unused texels and row padding. An out-of-bounds rectangle is rejected. |
| `WordProgram::new` / `dispatch` | Validate up to 32 straight-line instructions. Each of 1 to 1,024 independent lanes reads one immutable word and writes one disjoint output word. Validate six nonzero dimensions, the two full footprints and the operation budget before execution. Arithmetic wraps at 2^32. `increment_u32` uses the same evaluator. |

A [staged render endpoint](RENDER_QUEUE.md) now consumes one bounded rectangle command through the common peer queue in hosted tests. It selects the writable target at binding time. A [signed two-guest diagnostic](GUEST_HANDOFF.md) exercised the same render operation with a separate client and provider under nested KVM.

The 4 MiB and 1,024-element limits belong to this implementation. Broker grants can be smaller. Graph sealing, timelines, general shader admission, clipping/sampling/blending, ray traversal, ordinary client transport and compositor handoff remain **PLANNED**. [Implementation](../../../packages/services/graphics/src/lib.rs) · [Focused tests](../../../packages/services/graphics/src/tests.rs) · [Profile designs](PROFILES.md)

## Reproduce the checks

On 2026-11-29 the pinned MRML Oracle 5 compiler was `df75c16c97e310baa8accd9e056daa44cc2450c2`. Native Windows used gnullvm. Linux used Arch in WSL2 with nested KVM. Both ran the compiled MRML frontend with the standalone toolchain selected. These are the commands and observed outcomes from the checkout root.

| Command | Outcome |
| --- | --- |
| `cargo build --locked` on Windows and `cargo build --locked --target-dir target/linux-bootstrap` on Linux | Both stage-zero frontend builds passed. |
| `.\target\debug\mrml.exe test org.mrml.service.graphics --target windows --release` | 5 passed. |
| `./target/linux-bootstrap/debug/mrml test org.mrml.service.graphics --target linux --release` | 5 passed. |
| `./target/linux-bootstrap/debug/mrml build org.mrml.service.graphics --target native --release` | Built the relocatable diagnostic PE. SHA-256 `759eb2d12ccaa4f3a0eac7b63c7be9f7819d994e2aab94096aa7364cb453b31e`. |
| `./target/linux-bootstrap/debug/mrml test org.mrml.system.vmm-kvm --target linux --release` | 25 passed, 14 opt-in tests ignored. The graphics probe was then run explicitly below. |
| `.\target\debug\mrml.exe manifest fmt --check` and `.\target\debug\mrml.exe manifest lock --check` | Passed for 87 packages and 5 interfaces. |
| `./target/linux-bootstrap/debug/mrml assurance check` | Passed, including local Markdown links, workflows and generated inventory. |

For the Linux commands the environment selected `MRML_ORACLE5_ROOT=/opt/mrml-oracle-5-df75c16c` and `PATH=/opt/mrml-oracle-5-df75c16c/bin:/usr/bin:/bin`. An initial run without the root selected stopped during toolchain resolution. Regenerating the canonical lock also picked up three dependencies already declared by the USB FAT32 test package at the design baseline.

```sh
MRML_GRAPHICS_CPU_PROBE=target/mrml-native/mrml_native-x86_64-unknown-uefi/release/mrml-graphics-cpu-probe.efi \
  ./target/mrml-native/linux/release/mrml_kvm_tests --ignored --exact \
  native::launch::tests::graphics_cpu::live_signed_graphics_cpu_transfer_render_compute --nocapture
```

**One live probe passed.** The harness signs the image with a disposable fixture key, verifies it, prepares a device-free VM at the existing high-half guest address, and commits a Total-mode diagnostic route before entry. The host checks fourteen exact 32-bit values and a final halt. Two words carry the transfer result, eight words carry the two black/red/red/black rows, and four words carry [1, 2, 42, 0]. The harness retires the route after dropping the guest. The first launch attempt with the PE's preferred base failed at mapping, before guest entry. The passing fixture uses the established diagnostic relocation address. [Guest entry](../../../packages/services/graphics/src/guest_probe.rs) · [KVM test](../../../packages/system/vmm/kvm/src/native/launch/tests/graphics_cpu.rs)

This is evidence of executing the CPU operations inside a signed diagnostic VM. The image writes results to a single intercepted test port with no device forwarding. The normal supervised graphics service, authenticated client submission, two-peer WHP transport, physical output, DMA/IOMMU behavior and hardware acceleration each need independent evidence. [Acceptance matrix](ACCEPTANCE.md)

## Same signed image on WHP and nested KVM

On 2026-11-29 the native WHP partition and nested KVM ran the same signed
`VmImage` and independently supplied public root. The PE SHA-256 was
`16aeac10cc2c107c99942e76a8ef82665041af4f979c58e389678342b009bbf3`,
and the signed envelope SHA-256 was
`98a7258b5ad53487ea31717a4c72f1bfaf40a1fe7b77b53335f39d3379920daf`.
Each backend checked the fourteen data words and the final four-byte `DONE`
marker before retiring the VM. In the first WHP attempt the data matched,
but a final wait for a halt exit expired. The explicit completion marker
makes success observable before teardown on both backends. KVM also checked
the following halt. This exercises private CPU execution in one VM per backend.

Build the native Graphics package, then use `mrml-sign keygen` with a fresh
test key and `mrml-sign sign-bundle vm 1 IMAGE PRIVATE BUNDLE`. Set
`MRML_GRAPHICS_CPU_PROBE`, `MRML_GRAPHICS_CPU_SIGNED` and
`MRML_GRAPHICS_CPU_PUBLIC` to the PE, signed bundle and separate public key.
The following commands passed from the checkout root.

```text
.\target\debug\mrml.exe test org.mrml.system.vmm-whp --target windows --release
.\target\mrml-native\windows\release\mrml_whp_tests.exe --ignored --exact native::launch::tests::graphics_cpu::live_signed_cpu_reference --nocapture
./target/linux-bootstrap/debug/mrml test org.mrml.system.vmm-kvm --target linux --release
./target/mrml-native/linux/release/mrml_kvm_tests --ignored --exact native::launch::tests::graphics_cpu::live_packaged_cpu_reference --nocapture
```

WHP passed 29 default tests and the selected live reference check. KVM passed
25 default tests and the selected live reference check. The independent
[two-peer queue](GUEST_HANDOFF.md) result remains specific to nested KVM.

## Bounded compute reference

The service supplies a typed expression over the input word, flat lane index,
constants, wrapping add and multiply, XOR and a nonzero select. Every operand
must name an earlier instruction. Each lane has 32 local words and can access
only its own input and output. The product of dispatch dimensions times the
program length bounds the operation count. The private evaluator takes Rust
borrows. Accepting client modules through the API still requires the separate
GPU-2 compiler, effect, identity and authority checks. [Interpreter and negative tests](../../../packages/services/graphics/src/compute.rs)

On 2026-11-29 the Windows and Linux Graphics commands above each passed 21 tests.
The same WHP and KVM commands above ran a fresh signed diagnostic with PE SHA-256
`4322ec8a664f8f2aba340a42e81b22d63689a102fb53a83f594ae4e99314010c` and bundle SHA-256
`07eeae79a930ea7027e733ed3fb9def996de85f10fc779af24c0f8b54a0c77b2`.
Both reported the original fourteen words, then [14, 1, 4294967292, 49] and
`DONE`. The additional dispatch used two groups along Y and two lanes along
X, five instructions, and a budget of twenty. The expected words are
`(input * 2) XOR lane` for [7, 0, 4294967295, 25]. Each
selected live test passed. The default suites passed 29 WHP and 25 KVM tests.
