# A draw between two signed CPU graphics guests

**PARTIALLY IMPLEMENTED.** Two distinct diagnostic microVMs exchanged a bounded rectangle request and a completion under nested KVM on 2026-11-29. The client checked the count of four, then received a denial when it submitted a different color after revocation. The separately packaged userspace Graphics service is ready for an ordinary launcher to install its endpoints and write grant. Its CPL3 entry and matching client have been built and packaged. Their task-local grant installation has hosted runtime coverage.

## Who performs each operation

| Participant | Scope and observation |
| --- | --- |
| Explicit test profile | Selects one client and one provider image, each with its own previously created signed `VmImage` and public test root. Before preparing a VM, KVM verifies its signature, artifact kind and SHA3-512 payload digest against the selected image. It commits two separate microVM routes in the Total admission table. |
| Client VM | Encodes two 92-byte generation-1 calls for the same rectangle at (1, 0), size 2 × 2. The first requests RGB 0x12AB34. The second requests 0xFF3300. The client decodes and checks both 16-byte completions. |
| Trusted test runner | Binds the existing typed consumer/provider endpoints to the two exact address-space grants and one accounted shared page. It owns the notification tokens, snapshots and copies the bounded frames, schedules one vCPU at a time, and answers the provider's two intercepted queries for caller identity and write authorization. The identity is assigned to the exact client in this profile. The runner never executes a draw or supplies either completion. |
| Provider VM | Runs the same `serve_once` entry and rectangle renderer as the userspace image. The target is private 4 × 2 RGBA8 with an initial value of 7 in every byte. The provider checks authorization before rendering and before publishing each row. It asserts that each row contains two opaque [18, 171, 52, 255] pixels between two untouched neighbors. It checks the same bytes again after the denied call. |
| Retirement | The runner revokes the image write capability after receiving the second request, before provider entry. After the denial reaches the client, it revokes the peer capability, observes a queue authority error, removes the shared mapping from both page tables and retires both admission routes. |

The profile uses a fixed scratch window in the projected page to move validated frames between the kernel queue and the guest code. Both guests run with a finite deadline. The fixture grants no GPU device, framebuffer, capture or presentation rights. The target stays inside the provider VM. [Client](../../../packages/services/graphics/src/queue_probe/client.rs) · [Provider](../../../packages/services/graphics/src/queue_probe/provider.rs) · [KVM fixture](../../../packages/system/vmm/kvm/src/native/launch/tests/graphics_queue.rs)

## Ordinary userspace entry

The separate `mrml-graphics-service` executable uses the MRML buffered syscall ABI. Its proposed launch contract fixes R12 to an exact WRITE capability for one 32-byte RGBA8 object, R13 to a reply endpoint, R14 to the permitted sender task token including generation, and R15 to the target object identity. The launcher must bind the exact layout and lifetime before entry. The object identity alone grants nothing.

The service receives one bounded frame with zero transferred handles. It verifies the kernel-reported sender, checks the grant against the target and required rights, and uses checked writes for only the covered row spans. It sends the result solely to the pre-bound peer. A failed write can leave part of a private target changed. Lost completion or partial publication ends the one-shot task without reporting success. The owner must quarantine or discard the target on uncertain completion. The next call requires a fresh binding. [CPL3 entry](../../../packages/services/graphics/src/service_main.rs) · [Shared guest logic](../../../packages/services/graphics/src/guest_service.rs) · [Focused tests](../../../packages/services/graphics/src/guest_service/tests.rs)

Ordinary admission remains blocked. The application probe's syscall dispatcher accepts only `Exit`. The service dispatcher delivers buffered messages through a local task runtime. Neither runner installs a projected, directional cross-VM endpoint in those two userspace tasks or supplies the Graphics target at launch. The diagnostic establishes the draw in two VM contexts using host-owned typed endpoints. Production discovery, CPL3 endpoint installation and compositor surface admission remain separate acceptance gates. Windows' existing two-process WHP fixture selects its own signed block provider. This Graphics pair has no WHP result. [Kernel probe dispatch](../../../packages/system/bootloader/src/main.rs) · [Isolation placement](../../ISOLATION_PLACEMENT.md) · [WHP peer worker](../../../packages/system/vmm/whp/src/native/launch.rs) · [Presentation contract](DESKTOP.md)

## Suspended task projection and ordinary package pair

The workspace now declares a dynamic, isolated-service requirement for the CPL3 Graphics client and an exact provider declaration for Graphics. Both name generation 1 and fingerprint `32fc043ed892e54ed341b0081a9d8a15bd88999272df92c9ffe2bbcf91bff8e8`. These declarations permit resolution. They grant no runtime rights. The dedicated client submits one rectangle over buffered IPC and accepts a success only from the selected peer, with zero transferred handles and the exact covered area. The client has no image-write grant. Both CPL3 images use the same slice-bounded syscall shim. [Client application](../../../packages/apps/graphics-client/src/draw.rs) · [Task ABI](../../../packages/libraries/task-ipc/src/lib.rs)

A guest supervisor can now stage the launch registers in a real suspended task. It validates a live local peer, a unique target page-table root, unoccupied registers, a pristine capability destination and the parent's exact delegable grants. The client receives only SIGNAL. The provider additionally receives WRITE on the specified 4 × 2 RGBA8 image. No child can delegate these grants. Revocation of the parent write grant invalidates its child while leaving the independent reply endpoint usable. Staging leaves the task suspended. The supervisor still needs an authenticated association between its local peer and the other admitted VM before activation. [Projection](../../../packages/services/graphics/src/task_projection.rs) · [Regression tests](../../../packages/services/graphics/src/task_projection/tests.rs)

On 2026-11-29, the Oracle 5 frontend built both task images with `mrml build org.mrml.app.graphics-client --target native --release` and `mrml build org.mrml.service.graphics --target native --release`. The fixture signed the client as `application`, packaged it as `org.mrml.app.graphics-client application 1 x86_64 client`, and signed the provider separately as `service`. The two `mrml package verify FILE --require-signature --output structured` commands passed. The application package contained 199,244 bytes and the service package contained 205,385 bytes. `mrml test org.mrml.service.graphics --target windows --release` and its Linux counterpart each passed 18 tests. Fresh runs of the two-guest diagnostic and the private transfer/render/compute diagnostic passed on nested KVM.

The kernel's existing component handoff verifies two service images. Its guest IPC delivery selects both sender and receiver from one task runtime. The application launch probe recognizes only exit. Ordinary launch requires independent, admitted application and service images, authenticated local transport peers on both sides, task activation after both endpoint installations, and coordinated revocation. No CPL3 Graphics command has crossed that whole path yet. [Component verification](../../../packages/system/kernel/src/isolation.rs) · [Local buffered delivery](../../../packages/system/kernel/src/task_runtime.rs)

## Reproduce the evidence

The commands below use the pinned [Oracle 5 environment](CPU_REFERENCE.md). Run from the checkout root. On Linux, `front` denotes `./target/linux-bootstrap/debug/mrml`, `sign` denotes `./target/mrml-native/linux/release/mrml-sign`, and `bin` is `target/mrml-native/mrml_native-x86_64-unknown-uefi/release`. Use an empty output directory for `profile` and a private temporary directory for `keys`. The four signing operations consume four distinct disposable keys.

```sh
"$front" build org.mrml.tool.sign --target linux --release
"$front" build org.mrml.service.graphics --target native --release
"$front" test org.mrml.service.graphics --target linux --release
"$front" test org.mrml.system.vmm-kvm --target linux --release

"$sign" keygen "$keys/service.private" "$profile/service.public"
"$sign" sign-bundle service 1 "$bin/mrml-graphics-service.efi" "$keys/service.private" "$profile/graphics.signed"
"$sign" keygen "$keys/package.private" "$profile/package.public"
"$front" package create org.mrml.service.graphics service 1 x86_64 provider "$profile/graphics.signed" "$profile/graphics.mrp" --private-key "$keys/package.private"
"$front" package verify "$profile/graphics.mrp" --require-signature --output structured

"$sign" keygen "$keys/client.private" "$profile/client.public"
"$sign" sign-bundle vm 1 "$bin/mrml-graphics-queue-client-probe.efi" "$keys/client.private" "$profile/client.signed"
"$sign" keygen "$keys/provider.private" "$profile/provider.public"
"$sign" sign-bundle vm 1 "$bin/mrml-graphics-queue-provider-probe.efi" "$keys/provider.private" "$profile/provider.signed"
MRML_GRAPHICS_QUEUE_PROFILE="$profile" \
MRML_GRAPHICS_QUEUE_CLIENT="$bin/mrml-graphics-queue-client-probe.efi" \
MRML_GRAPHICS_QUEUE_PROVIDER="$bin/mrml-graphics-queue-provider-probe.efi" \
./target/mrml-native/linux/release/mrml_kvm_tests --ignored --exact \
  native::launch::tests::graphics_queue::signed_pair_draws_and_rejects_revoked_write --nocapture
```

| Check | Observed result |
| --- | --- |
| Linux command above and Windows `.\target\debug\mrml.exe test org.mrml.service.graphics --target windows --release` | 14 Graphics tests passed on each host, including uncertain partial publication and a lost reply. |
| Linux KVM suite | 25 passed, 15 opt-in tests skipped in its default invocation. The explicitly selected signed pair then passed under nested KVM in Arch on WSL2. |
| Role substitution | Repeating the exact pair command with `MRML_GRAPHICS_QUEUE_CLIENT` pointing to the provider PE failed the expected image digest comparison before the client VM was prepared. |
| CPL3 package | The signer verified and wrapped a `ServiceImage`. Package verification passed for service `org.mrml.service.graphics`, version 1, x86_64, purpose `provider`. The signed fixture package was 205,385 bytes. Its SHA-256 was `1569182f31853acea9e35e6e64080b0f87be7b46decce34d2a988c04d32705ff`. Fresh fixture signatures change package bytes. |
| Exact PE SHA-256 | Client `c9fae19a31f35b3772dacf8b75417344f4e233aa5d7f252e66c129138c2b6c2e`. Diagnostic provider `17138735b22944e3b8729a00cf7ccfd5466775bdac9e0ae7f00a70c66afb6bd3`. CPL3 service `3861cddbf6976915a8c25222129b63efc8f8f4238459528229ccb0b9dc34801a`. |

The current evidence covers one opaque CPU draw. Compute and ray tracing retain their independent profile gates. Patent review: **NOT_TRIGGERED** for this adapter and test profile. [Review scope](../../patents/REVIEW_LOG.md) · [Acceptance gates](ACCEPTANCE.md)
