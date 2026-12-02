# A draw between two signed CPU graphics guests

**PARTIALLY IMPLEMENTED.** Two distinct diagnostic microVMs exchanged a bounded rectangle request and a completion under nested KVM on 2026-11-29. The client checked the count of four, then received a denial when it submitted a different color after revocation. The separately packaged userspace Graphics service is ready for an ordinary launcher to install its endpoints and write grant. Its CPL3 entry and matching client have been built and packaged. Their task-local grant installation has hosted runtime coverage.

## Who performs each operation

### Integration evidence on signed main (2026-11-30)

The renderer comparison used signed main `cf797bfa72195bb514994a6bcde22d3ee732c776`. Its `guest_service.rs`, bounded compute executor and transfer pool match the source tree at `19751c33aceab4b6273c522dbec189c9fbf7bf6c` byte for byte. The CPU renderer originated at `957feab05a0b925e8f409758862726678a3212f2`. The Graphics-only handoff uses signed main `b3b3965333bc070d0a95bbb59577d73e1445097d`, which includes the later Audio, boot, firmware-receiver and KVM changes.

On pinned Oracle 5 (`df75c16c97e310baa8accd9e056daa44cc2450c2`), `mrml test org.mrml.service.graphics --target windows --release` and its Linux counterpart each passed 27 default tests. Arch built the native service with `mrml build org.mrml.service.graphics --target native --release`. Its KVM suite passed 25 default tests. The explicit `signed_pair_draws_and_rejects_revoked_write` command below passed against the retained signed queue fixtures. These guests use the runner-owned diagnostic endpoints described below.

The private-stack rendezvous is a distinct result. Source `c6e404396fd415efc97a75d9afb101aeb8d20926` exercised the signed request and reply. Source `e604044d53ae485314cc49f4a41780f98663292b` covered directional withdrawal. The retained test executable from signed `19751c33aceab4b6273c522dbec189c9fbf7bf6c` was rerun with its original signed supervisor, client and provider. Its overlapping bindings withdrew independently. Busy teardown retained both guests, and the restarted and surviving pairs each completed a 92-byte request and a 16-byte reply. Reproduce in that source environment with:

```sh
MRML_GRAPHICS_SIGNED_PACKAGES="$profile" "$source_runner_tests" --ignored --exact \
  task_package::graphics_release::installed_tests::live_bindings_survive_independent_withdrawal_and_canceled_startup --nocapture
```

Porting that executable requires release-bound pair preparation, signed local-peer startup, authenticated complementary task stops and the KVM stopped-frame copy. Those shared launcher and kernel dependencies are absent from this base. The two manifests still classify ordinary launch as `unsupported-blocker`. A production supervisor must authenticate both admitted guests and obtain the render parents and private target from their live owner. The fixture supplies a disposable owner. [Graphics manifest](../../../packages/services/graphics/mrml.toml) · [Client manifest](../../../packages/apps/graphics-client/mrml.toml)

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

### Supervisor contract for the private CPU target

`RenderTargetSupervisor` borrows the original task runtime exclusively. The resource owner provides a `PrivateRenderTarget` containing its authoritative buffer descriptor and 32 private RGBA bytes. `ProviderTargetBinding::stage` compares the entire descriptor, including its generation, with the supervisor's selection before projecting any grant. It uses the existing suspended-task projection to derive only reply SIGNAL and target WRITE. A failed stage returns the backing. `with_staged_entry` exposes the saved provider registers to trusted startup code only while both leaves remain valid and the worker is still under construction. [Backing contract](../../../packages/services/graphics/src/task_projection/provider_target.rs) · [Task projection](../../../packages/services/graphics/src/task_projection.rs)

The supervisor supplies the authenticated caller incarnation to each write. The binding checks that task's exact WRITE handle in its original capability table and checks the complete byte range before changing the target. Withdrawal of the dedicated target parent cuts off later rows. Retirement closes the binding, withdraws its remaining child handles and then returns the backing. A busy retirement keeps the binding closed and returns it for retry. The owner must retain it through retirement before reusing the resource. [Focused tests](../../../packages/services/graphics/src/task_projection/tests/target.rs)

The hosted tests exercise `serve_once` with the existing scheduler and capability implementation. Four pixels changed and four neighbours retained their original bytes. Separate checks cover stale target generation, wrong task or leaf, an out-of-range write, parent withdrawal and reuse of a capability slot. **Ordinary activation remains blocked.** These tests supply a local request and an owner-held target. Trusted cross-guest sender identification, scheduler dispatch and a production target-owner handoff remain required. Rebuilt inventory for the two fixture role images matched the canonical blocked inventory byte for byte (SHA-256 `e61bb438616fc61aa3560e9c80fb2cedba144a002719d39c161c814970bdf0ed`).

On both the `d6d1a4e2` and `b3b39653` bases with this contract, the Oracle 5 Graphics release suites passed 29 tests on Windows and 29 on Arch. Each left one opt-in test unselected. Run `mrml test org.mrml.service.graphics --target windows --release` on Windows or use `--target linux` on Arch. Live installation of this adapter still requires a verified guest supervisor.

The workspace now declares a dynamic, isolated-service requirement for the CPL3 Graphics client and an exact provider declaration for Graphics. Both name generation 1 and fingerprint `32fc043ed892e54ed341b0081a9d8a15bd88999272df92c9ffe2bbcf91bff8e8`. These declarations permit resolution. They grant no runtime rights. The dedicated client submits one rectangle over buffered IPC and accepts a success only from the selected peer, with zero transferred handles and the exact covered area. The client has no image-write grant. Both CPL3 images use the same slice-bounded syscall shim. [Client application](../../../packages/apps/graphics-client/src/draw.rs) · [Task ABI](../../../packages/libraries/task-ipc/src/lib.rs)

A guest supervisor can now stage the launch registers in a real suspended task. It validates a live local peer, a unique target page-table root, unoccupied registers, a pristine capability destination and the parent's exact delegable grants. The client receives only SIGNAL. The provider additionally receives WRITE on the specified 4 × 2 RGBA8 image. No child can delegate these grants. Revocation of the parent write grant invalidates its child while leaving the independent reply endpoint usable. Staging leaves the task suspended. The supervisor still needs an authenticated association between its local peer and the other admitted VM before activation. [Projection](../../../packages/services/graphics/src/task_projection.rs) · [Regression tests](../../../packages/services/graphics/src/task_projection/tests.rs)

On 2026-11-29, the Oracle 5 frontend built both task images with `mrml build org.mrml.app.graphics-client --target native --release` and `mrml build org.mrml.service.graphics --target native --release`. The fixture signed the client as `application`, packaged it as `org.mrml.app.graphics-client application 1 x86_64 client`, and signed the provider separately as `service`. The two `mrml package verify FILE --require-signature --output structured` commands passed. The application package contained 199,244 bytes and the service package contained 205,385 bytes. `mrml test org.mrml.service.graphics --target windows --release` and its Linux counterpart each passed 18 tests. Fresh runs of the two-guest diagnostic and the private transfer/render/compute diagnostic passed on nested KVM.

The kernel's existing component handoff verifies two service images. Its guest IPC delivery selects both sender and receiver from one task runtime. The application launch probe recognizes only exit. Ordinary launch requires independent, admitted application and service images, authenticated local transport peers on both sides, task activation after both endpoint installations, and coordinated revocation. No CPL3 Graphics command has crossed that whole path yet. [Component verification](../../../packages/system/kernel/src/isolation.rs) · [Local buffered delivery](../../../packages/system/kernel/src/task_runtime.rs)

## Measuring a local receiver wake

The first metric for the ordinary two-peer fixture is destination inbox commit to first execution of the receiving task, grouped by whether delivery woke a blocked receiver. On source base `ddc17e0339c6265a0ce69d1dc3c179e268b1b851`, both Graphics role manifests still classify ordinary launch as blocked. The GUI application probe exits without issuing an IPC call. The desktop runner delivers its task message on the host. The documented certificate IPC run requires strict mode. None supplies an ordinary non-strict guest timing for this path. [GUI probe](../../../packages/apps/gui-probe/src/main.rs) · [Desktop transport](../../../packages/tools/vmm/desktop/src/transport.rs) · [Certificate fixture](../../ACME.md)

A trusted destination adapter can call `TaskRuntime::deliver_ipc_with_observation` in place of its existing local delivery. Success returns the endpoint sequence and a flag set only when this delivery committed the scheduler wake for a blocked receive. Failure returns the existing error. The sender still receives the ordinary sequence or error. The hook adds no clock read, periodic sampling, per-task counter or userspace interface. A true flag counts one local task wake. A false flag means no receive wake occurred during that delivery. Neither value establishes a host wake, a vCPU resume or a receiver instruction. [Kernel implementation and regression test](../../../packages/system/kernel/src/task_runtime.rs)

Once the ordinary supervisor binds both admitted peers to their directional endpoints and the live owner supplies the provider target, sample the commit return on the destination. Correlate it with ordinary task selection, the first receiver-side execution marker and the checked reply using the binding generation, direction and endpoint sequence. Use an existing bounded supervisor-only trace buffer when available, retain no payloads or capability tokens, and count dropped samples. Record destination vCPU scheduling in its own clock domain. Compare traced versus untraced runs to bound observer cost. Alternate sparse 16-byte requests with a mixed run carrying a periodic interactive client, a backlogged peer and 60 Hz draws. Report p99 for ready-to-execution and arrival-to-reply, per-client progress and longest gap, frame deadline misses, vCPU wakes and idle CPU. Verify bytes, sender, sequence, bounds, in-flight revocation and retirement in the same run.

On pinned Oracle 5, `mrml test org.mrml.system.kernel --target windows --release` passed 829 tests and the Linux target passed 830 on Arch WSL2. The default Graphics release suite passed 38 tests on each host with three opt-in tests unselected. The existing inbox test observed sequence 1 waking its blocked receiver and sequence 2 queuing behind it. The full inbox and revoked grant returned errors. FIFO payloads, receive capacity and the current sender were checked. The baseline and updated `mrml build org.mrml.system.bootloader --target uefi-x86_64 --release --feature-profile certificate_service_probe` both produced an unsigned native image with a 139,377-byte executable section. This was a build check. Guest execution, guest p99, vCPU wakes, sustained fairness and idle CPU were unmeasured.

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
