# One CPU render request over a projected queue

**PARTIALLY IMPLEMENTED.** A client can encode one opaque rectangle for an image chosen at binding time. The graphics endpoint consumes the request using MRML's existing capability-checked peer queue and calls the CPU renderer. The initial reference test runs both endpoints in a host process. A [signed two-guest test](GUEST_HANDOFF.md) now executes the client and provider separately under nested KVM. Ordinary cross-guest service admission and presentation remain **PLANNED**.

## The call and its authority

1. Trusted setup supplies an authoritative image descriptor, matching exclusively borrowed backing, and a live capability carrying exactly WRITE on that object. It supplies both address-space capabilities and the exact peer-page projection. The binding fixes the interface fingerprint and the interface, provider, system, policy and binding generations. Changing the backing or retiring a generation requires retiring this endpoint first.
2. The client encodes `replace_opaque(x, y, width, height, rgb)`. The 92-byte record has a 72-byte generation-1 MRML call header and five little-endian 32-bit fields. Positive extents, nonoverflowing edges and a color in 0x00RRGGBB are required. The route selects the image. The record carries no host pointer, image selector, capability transfer, output, display configuration or present operation.
3. On delivery the provider verifies the existing queue notification against the exact projection, sequence, operation and live peer capabilities. It copies the bounded request into private storage, rechecks the image capability, validates the wire record and target bounds, and executes one opaque replacement. The provider cannot substitute another image from the request.
4. The 16-byte completion contains a status, reserved zero bytes and a pixel count. The caller checks that a success count equals the requested area. A denied or invalid request has zero count. A queue-level failure to publish the response disables further execution on that endpoint. An uncertain mutation must never be blindly replayed.

The generation-1 schema is scoped to this operation. It does not settle a public GPU object ABI. The existing queue binds a typed notification to authorized peers and checks generations on use. Its payload remains untrusted. The host test does not establish a cryptographically authenticated data plane between running guests. [Render schema](../../../packages/interfaces/org.mrml.interface.graphics.render/1.mri) · [Provider](../../../packages/services/graphics/src/render_queue.rs) · [Common peer queue](../../../packages/system/kernel/src/component_queue.rs)

## What passed on 2026-11-29

| Evidence | Observation |
| --- | --- |
| Hosted, native Windows gnullvm and Arch Linux in WSL2 | Two wire tests and ten graphics service tests passed on each host. Five service tests exercise the staged endpoint. An exact 2-by-2 rectangle in a 4-by-2 BGRA image produces four opaque colored pixels, preserves neighboring pixels and row padding, and returns count 4. |
| Hosted negative cases | Reject a grant for the wrong object, read-only or overbroad grants, invalid backing length, a revoked grant after slot reuse, a foreign notification, revoked peer authority, replay, a truncated call, unknown operation and out-of-bounds geometry. No denied operation writes pixels. |
| Signed nested KVM regression | The MRML-native graphics diagnostic rebuilt and its existing one-guest execution test passed. That guest executes private CPU operations. The staged queue was not connected to another VM in this run. |
| WHP, live client/Graphics pair, compositor or physical output | No new evidence. A host-process test on Windows does not exercise WHP. No frame was handed to a compositor by this route. |

With the pinned Oracle 5 environment in [CPU reference](CPU_REFERENCE.md), these were the exact package commands.

```text
.\target\debug\mrml.exe test org.mrml.interface.graphics.render --target windows --release
.\target\debug\mrml.exe test org.mrml.service.graphics --target windows --release
./target/linux-bootstrap/debug/mrml test org.mrml.interface.graphics.render --target linux --release
./target/linux-bootstrap/debug/mrml test org.mrml.service.graphics --target linux --release
./target/linux-bootstrap/debug/mrml build org.mrml.service.graphics --target native --release
MRML_GRAPHICS_CPU_PROBE=target/mrml-native/mrml_native-x86_64-unknown-uefi/release/mrml-graphics-cpu-probe.efi ./target/mrml-native/linux/release/mrml_kvm_tests --ignored --exact native::launch::tests::graphics_cpu::live_signed_graphics_cpu_transfer_render_compute --nocapture
```

The MRML frontend regenerated the Rust projection from the canonical LF-encoded schema. After Rust formatting it matched the checked-in projection. The interface fingerprint is `32fc043ed892e54ed341b0081a9d8a15bd88999272df92c9ffe2bbcf91bff8e8`. [Hosted integration tests](../../../packages/services/graphics/src/render_queue/tests.rs)

## Remaining runtime dependency

The signed GUI probe image enters userspace and exits. Its hosted client library can encode surface commits, but its guest entry has no projected Graphics call endpoint. The Graphics package now includes a separately signed userspace service image with buffered IPC. The runner still needs to install its scoped cross-VM endpoints and target. [Guest package and diagnostic result](GUEST_HANDOFF.md) The KVM and WHP representative application runners exercise specific lifecycle probes. The existing two-VM queue fixtures do not instantiate this ordinary app/service pair from a release or own an admitted image on the compositor's behalf. [GUI guest entry](../../../packages/apps/gui-probe/src/main.rs) · [Graphics manifest](../../../packages/services/graphics/mrml.toml) · [Isolation placement](../../ISOLATION_PLACEMENT.md)

Ordinary release acceptance must launch distinct client and Graphics service identities from an admitted release, issue a write-only image binding and authenticated directional endpoints, then deliver this same request and completion inside the respective guests. Retire or replace one endpoint and verify that the old command cannot affect the replacement. For presentation, separately grant a compositor-only read-for-presentation view, convey render readiness and release, and exercise the existing surface admission. A host reading the private image or treating the count as a present capability would skip this gate. [Desktop contract](DESKTOP.md) · [Compositor transport](../../../packages/services/compositor/src/transport.rs)
