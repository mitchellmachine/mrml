# MRML application-platform architecture

This document preserves the intended application-platform design. Unless a
section explicitly says otherwise, it is **PLANNED** or **ASPIRATIONAL**, not an
implementation claim. Status terms follow [ARCHITECTURE.md](ARCHITECTURE.md).
Security boundaries remain normative in [SECURITY.md](SECURITY.md), dependency
order in [ROADMAP.md](ROADMAP.md), and recovery procedure in
[RECOVERY.md](RECOVERY.md).

## Current status

**IMPLEMENTED:** the repository has capability, IPC, task/address-space,
executable-loading, WHP/KVM, and experimental Rust-subset compiler mechanisms
that can support later application work.

**PARTIALLY IMPLEMENTED:** signed PE loading and isolated CPL3 service probes
exercise low-level execution and service mechanisms. They are not a stable
application ABI, SDK, GUI, or complete application lifecycle.

**EXPERIMENTAL:** `mrml-rustc` compiles a documented Rust subset and itself
forbids unsafe code. It is not a complete Rust compiler, application admission
system, or proof that arbitrary top-level Rust applications and dependencies
are memory-safe. `mrml-tools` provides experimental public-HTTPS fetch and
search tools; it does not automate an installed browser and is not an MRML
browser engine or OS browser security boundary.

**PLANNED:** memory-safe application admission and SDK, stable service
protocols, application microVM projection, trusted compositor, semantic scene
graph, HiDPI desktop, browser, and capability-mediated AI control plane.

**ASPIRATIONAL:** a polished, broadly compatible, empirically fingerprint-
resistant application ecosystem with local and remote LLM control that retains
strict least authority.

There is currently no MRML OS GUI/compositor, semantic scene graph, native
application ABI, application microVM system, browser engine, JavaScript or
WebAssembly runtime, or CET/IBT application-admission enforcement.

## Foundational application model

MRML application packages may use static dependencies, approved in-process
interfaces within the same admitted microVM, or separately isolated services. The stable component contract is an
explicit MRML interface—not Rust's compiler ABI, a provider package name, or a
DLL/SO filename. Exact resolution, loading, lifetime, and update behavior are
specified in [packages/COMPONENT_INTERFACES.md](packages/COMPONENT_INTERFACES.md).
Loading an in-process provider grants no new authority; an isolated provider
receives separately projected capabilities.

Applications receive explicit quantitative memory pools according to
[memory/MEMORY_RESOURCE_MODEL.md](memory/MEMORY_RESOURCE_MODEL.md), not ambient
unlimited allocation. Usage introspection is separate from memory-content access.

The future platform combines memory safety, capability authority, mandatory
MicroVM isolation, and stable application-facing contracts. It also includes
a trusted compositor, machine-readable GUI state, first-class HiDPI, local and
remote LLM control, explicit security boundaries, and minimal ambient authority.
Historical POSIX/C security and ABI conventions and legacy compatibility do not
dictate the foundation.

```text
MRML application in an admitted MicroVM
    -> approved memory-safe language/runtime
    -> safe MRML SDK
    -> versioned MRML service protocols
    -> capability IPC
```

Safe Rust is the primary intended native systems/application language. Ordinary
third-party native applications do not receive a general-purpose C/C++ ABI.
Rust's compiler-internal/native ABI is also not MRML's stable application ABI.
Stability belongs in explicit, bounded, versioned service protocols beneath
safe SDKs. The kernel ABI remains extremely small; filesystem, network, GUI,
configuration, AI, and media functionality normally comes from services.

Application microVM devices are projections of the application's exact
capabilities, following [PARAVIRTUAL_DEVICES.md](PARAVIRTUAL_DEVICES.md). A file,
directory, connection, or accessibility capability cannot widen into a host
disk, ambient host filesystem/network, global input, or secure attention.

### Unsafe-code policy

- Ordinary MRML applications: unsafe code prohibited by default.
- System services: unsafe strongly discouraged and permitted only when
  technically necessary.
- Drivers, VMM, kernel, compiler, and hardware boundaries: unsafe permitted only
  when necessary, with documented safety invariants and adversarial review.

Application build/admission should eventually enforce `#![forbid(unsafe_code)]`
or an equivalent transitive property. A safe top-level Rust crate is not enough:
native FFI or unsafe dependencies can defeat memory safety and must not enter the
ordinary application ecosystem silently.

Admission distinguishes three profiles: the ordinary Application profile uses
safe Rust, no unsafe native FFI, and no arbitrary native JIT; the System profile
permits only justified and audited unsafe/FFI boundaries; the Compiler/Kernel
profile supports the lowest-level work with the strongest review. “Written in
Rust” is not evidence by itself. Build metadata and review inventory unsafe,
FFI, assembly, naked functions, and mitigation exceptions, and admission never
accepts self-asserted compiler metadata as proof.

### Execution classes

[Total MicroVM placement](ISOLATION_PLACEMENT.md) is mandatory for ordinary
MRML applications and services. If a workload cannot start with its required
projections, it remains unavailable. Memory safety and CPL3 are complementary
controls inside the guest, not alternative placements. End-to-end application
admission remains incomplete.

1. An ordinary MRML application runs in an admitted microVM with projected
   MRML interfaces and an approved memory-safe language/runtime.
2. An unsafe or legacy compatibility application runs in an explicitly
   isolated guest environment. Compatibility grants no additional authority.

Applications use the safe SDK over versioned service protocols. Cross-domain
calls use a capability-preserving transport. Windows and Linux host tools
are outside the MRML OS execution policy; they do not authorize a native
MRML OS placement.

## Planned Wine compatibility

MRML is designing a gVisor-inspired Wine compatibility microVM for Windows
applications. Wine and its application stay in a separately admitted legacy
compatibility guest; Gigakernel supplies the isolation, and MRML services
broker only explicitly granted resources. See the [Wine microVM design](WINE_MICROVM.md)
for the proposed architecture and qualification gates. This does not change
native application admission or establish Windows app support.

## WebAssembly and browser execution

The normative browser semantic tree, accessibility parity, JavaScript/Wasm
runtime constraints, and media-inspection model are in
[BROWSER_SEMANTICS.md](BROWSER_SEMANTICS.md).

WebAssembly is browser content, not an MRML native application format. There is
no system-wide WASI/WebAssembly runtime unless a future explicit architecture
and security decision changes this rule. Browser-hosted WebAssembly receives
only origin-specific authority mediated by the browser and cannot bypass native
admission or capability policy.

The planned browser operates without a JavaScript or WebAssembly JIT. Web
execution must not introduce writable-and-executable memory. Interpretation or
appropriately reviewed ahead-of-time-safe mechanisms preserve W^X. No-JIT is an
intentional security decision, not a temporary performance defect; changing it
requires explicit architecture and security review rather than benchmark
pressure.

### Fingerprint resistance

The browser should expose cohort-normalized properties for equivalent
configurations and avoid unnecessary machine uniqueness. Relevant surfaces
include user agent and version granularity, platform, fonts, locale/timezone,
screen/logical viewport/DPI, GPU and graphics capabilities, canvas, WebGL/WebGPU,
audio, timing precision, CPU/core and memory information, input devices, media
and codecs, installed features, and extensions/plugins. Avoid stable per-user
randomization that becomes its own fingerprint. Document privacy, performance,
and compatibility tradeoffs and test real fingerprinting suites before making
strong claims. Perfect anonymity is not promised.

### Hardware authority

Browser possession of a capability never automatically delegates it to a site.
Camera, microphone, location, USB, Bluetooth, HID, serial, filesystem,
clipboard, screen capture, and GPU APIs require separate origin-specific policy
and explicit authority.

## Trusted compositor and desktop

The planned trusted compositor owns the final display. Applications and VMs
submit surfaces; they never own the physical display or trusted decorations.
The compositor controls composition, placement, decorations, trusted identity
indicators, focus, keyboard/pointer/touch/pen routing, clipboard and drag/drop,
secure prompts, accessibility semantics, capture policy, display configuration,
and HiDPI mapping.

Applications cannot spoof compositor-owned security surfaces. Isolation-domain
indicators may show application identity, trust/VM domain, isolation class, and
security state using labels, symbols, trusted decoration, and optional accents;
they never rely on color alone. This borrows the value of visibly distinct
domains without copying Qubes UI.

The visual direction is a polished, modern, accessible desktop with original
MRML identity: clean geometry, rounded surfaces, restrained translucency,
coherent and reduced-motion-aware animation, configurable launch surfaces,
quick settings, notifications, settings, light/dark appearance, keyboard
navigation, and strong HiDPI. Familiarity is useful; copying trademarks,
proprietary assets, names, icons, or another OS's exact design is forbidden.

### Graphics object and backend model

**PARTIALLY IMPLEMENTED:** the kernel foundation now has bounded logical
rectangles and fractional scales, generational `Surface`, `GraphicsBuffer`, and
`DisplayOutput` identities, validated physical buffer layout, and a one-use
capability-admitted atomic surface binding. The admission boundary requires
separate surface-control, output-inspection, and buffer-read capabilities,
rejects substituted objects, stale/revoked handles, overflowing geometry,
undersized buffers, and out-of-bounds damage, and retains the exact identities,
scale, serial, and damage in the resulting immutable data-plane binding. The
binding retains the exact capability handles and performs a bounded
exact-object recheck before later mapping, copy, or presentation, so revocation
and slot reuse still stop the short path without replaying placement policy. The
trusted registry/compositor must supply the authoritative object generations;
the new generation-1 `org.mrml.interface.gui.surface` adapter resolves its
opaque generational handles through that trusted boundary before calling the
same admission path. Interface bytes and handles grant no capability. The new
`org.mrml.service.compositor` package now supplies a fixed-capacity volatile
registry for that resolver. It rejects duplicate object identity or capability,
wrong object kind, capacity exhaustion, stale generations, and reuse; retirement
advances the slot generation and returns retained authority for explicit cleanup.
Each service instance also requires a nonzero supervisor generation encoded
separately from the slot counter, so a restarted registry cannot accept an old
same-slot handle. Slot-counter exhaustion permanently retires that slot rather
than wrapping. It does not mint capabilities. A bounded transport slice is now
**PARTIALLY IMPLEMENTED**: native task IPC and a backend-neutral microVM queue
carry the identical fixed surface frame into the same registry and kernel
admission. Native calls reject unexpected senders and capability transfer;
microVM queue reset invalidates every old ticket. The compositor runtime,
object-creation policy, presentation, persistent desktop state, guest mapping,
and WHP/KVM GUI execution remain unimplemented.

The distinct `org.mrml.app.gui-probe` application is now a
**PARTIALLY IMPLEMENTED** representative client. The hosted regression covers native-process fixtures and microVM placement;
only the latter represents ordinary MRML OS execution. Its `no_std` client state machine
constructs only the canonical interface-owned 312-byte frame and accepts only a
typed completion for the one outstanding serial. Native and microVM placement
therefore do not change application protocol bytes. A separately signed release
image completed the same exact-generation Total-mode CPL3 lifecycle on WHP and
nested KVM. The executable does not yet send a surface commit from inside the
guest; application IPC projection, compositor connection, Semantic Scene Graph,
rendering, and presentation remain **PLANNED**.

Constitution review for this bounded foundation:

```text
Complexity impact: LOW
TCB impact: LOW
New parser boundary: NO
New authority model: NO
New persistent state: NO
External dependency: NO
Failure isolated: YES
Existing-object reuse: HIGH
```

It reuses the existing capability space and fixed-capacity, checked `no_std`
style. Presentation policy and mutable desktop state remain outside the kernel;
the fixed registry is in the compositor service package. The compositor runtime
and presentation path are separate review gates.

**PARTIALLY IMPLEMENTED:** the canonical generation-1 surface interface has a
SHA3-256-fingerprinted `mrml-call-v1` schema, fixed 112-byte commit envelope,
fixed 200-byte canonical state, at most eight explicit damage rectangles, and a
16-byte response. It bounds and canonicalizes handles, borrowed-memory extent,
logical/physical geometry, rational scale, buffer layout, format, serial, damage,
reserved bytes, status, and response serial. Native IPC and microVM transports
will carry these identical bytes; neither transport exists for this interface
yet, and Rust's ABI is not the contract.

**PLANNED:** applications and application VMs submit those protocol objects to
the trusted compositor. They never render directly to GOP, the VGPU, a native
physical GPU, or scanout during normal desktop operation. The trusted compositor
owns final presentation through a backend-neutral render/display interface with
GOP initially, VGPU acceleration later, and native GPU backends after that.
Application GUI semantics never depend on the selected backend.

Surface, graphics buffer, render device, and display device are distinct. A
surface contains logical size/scale, state, input/opaque regions, damage,
semantic linkage, and an attached buffer. A buffer contains physical dimensions,
format, stride/layout, backing, and ownership. A render device produces or
operates on resources; a display device presents completed output. A GPU may
render without driving scanout, so rendering and presentation cannot collapse
into one abstraction.

Graphics resources are stable capability-bound objects such as `Surface`,
`GraphicsBuffer`, `RenderDevice`, `DisplayOutput`, `Fence`, and `CommandQueue`.
Conceptual attenuated rights include `MAP_CPU`, `RENDER`, `SAMPLE`, `PRESENT`,
`SHARE`, and `CONFIGURE`; these are not frozen ABI definitions. Buffer write
authority does not imply presentation, scanout, another process's buffer, or
display-configuration authority.

Surface updates are atomic commits: buffer attachment, title, semantic state,
and damage become visible as one coherent transition. Damage tracking is a
first-class optimization, especially for software GOP composition, but
incorrect or missing application damage cannot violate correctness; the
compositor retains a safe full-redraw fallback. Capability-bound fences or
equivalent monotonic synchronization permit asynchronous rendering and safe
buffer reuse without blocking the whole compositor on one client.

The initial/recovery backend is a compositor-owned software backbuffer copied by
damaged region into the validated UEFI GOP framebuffer. Applications never map
the physical GOP framebuffer. GOP remains available for early boot, bring-up,
recovery, diagnostics, and accelerated-driver failure.

Accelerated rendering is optional for retaining trusted UI. GOP-to-VGPU/native
takeover preserves existing surface identities while changing only compositor
backend state. Conversely, accelerated failure revokes or fails affected
resources, recreates required software buffers, and returns to GOP without
weakening trusted decoration, semantic state, or capability validation—and,
where safely possible, without rebooting or restarting applications.

The VGPU provides low-level buffers, textures, copies, render commands, fences,
and presentation resources; it does not know buttons, text fields, window
titles, or accessibility nodes. Prefer bounded asynchronous shared command and
completion rings so tiny operations do not each require a VM exit. Guests use
validated generational resource IDs, never arbitrary host pointers. KVM/WHP
details remain below the common VMM/VGPU boundary and never enter the compositor
or application protocol.

### HiDPI and coordinates

Logical coordinates, not framebuffer pixels, are canonical. Each output exposes
validated physical resolution/dimensions, logical dimensions, scale, refresh,
orientation, color-space, and HDR capability where available. Scaling is
fractional and per-monitor; it is not restricted to a hard-coded list.
Applications operate in logical space and the compositor performs physical
mapping.

Automation uses the same logical space and identifies every spatial reference
with the appropriate display, window, surface, and object identities. Changing
DPI must not invalidate semantic automation.

## Desktop input prototype

The `org.mrml.service.desktop` core uses one bounded semantic snapshot for
focus, rendering and hit-testing. It provides three numbered workspaces, a
single tiled keyboard-test terminal, a touch-sized launcher, and a cursor
that appears on mouse attachment and disappears on detachment. Touch taps
activate the same semantic controls as keyboard and mouse; touch never
creates a mouse cursor. A persistent diagnostics tile reports attachment,
input event and delivered-key counts, terminal state, and launch failures.
It does not record text or claim hardware checks. Use Super+Enter to request the dummy app, Tab to
cycle focus, and activate the focused control. The terminal app only echoes
text, handles Backspace and Enter, and retains at most six short lines.
It cannot run commands.

The host-only `mrml-desktop-preview` binary emits a [static SVG preview](images/desktop-preview.svg)
from the same semantic layout. Desktop and dummy app builds contain no discovery,
raw input, display mapping or native MRML fallback. A trusted launcher must
admit the exact terminal guest, route normalized seat events, and authorize
compositor presentation. Tests exercise keyboard, mouse and touch events
with a fixture. An opt-in QEMU test also feeds emulated PS/2 keyboard
and mouse reports through the i8042 broker into the hosted desktop and
checks the echo, pointer position and diagnostic counts. Normal boot,
physical touchscreen input, and a full
cross-VM Semantic Scene Graph transport are not yet connected. A signed KVM
diagnostic image exercises the desktop state machine and its same-guest echo
fixture via a bounded synthetic input mailbox. The host verifies diagnostic
state and mailbox withdrawal. It also captures a guest-rendered 120×70
layout thumbnail and projects it through the compositor to a disposable
memory output. The thumbnail includes tile labels, a small terminal echo
and a diagnostic key count. The fixture verifies those pixels, not hardware
scanout or an independently launched terminal app. The diagnostic bitmap font
is restricted and substitutes a question mark for unsupported glyphs.
The separate `mrml usb test-display OVMF_CODE OVMF_VARS QEMU` command checks
real emulated VGA output after the signed FAT32 boot diagnostic. It compares
the visible PASS glyph pixels independently of the serial boot trace. This
qualifies the emulator's screen evidence path, not desktop presentation.
The guest can now return its entire thumbnail in one fixed 4 KiB mailbox.
The compositor fixture checks that this packed frame exactly matches the
row-wise capture before projecting it. The format passes pixels only and
grants no device or display access.

The separate, opt-in VMX desktop boot diagnostic is built with
`mrml usb image-vmx-desktop DESKTOP.img` and checked with
`mrml usb test-vmx-desktop DESKTOP.img OVMF_CODE OVMF_VARS QEMU`.
The signed desktop microVM returns bounded panel state and shell text through
a separate, non-executable reply page. The boot compositor validates the
packet, exact admission and output capability before painting at the active
framebuffer resolution. Workspace tabs and the status bar span the display;
open panels tile the remaining area. Text and gaps use a modest, bounded
resolution-based scale, and narrow layouts omit the secondary panel. This
doesn't set firmware video modes or measure physical DPI. The guest never
gets access to the framebuffer and the renderer is still part of the trusted
boot broker, not an independently launched compositor.

The optional `image-vmx-desktop-input` image sends synthetic Enter to open
the terminal. The `image-vmx-desktop-persistent` image keeps the same
VMCS/EPT and guest stack across two yields and submits a synthetic
`echo ready` to the guest-private `clishell`. The shell parses only the
`echo` built-in and treats its argument as literal text; unknown commands
are rejected. After showing the opened panel, this profile replaces it with
a 120 x 70 CPU raster generated inside the signed Desktop guest. The final
reply also preserves the shell's semantic text. The display owner checks
the live route, output grant and bounded pixel payload before projecting
the update. [QEMU display evidence](gpu/graphics-api/CPU_REFERENCE.md#signed-desktop-raster-on-the-virtual-display)

There is no external process launch, redirection, disk or
network access. None of these profiles reads a hardware keyboard.

The `image-vmx-desktop-keyboard` profile shows the idle desktop and opens
the terminal on a virtual Enter. It redraws after each complete key
make/release pair from the emulator. Up to 32 events are supported,
including letters, Space, Backspace and Enter to submit. Escape, a time
limit or unsupported traffic ends the session without forwarding
unsupported input. `test-vmx-desktop-keyboard` verifies VGA captures of
idle, terminal-open, the draft of `echo hi`, its separate command output
and the final screen. The nested-KVM-only transport sends no controller
commands and gives the guest no keyboard ports. There is no physical input,
mouse support or general keymap in this boot profile.

The opt-in Linux test ``live_ps2_broker_reaches_clishell_and_scanout``
uses QEMU i8042 with a verified translated command byte and KVM for the
two signed guest images. Build ``org.mrml.service.input-ps2-broker`` and
``org.mrml.service.desktop`` with ``mrml build <package> --target native
--release``. Set ``MRML_PS2_BROKER_GUEST_PROBE`` and
``MRML_DESKTOP_GUEST_PROBE`` to the corresponding release guest EFI files.
No physical controller registers or firmware keyboard input are used.

The external USB boot-keyboard decoder now tracks validated report edges.
It waits for an all-released report after attach, a gap, or a malformed
report and suppresses repeated reports and unordered ordinary-key chords.
The first function profile accepts one low/full-speed, default-alternate
boot keyboard with a HID descriptor and one interrupt-IN endpoint. It
refuses ambiguous interfaces or aliased active endpoints and starts report
decoding only after the owning transport reports successful HID `SET_PROTOCOL`
for the selected interface. A hosted desktop test starts from a configuration
descriptor, checks the control request, routes typed events into the focused
`clishell`, and checks the submitted `echo hi` output. A separate opt-in
QEMU test sends Enter, H and I through an emulated full-speed boot
keyboard and the scoped xHCI transport. The Linux KVM test
``live_usb_keyboard_reaches_desktop_microvm_and_scanout`` runs the xHCI driver
logic in a signed guest against a separate disposable QEMU controller. The
guest selects HID boot protocol and reads the interrupt-IN reports; the
monitor only brokers its scoped register/DMA transactions and injects the
predeclared QMP key transitions. The same reports exercise the native
kernel inboxes and are cross-checked against a separate signed decoder
guest. Only the routed presses reach the signed desktop mailbox. The test
checks memory scanout and withdrawal, not a physical screen or a native
supervisor boot.
Build the three release images with ``mrml build <package> --target native
--release``: ``org.mrml.test.usb-guest-probe`` for
``MRML_USB_GUEST_PROBE``, ``org.mrml.service.input-usb-keyboard`` for
``MRML_USB_KEYBOARD_GUEST_PROBE``, and ``org.mrml.service.desktop`` for
``MRML_DESKTOP_GUEST_PROBE``. Set each variable to its corresponding
guest EFI artifact before running the opt-in test.
Production ownership, service-to-service input delivery and external
keyboards on physical hardware remain unverified.

### MicroVM task manager prototype

The desktop exposes a separate task-manager view for supervisor-projected VM
status. The prototype distinguishes starting, running, stopping, stopped,
and quarantined instances. Listing and control use different capabilities.
Stop and Restart target the exact displayed instance generation. Restart
requires verified teardown and a newer instance; critical or quarantined
guests cannot be stopped or restarted from this view. The static preview
does not have a live supervisor, so its actions are disabled. Normal-boot
supervisor integration remains open.

## MRML Semantic Scene Graph

The GUI is never only pixels. Every native GUI maintains synchronized visual
and semantic representations. The semantic representation serves accessibility,
testing, automation, local/remote LLMs, and debugging. Pixels remain a fallback
and an explicitly requested multimodal resource.

Each semantic object should expose only appropriate information such as stable
object identity, role, parent/children, window, application and trust domain,
logical bounds, visible region, z-order, text/value/state, available actions,
focus, enabled state, selection, and description. Stable object actions such as
`activate`, `set_value`, `move`, and `launch` are preferred over pointer
coordinates and keystrokes.

Inspection and interaction are separate capabilities, conceptually
`gui.inspect` and `gui.interact`. Global raw HID injection, such as
`input.pointer.inject` or `input.keyboard.inject`, is a substantially stronger,
separately privileged fallback and is not automatically granted to AI agents.

The graph is incremental. Typed deltas include object add/remove, bounds, text,
value, state and focus changes, and window open/close. Consumers maintain a
synchronized bounded view instead of repeatedly receiving the whole desktop.
This reduces latency, tokens, remote API cost, and local context use. Object
identities, generations, visibility, actions, ordering, delta loss/recovery,
and subscription authorization require adversarial validation.

Semantic state and the surface tree remain synchronized but independent. A
rendering backend failure may replace buffers or presentation state; it must not
destroy the semantic desktop used by accessibility, text-only AI, automation,
or recovery.

The graph is the canonical accessibility substrate. Visual GUI, keyboard,
refreshable Braille, trusted speech input/output, switch and adaptive devices,
automation, UI testing, and AI consume appropriate projections of the same
roles, state, focus, actions, and host-owned security identity. Accessibility
inspection and interaction remain explicit capabilities, secrets are redacted
consistently, and essential trusted prompts cannot depend on vision, color,
sound, or pointer coordinates alone. The planned contract is in
[ACCESSIBILITY.md](ACCESSIBILITY.md).

If text-only AI can inspect task-essential structured meaning, supported human
accessibility interfaces receive equivalent meaning unless a documented
technical or security reason prevents it. This is semantic parity, not format or
authority parity: an AI may lack interaction rights, a Braille session may have
them, and an application sees only its own objects. The AI path cannot become a
privileged semantic backdoor.

## AI and multimodal access

Applications, compositor, media, and AI acceleration use capability-derived GPU
domains from [gpu/GPU_ARCHITECTURE.md](gpu/GPU_ARCHITECTURE.md). Rendering,
presentation, surface readback, media inspection, compute, and encode remain
separate authority.

Semantic/text state is the default AI path. Screenshots, image bytes, or video
frames are requested lazily only when semantics are insufficient and the agent
has the relevant capability. Images, video, and audio are capability-controlled
semantic objects that can expose inexpensive metadata, descriptions, captions,
transcripts, chapters, duration, and current time before bytes or sampled
frames. Text-only models need not receive media bytes.

AI control never implies broad machine authority. Semantic inspection,
interaction, media access, network use, filesystem access, and raw input remain
separate capabilities. Remote LLM transport additionally requires explicit
disclosure policy so secrets and private UI state are not exported implicitly.

Remote AI receives a capability-scoped `SemanticView`, normally one authorized
window or subtree, rather than the desktop. It does not automatically learn
installed applications, other windows or titles, file names/layout, notification
or clipboard history, contacts, browsing/network history, device inventory,
credential metadata, or activity history. Incremental updates preserve the same
scope and redaction. Core operation supports no AI, local AI, OpenAI-backed
remote AI, and other future providers under equivalent capability rules; no
provider is an ordinary-operation root of trust.

Security assumes models can hallucinate, misunderstand, follow injected content,
and propose unsafe actions. The enforced property is that a bad decision cannot
exceed the session's delegated authority, not that the model always decides
safely.

Ordinary applications in microVMs obtain networking, audio, USB classes, and
input through capability-bound service interfaces, not raw hardware. Network
connection objects are distinct from raw packet authority. Audio playback is
distinct from microphone capture. USB composite interfaces are independently
grantable. Input is routed by trusted host services and compositor focus; raw
global HID and secure-attention handling are never ordinary application or VM
capabilities.

## Authority and security UX

The planned Network & Devices settings frontend uses the exact typed services in
[network/NETWORK_ADMINISTRATION.md](network/NETWORK_ADMINISTRATION.md). GUI,
shell, accessibility, automation, and AI differ in presentation/capability scope,
not configuration semantics; none receives secrets or raw network authority by
identity.

The native terminal, object-oriented administration shell, Store, deployment
service, and text/GUI installer follow [DEPLOYMENT.md](DEPLOYMENT.md). Semantic
objects—not rendered text or pixels—cross administration interfaces. The GUI is
a projection over the same `InstallPlan` and exact destructive authorization as
the text installer, and neither terminal nor first-party origin grants authority.

The planned semantic system monitor follows the canonical
[unified system-monitor architecture](monitor/SYSTEM_MONITOR.md) and
[CPU_PLATFORM.md](platform/CPU_PLATFORM.md): CPU, resource, power, sensor, and
thermal observation is capability-scoped and does not imply budget changes,
process-memory access, task termination, or hardware control. The native
terminal remains an ordinary bounded application, not an authority shortcut.

**PLANNED:** trusted file pickers delegate object capabilities, not path strings.
An open request yields only the selected file and requested rights, not its
containing directory. Save delegates only the create/replace authority required
for the selected destination. Picker UI and the delegation transaction are
trusted-system surfaces that applications cannot spoof.

The one system monitor combines CPU, memory, GPU, and I/O usage with each process,
application, VM, and AI principal's isolation class, filesystem/network/device/
audio/debug/AI authority, temporary elevation, and active security exceptions.
Where semantically safe, live revoke invokes the actual capability mechanism,
not a cosmetic policy toggle. Human views express intent (“can authenticate to
GitHub; cannot read the password”) while advanced authorized views expose the
bounded delegation graph.

The authority explanation answers “why can this application do this?” by tracing
principal, capability, delegation source, rights, scope, and expiration without
revealing unrelated state, and offers real revocation where semantics permit.
Administrative work composes specific maintenance capabilities rather than
recreating an omnipotent Unix-root or Windows-SYSTEM principal.

Documented platform, accessibility, automation, monitoring, backup, password-
manager, debugger, browser, shell, file-manager, and AI-client interfaces are
available to equivalent third-party software under the same admission and
capability rules. Trusted mediation may expose a narrower stable interface, but
first-party status does not bypass authorization.

AI sessions are visible principals with provider/model, local or remote status,
session identity, current/temporary capabilities, network reach, accessible
objects, and expiration. Users have a trusted “revoke all authority” operation.
AI may receive scoped browser or development debugging and non-extractable
credential use without camera, microphone, policy, unrelated-process, secret-
export, or root-equivalent authority.

Trusted UI clearly marks disposable domains and active security reductions such
as debug rights, raw device access, credential export, global input injection,
camera/microphone capture, VM passthrough, CET/IBT exceptions, or a future JIT
exception. Indicators use system state rather than application claims and remain
revocable where temporary.

### Browser semantic interface

This section is summarized by and must remain consistent with the canonical
contract in [BROWSER_SEMANTICS.md](BROWSER_SEMANTICS.md).

The browser exposes a sanitized interactive document tree combining document
structure, accessibility semantics, actual layout, visibility, hit testing, and
interactive state. This is the primary LLM browsing interface. Normal AI web
control uses deliberate navigation, inspection, find, activation, value-setting,
scrolling, and authorized media-inspection operations—not arbitrary DOM code,
JavaScript execution, browser memory, debugger/root interfaces, or continuous
screenshots.

Photographs, maps, canvas, WebGL, charts, games, and video appear as semantic
media objects when ordinary semantics cannot represent them. Visual inspection
is explicit, scoped, lazy, and capability checked.

This sanitized tree is also the browser accessibility and keyboard foundation;
avoid unrelated DOM, screen-reader, automation, and AI semantics where one
validated projection suffices. Media semantics preserve available captions,
transcripts, audio descriptions, chapters, language, and timing.
