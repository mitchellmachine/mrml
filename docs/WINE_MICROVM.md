# MRML Doors architecture

[Project overview and source layout](../packages/doors/README.md)

**Status: compatibility guest planned.** The first hosted checkpoint has an
original Rust PE32+ console fixture and a guest-local console and exit model.
See the [checkpoint evidence and backend prerequisites](WINE_CONSOLE_CHECKPOINT.md).

MRML is designing a compatibility system in first-party Rust. The first
guest will implement selected Windows interfaces in a gVisor-inspired
sandbox on native Gigakernel, Linux KVM, or Windows WHPX. The Windows layer
targets [Proton-level](https://github.com/ValveSoftware/Proton) compatibility
for Windows games on Steam. Proton serves as a compatibility benchmark only.
Doors will not run or incorporate Proton, Wine, gVisor, a Windows or Linux
guest kernel, or Windows system DLLs. Existing hosted Wine toolchain tests
are separate. No Steam or game compatibility has been verified.

## Architecture

```text
Untrusted x86-64 Windows application (PE32+) at guest user privilege
    -> MRML-written Rust DLL entry points (Windows x64 ABI)
    -> MRML Windows application kernel inside the microVM
    -> explicitly granted MRML capability channels
    -> separate services for console, files, display/input, and other resources

Trusted Launcher -> admits the image, profile, resources, and capabilities
Gigakernel/VMM   -> isolates execution, controls mappings, and verifies teardown
```

The analogy to [gVisor](https://gvisor.dev/docs/) is an application kernel
between the program and real resources. The first ABI is Windows; a later
Linux ABI will be a separate guest-side layer with its own ELF loader,
syscall handlers, and process semantics. Both ABI layers will consume the
same ABI-neutral interfaces for launch, resource grants, bounded console
I/O, and verified retirement. Each reports the result promised by its own
ABI. Guest calls, handles, pointers, and paths are never passed directly
to a host OS. Gigakernel and the hosted VMMs supply isolation, not either
ABI. The first Windows console milestone does not depend on the Linux layer.

1. **PE admission and loading.** Reuse the applicable first-party PE32+ and
   application-launch mechanisms, not the trusted boot-image admission policy.
   Inspect the image against a versioned compatibility profile before running
   it. Validate section ranges, entry point, relocations and imports using
   Microsoft's [PE/COFF format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).
   Accept only the supported architecture and documented feature subset;
   reject unsupported required imports or image features before entry.
   Map supported code and data with write/execute separation. An owner-selected
   digest pins an app but gives it no authority.
2. **Rust ABI shims.** Supply first-party PE DLL exports with the documented
   [Windows x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention).
   These entry points marshal only supported operations and return the
   documented Win32 result or error. A DLL name is a compatibility name, not
   permission to load the corresponding Windows system DLL. There is no
   host DLL lookup, Windows syscall-number passthrough or Linux ABI fallback.
3. **Guest application kernel.** Keep Windows process state, handle tables
   and later synchronization, file, and registry semantics in a dedicated
   Rust component. A Windows handle is a guest-local reference with a type,
   generation and rights, not a host handle or a Gigakernel capability.
   The application executes at guest user privilege. The application kernel
   controls guest-facing state and cannot allocate host mappings or create
   its own outside authority. One app trust domain per microVM, with named
   helper processes only inside that same budget and boundary.
4. **Capability brokers.** Only launch-authorized projections cross into
   separate MRML services. Translate a guest operation into a bounded
   versioned request naming the granted object and rights. Bind it to the
   current launch incarnation and reject cross-guest or stale requests.
   Follow [capability projection](PARAVIRTUAL_DEVICES.md) and the
   [security model](SECURITY.md). A compatibility component failure does
   not grant the app direct access to backing memory, devices, or host paths.

Write the compatibility code in original Rust using public interface
specifications and first-party behavioral tests. Refer to
[MRML's interoperability process](REVERSE_ENGINEERING.md) where documentary
evidence is insufficient. Do not port or embed Wine or gVisor code, Windows
system DLLs, or Linux libraries. A Windows application selected for a later
test is a workload input, not a trusted dependency or a basis for general
compatibility claims.

## Gigakernel security requirements

- **Placement and identity:** Use [Total MicroVM placement](ISOLATION_PLACEMENT.md).
  Require matching signed launch inputs, exact capability projections, and
  reserved RAM, CPU, time, and output budgets. No native fallback. Keep
  guest memory and host mappings under the existing owners.
- **Memory and execution:** Enforce isolated address spaces, guarded stacks,
  and write/execute separation, including across aliases. Apply required ASLR
  and control-flow policy only through supported and verified mechanisms;
  refuse an admission profile whose required protections are unavailable.
  A hosted unit test is not evidence that these protections hold on hardware.
- **No ambient devices:** The first profile gets only bounded console output
  and process exit. No files outside the sealed workload, network, display,
  clipboard, audio, GPU, physical device access, host folders, or credentials.
  Later files and settings are per-app; explicit read imports and write
  exports are different grants. Accessibility and focused input are separate
  from display and from each other. No passthrough as a compatibility shortcut.
- **Revocation and reuse:** Stop execution, withdraw capabilities, drain or
  cancel pending requests, and verify endpoint and mapping retirement. Hold
  backing under its owner until it is safe to scrub and reuse. Restart with a
  new incarnation; old Windows handles and broker requests must fail.

[Existing signed hosted probes](ISOLATION_PLACEMENT.md#hosted-application-microvm-aslr)
cover parts of launch and teardown. They do not qualify these new Win32
interfaces or the production compatibility boundary. Keep strict boot
qualification on physical hardware. Disposable KVM/WHP tests use non-strict
profiles and must not be treated as proof of strict policy.

## Implementation and acceptance order

1. **Minimal ABI fixture.** Build an original Rust, no-CRT x86-64 PE32+ console
   fixture using only supported subset exports such as `GetStdHandle`,
   `WriteFile` and `ExitProcess`. Check the documented semantics with a Windows
   reference run and record the exact bytes, expected output and exit status.
   The Windows reference is not part of the MRML runtime.
2. **Headless compatibility guest.** Verify bounded import resolution to
   first-party shims, then run the exact fixture in an admitted microVM.
   Check its output and authenticated exit. Verify missing required imports
   refuse at admission. Run two fixture instances to demonstrate separate
   handle state, denied ungranted access, verified cleanup, and stale-handle
   refusal after replacement. Gate on functional and isolation evidence,
   not on output alone.
3. **Expand by tested behavior.** Qualify private files, process/thread APIs,
   timers, synchronization, error and exception semantics, and later
   per-app registry state. Maintain a versioned supported API/PE-feature
   table. Unsupported required behavior makes that application unavailable.
4. **Add desktop capability separately.** Start with a bounded CPU-rendered
   surface and focused input; qualify semantic accessibility independently
   of pixels. Networking, audio, GPU acceleration and 32-bit/WoW64-style
   support are later milestones. Windows kernel drivers and privileged
   anti-cheat remain outside the current plan.
5. **Optional just-in-time compilation.** Keep JIT off by default. A later
   guest profile may opt in where an application needs it and the backend
   can enforce the profile. Generated code stays in guest-owned memory:
   write and execute permissions must be mutually exclusive, including
   across aliases. JIT grants no host execution, mappings, or device access.
   Qualify the JIT profile separately on each backend; the first console
   profile does not require it.
6. **Steam compatibility.** After the headless and desktop milestones,
   qualify the Steam workflows and individual Windows game titles against
   a documented Proton baseline. Record tested titles, backend, and cases
   that remain unsupported. The target does not imply universal support
   or support for privileged anti-cheat.
