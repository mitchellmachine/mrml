# MRML Doors architecture

[Project overview and source layout](../packages/doors/README.md)

**Status: compatibility guest planned.** The first hosted checkpoint has an
original Rust PE32+ console fixture and a guest-local console and exit model.
See the [checkpoint evidence and backend prerequisites](WINE_CONSOLE_CHECKPOINT.md).

MRML is designing a Wine-like compatibility layer in first-party Rust. It will
implement selected Windows interfaces directly in a gVisor-inspired Gigakernel
microVM. It will not run or incorporate Wine, gVisor, a Windows or Linux guest
kernel, or Windows system DLLs. Existing hosted Wine toolchain tests are separate.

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
between the program and real resources. MRML implements Windows userspace
behavior instead of Linux syscalls. Neither Windows calls nor guest-provided
handles, pointers, or paths are passed directly to a host OS. Gigakernel does
not acquire a Win32 API or NT syscall implementation; the compatibility code
stays in the microVM.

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
   support are later milestones. Windows kernel drivers, privileged
   anti-cheat, and arbitrary native/JIT execution are not part of this plan.
