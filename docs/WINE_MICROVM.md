# Wine compatibility on Gigakernel

**Status: planned.** MRML is designing a Windows application compatibility
profile using upstream Wine in a dedicated, gVisor-inspired microVM. No Wine
runtime is integrated into MRML OS and no Windows application is qualified
under this profile. Existing Wine runs in the build and compiler notes are
hosted toolchain tests, not evidence for this design.

[Wine](https://www.winehq.org/about) translates Windows APIs to Unix operations.
Gigakernel will not implement Win32, load Windows drivers, or introduce a Linux
syscall ABI into its privileged core. Application binaries, Wine, its Unix-side
libraries and its [wineserver](https://raw.githubusercontent.com/wine-mirror/wine/wine-11.0/server/wineserver.man.in)
stay inside the admitted compatibility guest. The wine prefix stores app state;
it is not an isolation boundary.

## Proposed layers

```text
Windows app and its allowed helpers
    -> upstream Wine and a private wineserver
    -> Linux ABI inside the compatibility microVM
       [development reference: minimal Linux guest]
       [target: bounded MRML application kernel for the qualified ABI]
    -> explicit, versioned MRML capability channels
    -> separate file, display/input, and optional network brokers

Trusted Launcher + Gigakernel/VMM
    -> admit and start the microVM
    -> enforce memory, CPU, and capability boundaries
    -> revoke and retire the microVM before reuse
```

[gVisor](https://gvisor.dev/docs/) is the architectural reference: its Platform
delivers Linux syscalls to a separate application kernel (Sentry); a separate
Gofer mediates external filesystem access. MRML borrows the separation of the
application kernel, isolation mechanism, and resource brokers. It does not
import runsc, Sentry, or Gofer or claim gVisor-equivalent security. Linux
operations are resolved inside the guest or translated into narrow MRML
requests. The host does not receive raw guest syscalls.

- **Trusted Launcher and Gigakernel/VMM** apply
  [Total MicroVM placement](ISOLATION_PLACEMENT.md), authenticate the selected
  images, charge CPU and memory budgets, and bind the launch to the admitted
  capability set. The profile gets no native fallback. A backend without the
  required isolation or transport refuses the launch.
- **Compatibility application kernel** is the target Linux-facing implementation,
  isolated from the Gigakernel. It provides only the ABI needed by pinned Wine
  builds and qualified apps: x86-64 process and thread lifecycle, virtual memory,
  signals, clocks, futexes, file descriptors, and private local IPC. Enumerate
  exact operations against a known reference guest rather than assuming Linux
  parity. Unknown operations return the appropriate guest error or block
  admission if the app requires them; none are forwarded to the host.
- **Resource brokers** are separate MRML services. Each request is scoped to the
  current launch incarnation, an explicit object and rights, and a bounded
  operation. Backing stays under the ownership of the service that provides it.
  No general host-file or host-network interface is exposed through Wine.
  Capability projection follows [PARAVIRTUAL_DEVICES.md](PARAVIRTUAL_DEVICES.md)
  and the [security model](SECURITY.md).

The first lab reference is a pinned minimal x86-64 Linux guest using the same
planned outer launch and projection boundaries. Its Linux kernel and libraries
provide a control for Wine behavior. The target replaces that guest ABI with
first-party MRML components only as each necessary behavior is verified.
The reference is not a production fallback or proof that the target works.
Linux ELF userspace artifacts in either guest do not change the PE32+ boot
format of the Gigakernel and loader.

## Default policy and lifecycle

| Area | Initial contract |
| --- | --- |
| Scope | One application trust domain and one private wineserver, runtime socket directory, and writable prefix per microVM. Allowed helper processes stay in that domain and its budgets. No cross-guest registry, socket, shared memory, or prefix reuse. |
| Launch | An owner-approved manifest pins the guest image, Wine build, application package, ABI profile, limits, and requested capabilities. Signature establishes provenance, not authority; a Windows executable remains untrusted after admission. |
| Data | Immutable guest base. Writes go to bounded private scratch. Read-only inputs are explicit file grants; persistent prefixes and exports are separate authorizations. No host-root drive mapping, home-directory mount, host credential access, or arbitrary host path lookup. |
| Devices | No network, display, input, clipboard, audio, raw disks or GPU access in the first headless profile. Grant each later feature separately. Direct device passthrough is out of scope. |
| Runtime | Enforce memory permissions and ownership, including write/execute separation. Defer applications that need unsupported dynamic-code policies, direct device access, Windows kernel drivers, or privileged anti-cheat components. |
| Stop or failure | Stop the vCPUs and close admission, withdraw grants, drain or cancel in-flight operations, verify removal of mappings and projected endpoints, and scrub disposable backing before reuse. Stale handles cannot enter the next incarnation. Keep failed cleanup resources quarantined until retirement is verified. |

A later desktop profile can submit bounded CPU-rendered surfaces to the trusted
compositor and receive only input for its focused surface. It must not receive
host display-server sockets or global input. Surface pixels are not semantic
accessibility. Accessibility and assistive input require their own scoped
bridge and validation. Likewise, later network access must be through explicit
connection grants rather than an ambient interface, and audio/GPU access
requires separate capability and lifecycle qualification.

## Implementation and acceptance order

1. **Reference control.** Pin a separate Linux/Wine lab image and a first-party
   x86-64 PE console fixture. Record the exact image and input digests, expected
   output and exit status on the reference. No outside software is fetched by
   the guest during the run.
2. **First Gigakernel-controlled run.** Use one disposable, non-strict microVM
   fixture with no network, display or direct device access. Prove the required
   image and capabilities were admitted, then capture the console result and
   authenticated retirement. Run two isolated instances to show neither sees
   the other's registry, private files or local IPC. Check denial for
   ungranted files and network, revocation, and a clean restart with stale
   handles rejected. Missing launch or cleanup evidence blocks the milestone.
3. **Narrow the ABI.** Match the reference with a first-party application-kernel
   profile and preserve the same negative and lifecycle tests. Track each
   required operation and the evidence it has. Hosted KVM/WHP results and
   native Gigakernel ownership are separate evidence; never test strict boot
   in a VM or treat a hosted result as production qualification.
4. **Expand only after the headless profile passes.** Add the mediated CPU
   display and focused-input path. Qualify GUI behavior, accessibility,
   storage persistence and any additional authority independently. Treat
   WoW64/32-bit support, networking, audio, accelerated graphics and broader
   application compatibility as separate milestones.

The [existing hosted application probes](ISOLATION_PLACEMENT.md#hosted-application-microvm-aslr)
exercise parts of signed launch and teardown, and capability projection has
partial implementation. They do not establish that the reference Linux guest,
Wine, or a production Windows compatibility service can run on Gigakernel.
Verified mapping ownership, retirement, and broker handoffs remain gates.

Wine and any reference Linux distribution stay separately sourced and pinned,
not vendored into MRML or covered by its CC0 dedication. Before distributing
any guest bundle, review the [upstream Wine license](https://raw.githubusercontent.com/wine-mirror/wine/wine-11.0/LICENSE)
and the obligations for each bundled component. This design adds no upstream
binaries or dependency to the MRML build.
