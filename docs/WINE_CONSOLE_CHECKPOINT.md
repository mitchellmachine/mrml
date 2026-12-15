# Windows console fixture checkpoint

The interoperability target is one first-party x86-64 PE32+ fixture and one
first-party MRML compatibility guest. This checkpoint exercises named import
selection and typed guest-local console and exit state in hosted tests. The
Windows reference executable supplies observable ABI behavior for the same
fixture. It is separate from the MRML runtime and does not confer launch or
resource authority.

## Public interface references

The Wine 11.0 tag resolves to
[`db11d0fe6a169c457e23d007e20404643d067aa8`](https://github.com/wine-mirror/wine/commit/db11d0fe6a169c457e23d007e20404643d067aa8).
The sources below were read from the public mirror at that commit. Each linked
C file carries LGPL-2.1-or-later in its header.

| Reference | Observable interface or test hypothesis |
| --- | --- |
| Wine [ntdll/loader.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/dlls/ntdll/loader.c), Microsoft [PE/COFF](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) and [Windows x64 ABI](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention) | A PE image can name its required DLL and entry point in its import metadata. The test inspects the reference for three named imports. The fixture resolver accepts only those names from `kernel32.dll`, comparing the DLL name without ASCII case sensitivity and the function name exactly. |
| Wine [kernelbase/process.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/dlls/kernelbase/process.c), Microsoft [GetStdHandle](https://learn.microsoft.com/en-us/windows/console/getstdhandle) | `STD_OUTPUT_HANDLE` selects the current process's standard output. The reference inherits a redirected output handle. The MRML fixture issues its own output handle when the instance has an output grant. |
| Wine [kernelbase/file.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/dlls/kernelbase/file.c), Microsoft [WriteFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-writefile) | The reference submits a byte buffer and exact byte count to a synchronous handle and checks the reported count. The prospective MRML guest is expected to produce the same bytes. Its current in-memory fixture rejects an over-budget write in full as a fixture policy. |
| Wine [kernel32/process.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/dlls/kernel32/process.c) and [server/process.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/server/process.c), Microsoft [ExitProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-exitprocess) | The caller supplies a 32-bit termination status. The parent observes the chosen nonzero code and an MRML fixture instance records its first exit as terminal. |
| Wine [kernelbase/console.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/dlls/kernelbase/console.c) and [server/console.c](https://github.com/wine-mirror/wine/blob/db11d0fe6a169c457e23d007e20404643d067aa8/server/console.c), [gVisor security architecture](https://gvisor.dev/docs/architecture_guide/intro/) | Console operations and process lifetime can be handled separately. MRML keeps Windows-facing state in the compatibility guest and will project only launch-granted authority. The gVisor reference is conceptual. |

The project source and synthetic payload were written in this checkpoint from
those public interface facts and the existing MRML capability model. The same
session read the references and wrote the fixture, so this was a single-team
implementation. There is no imported source, upstream test data, or Wine,
gVisor, Windows runtime binary, or guest OS dependency in the MRML crate.
The Windows reference calls the system APIs through documented imports.

The original typed fixture accepted already decoded import names. The later
[PE inspector](WINE_PE_INSPECTION.md) reads the declared names and IAT
slots from the exact reference image. The [hosted x64 replay](WINE_X64_OFFLINE_REPLAY.md)
dispatches those typed operations with synthetic call frames and checked
byte windows. The ordinary `PeImage` loader still refuses imports. The
data-only inspection and hosted replay establish neither installed PE
admission nor execution through a guest ABI entry stub.

## Replay and evidence

From the checkout on Windows after selecting standalone Oracle 6
(`725c06fe9f32c87125361fadd06faa19be82ee0a`), use the pinned rustc and bundled
linker for the specialized Windows control. The ordinary MRML hosted test
entry point is `mrml test org.mrml.library.windows-compat --target windows --release`.

~~~powershell
New-Item -ItemType Directory -Force target/doors/reference | Out-Null
rustc --edition 2024 --target x86_64-pc-windows-gnullvm -D warnings -C panic=abort -C opt-level=2 -C default-linker-libraries=no -C link-arg=-nostartfiles -C link-arg=-Wl,--entry,fixture_entry -C link-arg=-Wl,--subsystem,console -C link-arg=-Wl,--no-insert-timestamp packages/doors/core/fixtures/console.rs -o target/doors/reference/console.exe
& "$env:MRML_ORACLE6_ROOT/llvm-mingw/bin/llvm-readobj.exe" --file-headers --coff-imports target/doors/reference/console.exe
~~~

Launch the new executable with stdout and stderr redirected and read each as
bytes. On Windows 10.0.26300.0 the linked reference had SHA-256
`ae0d30da4fbcaea943bf4e10e0e52ff2a44ba97228f55ffe4458857f1b0a1856` and imported
only GetStdHandle, WriteFile and ExitProcess from `kernel32.dll`.
It wrote `4d524d4c20504520636f6e736f6c6520666978747572650d0a` to stdout,
wrote zero bytes to stderr and exited with status 37. This was an ordinary
native Windows process using the documented API.

The same six hosted tests passed on Windows and on Debian 13 WSL ext4 as
non-root `q`, using Oracle 6 r2 at
`725c06fe9f32c87125361fadd06faa19be82ee0a`. Run
`mrml test org.mrml.library.windows-compat --target linux --release`
for the Linux replay. The tests cover the exact bytes and exit code,
unsupported import names, sibling and replacement handles, missing grants
and cumulative bounds. The release build of this library using
`mrml build org.mrml.library.windows-compat --target native --release`
compiled for `x86_64-unknown-none`. Gigakernel, KVM and WHPX runtime
qualification remains pending.

## Backend readiness

| Backend | Existing MRML path at the verified baseline | Windows guest status and next dependency |
| --- | --- | --- |
| Linux KVM | `PreparedKvmGuest` and the signed `application-aslr-probe` stage and map a private app image. The runner checks the ordered signed-kernel markers and a fixed authenticated CPL3 exit marker before teardown. | Unverified. Admit the common compatibility guest, attach its bounded console through an application interface or IPC projection, and observe its authenticated 32-bit exit status through KVM before retirement. |
| Windows WHPX (MRML WHP) | `PreparedWhpGuest` uses the same application launch and projection contracts and checks the same signed-kernel and exit markers. The runner also checks the diagnostic framebuffer was untouched before teardown. | Unverified. Carry the identical guest image and console projection through WHP and verify the same bytes, exit status and retirement. The ordinary Windows reference run is separate evidence. |
| Native Gigakernel | The VMX/EPT substrate provides VMCS setup, mapped execution, exit dispatch and lifecycle primitives. The source review found no corresponding native compatibility-guest launch route. | Unverified. Implement a native application factory over the VMX/EPT lifecycle and bind the same admitted image, projected console and authenticated exit through it. Physical strict validation requires approved hardware and separate evidence. |

All lanes need the same guest image digest, console byte budget, verified exit
status, refusals, and retirement evidence. The existing marker tests establish
a path to investigate. The shared console endpoint and arbitrary 32-bit
authenticated exit for this profile remain pending. Any later hosted VM
validation uses a non-strict diagnostic profile.
