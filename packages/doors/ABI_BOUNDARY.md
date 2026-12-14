# Doors personality boundaries

The host target and guest ABI are separate choices. A Windows fixture built
on a Linux host still exercises the Windows personality. The kernel and VMM
own application admission, installed entry and stack mappings, projected
resources, and retirement. [Architecture](../../docs/WINE_MICROVM.md#architecture) · [Factory](../system/kernel/src/application_microvm.rs#L11)

| Contract | Owner |
| --- | --- |
| Bounded bytes and layout | [Doors Common](common/mrml.toml) is a dependency-free, opt-in library. Its [layout](common/src/launch_layout.rs) describes ranges and an entry address. Its [append helper](common/src/console_bytes.rs) returns the new occupied prefix length inside an already lent buffer. A consumer can borrow that prefix as a byte slice. Format admission, output grants, and eventual publication remain with their owners. |
| Windows startup and exit | [Windows Core](core/src/lib.rs) re-exports the Common modules and owns Win32 handles, accepted UTF-16 parameters, and the full unsigned Windows exit value. The existing offline fixture selects stdout using STD_OUTPUT_HANDLE and checks a separate buffer grant. A caller preparing a fixture can limit that borrow to the smaller of the logical stdout budget and the available owner-lent storage. An absent budget or grant leaves stdout unavailable in this model. A granted zero-length window permits selection with zero byte capacity. An accepted command line carries no right to open a path or device. [Command-line intake](core/src/command_line.rs#L57) · [Hosted replay](core/fixtures/replay_x64_calls.rs#L176) |
| Future Linux termination | The Linux personality owns its ELF validation, entry convention, syscall decoding, and wait-facing status. Normal completion carries an eight-bit exit value. Signal termination carries a distinct signal number. A shell summary can collapse those cases, so it cannot serve as the result type. A future Linux consumer can depend directly on Common for layout and bytes. The current [Windows Result](result/src/lib.rs) collector remains coupled to Windows Core through GuestResultEvent. [Linux wait semantics](https://man7.org/linux/man-pages/man2/wait.2.html) |

## Compile-only checks

Use the pinned Oracle compiler for non-elevated Windows and non-root Debian.
Build library metadata with Rust edition 2024, --crate-type lib,
--emit=metadata, -D warnings, -C panic=abort, and -C opt-level=3. Use a fresh
output directory for each host and set the relevant --extern paths explicitly.
The standard compiler sysroot supplies core.

| Check | Inputs and expected compile-time observation |
| --- | --- |
| Common-only consumer | Compile Common's src/lib.rs with no project externs. Compile a small no_std consumer with only mrml_doors_common as an external crate. Construct or receive an ApplicationLaunchLayout and use console_bytes::append on caller-supplied storage. The consumer can borrow just the resulting prefix. |
| Linux terminal values | Use the same Common metadata as the sole project external crate. Define distinct normal-exit and signal alternatives and pair either with bounded console bytes in a local consumer. Check at compile time that the alternatives remain distinct. This is a value model for future Linux code. |
| Windows startup and bounded stdout | Compile Windows Core with Common and build a consumer using those two metadata files. Accept an existing ConsoleCommandLine and ApplicationLaunchLayout alongside a separate optional plan budget and lent buffer. Check both capacity limits, absent grants, zero capacity, and the documented stdout selector. A Windows exit value retains every bit independently of the Linux model. |

These checks type-check data and policy boundaries without starting a guest or
loading an application. Existing Windows callers can continue to use Core's
re-exported Common paths. The public result for each personality retains its
own termination type.

## Installed owner checklist

1. The application owner must lend the immutable verified image for the
   selected generation. The backend binds the checked entry, stack,
   process-argument backing, and separate stdout grant to the admitted
   application endpoint.
2. The projected console and lifecycle owner must authenticate bounded
   output and the terminal event for that exact launch while ingress
   remains open.
3. The result owner closes ingress and checks exact guest teardown. Live
   publication requires separate owner confirmation that the same launch's
   projection and private backing retired. Local result validation alone
   does not establish that confirmation.

[Doors lifecycle](LIFECYCLE.md) · [Launcher result ownership](../../docs/platform/LAUNCHER_APPLICATION_RESULT_OWNER.md)
