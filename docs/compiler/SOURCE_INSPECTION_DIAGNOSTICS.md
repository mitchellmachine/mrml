# Source-inspection diagnostic matrix

Use the small `mrml-rustc` driver to check separator diagnostics and original byte spans.
Save each example with a final newline and a literal tab before the comment.
Copy each LF file to its `-crlf.rs` counterpart using CRLF throughout.

## Inputs

### Tuple alias

Save the missing-comma form as `tuple-separator-lf.rs`.

```rust
pub type Pair = (u8
	/* café 🦀 */ bool);
```

### Nested generic in a tuple alias

Save the missing-comma form as `tuple-nested-separator-lf.rs`.

```rust
pub type Pair = (Result<Option<u8>
	/* café 🦀 */ bool>,);
```

### Grouped tuple alias

Save the missing-comma form as `grouped-separator-lf.rs`.

```rust
pub type Pair = ((Result<Option<u8>
	/* café 🦀 */ bool>,),);
```

### Parenthesized type in a tuple alias

Save the missing-comma form as `parenthesized-separator-lf.rs`.

```rust
pub type Pair = ((Result<Option<u8>
	/* café 🦀 */ bool>),);
```

### Reference alias

Save the missing-comma form as `reference-alias-separator-lf.rs`.

```rust
pub type Handle = &'static Result<Option<u8>
	/* café 🦀 */ bool>;
```

### Function parameter

Save the missing-comma form as `parameter-separator-lf.rs`.

```rust
fn sample(
	value: Result<Option<u8>
	/* café 🦀 */ bool>,
) {}
```

### Free-function return

Save the missing-comma form as `return-separator-lf.rs`.

```rust
fn sample() -> Result<Option<u8>
	/* café 🦀 */ bool> { loop {} }
```

### Impl method return

Save the missing-comma form as `method-return-separator-lf.rs`.

```rust
pub trait Convert { fn convert(value: Result<Option<u8>, bool>) -> Result<Option<u8>, bool>; }
pub struct Host;
impl Convert for Host {
	fn convert(value: Result<Option<u8>, bool>) -> Result<Option<u8>
	/* café 🦀 */ bool> { value }
}
```

For each `-valid` control, insert the comma after `u8` in the first example
or after the nested `Option<u8>` on the line before the comment in the other
examples. The method control has three active items. Each other valid control
has one.

For the `-close` controls, start from the valid file. Remove the closing
`)` before the semicolon in the first example. In the other examples,
remove the outer `>` immediately after the commented `bool`. Keep the final
newline.

## Inspect the files

Run these commands from the directory containing the fixtures with the
driver available on `PATH`.

```text
mrml-rustc --inspect-source tuple-nested-separator-crlf.rs --target-os linux --features
mrml-rustc --inspect-sources-json --target-os linux --features -- tuple-close-lf.rs tuple-nested-separator-crlf.rs return-valid-lf.rs
```

The single-file text diagnostic goes to stderr. The mixed batch returns
status 1 and writes three JSON records to stdout in the given order.
The third reports one active item.

## Expected locations

Columns count Unicode scalar values, and byte spans use the original file
with an exclusive end. For the missing commas, the highlighted token is
`bool`. The first closing control points at the semicolon and reports a
missing tuple `)`. The other closing controls report a missing closing
delimiter at EOF.

| Route | Comma line:column | Comma bytes LF / CRLF | Close line:column | Close bytes LF / CRLF |
| --- | --- | --- | --- | --- |
| Tuple alias | 2:15 | `38..42` / `39..43` | 2:19 | `43..44` / `44..45` |
| Nested generic in a tuple alias | 2:15 | `53..57` / `54..58` | 3:1 | `62..62` / `64..64` |
| Grouped tuple alias | 2:15 | `54..58` / `55..59` | 3:1 | `65..65` / `67..67` |
| Parenthesized type in a tuple alias | 2:15 | `54..58` / `55..59` | 3:1 | `64..64` / `66..66` |
| Reference alias | 2:15 | `63..67` / `64..68` | 3:1 | `70..70` / `72..72` |
| Function parameter | 3:15 | `55..59` / `57..61` | 5:1 | `67..67` / `71..71` |
| Free-function return | 2:15 | `51..55` / `52..56` | 3:1 | `69..69` / `71..71` |
| Impl method return | 5:15 | `220..224` / `224..228` | 7:1 | `238..238` / `244..244` |

The existing driver test harness runs the corresponding parser, text
and JSON assertions through the same inspection implementation.

```text
driver-tests --list tests::source_inspection_reports_separator_after_nested_ tuple_alias_
driver-tests tests::source_inspection_reports_separator_after_nested_ tuple_alias_
```

Use `driver-tests.exe` on Windows and `./driver-tests` on Debian with the
locally built driver harness. The filter currently selects 12 tests.

## Offline QEMU batch smoke

This fixture checks the leading-dash input path through the real driver in a
disposable Debian guest. The recorded run used signed MRML source
`b97d2820efd2cdce1bcccac55c5a348d016f26f0` and guest kernel
`6.12.117+deb13-amd64`. Use the coordinated non-strict boot slot for a
live run.

### Prepare pinned inputs

- Use the Debian trixie amd64 `qemu-system-x86` package
  `1:10.0.13+ds-0+deb13u1`, its matching data, libraries and SeaBIOS
  from the signed Debian archive. The `qemu-system-x86_64` executable used
  for this run has SHA-256
  `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
- Verify the [Debian installer checksum list][installer-checksums] against
  the signed trixie `InRelease`. Use the amd64 netboot `mini.iso` with
  SHA-256 `d69ef04351f88be12f06a226a5b798d561ad4fa317e4ec74f4cce6a621ff9b1e`.
  Extract `linux` and `initrd.gz` into the scratch `media/` directory with
  an ISO-aware archive reader. The initramfs supplies BusyBox, `/dev/console`,
  `/proc` and glibc with the `GLIBC_2.34` symbols required by the driver.
- Use the retained Linux amd64 `mrml-rustc` built with [Oracle 6 r2][oracle].
  Stage it as `payload/mrml-smoke/mrml-rustc` and mark it executable. Save
  the following as `payload/mrml-smoke/--dash.rs` with LF and a final newline.

```rust
#[cfg(feature = "trace")]
fn enabled() {}
```

### Preflight without booting

From the repository root, set `scratch` to the disposable working directory.
Copy the [recorded kernel argument](SOURCE_INSPECTION_QEMU_APPEND.txt) to
`$scratch/guest-append.txt`. The exact comparison requires the guest-local
procfs mount and a successful read of `/proc/self/cmdline` before driver
dispatch. The checksum check covers the two files that enter the overlay.

```sh
cmp -- docs/compiler/SOURCE_INSPECTION_QEMU_APPEND.txt "$scratch/guest-append.txt" &&
(
    cd "$scratch/payload" && sha256sum --check --strict <<'SHA256SUMS'
34924ddfac3b776ec64f104dc844458add8e7b2f5f27af5a3886f3023c9ccabc  mrml-smoke/mrml-rustc
4f48eddddf97b8b725a69440b7e31ac91990e1747d0266a1723c3f2b64695e9e  mrml-smoke/--dash.rs
SHA256SUMS
)
```

Require exit `0` before packing the overlay or launching QEMU. A bootstrap
with the procfs step removed fails `cmp`. Missing files or changed bytes
fail `sha256sum`. Run the following assembly commands in Bash with
`pipefail` so a failed archive command is visible.

```sh
(
    set -o pipefail
    cd "$scratch/payload" &&
    find mrml-smoke -print | LC_ALL=C sort |
        cpio --quiet -o -H newc --owner=0:0 | gzip -n -9
) > "$scratch/overlay.cpio.gz" &&
cat "$scratch/media/initrd.gz" "$scratch/overlay.cpio.gz" > "$scratch/guest-initrd.gz" &&
gzip -t "$scratch/guest-initrd.gz"
```

### Run in the assigned boot slot

Run as a non-root host user. Set `qemu`, `qemu_libs`, `qemu_data` and
`seabios` to the verified executable, library directory, data directory and
BIOS file. Use one vCPU, 384 MiB of guest RAM and a 120-second deadline with
five seconds of termination grace. The fixture uses a serial console and
RAM-backed storage with no network interface, disk or host share.

```sh
LD_LIBRARY_PATH="$qemu_libs" timeout --signal=TERM --kill-after=5s 120s "$qemu" \
    -no-user-config -nodefaults -machine q35 -accel tcg,thread=single,tb-size=32 \
    -smp 1 -m 384M -display none -monitor none -serial stdio -nic none -no-reboot \
    -L "$qemu_data" -bios "$seabios" -kernel "$scratch/media/linux" \
    -initrd "$scratch/guest-initrd.gz" -append "$(cat "$scratch/guest-append.txt")" \
    > "$scratch/guest-console.txt" 2> "$scratch/qemu.stderr.txt"
```

Require QEMU exit `0`, the matching guest payload hashes, and a clean
guest power-off. The expected compiler portion of the serial console is:

```text
MRML_PROCFS_READABLE
MRML_INSPECT_EXIT 0
MRML_STDOUT_BEGIN
{"active_items":1,"path":"--dash.rs","status":"ok"}
MRML_STDOUT_END
MRML_STDERR_BEGIN
MRML_STDERR_END
MRML_GUEST_POWEROFF
```

This receipt covers source inspection in the disposable TCG guest.

### Replay the mixed batch

Use the same pinned media, compiler, assembly commands and QEMU limits.
Keep `mrml-rustc` in a fresh `$scratch/payload/mrml-smoke` and stage the
three source inputs below in place of `--dash.rs`. These bytes match the
driver test `source_inspection_batch_preserves_argument_order_for_distinct_errors`.
The octal escapes encode UTF-8, and only `unicode.rs` uses CRLF.

```sh
(
    cd "$scratch/payload/mrml-smoke" &&
    printf 'struct Ready;\n' > valid.rs &&
    printf '// caf\303\251\r\nstruct Entry \342\200\234\r\n' > unicode.rs &&
    printf 'trait Width<T, U> {} trait Supported: Width<u8,, u16> {}\n' > generic.rs
)
```

Generate the mixed-batch kernel argument from the existing reference. The
guest still mounts procfs and verifies that `/proc/self/cmdline` is readable.
The two substitutions change the guest hash check and the inspection
arguments. The SHA-256 of `guest-append.txt` pins the entire resulting line,
including request order. Use the checked file as the actual `-append` input.

```sh
sed \
    -e 's|sha256sum \./mrml-rustc \./--dash\.rs;|sha256sum ./mrml-rustc ./valid.rs ./unicode.rs ./generic.rs;|' \
    -e 's|--features trace -- --dash\.rs >|--features -- valid.rs unicode.rs generic.rs >|' \
    docs/compiler/SOURCE_INSPECTION_QEMU_APPEND.txt > "$scratch/guest-append.txt"
```

Use this preflight in place of the leading-dash variant. Require exit `0`
before assembling the overlay. Renaming or changing a fixture fails the
payload digest check. Reordering the request fails the bootstrap digest
check.

```sh
(
    cd "$scratch" && sha256sum --check --strict <<'SHA256SUMS'
83660b2657f8b866819acc3a902c1b9792e4d0bc016a96568c30402fdfd92254  guest-append.txt
34924ddfac3b776ec64f104dc844458add8e7b2f5f27af5a3886f3023c9ccabc  payload/mrml-smoke/mrml-rustc
492445c33316f69e84332357604e970e62824b9d2bf24da871be6856e548d6b4  payload/mrml-smoke/valid.rs
6ce1267e970a69985bac5f66cb25efc9280e840f7703f4694709db1b2e45474c  payload/mrml-smoke/unicode.rs
d3b2eff3423413f7f2bd5b910f160a67cad590677349f19348ebeb038fbbd2e2  payload/mrml-smoke/generic.rs
SHA256SUMS
)
```

Require the expected four payload hashes and clean guest power-off. The
QEMU process exits `0` and the compiler exits `1`. Compare the exact
compiler streams between the serial markers after normalizing serial CRLF
to LF. The retained mixed-batch guest console (SHA-256
`e1faf4575d8b3dd87ed56710f4547cc76821b44796c526397adad44d520d1a7f`)
contains this result:

```text
MRML_PROCFS_READABLE
MRML_INSPECT_EXIT 1
MRML_STDOUT_BEGIN
{"active_items":1,"path":"valid.rs","status":"ok"}
{"diagnostic":{"message":"unexpected character `\\u{201c}`","span":{"byte_end":26,"byte_start":23,"column":14,"line":2}},"path":"unicode.rs","status":"error"}
{"diagnostic":{"message":"source parsing failed","span":{"byte_end":48,"byte_start":47,"column":48,"line":1}},"path":"generic.rs","status":"error"}
MRML_STDOUT_END
MRML_STDERR_BEGIN
error: source inspection failed for one or more files
MRML_STDERR_END
MRML_GUEST_POWEROFF
```


[installer-checksums]: https://deb.debian.org/debian/dists/trixie/main/installer-amd64/current/images/SHA256SUMS
[oracle]: oracles/ORACLE-0006.md
