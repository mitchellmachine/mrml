# Reproduce the socket-free Git fetch fixture

This developer fixture exercises the default and IPv6-only Tor DNS policies through first-party TLS, HTTP/2, and Git upload-pack. A separate case presents a different DNS policy for the same host and port and checks that the authority gate refuses it before TLS. The owner and peer communicate through bounded memory channels.

Use the repository-pinned Oracle, stock Git with SHA-256 repository support, and OpenSSL 3.5 or newer. The setup uses OpenSSL's explicit validity dates to match the fixture's fixed verification time of 2026-12-07 12:00 UTC. Git for Windows includes an OpenSSL executable in its `ucrt64\bin` directory in current installations that use that runtime. Supply the absolute path to the installed binary. No retained transcript or TLS credentials are required.

## Build the standalone fixture

Use a disposable source copy containing `socket-free-admitted-fetch.rs` and `socket-free-admitted-fetch-setup.rs`. For a committed checkout, `git -c core.autocrlf=false -c core.eol=lf archive --format=tar -o SOURCE.tar HEAD` and `tar -xf SOURCE.tar -C COPY` produce a copy with repository line endings. Follow the [MRML build setup](../../../../docs/build/BUILD_SYSTEM.md) to locate the pinned `rustc` and `mrml`.

In the disposable copy only, change `pub(crate) fn accept_stream` to `pub fn accept_stream` in `packages/libraries/tls/src/server.rs`. The memory peer needs this fixture-only visibility to call the record-stream acceptor. Build Git's normal release library graph in that copy:

```text
mrml build org.mrml.tool.git --target <windows or linux> --release
```

Link the standalone Rust entry using the rlibs in `COPY/target/mrml-native/<target>/release` as `LIBDIR`. Use `.exe` for `FIXTURE` and `SETUP` on Windows. The following are command arguments with path placeholders:

```text
rustc --edition 2024 -D warnings -C opt-level=2 -C panic=abort
  -L dependency=LIBDIR
  --extern mrml_git=LIBDIR/libmrml_git.rlib
  --extern mrml_git_core=LIBDIR/libmrml_git_core.rlib
  --extern mrml_http=LIBDIR/libmrml_http.rlib
  --extern mrml_runtime=LIBDIR/libmrml_runtime.rlib
  --extern mrml_tls=LIBDIR/libmrml_tls.rlib
  --extern mrml_tor=LIBDIR/libmrml_tor.rlib
  packages/tools/git/tests/socket-free-admitted-fetch.rs -o FIXTURE

rustc --edition 2024 -D warnings
  packages/tools/git/tests/socket-free-admitted-fetch-setup.rs -o SETUP
```

Reserve the scratch build outputs for this fixture. Release builds use the repository's original TLS visibility.

## Run with a new private scratch parent

On Debian, create an owner-only directory with `mktemp -d` under a local temporary filesystem. On Windows, create an empty directory and give only the executing identity access before launching the setup. For example, with a new absolute path in `$scratch`:

```powershell
New-Item -ItemType Directory -Path $scratch
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($sid)
$acl.SetAccessRuleProtection($true, $false)
$acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
Set-Acl -LiteralPath $scratch -AclObject $acl
```

Pass absolute paths:

```text
SETUP STOCK_GIT OPENSSL FIXTURE PRIVATE_SCRATCH_PARENT
```

The setup creates its own child directory, builds two fixed SHA-256 Git commits, and captures the stock `git upload-pack --stateless-rpc` exchange over pipes with bounded output. It makes a new RSA root and leaf for `git-fixture.invalid`, verifies the chain against that root at the fixed UTC time, and passes the disposable root to the positive tests. It removes its generated TLS files on success or ordinary failure. The final mismatch case receives an empty TLS directory. The synthetic Git repository and public transcript remain in the scratch child for inspection. If the setup is forcibly terminated, inspect that child's `tls` directory before sharing or archiving the scratch output.

Expect both fetches to report three stock objects and a 305-byte pack held until owner drain, followed by refusal before TLS or HTTP bytes in the mismatch case. The fixture compares received pack bytes with its own stock transcript. Packet framing and advertised Git version can differ between stock Git versions.

## Initial fetch with an empty consumer

Append `--initial` to run just the full-fetch cases:

```text
SETUP STOCK_GIT OPENSSL FIXTURE PRIVATE_SCRATCH_PARENT --initial
```

The setup captures a separate `initial-transcript` with a want and zero haves. Expect the default and IPv6-only streams to receive the full stock pack and inventory after owner drain, followed by the same-host DNS-policy refusal. The fixture parses the fetched tip commit and tree in memory, then checks the expected `fixture.txt` path, mode, and blob bytes against stock Git. This exercises initial fetch and read-only tree verification. A clone command would additionally need destination initialization, ref publication and checkout.

## Joined Linux retained readback

On Linux, build the dedicated test component through MRML:

```text
mrml test org.mrml.test.tor-git-readback --target linux --release
```

The joined case is ignored by the automatic test run because it needs local stock Git, OpenSSL, and an owner-only scratch parent. Build the same standalone setup program above. Pass the test executable emitted at `target/mrml-native/linux/release/mrml_tor_git_readback_tests` in place of `FIXTURE`, and append `--joined-readback`:

```text
SETUP STOCK_GIT OPENSSL JOINED_TEST_EXECUTABLE PRIVATE_SCRATCH_PARENT --joined-readback
```

The setup invokes the exact ignored case and cleans the disposable TLS files even if the test process fails. Only this test component can request the Linux Git readback and TLS record-stream provider profiles. These profiles leave the default artifacts and the standalone fixture recipe unchanged. The joined test verifies and withdraws the known six-object Git stage under the setup's private parent after the matching stream drain. A stale acknowledgement, refused drain or mismatched tree reaches no Git readback. The test retains the distinct same-host DNS-family refusal.
