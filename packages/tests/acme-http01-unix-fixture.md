# Unix HTTP-01 lifecycle fixture

This Linux-only developer test runs the ordinary ACME worker against the
socket-free deterministic CA. A disposable sandbox gives the worker and
publisher separate Unix identities. The sandbox owner provisions a read-only
synthetic grant. The publisher reopens that grant and checks the kernel-authenticated
session peer before each operation. The worker uses the same exact receipt
for activation and retirement.

The test requires refusal before bind when the owner grant is missing. The
exact synthetic request yields a body only after activation, and another
hostname yields none. The signed trigger advances the local order's
authorization. The original receipt retires the challenge, and the exact request
again yields no body. The fixture calls the existing HTTP-01 validator through
a Unix observation operation. It has no TCP listener or production entry point.

## Build

Run from a clean source tree with Oracle 6 r2 on Linux. The fixture links the
normal native release archives for <code>org.mrml.service.acme</code> and its
dependencies. It references the [checked-in synthetic RSA vector](../services/certificate/src/rsa_signer/test_key.rs).
The source pin for the first replay is 5bc186ce82cab5139348d1690a41b8e54b800f92.
The imported test-vector blob is f5d39112649115d660fcbcc441292a381600faab.

~~~sh
out=target/acme-http01-unix-fixture
release=target/mrml-native/linux/release
mkdir -p "$out"
rustc --edition 2024 -D warnings -C panic=abort -C target-feature=+crt-static \
  -L "dependency=$release" \
  --extern "mrml_acmed=$release/libmrml_acmed.rlib" \
  --extern "mrml_acme=$release/libmrml_acme.rlib" \
  --extern "mrml_certificate=$release/libmrml_certificate.rlib" \
  --extern "mrml_crypto=$release/libmrml_crypto__core.rlib" \
  packages/tests/acme-http01-unix-fixture.rs -o "$out/probe"
~~~

First replay inputs (SHA-256)

| Input | SHA-256 |
| --- | --- |
| Oracle 6 r2 rustc (725c06fe9f32c87125361fadd06faa19be82ee0a) | e480bbd01079b573a653e1ce7b045a1a6a41ddb1e3062c733b69c3f2e6393719 |
| libmrml_acmed.rlib | cc70e87572f60b0831ccf1a338ac9f9120f39e65d25700649d231ffc588643ff |
| libmrml_acme.rlib | 49159fe26a1adc6159c337e86c0db153043129fabeae26228c59f8fc6fc1f076 |
| libmrml_certificate.rlib | 9df1f0c789dd0e6e3ee54a8cbfe9bc093474a63efbcc50eaa630fcd4d36e1e4a |
| libmrml_crypto__core.rlib | 3fa3ab2106fcd55338ab8a06265194910c29d01ee00179625cbf69b9041c6e85 |
| Checked-in test-vector source | 49d14e0b53073883318a319aef12a89cf3903c01d608a809782633653fbe42e5 |

## Run

Use an already local image and the authorized local runsc-kvm engine. The
pinned base image supplies the sandbox filesystem. The entry point is replaced
with the fixture and the application's directories are mounted read-only.
Use a fresh container name and run the following from the repository root.

~~~sh
set -eu
out=target/acme-http01-unix-fixture
image=gitlab/gitlab-ce@sha256:926ff73d53698c1e3724e65a8be5cc980bd18104f87db6d8d461c6f7a84d7bba
name=mrml-acme-http01-fixture-$$
container=$(docker run -d --rm --pull never --runtime runsc-kvm --network none \
  --read-only --log-driver none --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 128 --group-add 21902 --name "$name" \
  --mount "type=bind,src=$PWD/$out/probe,dst=/probe,readonly" \
  --tmpfs '/run/mrml/http01-owner-fixture:rw,nosuid,nodev,noexec,size=65536,uid=0,gid=0,mode=0755' \
  --tmpfs '/run/mrml/http01-publisher-fixture:rw,nosuid,nodev,noexec,size=65536,uid=21005,gid=21902,mode=2750' \
  --tmpfs '/run/mrml/http01-worker-fixture:rw,nosuid,nodev,noexec,size=65536,uid=21003,gid=21003,mode=0700' \
  --tmpfs '/etc/gitlab:ro,nosuid,nodev,noexec,size=65536' \
  --tmpfs '/var/opt/gitlab:ro,nosuid,nodev,noexec,size=65536' \
  --tmpfs '/var/log/gitlab:ro,nosuid,nodev,noexec,size=65536' \
  --entrypoint /probe "$image" hold)
trap 'docker stop --time 2 "$container" >/dev/null 2>&1 || :' EXIT

if timeout 8s docker exec --user 21005:21005 "$container" /probe publisher \
    >"$out/missing.log" 2>&1; then
  exit 1
fi
grep -Fx 'Error: "publisher admission denied: File(ReadFailed)"' "$out/missing.log"
timeout 8s docker exec --user 0:0 "$container" /probe provision
: >"$out/publisher.log"
timeout 25s docker exec --user 21005:21005 "$container" /probe publisher \
  >"$out/publisher.log" 2>&1 &
publisher_pid=$!
for attempt in $(seq 1 50); do
  if grep -qx 'fixture publisher ready' "$out/publisher.log"; then break; fi
  sleep 0.1
done
grep -qx 'fixture publisher ready' "$out/publisher.log"
timeout 20s docker exec --user 21003:21003 "$container" /probe worker-handoff
timeout 5s docker exec --user 0:0 "$container" /probe withdraw-grant
if timeout 5s docker exec --user 21003:21003 "$container" /probe lookup     >"$out/missing-lookup.log" 2>&1; then
  exit 1
fi
grep -Fx 'Error: "lookup admission denied: File(ReadFailed)"' "$out/missing-lookup.log"
timeout 5s docker exec --user 0:0 "$container" /probe provision
timeout 8s docker exec --user 21003:21003 "$container" /probe lookup
wait "$publisher_pid"
cat "$out/publisher.log"
~~~

The first worker saves its exact synthetic receipt in its own tmpfs and exits.
The owner withdraws the grant to verify that a lookup fails before it connects.
After the same owner reinstalls the exact grant, a new worker session reads
the saved receipt from tmpfs. The still-running publisher checks the session
peer, grant, request binding and generation. It refuses a well-formed receipt
with a different binding, reports the exact receipt as active, and serves the
same challenge body to a separate read-only HTTP observation. The lookup
session has no activation or retirement operation.

The standalone lifecycle control is available by substituting the single
worker invocation for the handoff, withdrawal, reinstatement and lookup
sequence. It completes retirement in the original session.

This fixture retains publisher state in memory and uses tmpfs for the saved
receipt. A production supervisor grant, publisher restart, power-loss recovery,
deployed frontend ownership and public issuance remain separate gates.
