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

timeout 8s docker exec --user 0:0 "$container" /probe provision
: >"$out/publisher.log"
timeout 25s docker exec --user 21005:21005 "$container" /probe publisher-journal \
  >"$out/publisher.log" 2>&1 &
publisher_pid=$!
for attempt in $(seq 1 50); do
  if grep -qx 'fixture publisher ready' "$out/publisher.log"; then break; fi
  sleep 0.1
done
grep -qx 'fixture publisher ready' "$out/publisher.log"
timeout 20s docker exec --user 21003:21003 "$container" /probe worker-handoff
wait "$publisher_pid"
grep -Fx 'publisher committed its own observed active receipt' "$out/publisher.log"
grep -Fx 'first session released with the receipt still active' "$out/publisher.log"

state=/run/mrml/http01-publisher-fixture/state
held=/run/mrml/http01-publisher-fixture/held-state
record="$state/n01-o6874747030312d7075626c6973686572-g0000000000000001.record"
before=$(docker exec --user 21005:21005 "$container" sha256sum "$record")

docker exec --user 21005:21005 "$container" mv "$state" "$held"
if timeout 5s docker exec --user 21005:21005 "$container" /probe publisher-recover \
    >"$out/missing-journal.log" 2>&1; then
  exit 1
fi
grep -Fx 'Error: "publisher observation unresolved: journal unavailable"' "$out/missing-journal.log"
docker exec --user 21005:21005 "$container" mv "$held" "$state"

docker exec --user 0:0 "$container" /probe withdraw-grant
docker exec --user 0:0 "$container" /probe provision-other-route
if timeout 5s docker exec --user 21005:21005 "$container" /probe publisher-recover \
    >"$out/alternate-grant.log" 2>&1; then
  exit 1
fi
grep -Fx 'Error: "publisher recovery admission denied: Scope"' "$out/alternate-grant.log"
docker exec --user 0:0 "$container" /probe withdraw-grant
docker exec --user 0:0 "$container" /probe provision

: >"$out/recovered-publisher.log"
timeout 25s docker exec --user 21005:21005 "$container" /probe publisher-recover \
  >"$out/recovered-publisher.log" 2>&1 &
publisher_pid=$!
for attempt in $(seq 1 50); do
  if grep -qx 'restarted publisher recovered its own active journal record' "$out/recovered-publisher.log"; then break; fi
  sleep 0.1
done
grep -qx 'restarted publisher recovered its own active journal record' "$out/recovered-publisher.log"
timeout 8s docker exec --user 21003:21003 "$container" /probe lookup
wait "$publisher_pid"
cat "$out/recovered-publisher.log"
after=$(docker exec --user 21005:21005 "$container" sha256sum "$record")
test "$before" = "$after"
echo 'publisher journal unchanged by lookup'
~~~

The first worker saves its receipt in its own tmpfs. On handoff the original
publisher commits its observed active receipt through HostedDurableStateStore
to a publisher-owned mode-0700 directory and exits. The authenticated
record binds the exact synthetic owner grant and receipt. With that record
unavailable, a new publisher process leaves the observation unresolved even
though the worker's receipt remains. With the journal restored, the wrong
route grant still refuses. After the owner provisions the exact grant,
the restarted publisher can read its own authenticated active record and
answer the new worker's exact receipt lookup. The worker also checks refusal
of an unrelated receipt, the unchanged HTTP challenge body, and the
absence of a body for the alternate hostname. The journal bytes remain
unchanged through the read.

The same-publisher controls remain available as publisher and worker-handoff
followed by lookup, or publisher and worker for the original full lifecycle.
Publisher-journal and publisher-recover exercise the restart path. The
publisher and worker directories are separate and both live in tmpfs for the
sandbox lifetime. The journal authenticator uses an existing public test
vector. File ownership supplies fixture isolation. This test covers an
orderly publisher process exit in a running sandbox. Production owner
admission, publisher durable storage outside tmpfs and power-loss
recovery require separate evidence.
