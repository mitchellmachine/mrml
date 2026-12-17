# HTTP-01 dual-loopback route fixture

Use this Linux developer fixture to check the exact challenge Host and path
through an isolated proxy. It uses synthetic names and an inert token.
The fixture verifies IPv4 and IPv6 loopback separately. For each family the
neighbor Host, unrelated path and unpublished token return 404. After
withdrawal the challenge returns 404, and the ordinary `/service` response
stays unchanged. A missing IPv6 loopback listener fails the IPv6 check.

## Replay

Run from the repository root. Select the pinned Oracle 6 r2 compiler and
use the qualified Linux release libraries for Acme, Certificate and Runtime
with their matching dependency archives.

```sh
deps=target/mrml-native/linux/release
out="$PWD/target/http01-dual-loopback-route"
mkdir -p "$out"
rustc --edition 2024 -D warnings -C opt-level=2 -C panic=abort \
  -C target-feature=+crt-static -L "dependency=$deps" \
  --extern "mrml_acme=$deps/libmrml_acme.rlib" \
  --extern "mrml_certificate=$deps/libmrml_certificate.rlib" \
  --extern "mrml_runtime=$deps/libmrml_runtime.rlib" \
  deploy/compose/tests/http01_dual_loopback_route.rs -o "$out/fixture"
```

The pinned image must already be present locally. The frontend is its
bundled NGINX binary. The launch overrides the image entrypoint and uses
disposable state with no network attachment or published ports. Keep the
runtime and isolation flags below.

```sh
image='gitlab/gitlab-ce@sha256:926ff73d53698c1e3724e65a8be5cc980bd18104f87db6d8d461c6f7a84d7bba'
out="$PWD/target/http01-dual-loopback-route"
name=mrml-http01-dual-loopback-route
test -x "$out/fixture" &&
docker image inspect "$image" >/dev/null &&
docker run --rm --pull never --runtime runc --network none --read-only \
  --log-driver none --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 128 --user 21003:21003 --name "$name" \
  --mount "type=bind,source=$out/fixture,target=/fixture,readonly" \
  --tmpfs '/fixture-state:rw,nosuid,nodev,noexec,size=1048576,uid=21003,gid=21003,mode=0700' \
  --tmpfs /etc/gitlab:ro,nosuid,nodev,noexec,size=65536 \
  --tmpfs /var/log/gitlab:ro,nosuid,nodev,noexec,size=65536 \
  --tmpfs /var/opt/gitlab:ro,nosuid,nodev,noexec,size=65536 \
  --entrypoint /usr/bin/timeout "$image" 25s /fixture
```

A pass prints one result per family. The fixture stops NGINX and `--rm`
removes the trial container and its temporary state. After the command exits,
`docker ps -a --filter "name=^/${name}$" --format '{{.Names}}'` should print
nothing.

The saved Debian receipt covers only local HTTP route transport. Native
routes and live publication still need their authenticated owners.
