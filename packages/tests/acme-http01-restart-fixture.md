# Offline HTTP-01 restart fixture

This developer fixture uses the existing Linux hosted Certd durable store and
its checked-in public HMAC test vector. A child writer persists a synthetic
challenge record. The parent waits for the store operation to return, then
terminates the live child with SIGKILL and opens a fresh reader. The store
synchronizes the prepared file and directory. For a confirmed commit, it
renames the record and synchronizes the directory again.

The reader refuses a saved activation intent until reconciliation supplies
a result. It also refuses a stale policy generation or a different receipt
binding. A prepared but uncommitted retirement leaves activation unresolved
after restart. An exact committed retirement produces a terminal retired
result and the same stale policy still refuses. The current policy comes
from the synthetic test controller and is independent of the store under test.

Build and run from a clean source tree with Oracle 6 r2 on Linux and the
native release Certd archive. Use a new private directory on a filesystem
that supports file and directory synchronization.

~~~sh
release=target/mrml-native/linux/release
out=target/acme-http01-restart-fixture
mkdir -p "$out"
rustc --edition 2024 -D warnings -C panic=abort \
  -L "dependency=$release" \
  --extern "mrml_acme=$release/libmrml_acme.rlib" \
  --extern "mrml_certificate=$release/libmrml_certificate.rlib" \
  packages/tests/acme-http01-restart-fixture.rs -o "$out/probe"
timeout 25s "$out/probe" "$out/new-test-state"
~~~

The first replay uses the compiler and archive hashes documented in the
[Unix lifecycle fixture](acme-http01-unix-fixture.md). The restart fixture
has no publisher or CA and performs no activation. Confirmed retirement is
an explicit synthetic input. This test covers abrupt process termination
at completed storage operations. Power loss, interrupted synchronization,
same-generation rollback and production recovery authority require separate
evidence.
