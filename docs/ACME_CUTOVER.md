# Certificate migration operator handoff

The signed source implements the hosted RSA-3072 profile. Its ordinary renewal
workflow requires an RSA-3072 ACME account key and a distinct RSA-3072 TLS
certificate key under owner-approved provider bindings. When the last recorded
account binding is ES256, use it as the recovery reference until a verified
deployment record confirms rollover. Keep the verified migration predecessor
and authenticated recovery state available through cutover. Public Gitd startup
remains gated pending production signer qualification.

## Inspect an account rollover request offline

Run the inspector from an MRML workspace to review a supplied canonical Certd
administration request before proceeding with owner review.

```text
mrml cert account-rollover-plan --request ./account-rollover.request
```

The readout names `account-rollover`, `scope=account-only`, and
`certificate_renewal=out-of-scope`. An identity renewal or replacement request
is rejected by this inspector. It reads the bounded envelope and prints its
request and policy generations. The default and `--output human` also print
`request_sha256`, the lowercase SHA-256 of the complete canonical `MRMLADM1`
version 1 request, including its header and payload. Save it to check a
subsequent inspection. Requests with matching generations can have different
digests. Owner authorization, signer custody, renewal exclusion, and
rollback-resistant consumption need their own evidence.

To check one local file against the digest saved from an earlier review,
supply the recorded 64-character lowercase SHA-256.

~~~text
mrml cert account-rollover-plan --check-digest ./candidate.request --expected-digest HEX
~~~

The CLI first requires a canonical account-only request, then compares the
SHA-256 of the complete file with the supplied value. A match exits 0 and
reports byte equality only. A mismatch, invalid digest, or refused request
exits 1 with empty standard output. This local check grants no owner
authorization, receipt, renewal permission, or execution consent.

The canonical envelope preserves the supplied payload bytes. Re-encoding an
equivalent payload, such as changing JSON whitespace, changes the full-request
digest when the bytes change. Keep the original file for its review pin and
review the exact new file before recording a pin for it. Appending a line
ending to the complete saved request adds trailing bytes and makes it invalid.

For a versioned summary of the declared scope and generations, use:

```text
mrml cert account-rollover-plan --request ./account-rollover.request --output structured
```

The single-line `cert-account-rollover-plan` record has `version=1`, `operation`,
`scope`, `certificate_renewal`, `request_generation`, and `policy_generation`.
Use human output for the full-request digest. A rejected request produces an
error and leaves standard output empty. Both formats keep the payload and the
owner authorization digest opaque.

To check a saved plan against request and policy generations recorded during
review, supply both expected values as positive 64-bit integers:

~~~text
mrml cert account-rollover-plan --preflight ./candidate.request --expected-request-generation 11 --expected-policy-generation 7 --output structured
~~~

The preflight reads the same canonical account-only request as the inspector.
A match exits 0 and emits the ordinary plan summary in the requested format.
A malformed or out-of-scope request exits 1 with the inspector's error. A
generation mismatch exits 1 with `CertificateAccountPlanGenerationMismatch`
and identifies the first mismatched field, its expected value, and its declared
value. Both failures leave standard output empty. The check compares recorded
declarations. Current policy, request freshness, and execution consent require
separate evidence.

To also pin the exact reviewed bytes, add `--expected-digest HEX` before
`--output`. Supply the 64-character lowercase SHA-256 saved from an independent
review of the complete canonical request. This checks the same digest as
`--check-digest` on the request read for preflight. A malformed pin gives
`CertificateAccountPlanExpectedDigestInvalid`. A well-formed pin that differs
after the generation checks gives `CertificateAccountPlanDigestMismatch`.
An explicitly empty pin is malformed. Repeating `--expected-digest` is a usage
error. All these refusals exit 1 with empty standard output. A matching pin
keeps the ordinary plan summary. With the pin omitted, preflight checks
generations alone.

To compare a reviewed request with a second local file, read both in one pass:

```text
mrml cert account-rollover-plan --compare ./reviewed.request ./candidate.request
```

Both files must be canonical account-rollover requests. The result reports
`canonical_bytes_identical` and the flags `request_generation_changed`,
`policy_generation_changed`, `owner_authorization_digest_changed` and
`payload_changed`. Identical bytes
yield all change flags false. A header-only or payload-only edit sets the
corresponding flags. Both a match and a difference exit with status 0. Read
`canonical_bytes_identical` to distinguish them. A malformed request,
identity renewal or other operation exits with status 1, names the baseline
or candidate side, and leaves standard output empty. Automation should
preserve a failed comparison's exit status and discard any result fields.
The comparison prints flags only. Any execution review requires the exact
requests and separately approved owner evidence.

### Consume a structured inspection

The [hosted Rust example](../packages/tests/cert-account-plan-consumer.rs)
runs the built inspector on one local request. Require a successful exit and
one complete record for version 1. Check every field, including
`operation=account-rollover`, `scope=account-only`, and
`certificate_renewal=out-of-scope`. Both generations must be positive
64-bit integers. Stop on an empty or unexpected record, an unsupported
version, or a failed command. Keep raw child output out of automation logs
when validation fails.

Use the normal `org.mrml.tool.build` hosted build for the inspector. From the
workspace root on Linux, compile the standalone consumer with the pinned
development compiler and pass the path to the built `mrml`. The file names
below refer to synthetic canonical requests for a developer check.

```text
rustc --edition 2024 -D warnings packages/tests/cert-account-plan-consumer.rs -o cert-account-plan-consumer
./cert-account-plan-consumer ./target/mrml-native/linux/release/mrml ./reviewed.request
./cert-account-plan-consumer ./target/mrml-native/linux/release/mrml ./candidate.request
```

On Windows use the hosted Windows build and the corresponding `.exe` paths.
A synthetic identity renewal request must produce an error and no consumer
standard output.

Matching generation summaries can describe different requests. For a local
developer check, use the [canonical request encoder](../packages/services/certificate/src/administration.rs)
to create a synthetic account-rollover request named `reviewed.request`.
Encode `header-edited.request` from that request with only the request
generation changed. Encode `payload-edited.request` from the same baseline
with different payload bytes and the same declared generations and owner
authorization digest. The encoder computes the derived payload digest.

```text
./cert-account-plan-consumer ./target/mrml-native/linux/release/mrml --compare ./reviewed.request ./reviewed.request
./cert-account-plan-consumer ./target/mrml-native/linux/release/mrml --compare ./reviewed.request ./header-edited.request
./cert-account-plan-consumer ./target/mrml-native/linux/release/mrml --compare ./reviewed.request ./payload-edited.request
```

The consumer requires a successful child exit and one complete
`comparison=account-rollover` record with the five documented boolean fields.
All three comparisons above exit 0. The validated record supplies the
following results without exposing either request's field values or payload.

| Candidate | `canonical_bytes_identical` | Change flags set to `true` |
| --- | --- | --- |
| Same request | `true` | None |
| Request generation changed | `false` | `request_generation_changed` |
| Payload changed | `false` | `payload_changed` |

Automation can retain the validated flags alone for this comparison. The
consumer discards output when the child fails and preserves the child's exit
code when representable. An empty record or missing or contradictory flags
also fail. These failures leave standard output empty and omit raw child
diagnostics. The flags describe the local pair of files. Producer identity,
freshness, and execution consent require separate evidence.

For a record of one inspection, save the full-request `request_sha256` from
human output alongside the review. Both checks describe local bytes.
Execution still requires separately verified owner authorization.

### Check a candidate against a saved review

Start with two synthetic canonical account-rollover files. Inspect
`reviewed.request` with `--request` and save its request generation, policy
generation, and `request_sha256` alongside the review. Use that independent
record for the following comparison. Substitute your saved values for the
example generations and `SAVED_SHA256`. Use a separate copy of the reviewed
file as the matching candidate. Repeat with `payload-edited.request` from
the preceding example to check a change with the same generations.

~~~text
mrml cert account-rollover-plan --request ./reviewed.request --output human
./cert-account-plan-consumer ./target/mrml-native/linux/release/mrml --review ./reviewed.request ./candidate.request 11 7 SAVED_SHA256
~~~

The consumer runs a digest-pinned structured preflight on the reviewed file,
checks the comparison for `canonical_bytes_identical=true`, then runs the
same pinned preflight on the candidate. It requires a complete version 1
account-only summary with the saved generations from each preflight.
The candidate preflight checks its digest and generations together on the
same read. Windows callers use the corresponding hosted `.exe` paths.

- A matching candidate exits 0 and prints `offline account plan matches saved review`.
- A valid changed candidate exits 2 with empty stdout. Inspect the change
  flags separately if you need to locate the difference.
- A child refusal preserves its exit code when representable. Missing or
  invalid output also fails with empty stdout. Diagnostics omit request
  contents and raw child output.

Stop on any nonzero exit. The outcome applies to the bytes read by these
checks. A later file read needs its own byte check. Freshness, producer
identity, and execution consent require separate evidence.

The offline inspector uses the canonical administration format. The separate
account-only review tool built on the migration predecessor uses authenticated
account state and an owner grant. The Compose account helper restarts the worker
and Certd, and the immediate-renewal preview examines a certificate schedule.

## Review a saved plan alongside a renewal deadline

Run this offline example from the MRML workspace root with the built hosted
`mrml` on your path and the pinned Rust compiler. The
[fixture writer](../packages/tests/cert-offline-renewal-fixture.rs) creates
one synthetic account-only request and two saved certificate-manager snapshots
in a new directory. On Windows use the corresponding `.exe` paths.

~~~text
rustc --edition 2024 -D warnings packages/tests/cert-offline-renewal-fixture.rs -o target/cert-offline-renewal-fixture
./target/cert-offline-renewal-fixture ./target/cert-offline-renewal-sample
~~~

Inspect the exact account request and compare it with the values saved during
review. The fixture has request generation 11, policy generation 7, and the
first SHA-256 shown in the preflight commands. The second command with a pin
deliberately changes the first hex digit to exercise refusal.

~~~text
mrml cert account-rollover-plan --request ./target/cert-offline-renewal-sample/account-only.request --output human
mrml cert account-rollover-plan --preflight ./target/cert-offline-renewal-sample/account-only.request --expected-request-generation 11 --expected-policy-generation 7 --expected-digest ddaa583ec96861423cb4810e98945f30dfae631adb74da2d27c7b0bf912eec44 --output structured
mrml cert account-rollover-plan --preflight ./target/cert-offline-renewal-sample/account-only.request --expected-request-generation 11 --expected-policy-generation 7 --expected-digest cdaa583ec96861423cb4810e98945f30dfae631adb74da2d27c7b0bf912eec44 --output structured
~~~

The matching preflight exits 0 and emits one record with `scope=account-only`,
`certificate_renewal=out-of-scope`, and the two expected generations. The
mismatch exits 1 with `CertificateAccountPlanDigestMismatch` and empty
stdout. For an actual review, stop when a check fails and return to the saved
review values. The deliberate failure here is a synthetic control.

Read the snapshot independently of the account plan.

~~~text
mrml cert status --snapshot ./target/cert-offline-renewal-sample/deferred.snapshot --output human
mrml cert status --snapshot ./target/cert-offline-renewal-sample/deferred.snapshot --output structured
~~~

Both reads exit 0. The human view displays the saved expiry health as
`renewal health: warning`. The structured view shows `health=warning`,
`renew_at=90`, `ari_requery_at=60`, and `expires=100`. At the invented
reference time 85, the recorded deadline of 90 is still ahead. The example
does not read the clock. `renewal_in_progress=false` reflects the absence
of a recorded lease. `status=PASS` confirms the snapshot was read and rendered.

Check the same recorded certificate identity with no saved renewal schedule,
then try the path the fixture writer deliberately leaves absent.

~~~text
mrml cert status --snapshot ./target/cert-offline-renewal-sample/unscheduled.snapshot --output human
mrml cert status --snapshot ./target/cert-offline-renewal-sample/unscheduled.snapshot --output structured
mrml cert status --snapshot ./target/cert-offline-renewal-sample/missing.snapshot --output structured
~~~

The unscheduled snapshot exits 0 in both formats. The human summary shows
`renewal health: unconfigured` and the active descriptor's `expires: 100`.
The structured record has `renewal_source=none`, `renew_at=0`, and `expires=0`.
Those zeros stand for an absent saved schedule. A missing snapshot exits 1
with `CertificateStatusSnapshotUnreadable` and empty stdout. The snapshot
command reports saved manager state. A deferral or no-action decision
requires its own authenticated outcome evidence.

Keep the snapshot identity, source, and capture time with its readout. The
account request and certificate snapshot carry separate evidence even when
their policy generations agree. Current renewal eligibility requires the
authoritative schedule and a trusted observation time. Verify owner
authorization and account-to-certificate binding separately, and use an
authenticated receipt bound to the operation for any claimed outcome.

## Existing ES256 accounts

Stop before sending a production `keyChange` or an `onlyReturnExisting`
recovery lookup to the CA. Obtain explicit owner approval for the original
production account and the requested operation. While approval is pending,
retain the verified predecessor, both key bindings and any authenticated
pending record.

1. In a separately authorized maintenance window, use the verified [migration
   predecessor](ACME.md#rsa-only-https-cutover). Confirm the original account
   URL, owner and policy generations, and the prepared RSA account key
   binding. The old ES256 key and the replacement RSA key both sign the
   rollover. [RFC 8555 §7.3.5](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.3.5)
2. After an uncertain result, reopen the authenticated pending record and
   perform the existing-account lookup with its exact replacement key.
   Continue only after the authority confirms an active account at the
   original URL with the expected contact digest. If the key is absent,
   the URL differs, or the durable state or provider binding is missing or
   mismatched, stop and retain the predecessor and pending record for
   owner-directed recovery. [RFC 8555 §7.3.1](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.3.1)
3. Use the authorized provider to issue and activate the separate RSA-3072
   TLS identity. Verify its leaf key, chain, names, validity, policy and
   ordinary authenticated handshake. Reopen the service and confirm the
   committed account, active certificate and signer before stopping the
   maintenance build. The current Certd rejects a legacy configuration
   during parsing. The current acmed stops on absent, pending or mismatched
   account or certificate evidence before contacting the authority.

## Evidence for cutover

The [archived rollover qualification](ACME.md#rsa-only-https-cutover) used
fresh worker processes and a disposable authority. The dated [Certd enrollment
record](gitd/operations/CERTD_REAL_ENROLLMENT_2026-09-05.md) used a local CA and
retains its historical P-256 recipe. These results establish fixture behavior
on the tested artifacts. The signed source identifies the implementation.

For a verified deployment record, identify the installed build and record the
approved CA's confirmation of the original account URL and expected contact
binding under the replacement RSA account key. After restart, verify the
active certificate and signer against the separate approved RSA-3072 TLS key
and complete an ordinary authenticated handshake under deployed policy. The
provider and public startup gates still apply.

## Peer and build compatibility

| Path | Authentication and dependency boundary |
| --- | --- |
| General TLS and HTTP | TLS admits RSA and P-384 credentials under its signature and chain policy. HTTP/1.1 and HTTP/2 use the shared TLS stream. HTTP/3 uses that TLS package's QUIC handshake with the same certificate and CertificateVerify policy. |
| Standalone HTTP `rsaonly` | The build selects `rsaonly` TLS and crypto transitively. TCP and QUIC admit RSA-PSS for CertificateVerify and RSA PKCS#1 v1.5 with SHA-256 for the presented chain. |
| Hosted acmed and Certd | Account JWS uses RS256. The separate account and certificate keys follow RSA-3072 provider bindings. The hosted renewal path requires an RSA-3072 leaf and an RSA SHA-256 chain. |
| Hosted P-384 identity | The explicit Certd mode serves a pre-issued P-384 identity through a use-only CertificateVerify operation. Its chain and trust root stay fixed for that process. It has a separate activation and does not run ACME renewal. |

Check that each peer and its presented chain fit the selected profile. Peers
requiring P-256 key exchange, CertificateVerify or issuer-chain validation
cannot use these profiles. X25519 and X25519MLKEM768 are the implemented
groups. MRML uses a restricted TLS profile. [RFC 9846 §9.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-9.1)

## Provider and renewal gates

Qualify an owner-admitted, non-exportable private key with the exact leaf
SPKI or account JWK, authenticated provider principal, operation, scope and
generations. Keep separate account and certificate credentials. Require
independent evidence of key custody, signing-time and fault protections,
bounded concurrency, and request leases across restart. The requester
verifies the returned signature under the bound key. Stop on provider loss,
stale activation or a key mismatch. The [hosted qualification](ACME.md#rsa-3072-migration-stage)
exercised the wire contract with disposable software credentials. Public
activation requires the applicable qualified provider and owner authorization.

The hosted P-384 service proves the provider route before serving identity
snapshots. After activation its health response and snapshot describe the
immutable publication. Each new signature still requires a fresh successful
provider request. An unavailable provider or an expired frame I/O deadline
causes the Linux requester to clear the signature output and return
`Unavailable`. Certd sends no CertificateVerify reply for that request. The
request ID is consumed. A later request uses a new ID and must verify
against the same bound leaf. This deadline bounds frame I/O on the
established local channel. A late reply cannot complete the timed-out
request. The signer may finish its private operation after that deadline.

Renewal still requires a verified replacement with later absolute expiration
than the active certificate. ARI can schedule a renewal attempt. An earlier
expiration, including a fresh shorter-duration certificate, cannot activate
under the current policy. Keep the prior identity and reconcile any uncertain
activation. An [owner-authorized early rotation](ACME_EARLY_ROTATION.md)
requires an authenticated single-use grant, admitted time and durable replay
and rollback protection.
