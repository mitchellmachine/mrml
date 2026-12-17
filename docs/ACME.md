# ACME certificate service

**Status: PARTIALLY IMPLEMENTED.** The bounded ACME library, hosted Linux
certificate daemon and ACME worker, and offline Compose deployment tooling
exist. Real certd enrollment with a disposable local CA and combined Gitd/certd
operation were exercised in controlled environments. Neither proves public-CA
issuance with owner production credentials or authorizes public activation.
See the [deployment guide](../deploy/compose/README.md), [local enrollment
record](gitd/operations/CERTD_REAL_ENROLLMENT_2026-09-05.md), and [combined Docker
record](gitd/operations/FINAL_COMPLETION_2026-09-05.md). Earlier measurements
below retain their original scope.

## RSA-3072 migration stage

The ACME library supports RSA account JWKs and RFC 8555 RSA-to-RSA rollover.
The verified migration predecessor provides ES256-to-RSA rollover. RS256 JWS uses
RSASSA-PKCS1-v1_5 with SHA-256. RSA CSRs and self-signed TLS-ALPN challenge
certificates use the corresponding X.509 SHA-256 signature identifier. TLS
1.3 CertificateVerify uses RSA-PSS with SHA-256 and a 32-byte salt. These are
classical signatures. Let’s Encrypt accepts RSA-3072 for both account and
certificate keys and requires separate keys.
[Let’s Encrypt integration guide](https://letsencrypt.org/docs/integration-guide/#supported-key-algorithms)

Hosted Certd selects RSA-3072 with an explicit provider UID and GID in
`rsa_signing_provider`. A separate channel capability authenticates
the provider at `/run/mrml/certd-rsa/provider.sock`. The owner supplies a
root-owned, mode-0444 `RsaProviderBinding` record for each RSA generation
under `/etc/mrml/certd/rsa-bindings`. The record commits to the
role, object, key generation, policy generation, scope, and RSA public key.
Certd proves possession at startup and checks every provider signature
against that public key. Account and certificate keys are distinct.

The same certificate binding governs CSR generation, candidate validation,
activation, and ordinary Gitd CertificateVerify. During renewal Certd serves
the authenticated predecessor while its publication remains active. The
migration predecessor handles initial account setup, rollover, and rollover
recovery. ACME account rollover uses a nested JWS signed with both the old
and new keys and preserves the original account URL.
[RFC 8555, section 7.3.5](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.3.5)

Before sending a key change, the migration build authenticates and persists
the original account URL and the replacement
generation's JWK thumbprint under the owner account and policy. If the CA
response is lost, acmed uses the same replacement generation for an RFC 8555
section 7.3.1 `newAccount` lookup with `onlyReturnExisting`. Only a valid
account with the exact original URL and contact digest completes the rollover
and permits renewal. If the CA reports the replacement key absent or returns
a different URL, acmed keeps the pending record and refuses to renew. Preserve
that record and both key bindings for owner recovery. A pending rollover
requires owner intervention before any further account change.

The Certd provider client authenticates the Unix peer and verifies a bounded
response against the requested digest and persisted key before returning it.
The in-tree test provider uses the software RSA private operation with
synthetic keys. Production qualification requires a separately authorized
private-key backend with evidence for blinding, fixed-shape execution and
bounded concurrency. Post-sign verification is enforced at the requester.
The repository provides the RPC boundary and test fixture for that contract.

The general TLS profile verifies P-384 signatures. Certd defines a separate
`SignP384CertificateVerify` provider operation for an already authorized
leaf. The activation binds the leaf DER, SHA-256 SPKI identity, route, and
key and policy generations. The provider receives a 32-byte transcript
digest and constructs the fixed TLS server CertificateVerify input. Both
ends verify the canonical P-384/SHA-384 signature before releasing it.
The receiver and Linux requester admit one operation at a time per
activation, without a queue. Provision a dedicated fresh channel capability
for every activation and a non-overlapping request ID lease.

Disposable OpenSSL qualification exercised the request across authenticated
Unix peer boundaries. The explicit hosted Certd command `serve-p384-identity`
loads one owner-provisioned pre-issued activation, proves its provider route,
and exposes the authenticated Gitd identity operations. The activated chain
and trust root are immutable for the life of the process. The hosted ACME
account and certificate lifecycle continue to select their existing RSA
provider path. Public Gitd startup still refuses activation pending
production signer qualification.

## RSA-only HTTPS cutover

Use the [certificate operator handoff](ACME_CUTOVER.md) to review the staged
migration, verify the applicable peer profile, and identify when to stop.

The shared ACME, Certd, crypto, and general TLS builds exclude the P-256
implementation. General TLS retains P-384 and RSA authentication. The Windows
and Linux `rsaonly` builds of `org.mrml.library.http` select TLS and crypto
builds limited to RSA authentication. They advertise RSA-PSS for TLS
CertificateVerify and RSA PKCS#1 v1.5 with SHA-256 for certificate signatures.
Certificate chain, trust-root, hostname, time, and OCSP checks still apply.
Use this profile in environments where both endpoints support the narrower
signature policy. Hybrid key exchange remains available.
TLS 1.3 specifies P-256 signatures and key exchange as mandatory capabilities.
MRML deliberately uses a restricted TLS profile. It cannot negotiate with
peers that require P-256 for key exchange or CertificateVerify, or verify
chains that require P-256 public keys or signatures. Its key exchange groups
are X25519 and X25519MLKEM768.
[RFC 9846, section 9.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-9.1)

Existing ES256 installations must first use the owner-approved migration
build to roll the account to its prepared RSA binding at the original account
URL. Complete any pending rollover before upgrading. Use the authorized
provider to issue and activate the separate RSA TLS identity under that
account and verify the complete chain and ordinary Gitd handshake. Keep a
verified migration build and the authenticated state needed to recover it.
New RSA installations establish their first account and certificate using
that build before enabling the cutover guard.

The default hosted acmed binary requires an authenticated active account
record matching the configured owner, policy, contact digest, and current
RSA JWK. The optional `rsa_only_cutover` Boolean from earlier owner configs
is accepted for compatibility. The account and certificate checks always
apply. Certd must supply an active RSA-3072 leaf for the migrated policy
and a separate provider-bound RSA-3072 renewal key. Missing, pending, stale,
or substituted state stops the workflow before contacting the CA.

Use the verified migration predecessor
(`2a53d5b35e169a3c4d65640968d09c8489ecb215`)
in a separate, owner-directed maintenance window for account creation,
rollover, or recovery of a pending rollover. Finish that operation and activate
the RSA certificate before
starting the default services. Stop the migration processes after verifying
the migrated account, active certificate, and signer. Keep their verified
build and authenticated recovery state available for offline recovery.

The offline hosted rollover qualification on archived tree
`43e1b0d08c114a491d2ac00133345e5be8a04f4c` used fresh worker processes and
authenticated state. It recovered the original account URL after a committed
response was lost with the exact bound RSA successor. An absent or
substituted replacement key, an unregistered replacement, and a different
account URL all refused and preserved the predecessor. The retained migration
build needs P-256 for ES256 account creation and the old key's outer rollover
signature. It also retains the original P-256 certificate paths for legacy
installations during maintenance. The default services use the committed
RSA account record, including after restart.

For the ordinary RSA issuance and renewal lifecycle, hosted Certd checks for an
RSA-3072 leaf and RSA SHA-256 algorithms throughout the presented chain
before staging, activating, or serving a certificate. Acmed applies the same
check to a renewal before sending it to Certd. Certd rejects `P-256` when it
parses configuration, including for `config-status`, and points to the
verified migration predecessor. A parsed Certd configuration requires the
RSA provider's explicit UID and GID. Tests retain P-256 wire identifiers and
certificate fixtures to verify refusal. The offline bundle includes
`deploy/compose/certd.example.json` as a staging
configuration example. Replace its placeholder provider UID/GID and trust
digest with the owner-approved values.

Use `mrml build org.mrml.library.http --feature-profile rsaonly --release`
for the standalone RSA-only HTTPS artifact. The profile reaches its TLS and
crypto dependencies explicitly. Hosted Gitd and its Gitd Edge dependency
share the same general HTTP and TLS types. Gitd accepts an exact scheme
matching the provider-bound leaf. The default profile uses RSA-3072 with
RSA-PSS, and the explicit pre-issued profile uses P-384 with ECDSA/SHA-384.
Acmed uses general HTTPS for CA and DNS-provider connections. Certd uses
general TLS for shared certificate parsing and verifies RSA-3072 identities
against its configured owner policy. Hosted Gitd's public startup refuses
activation before opening either signer or listener. The authenticated
Certd route remains available to the disposable loopback fixture.

Run `mrml test org.mrml.test.tls-rsa-cutover --release` on the target host to
test the exact RSA-only dependency profile. The opt-in loopback test also
requires `MRML_TLS_CONTROLLED_FIXTURE` with a disposable RSA server key, an
RSA-issued chain and root, and a P-256-issued chain and root. Point
`MRML_CA_BUNDLE` to the fixture's mixed issuer bundle for the ordinary HTTPS
case. The fixture must remain on loopback with test keys.

The initial `org.mrml.library.acme` package is one logical package with MRML,
Windows, and Linux targets. It currently provides allocation-free bounded types
for normalized ASCII DNS identifiers, explicitly authorized wildcards,
HTTPS ACME endpoint origins, directory-generation-bound one-use nonces,
directory-generation-bound profile identities, ARI renewal windows, and
fail-closed account/order transitions. It also implements strict unpadded
Base64url, bounded RSA public-key admission and canonical RSA JWK thumbprints,
deterministic ACME protected headers with exactly one of `jwk` or `kid`,
purpose-typed signing approval, and flattened RS256 JWS output.
It parses a bounded ACME directory, rejects duplicate or cross-origin endpoint
authority, records current profile advertisements by directory generation, and
supports non-exporting HS256 external-account binding. The account lifecycle
separates staging and production policy, binds Terms-of-Service approval and
EAB presence to creation, and uses generation-bound prepare/commit receipts for
creation, contact updates, key rollover, deactivation, and uncertain-result
reconciliation.
The same package now has a binary IPv4/IPv6 identifier type with bounded
RFC 5952-style canonical rendering. It rejects bracketed addresses, ports,
IPv6 zone IDs, and ambiguous IPv4 syntax. Typed IP identifiers are admitted to
order preparation, response parsing, authorization binding, HTTP-01
publication, PKCS#10 generation, and certificate verification only when the
owner policy explicitly enables them for the selected CA/profile generation.
DNS-only prepared operations cannot be replayed with that permission changed.
IP authorizations accept only HTTP-01; DNS-01 and TLS-ALPN-01 fail closed.
The in-service TLS activation descriptor also carries the exact typed set and
binds identifier kind and binary value into its generation receipt.
Failed candidate cleanup is receipt-bound to the exact identity generation,
key identity, and signing-route generation. A mismatched retirement receipt
leaves the candidate recorded, and activation-uncertain candidates cannot be
discarded until authoritative target resolution.
The bounded payload and PKCS#10 layers can
encode typed, canonically ordered DNS and IP identifiers without confusing
their ACME kinds; PKCS#10 encodes IP SAN values as exact 4- or 16-byte address
octets rather than textual DNS names.
Orders bind a sorted exact identifier set, account and directory generations,
profile generation, same-origin order/finalization/certificate URLs, bounded
poll retries and deadlines, and one authorization URL per identifier. Stale or
substituted authorization responses fail closed; wildcard authorization selects
DNS-01; finalization requires every exact authorization to be valid and uses a
one-use CSR-digest receipt.
Order responses now pass through a bounded strict parser before reaching that
state machine. The parser requires the exact ordered identifier set and selected
profile, an exact authorization count, unique same-origin authorization URLs,
same-origin finalization/certificate endpoints, known status values, singleton
fields, bounded JSON complexity, and no trailing data. Cross-order or
cross-origin substitution is rejected before lifecycle mutation.
Authorization responses likewise require the exact expected typed identifier,
a known terminal/nonterminal state, and a bounded nonempty set of unique
supported challenge kinds and URLs. DNS wildcards use the RFC representation
(`wildcard: true` with the base name), while IP identifiers can never be
wildcard. HTTP-01, TLS-ALPN-01, and DNS-01 tokens are strictly
validated and every URL remains in the admitted CA origin. Unknown challenge
kinds are ignored only after their bounded object has been safely parsed; they
cannot displace or impersonate a supported challenge.
Typed ACME problem documents and bounded subproblems are parsed with duplicate
singleton rejection, bounded body/token/depth/text limits, strict HTTP status
ranges, trailing-data rejection, and explicit `badNonce` classification.
Canonical mutation payload writers now cover account creation/lookup and
deactivation, exact sorted DNS order identifiers with discovered profile and
optional RFC 9773 replacement identity, PKCS#10 finalization, and certificate
revocation with the permitted RFC reason values. JSON order is deterministic,
strings use a deliberately narrow injection-safe subset, all collections and
bodies are bounded, and binary values use strict unpadded Base64url.
Challenge publication now has a shared capability-oriented contract binding the
exact order URL digest, authorization URL digest, identifier, challenge kind,
token, key-authorization digest, policy generation, activation window, and
publisher receipt. Publication and cleanup are prepare/commit operations;
uncertain cleanup remains represented until authoritative publisher re-read.
The bounded HTTP-01 request validator accepts only an exact `GET` challenge
path and exact DNS or IP Host authority (optionally port 80, with IPv6 brackets
required), rejects percent/query/path/authority ambiguity,
duplicate Host fields, oversized requests, and excess headers, and compares the
active token without data-dependent early exit.
The TLS-ALPN-01 encoder emits a bounded RSA self-signed certificate with an
empty subject, one critical dNSName SAN, and the exact critical RFC 8737
`acmeIdentifier` OCTET STRING. Signing is purpose- and generation-bound. ALPN
selection rejects `acme-tls/1` unless the exact active SNI is present and never
falls back to an ordinary production identity.
The hosted certificate role serves HTTP-01 over a first-party TCP listener. It
accepts only the exact active authorization-bound token and Host within its
validity interval, uses two-second read/write timeouts and a 4096-byte request
ceiling, returns the exact pre-validated key authorization with `no-store`, and
returns 404 for every nonmatching request. Dropping the role clears its
volatile key-authorization buffer. Linux and Windows-target-under-Wine
loopbacks exercise the same implementation; binding production port 80 remains
a deployment/supervision responsibility.

Hosted `mrml-acmed` defaults to Cloudflare DNS-01 when `challenge_mode` is
absent or explicitly set to `"dns-01"`. The opt-in `"http-01"` selection is
accepted for configuration inspection with `local-test` or `public-staging`,
one DNS hostname and wildcard mode disabled. The existing DNS configuration
fields are still required by the config parser. With HTTP-01 selected,
`config-status` reports `challenge_mode=http-01 publisher_status=unavailable`.
Other worker commands refuse at startup before loading credentials or opening
a transport. A working route to the certificate role establishes request
handling. The worker still needs an owner-admitted publisher that binds the
authorization to the exact order and hostname, issues a publication receipt
and confirms retirement before the worker may use this mode.

For socket-free development, `LocalHttp01Worker::start` accepts the
deterministic authority and a publisher the caller has already authenticated
and admitted. It requires the exact local-test directory and one configured
hostname before retrieving the directory. The hosted Certd channel currently
has no challenge-publication operation. The hosted Acmed capability
authenticates the service peer for its existing operations, including a JWS
signature request to trigger a CA challenge. Publication uses the separate
`org.mrml.interface.certificate.challenge` interface. Its current native
provider denies publication. An owner-admitted publisher for that interface
must be supplied at the publisher handoff before any local order can use
this path.

`org.mrml.service.certificate` is now one Manifest V2 service package targeting
MRML, Windows, and Linux. Its first confined runtime role is a bounded,
non-recursive authoritative DNS-01 challenge zone. The shared implementation
serves SOA, NS, TXT, and nameserver A responses over DNS UDP messages and TCP
framing, supports concurrent TXT values, binds mutations to policy and record
generations, expires records, rejects malformed/compression-loop input, refuses
out-of-zone recursion, and returns truncated UDP responses when necessary.
The DNS role implements the shared challenge-publisher contract: preparation
does not publish, activation inserts the exact TXT digest, cleanup removes the
exact record generation, and successful removal releases bounded publisher
capacity. Multiple authorization-bound records remain independently scoped.
The hosted DNS role binds UDP and TCP listeners to the same port, applies
two-second I/O timeouts, accepts one bounded datagram or one exact length-framed
TCP query per operation, and delegates all parsing and response policy to the
shared authoritative zone. Linux and Windows-target-under-Wine loopbacks verify
both transports against the same active TXT generation.
DNS-01 propagation is a separate bounded state machine. An authorization is not
reported ready until one owner-authorized authoritative route and one distinct
owner-authorized recursive-resolver route each return a receipt binding the
exact TXT digest, challenge generation, publisher generation, route generation,
observation class, and time. Attempts and deadline are bounded; mismatched or
substituted receipts fail closed. This is fixed owner policy, not route-selected
multi-vantage CA validation.
Linux and Windows hosted targets now implement that query contract with a
bounded first-party DNS-over-TCP adapter. Its configuration contains exactly
one authoritative endpoint and one recursive-resolver endpoint; each is bound
to the corresponding nonzero capability identity and route generation. The
adapter rejects every unconfigured or stale route before network access,
applies two-second I/O deadlines, emits one exact TXT question, and validates
the transaction, response flags, single question, answer bound, DNS name
compression, record lengths, and unpadded Base64url TXT digest before issuing
an observation receipt. It does not expose arbitrary names, record types, or
destinations and therefore is not a general DNS proxy. The Linux loopback suite
executes both independently configured routes against the first-party
authoritative role (`72 passed; 0 failed`).
Certificate-chain retrieval has a strict fixed-capacity PEM decoder and a
shared validation policy/receipt. The hosted first-party X.509 adapter verifies
the exact RSA-3072 SPKI, exact sorted typed DNS/IP SAN set with no extra
GeneralNames, TLS server purpose, explicit validity bounds, supported critical
extensions, bounded path
length, signatures to explicitly supplied owner-approved roots, CA class,
profile, order digest, policy generation, and trust-store digest before issuing
a verified-chain receipt. The MRML target builds the same policy and verifier
interface without inheriting a host ambient trust store. Checked-in leaf/root
fixtures were independently generated with the OpenSSL CLI solely as a test
oracle; no fixture private key is retained or shipped. The mixed DNS, IPv4,
and IPv6 fixture proves type substitution, missing names, and disabled IP
policy fail closed.
Alternate responses are disabled unless their exact chain digests appear in an
owner policy. When multiple validated candidates are admitted, selection uses
that explicit preference order with a digest tie-break and never trusts CA
response order.
The identity manager exposes an identity-scoped consumer capability for
description, bounded chain reads, generation observation, and acquisition of a
use-only TLS signing route. The route binds identity generation, key identity,
route generation, and an opaque capability identifier; TLS 1.3
CertificateVerify approval binds the exact transcript digest and standard
server context. Deployment persists a prepared candidate before publication,
requires separate TLS 1.3 and HTTP/3-over-QUIC-v2 test evidence, activates only
the exact prepared generation, retains the previous generation, and represents
ambiguous activation until authoritative target re-read resolves it.
The first-party TLS server accepts bounded DER certificate chains paired
with a use-only RSA signer. It passes the TLS 1.3 transcript digest to the
certificate service. The service binds the approval to the exact identity,
key, and route generations. The server verifies the RSA-PSS signature against
the active leaf before returning it in CertificateVerify. Public Gitd startup
is gated until a private-key provider is qualified.
Each published hosted generation retains its complete public identity
descriptor beside the TLS configuration. The current HTTPS server snapshots
both together for every accepted connection and exposes an authenticated,
`no-store` local `GET /health/tls-identity` result containing the exact identity
and policy generations, typed names, leaf SPKI digest, chain digest, key
identity, validity, and profile/directory generation. A raw-development-PEM or
unavailable identity returns 503 rather than inventing health. The endpoint
never exposes a private key, signing route, or ACME management operation.
TLS ClientHello parsing now admits at most one bounded host-name SNI and a
server configuration can require one exact normalized name. Missing, malformed,
duplicate, or substituted SNI fails before certificate signing. This is a
single-identity admission check, not MultiTLS identity multiplexing; the latter
remains a recorded patent re-review trigger and is not silently introduced.
The durable-state substrate uses a canonical versioned bounded record, payload
digest, non-exporting authenticator, exact object and previous/new generations,
and prepare/commit store receipts. Decode rejects mutation, trailing bytes,
namespace confusion, and generation errors. Public lifecycle records, account
secret handles, certificate secret handles, and audit records occupy distinct
namespaces; only opaque provider handles, never key bytes, are admitted to the
secret-handle namespaces. An uncertain commit is resolved against the store's
authoritative generation and digest rather than guessed.
The certificate package now also defines a bounded, versioned, authenticated
backup container. Creation verifies every included durable record, rejects
duplicate namespace/object identities, authenticates a manifest of exact record
digests, and produces an overall digest. Verification is read-only; restoration
requires an empty target and a target-provided atomic begin/import/commit path
with abort on failure. The format carries opaque sealed-provider handles, never
raw private keys. A provider-specific separately protected sealed-key export and
backup catalog provider remain required before operational disaster recovery is
complete. The shared export core now gives that provider a bounded
`BACKUP_CREATE` path: it stages at most 269492 bytes, verifies the provider's
exact policy generation, record count, total length, and SHA-256 container
digest, then permits only generation-bound sequential reads of at most 8192
bytes. Replayed, stale, skipped, or concurrent exports fail closed, and the
entire staging buffer is cleared after completion, provider failure, or drop.
The canonical fixed-size begin/read/finish command rejects reserved bytes and
ambiguous metadata. The lifecycle handler enforces the reserved `BACKUP_CREATE`
operation and rechecks the exact policy generation on every read. Begin and
finish return a canonical 72-byte metadata receipt; reads return only the exact
next container bytes. The typed hosted client downloads through that operation,
checks every response generation, bounds every chunk to 8192 bytes, recomputes
the complete container digest before finish, and clears partial output on a
detected mismatch. `mrml cert backup create` writes only to a newly created
destination, never overwrites an existing file, flushes the exact verified
length, clears its staging memory on every outcome, and emits a canonical
receipt whose structured form hex-encodes the path rather than permitting
delimiter injection. A real catalog/sealed-key provider remains required for a
deployed daemon to authorize this operation.
Because a complete container may exceed the lifecycle ABI's 4 KiB request
window, restore input is assembled by a bounded sequential transfer state
machine rather than by raising that ABI bound. Each upload binds a nonzero
transfer generation, exact policy generation, total length, and expected
SHA-256 digest; accepts at most 4096 bytes at the exact next offset; and rejects
replay, reordering, truncation, overflow, and digest substitution. Verification
uses the existing durable authenticator over the completed container. Restore
is available only after successful verification, still requires an empty
transactional target, and clears the 269492-byte bounded assembly buffer after
a successful commit or explicit cancellation. A canonical 72-byte command
header now carries begin, append, verify, restore, and cancel through the
existing 4096-byte lifecycle request window, leaving 4024 bytes per chunk. Its
decoder rejects reserved bytes, trailing data, inconsistent metadata, zero
generations, and oversized chunks. Every command binds `VERIFY_ONLY` or
`RESTORE`; the session rejects cross-purpose append, verification, cancellation,
or restore, so verification authority cannot be escalated into state mutation.
A concrete lifecycle-side handler now maps `BACKUP_VERIFY`,
`RESTORE_VERIFY_ONLY`, and `RESTORE_COMMIT` onto those transitions. It rechecks
the exact policy generation on every call, returns an 80-byte canonical progress
or completion receipt, clears verify-only state immediately after reporting its
authenticated descriptor, and retains restore state only until exact commit or
cancel. Clean-target and durable authentication failures remain explicit and do
not fabricate completion. The hosted client now exposes one typed transfer call:
it constructs the canonical command and generated lifecycle frame, owns the
nonoverlapping 4096-byte request and 80-byte response views, distinguishes
remote backup errors, validates the returned transfer generation against the
canonical receipt, and clears its complete scratch buffer. Administrator CLI
wiring now exposes `mrml cert backup verify` and `mrml cert backup restore` over
the one-use hosted session. Both require explicit nonzero policy and transfer
generations and a regular bounded input file. Restore additionally requires
`--confirm-digest` to exactly match the complete container SHA-256 before the
session ticket is consumed or any remote state changes. The frontend streams
the full container, renders a stable receipt, and clears its input buffer after
success or failure. The separate `mrml cert backup check-digest --input FILE
--expected-digest HEX` command compares one bounded regular local file against
a previously recorded lowercase SHA-256, such as the digest from a trusted
backup export record. A match exits 0. Invalid input or a mismatch exits
nonzero with empty standard output. This check compares bytes and needs no
endpoint or session. Authenticated verification and restore authorization
remain separate. The hosted lifecycle path is exercised in
Linux and Windows-target-under-Wine tests. Backup creation/download and the
long-running durable hosted daemon remain separate and open.

### Check a backup offline

From an MRML workspace, use a synthetic container and its previously recorded
lowercase SHA-256 to try the two independent local checks.

~~~text
mrml cert backup check-digest --input synthetic-public-backup.cbk --expected-digest HEX
mrml cert backup inspect --input synthetic-public-backup.cbk
~~~

Replace `HEX` with the 64-character digest from the fixture manifest or a
trusted export record. `check-digest` compares the exact file bytes with that
digest. `inspect` checks the outer envelope and frame lengths and reports
the format version, declared policy generation, and declared record count
as unauthenticated metadata. It leaves record contents, authentication
tags, and provider-sealed key material opaque. Unsupported versions and
malformed framing exit nonzero with empty standard output.

For a developer check, use the unchanged synthetic fixture for both
commands. A substituted expected digest fails the first check even if the
metadata still reads correctly. Use a test copy with an unsupported
format version to exercise the second refusal.

Hosted `backup verify` authenticates the container through the durable
authenticator and an admitted session. A matching digest and readable
metadata confer no restore permission. Restore separately requires an
authorized request and a clean transactional target.

RFC 9773 certificate identifiers are derived from the exact AKI keyIdentifier
and DER serial contents, including a required leading zero, and are carried in
the verified-chain receipt. RenewalInfo parsing bounds and validates the exact
RFC 3339 suggested window. The scheduler selects a randomized point inside ARI,
binds the queried certificate identity, randomizes bounded re-query timing, and
persists replacement relationships. Its fallback derives timing from the
certificate's actual lifetime, applies jittered exponential backoff and
Retry-After, and exposes healthy, warning, critical, and expired states without
assuming a 90-day profile.
The manager owns a bounded catalog of sixteen independently scoped identities
and exposes a read-only status iterator plus exact-identity lookup. The
certificate-manager status API supplies the identity, policy generation, current
public descriptor, renewal schedule, active lease, and staged replacement.
The Compose worker's `mrml-acmed status` is a separate view of its authenticated
local account, renewal schedule and revocation records. Its generation and
deadline fields help operators follow
[ordinary renewal](../deploy/compose/README.md#observe-ordinary-certificate-renewal).
For lease or staged replacement information, use the certificate-manager payload.

The certificate-manager API uses a versioned, bounded canonical binary payload.
It carries the exact typed DNS/IP identifier
set, advertised profile and directory generation, public chain/SPKI/key
identities, validity, ARI/fallback schedule, expiry health, active lease, and
staged replacement. The decoder rejects truncation, trailing bytes, unknown
flags, unsorted identifiers, malformed profile/certificate identities, and
cross-identity or cross-policy state. A concrete catalog lifecycle provider
serves this payload only for an exact 16-byte identity under the existing
per-call authorizer and delegates all mutating/account/backup operations to a
separate provider.
The hosted client exposes this as one typed `identity_status` operation: it
constructs the canonical generated request, owns the bounded borrowed-memory
layout, validates the remote status/error envelope, and decodes the shared
payload. Frontends therefore cannot substitute scopes, overlap buffers, accept
an oversized response, or maintain a second status parser.
`mrml cert status` can inspect that same canonical payload in human or stable
structured form. Offline `--snapshot FILE` accepts only a nonempty regular file
within the 4096-byte protocol bound; the path identifies inert input data,
grants no lifecycle authority, and cannot mutate certificate state. Hosted
`--endpoint 127.0.0.1:PORT --session-capability FILE --identity HEX` performs the
typed status call through a one-use 256-bit ticket delivered out of band by the
supervisor. The ticket file must contain exactly 32 bytes and is cleared from
the frontend's read buffers after use. The endpoint only locates the service:
it is fixed to literal loopback and does not authorize the request. Mixed or
partial offline/live routes fail closed. Neither form reports secret or
signing-route identifiers.

For read-only inventory of an existing, supplied certificate-manager snapshot:

```text
mrml cert status --snapshot ./identity-status.snapshot --output human
```

The human output shows `active generation`, `chain SHA-256` and `expires`
(Unix seconds) for the active descriptor. A zero active generation and omitted
expiry indicate an absent active descriptor. When a pending schedule is present,
`staged replacement generation` identifies it separately. For example, active
generation 3 and staged generation 4 describe the current descriptor and its
pending successor. Confirm activation by checking the authenticated active
descriptor for the expected generation and chain.

Use `--output structured` for the CLI's `cert-status` record. Its `generation`
comes from the active descriptor, `expires` comes from the current renewal
schedule and defaults to zero when the schedule is absent, and
`renewal_in_progress` indicates a recorded lease. `status=PASS` confirms the
snapshot was read and rendered. Keep the snapshot's capture time and source
with either text readout.

The health label is the saved expiry assessment. A valid snapshot with
`health=expired` still renders successfully and exits 0. When a schedule is
present, use the structured `renew_at` field and a known observation time
to tell whether the recorded deadline has been reached. The offline reader
does not evaluate the clock or check current renewal authorization.

Use `check-active` to compare a local snapshot with an expected active
generation before relying on its readout.

~~~text
mrml cert status check-active --snapshot ./identity-status.snapshot --expected-generation 3
mrml cert status check-active --snapshot ./identity-status.snapshot --expected-generation 3 --output json
~~~

The check exits 0 when the snapshot's active descriptor matches. The human
line reports the active match and any staged generation separately. JSON
version 1 returns `source: "snapshot"`, `result: "match"`, and decimal strings
for `active_generation` and `staged_generation` so the full 64-bit values
survive JSON consumers. An absent staged generation is `null`.

A match only to the staged generation exits 1 with
`CertificateExpectedGenerationStaged`. An absent active descriptor or a
different generation also exits 1. Refusals have empty standard output and
a diagnostic on standard error in either mode. The result describes the
supplied snapshot. Confirm live activation separately through an
authenticated active descriptor and its chain.

Renewal planning uses the worker's authenticated saved schedule. The Compose
`renew-acme.sh preview` reports that schedule's `identity_generation`,
`certificate_id` and `current_renew_at_unix`. Its `schedule_generation` is the
durable record generation used with the exact schedule to compute
`approval_sha256` for rescheduling. Use the preview to identify the schedule
being rescheduled. Use the active descriptor and the bound order evidence to
confirm a completed renewal.

### Review the evidence for a saved identity-renewal request

The [administration decoder](../packages/services/certificate/src/administration.rs)
can identify a canonical request that declares the Identity class and
`IDENTITY_RENEW`. The envelope carries the identity and separate request
and policy generations. Its payload digest checks the enclosed bytes. Owner
authorization requires separate verification. The operator CLI has no
read-only inspector for that request. `account-rollover-plan` accepts the
Account class with the rollover operation, and `status --snapshot` accepts
the certificate-manager status format.

For an independently supplied snapshot, use
`mrml cert status --snapshot ./identity-status.snapshot --output structured`.
Record `identity`, `policy_generation`, and the snapshot source and capture
time. Keep the request generation and the snapshot's active generation
separate. If the snapshot is missing, unreadable, or for a different
identity or policy generation, stop and obtain the intended evidence.
Matching values establish agreement between the two local declarations.
Current policy and producer identity require authenticated evidence.

Before acting, the identity lifecycle route requires a per-call authorizer
for the exact operation, identity, policy generation, and request bytes,
plus an admitted renewal provider. The worker loads the authoritative
`AriSchedule` record for the configured identity and checks its
authentication, record type, object, and configured policy generation.
Match the schedule's certificate ID and identity generation to the
intended active certificate. To establish completion, use the authenticated
active descriptor and the bound order evidence. After an uncertain
activation, use the authenticated journal and the authoritative active
generation before any further renewal attempt.

The coordinator currently requires the replacement's absolute expiration to
exceed the active certificate's expiration. The executor, manager and durable
journal enforce that rule during staging and recovery. The scheduler uses
actual certificate lifetime and the issuer's ARI window, so it can schedule a
renewal that this independent activation rule refuses. That is a compatibility
gap for authorized early renewals when an issuer shortens its certificate
lifetime. Let's Encrypt's default transition from 90 to 64 days starts on
February 10, 2027. [Let's Encrypt transition announcement](https://letsencrypt.org/2026/10/07/64-day-certs.html)

The offline renewal qualification covers a January 26–April 26 active
certificate and a valid February 10–April 15 P-384 candidate. The earlier
expiration fails closed before publication and leaves the previous identity
and schedule active after reopening the authenticated store. A later-expiring
control passes under the same policy. The fixture uses public certificates
and the coordinator's receipt boundary. The hosted P-384 command remains a
pre-issued identity activation.

Any owner-approved early-rotation rule must bind the previous certificate and
current identity, key, policy, order, lease and generation. It must enforce
fresh validated certificate evidence, the exact chain and signing route,
minimum remaining lifetime, the deployment test receipts and preservation of
the previous state until authenticated commit. Recovery must enforce the same
rule, including replay and rollback refusal. The existing fail-closed default
continues to apply. [Owner-authorized rotation design](ACME_EARLY_ROTATION.md)

The unattended renewal coordinator acquires one identity-scoped lease, requires
a fresh use-only candidate key and exact RFC 9773 replacement binding, verifies
the returned chain receipt, stages the next schedule, publishes and exercises
TLS 1.3 plus HTTP/3/QUIC v2 candidate handshakes, and only then activates and
commits the new identity generation. Failed tests remove the exact candidate
deployment and retire only its candidate key; the prior active identity and
schedule remain unchanged. Activation uncertainty retains the lease and staged
schedule, re-reads the authoritative target, and either commits the observed
new generation or retries the already-tested candidate after proving the old
generation remained active. A new renewal cannot displace that unresolved
state. A bounded authenticated renewal-transaction journal now round-trips the
lease-acquired, replacement-staged, published, tested, activation-uncertain,
active, and aborted boundaries. It binds both exact canonical RFC 9773
certificate identifiers, complete schedules, the use-only signing route, the
prepared descriptor and chain digests, and the deployment target generation.
Mutated records, skipped stages, wrong objects, and contradictory replacement
generations fail closed; uncertain store commits advance the journal generation
only after authoritative re-read. The executor now requires a checkpoint sink:
it commits the lease before issuance, the replacement schedule before
publication, the publication receipt before testing, the successful handshake
receipt before activation, activation uncertainty before returning it, and the
active boundary before committing the manager schedule. Definitive failures
write an aborted terminal record before exact candidate cleanup. Injected store
failures before publication preserve the old identity and retire the candidate;
failures after activation are recovered by confirming the already-active
generation without reissuance or key retirement. The shared recovery path now
reconstructs the active identity, exact tested or activation-uncertain
candidate, renewal schedule, lease, and pending replacement one generation at
a time from independently authenticated certificate, deployment, and renewal
records; it then resolves an injected complete process restart without
reissuance or key retirement. The hosted Linux/Windows adapter stores
authenticated records as immutable generation-named files. Preparation writes
and synchronizes one exact bounded record, commit publishes it with one rename,
and startup selects the greatest structurally valid generation through a
bounded directory scan before the journal layer authenticates its complete
bytes. It refuses skipped generations, non-directory roots, symlink record
entries, contradictory prepared files, and oversized or malformed records.
Linux also synchronizes the containing directory. The Windows target
synchronizes record contents and exercises close, reopen, selection, and
authentication under Wine; that is not native Windows storage-durability or
power-loss evidence. The shared no-allocation capability adapter sends exact
authenticated record bytes to an attenuated storage capability and validates
prepare, commit, authoritative-reread, and record-read receipts before use. The
MRML-native certificate probe now prepares, commits, reloads, and authenticates
its deployment generation through this adapter before serving any interface
call. The deterministic backend proves the MRML service boundary and recovery
contract. A dedicated signed KVM lane now launches that exact service image in
CPL3 under strict Total MicroVM policy with separate exact `MAP|READ` and
`MAP|READ|WRITE` shared-buffer capabilities. A separately scheduled CPL3 peer
writes `probe.identity` through the write capability, sends the generated
generation-1 identity ABI request, receives the bounded response, and reads
`MRMLCERTPROBE1` through the read capability. The runner verifies both task
cleanup boundaries. The latest 2026-09-01 run from commit `2040869f` reported
`verify=19342us`, `prepare=4561us`, `execute=433us`, and `total=45394us`. This is controlled KVM
evidence for signed service launch, authenticated in-service durable-record
round-trip, capability-mediated shared buffers, and exact identity IPC; it is
not persistence through the native storage service across a reboot, bare-metal
evidence, WHP evidence, or native-Windows evidence.

The exact commands were:

```text
mrml build org.mrml.service.certificate --target native --release
mrml build org.mrml.system.bootloader --target uefi-x86_64 --release --feature-profile certificate_service_probe
mrml build org.mrml.tool.vmm-kvm-run --target linux --release
mrml-sign keygen kernel.private kernel.public
mrml-sign keygen service.private service.public
mrml-sign keygen package.private package.public
mrml-sign sign-bundle kernel 1 mrml-kernel-pe.efi kernel.private kernel.signed
mrml-sign sign-bundle service 1 mrml-certd-native-probe.efi service.private service.signed
mrml package create org.mrml.system.kernel kernel 1 x86_64 kernel kernel.signed kernel.mrp --private-key package.private
mrml-kvm-run kernel.mrp package.public kernel.public 1 certificate-service-probe service.signed service.public 1
```
Revocation is a separate generation-bound lifecycle. It binds the exact
identity generation, ARI certificate identifier, chain digest, permitted RFC
reason, owner preview or narrowly authorized automatic cause, and the exact
current account-key or certificate-key credential. Automatic revocation is
limited to confirmed key compromise or an explicitly bound replacement policy.
Submission uncertainty remains resolvable through authoritative CA state and
does not retire, delete, or misreport the only active identity.
Four canonical generation-1 `mrml-call-v1` interfaces are checked in with
deterministically generated pointer-free codecs for certificate signing, TLS
identity publication, challenge publication, and lifecycle administration.
`mrml-certd` declares the four exact fingerprints as isolated dynamic services
from the same MRML/Windows/Linux package. The current ABI does not transfer
capabilities in these calls: the supervisor binds the service route, and wire
identity, generation, key, digest, and opaque-route fields only prevent
substitution. They never manufacture authority.
Wine exercises the Windows target; Wine is not a separate platform
implementation or native-Windows evidence.

The bounded PKCS#10 encoder emits an empty subject, exact RSA-3072 SPKI, and
an extension request containing only the sorted owner-approved SAN identifiers.
Certd checks that the provider signature covers the exact CSR digest before
releasing it. The offline fixtures verify the CSR and leaf chain independently
and exercise RS256 JWS, TLS-ALPN-01, and RSA-PSS CertificateVerify with separate
account and certificate keys.

The shared ACME transport contract now admits only exact current-directory
same-origin endpoints, requires authenticated adapters to report the effective
URL, forbids redirects, bounds response bodies and Retry-After metadata,
captures validated replay nonces into the exact directory generation, consumes
each nonce once, remembers up to 64 accepted values for that generation, rejects
any value the authority repeats after consumption, and fails closed when that
bounded replay memory is exhausted. Refreshing the authenticated directory
generation resets both the available and consumed-nonce sets. Platform HTTPS
socket/TLS adapters remain separate from this semantic state.
The signed POST transaction composes that contract with JOSE. It acquires or
consumes one nonce, constructs and signs the exact URL/account/directory-bound
flattened JWS, performs one authenticated POST, captures the response nonce,
parses typed error bodies, and rebuilds and re-signs the entire request only for
`badNonce`. The retry ceiling is two; request scratch is erased after every
attempt and no consumed nonce is reused.
Linux and Windows now share a hosted adapter over the first-party `mrml-http`
and `mrml-tls` stack. It emits exact GET, HEAD, or JOSE POST requests, refuses
duplicate ACME singleton headers, copies response bodies only within the caller
budget, and never invokes the HTTP redirect-following API. The MRML target does
not inherit hosted sockets and continues to use the same transport contract
through capability-bound services. Its concrete adapter accepts only a nonzero
HTTPS capability identity, route generation, directory generation, and
owner-approved HTTPS origin. Every exchange passes that exact binding to the
backend capability and requires the receipt to return it unchanged with the
exact effective URL and bounded response metadata. Origin, capability, route,
or directory substitution; invalid lengths or status; duplicate alternate
links; non-ASCII metadata; and populated trailing link slots fail closed. The
adapter contains no socket, resolver, host trust store, filesystem, or syscall
dependency, so MRML can supply authenticated HTTPS as a capability without
forking the ACME state machine.

Production sealed-key platform selection, remaining account and identity
mutation commands, concrete gitd process wiring, supervisor-issued daemon
sessions, and full native-storage/reboot recovery remain **PLANNED**. Hosted
backup verification and digest-confirmed clean-target restoration are available
through both `mrml cert backup verify` and the canonical
`mrml cert restore [--verify-only]` command forms. The
shared state machine must
remain independent of `std::fs`, `std::net`, Win32 handles, and syscall numbers.

Hosted lifecycle administration has a bounded transport adapter for either a
preconnected stream supplied by the host supervisor or one loopback stream
admitted with a one-use supervisor ticket. The ticket is nonzero, compared
without secret-dependent early exit, consumed even when admission fails, and
erased by both peers; reconnecting requires newly delegated authority. The
adapter deliberately treats no address, port, pathname, object name, or request
field as authority. It carries the canonical generated lifecycle frame plus at
most 16 KiB of borrowed memory, applies two-second read/write deadlines, rejects
noncanonical lengths and reserved fields, retains the exact per-operation
authorizer, and clears server scratch after each call. The client and generic
one-session admission primitive are implemented and exercised on Linux and the
Windows target under Wine. The hosted daemon core now accepts only separately
supervisor-authorized sessions, reconstructs a fresh authorizer and provider
before every session, serves one bounded lifecycle call, and caps a run at one
million sessions. Supervisor shutdown is explicit, while budget exhaustion or
provider reconstruction failure is an alertable error rather than a fallback.
The Linux/Windows platform entry point and real durable catalog/sealed-key
reconstructor remain required before operational administration can be claimed.
The hosted lifecycle client now also carries bounded account and identity
operations through the canonical ABI. Each call binds its nonzero operation,
policy generation, and (for identities) exact identity; keeps request and output
in disjoint borrowed regions; checks the returned generation; and clears all
scratch plus caller output on failure. This is transport plumbing for typed
administration operations, not evidence that the still-planned command family
or production provider wiring exists.
The Cargo-only bootstrap frontend deliberately compiles with
`mrml_stage_zero`, so it does not create a package-local dependency bridge to
`mrml-certd`. The bootstrap retains repository/build commands and the CAA
helper; its native self-build, produced through the Manifest V2 graph, includes
the service-backed status and backup administration commands. The same explicit
stage-zero cfg is used when bootstrapping the Windows frontend under Wine.
The catalog half now has a shared bounded reconstructor. An already-authorized
manifest may name at most 64 canonically ordered namespace/object bindings with
their exact generation and payload digest. Reconstruction re-reads every record
through the durable-storage capability and checks the storage receipt, decoded
record identity, generation, digest, and authentication tag before passing it
to a provider builder. Missing, duplicated, reordered, stale, or substituted
records fail closed. The manifest identifies expected state and does not grant
storage or lifecycle authority. Platform wiring and the owner-selected sealed
key implementation remain open. The shared sealed-key adapter now projects the
existing backup contract through an attenuated platform capability with no key
export operation. Seal receipts must echo the exact opaque key identity,
provider generation, recovery-policy digest, written length, and sealed-blob
digest; restore receipts bind the same inputs and return only a new nonzero
use-only provider handle. Substitution, malformed lengths, unavailable routes,
or digest mismatches fail closed, and failed seal output is cleared. Linux,
Windows, and MRML can supply different protected implementations behind this
one semantic contract without splitting the package. Selecting and wiring an
actual production platform provider remains an owner/deployment decision.

The bounded deterministic security-fuzz harness covers ACME directory,
problem, account, order, authorization, ARI, URL, and Base64url parsing; X.509
DER and PEM chains; HTTP-01 requests; DNS packets and compression pointers;
authenticated durable records; and authenticated backup containers. It applies
truncation, bit flips, poison bytes, duplication, deterministic insert/delete
mutations, and cross-seed concatenation without allowing parser panics. This is
repeatable adversarial corpus testing, not coverage-guided fuzzing or proof of
parser correctness.

Certificate retrieval captures at most eight bounded standard
`rel="alternate"` links from the authenticated primary response, rejects
malformed, duplicate, overflow, primary-self, or cross-origin targets, fetches
each candidate with the current account and one-use nonce machinery, validates
every candidate chain, and selects only the lowest-index exact chain digest in
owner policy. Response order never selects trust compatibility.
Future platform adapters belong inside these logical packages and must not fork
their public semantics.

At the time of the focused evidence below, repository CI configured manifest,
lock, audit, assurance, Clippy, native Linux and Windows release suites,
Windows-GNU/LLVM-under-Wine certificate tests, interface regeneration, CUDA
compile-only checks, and Linux AddressSanitizer. Focused ACME, certificate,
and security-fuzz packages ran in separate hosted lanes so an unrelated failure
did not hide their results. No such workflow is tracked in the current checkout;
see [Project status](PROJECT_STATUS.md). Cite a runner result only for the
revision and environment it exercised. Wine is not native Windows evidence.

Exact focused final-tree evidence at commit `2040869f` is:

- `mrml test org.mrml.service.certificate --target linux` — **LINUX_NATIVE
  PASS**, 100/100 tests;
- the same certificate command through the pinned
  `nightly-2026-08-29-x86_64-pc-windows-gnullvm` frontend and executable under
  Wine — **WINDOWS_GNULLVM_UNDER_WINE PASS**, 99/99 tests;
- `mrml test org.mrml.library.acme --target linux --sanitizer address` —
  **LINUX_NATIVE AddressSanitizer PASS**, 79/79 tests;
- `mrml test org.mrml.service.certificate --target linux --sanitizer address`
  — **LINUX_NATIVE AddressSanitizer PASS**, 100/100 tests;
- `mrml test org.mrml.test.security-fuzz --target linux --sanitizer address` —
  **LINUX_NATIVE AddressSanitizer PASS**, 9/9 deterministic hostile-input
  tests; and
- the signed `certificate-service-probe` sequence above — **KVM_HOSTED PASS**
  with exact identity IPC and authenticated in-service durable-record recovery.

`cargo build --locked`, warnings-denied Cargo clippy, manifest check, and lock
check passed in that evidence. Repository assurance was blocked before its
workflow check by the then-unadmitted compiler thread-local-storage probe
`docs/compiler/probes/pinned_std_thread_tls_execution.rs`; “TLS” in that probe
means compiler thread-local storage, not this certificate/TLS feature, so this
task does not admit it. The attempted full Linux release gate likewise did not
reach certificate execution: the first default application build stopped after
pre-existing CUDA PTX warnings. No success is claimed for that incomplete run.
`git fsck --full --no-reflogs` exits zero for reachable objects and reports
existing dangling objects, which are preserved.

The owner supplied a Canada-first claim screen and applicable IETF-disclosure
review dated 2026-09-01 with engineering classification
`REVIEWED_NOT_BLOCKING`; the exact disposition and re-review triggers are in
`docs/patents/REVIEW_LOG.md`. Formal legal freedom-to-operate review was not
performed. Cryptographic implementation still requires its independent
security-review plan and exact constant-time/zeroization evidence. Failure of
those gates is fail closed: there is no fallback to Certbot, a third-party ACME
client, RSA certificate keys, raw production key files, or a self-signed
production identity.

Let’s Encrypt issues public TLS certificates. It does not sign MRML Git commits,
tags, packages, applications, or source locks. ACME account keys, certificate
keys, Git signing keys, and audit-receipt keys are separate roles and must never
share key material.
