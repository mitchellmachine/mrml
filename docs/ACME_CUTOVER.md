# Certificate migration operator handoff

The signed source implements the hosted RSA-3072 profile. Its ordinary renewal
workflow requires an RSA-3072 ACME account key and a distinct RSA-3072 TLS
certificate key under owner-approved provider bindings. When the last recorded
account binding is ES256, use it as the recovery reference until a verified
deployment record confirms rollover. Keep the verified migration predecessor
and authenticated recovery state available through cutover. Public Gitd startup
remains gated pending production signer qualification.

## Inspect an account rollover request offline

For an already supplied canonical Certd administration request, inspect its
operation and generation fields before proceeding with owner review:

```text
mrml cert account-rollover-plan --request ./account-rollover.request
```

The readout names `account-rollover`, `scope=account-only`, and
`certificate_renewal=out-of-scope`. An identity renewal or replacement request
is rejected by this inspector. It reads the bounded envelope and prints its
request and policy generations. The payload remains opaque and the result
establishes the declared scope only. Owner authorization, signer custody,
renewal exclusion, and rollback-resistant consumption need their own evidence.

The offline inspector uses the canonical administration format. The separate
account-only review tool built on the migration predecessor uses authenticated
account state and an owner grant. The Compose account helper restarts the worker
and Certd, and the immediate-renewal preview examines a certificate schedule.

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
