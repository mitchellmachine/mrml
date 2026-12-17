# Privacy-preserving update metadata

**Status: design requirement.** The online system updater and a live native Tor service are not available in the published system. Keep source, fixture, and native evidence separate. See [Deployment](../DEPLOYMENT.md) for activation and [Project status](../PROJECT_STATUS.md) for current evidence.

## Scope and availability

- Every online update-metadata lookup uses the admitted Tor service, including system releases, Store update catalogs, and online recovery checks. This includes the metadata that establishes what is current, not just the final manifest. Browser traffic, time synchronization, and arbitrary downloads are separate policies.
- The updater requests bounded metadata by purpose. The service opens HTTPS to the fixed host `mrml.ca` on port 443 through a Tor exit. Send the hostname to Tor for resolution and verify it in the end-to-end TLS session. Do not follow redirects or let a proxy, caller, or response move the request to another authority. The updater does not supply a URL, proxy, credentials, or arbitrary request headers. Use a maintained Tor implementation in an isolated service; circuit bootstrap is internal to the service.
- Every new connection, including a retry, opens a fresh Tor stream on a separate circuit. Do not reuse another connection's circuit, TLS session ticket, or pooled connection. This does not require restarting Tor or changing guard policy; distinct circuits need not have distinct exit IPs.
- If Tor, the HTTPS origin, or verification is unavailable, return an explicit unavailable or verification error. Do not retry over direct HTTPS, public DNS, another proxy, or a redirect. Do not activate anything because an online freshness check failed.
- Independently verified owner-controlled offline media remains a supported recovery route. Import and activation retain their existing authority checks. Artifact payload delivery is separate from the online metadata rule; payloads must match their signed artifact IDs, byte lengths, and both signed digests.

## Permanent rule: no client identifiers

No online update-metadata request may ever send information that identifies or lets a server persistently distinguish a person, account, device, or installation. This rule applies to every version of the protocol, including first contact, retries, refreshes, and online recovery. There are no exceptions for diagnostics, rollout, CDN routing, or anti-abuse.

Use a fixed public request shared by clients on the same public release channel. Do not send logins, bearer tokens, client certificates, cookies, device or installation IDs, serial numbers, local or forwarded client IPs, installed versions or inventory, hardware or locale fingerprints, telemetry, or per-client cache tags. Ignore server cookies and personalized validators. Do not add caller-supplied headers or a per-client URL. Test the client-visible request with different device, account, and installation states and on retry; the public request must not change because of those states.

This rule governs what the client sends. The HTTPS edge still sees a Tor exit IP, request timing, and ordinary transport properties. Those residual signals do not relax the rule.

The public HTTPS route can use the mrml.ca edge cache and DDoS protection. The edge should serve identical metadata without interactive challenges or personalized responses; retain ordinary abuse controls and check Tor-exit accessibility and fetch latency before rollout. Performance is not yet measured. The origin or its edge sees the exit IP rather than the original client IP in normal use. Tor does not guarantee the publisher serves the same signed metadata to everyone.

## Release verification

1. Verify release signatures against the owner-selected trust root. Verify the metadata purpose, release or catalog identity, channel, and bound artifact identifiers.
2. Check expiry against trusted time and verify monotonically persisted version or generation floors. An old valid signature is insufficient. The updater cannot invent trustworthy time or reset the accepted floor on ordinary retry.
3. Before accepting an online release, require evidence that its exact signed metadata is included in a public, append-only release history. Verify consistency with a retained checkpoint using independently trusted witnesses. Mirror agreement alone is not witness independence or proof of freshness. The witness policy, keys, thresholds, and recovery rules remain to be specified and validated.
4. Each artifact record in the signed metadata contains the artifact identity, release or version, exact byte length, and both full-length digests: **SHA-512 and SHA3-512**. Compute both over the exact artifact bytes before making the file eligible for installation. Require both matches; reject either digest if it is missing, duplicated, malformed, or mismatched. The two independently designed 512-bit hash functions provide a margin against known generic quantum attacks. They do not make TLS or the metadata signature post-quantum.
5. Keep checking and activation separate. [Rebuild changed artifacts locally](../build/REPRODUCIBLE_UPDATE_VERIFICATION.md#local-verification-before-activation) as a separate activation gate. Fetching, verification, and a witness result do not grant install or device authority.

## Offline operator walkthrough

This hosted Config fixture uses a synthetic statement and the existing owner recheck. It runs without Tor, disk-backed authority, or a clock. The fixture models a restart of the reader while its Config owner stays in memory.

With the hosted Config test executable built from [the Config package](../../packages/services/config/mrml.toml), run this exact selector on Windows or Linux. Replace the executable path with your local harness path.

```text
<CONFIG_TEST_EXECUTABLE> --exact online_update_policy::hosted_statement_retention::switched_policy_displays_only_the_new_owner_observation --nocapture
```

The fixture prints this bounded transcript between the harness status lines.

```text
Offline update metadata fixture
Startup current | Integrity: unverified | no observed policy revision | Freshness: statement evidence not supplied
First verified current | Integrity: verified | observed policy revision 1 | Freshness: statement interval not evaluated
After unrelated update | Integrity: verified | observed policy revision 1 | Freshness: statement interval not evaluated
After selected-policy change | no current report
Restart current | no current report
Restart saved history | Integrity: verified | observed policy revision 1 | Freshness: statement interval not evaluated
Current after owner verification | Integrity: verified | observed policy revision 3 | Freshness: statement interval not evaluated
Saved newer report | Integrity: verified | observed policy revision 3 | Freshness: statement interval not evaluated
End offline update metadata fixture
```

An unrelated update advances the service revision while the selected policy stays at revision 1. Changing the selected policy makes the old observation stale. The reader starts again with an empty current view and an intact historical record. The original owner verifies against the new policy before supplying revision 3. Saved records describe observations made at their recorded revisions. The displayed interval remains unevaluated throughout.

The installed workflow still requires an appointed Config owner and authorized read-only handoff. This walkthrough supplies neither an installed owner nor a freshness or activation decision.

## Proposed Config owner read for recovery

The adaptation point is [`DeliveredRecoveredSystemState::recovered()`](../../packages/services/config/src/config/implementation.rs#L4122). Config already binds recovered state to the one-use boot delivery in [`RecoveredSystemState::bind_delivered_boot`](../../packages/services/config/src/config/implementation.rs#L3729), and `RecoveredDeploymentTotalControlPlane::configuration()` retains that owner. The boot binding covers recovery epoch, volume, and root generation. Config still needs an owner-local operation that selects one immutable update checkpoint. Keep this read on the original owner, under the existing exact policy READ checks. The [ordinary Config wire read](../../packages/services/config/src/config/implementation.rs#L7678) returns one setting at a time and cannot bind several reads to one generation.

A proposed private `AuthenticatedUpdateRecoverySnapshot<'owner>` would borrow that owner's pinned generation. It would carry the owner binding and incarnation, Config generation, the exact authenticated Storage selection and checkpoint length and digest, and the signer-policy, witness-roster, and retained-head setting identities and revisions from that same snapshot. Check the records from the recovered checkpoint, and recheck the owner binding before treating the reply as current. Keep raw checkpoint bytes under the original owner's custody. The consumer needs a separately injected, authenticated nonzero minimum witness-head index for that history scope. Its source must retain the floor independently across restart. Neither the Config export nor the [release bootstrap journal](../../packages/services/storage/src/release_journal.rs#L59) supplies that witness-floor input.

Use the [hosted retained-reader fixture](../../packages/services/config/src/config/retained_head_fixture.rs#L661) for three refusal checks once those inputs are available.

1. With the correct owner snapshot and no independent witness floor, return unavailable and leave current empty.
2. With a valid floor and an otherwise authorized reply whose signer or roster revision does not match the pinned checkpoint, refuse the snapshot without falling back to another generation.
3. After the same owner advances, refuse the previous owner binding or generation as current. Leave the saved report readable as history and populate current only from the successor's validated reply.

## Required evidence

Use bounded inert fixtures for no-Tor, wrong TLS hostname, redirect, missing or mismatched artifact digest, malformed or oversized response, wrong signer, expired or rolled-back metadata, and inconsistent witnessed history. Observe that no direct update request is made on failure. Exercise the legitimate offline route separately. Before promoting the status, prove native microVM admission, Tor-exit HTTPS transport to mrml.ca, authenticated reply delivery, durable rollback state across restart, and a verified public release in the same build.

References: [Tor Project Arti](https://arti.torproject.org/), [NIST hash standards](https://csrc.nist.gov/Projects/Hash-Functions), and [The Update Framework specification](https://theupdateframework.github.io/specification/latest/). These inform the design; MRML does not claim conformance or a deployed witness service.
