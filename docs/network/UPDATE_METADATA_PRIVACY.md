# Privacy-preserving update metadata

**Status: design requirement.** The online system updater and a live native Tor service are not available in the published system. Keep source, fixture, and native evidence separate. See [Deployment](../DEPLOYMENT.md) for activation and [Project status](../PROJECT_STATUS.md) for current evidence.

## Scope and availability

- Every online update-metadata lookup uses the admitted Tor service, including system releases, Store update catalogs, and online recovery checks. This includes the metadata that establishes what is current, not just the final manifest. Browser traffic, time synchronization, and arbitrary downloads are separate policies.
- The updater requests bounded metadata by purpose. The service selects a pinned v3 onion destination from owner-approved configuration. The updater does not supply a URL, proxy, credentials, or arbitrary request headers. Use a maintained Tor implementation in an isolated service; circuit bootstrap is internal to the service.
- If the Tor service, destination, or required verification is unavailable, return an explicit unavailable or verification error. Do not retry over direct HTTPS, public DNS, another proxy, or a redirect. Do not activate anything because an online freshness check failed.
- Independently verified owner-controlled offline media remains a supported recovery route. Import and activation retain their existing authority checks. Artifact payload delivery is separate from the online metadata rule; payloads must match the verified release's exact identities, digests, and size bounds.

## Release verification

Use the same public metadata for all clients of a release channel. Do not put device or installation IDs, account tokens, persistent cookies, or personalized rollout hints in metadata requests. Tor reduces exposure of client network information to the metadata service. It does not guarantee the publisher serves the same signed metadata to everyone.

1. Verify release signatures against the owner-selected trust root. Verify the metadata purpose, release or catalog identity, channel, and bound artifact identifiers.
2. Check expiry against trusted time and verify monotonically persisted version or generation floors. An old valid signature is insufficient. The updater cannot invent trustworthy time or reset the accepted floor on ordinary retry.
3. Before accepting an online release, require evidence that its exact signed metadata is included in a public, append-only release history. Verify consistency with a retained checkpoint using independently trusted witnesses. Mirror agreement alone is not witness independence or proof of freshness. The witness policy, keys, thresholds, and recovery rules remain to be specified and validated.
4. Keep checking and activation separate. Fetching, verification, and a witness result do not grant install or device authority.

## Required evidence

Use bounded inert fixtures for no-Tor, redirect, malformed or oversized response, wrong signer, expired or rolled-back metadata, and inconsistent witnessed history. Observe that no direct update request is made on failure. Exercise the legitimate offline route separately. Before promoting the status, prove native microVM admission, Tor circuit and onion transport, authenticated reply delivery, durable rollback state across restart, and a verified public release in the same build.

References: [Tor Project Arti](https://arti.torproject.org/) and [The Update Framework specification](https://theupdateframework.github.io/specification/latest/). These inform the design; MRML does not claim conformance or a deployed witness service.
