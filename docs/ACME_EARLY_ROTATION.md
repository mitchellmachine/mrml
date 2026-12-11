# Owner-authorized early certificate rotation

Let's Encrypt's default changes from 90 to 64 days on February 10, 2027.
The offline fixture verifies an active certificate from January 26 to April 26
and a candidate from February 10 to April 15. An actual parsed ARI window
makes the old certificate due on February 10. The previously verified
replacement still expires before the active certificate. ARI supplies a
renewal time recommendation. The authority to accept an earlier expiration
belongs to the owner. [Let's Encrypt transition](https://letsencrypt.org/2026/10/07/64-day-certs.html)
and [RFC 9773, section 4.2](https://www.rfc-editor.org/rfc/rfc9773.html#section-4.2).

## Why the current path refuses

- The hosted P-384 mode serves one immutable pre-issued identity. Its admitted
  operations support Gitd certificate lookup and use-only TLS signing. The
  hosted CA-issued candidate verifier currently expects RSA-3072 key material.
  The generic renewal executor is exported and tested. The hosted P-384
  service does not drive it.
- The administration codec accepts an owner authorization digest and forwards
  the bounded identity payload through the supplemental interface. The
  renewal executor does not receive a verified single-use grant. The Certd
  channel MAC authenticates a permitted caller and the durable-state MAC
  authenticates stored bytes. Neither carries the owner's approval of one
  shorter-lived replacement.
- The executor receives a caller-supplied time and numeric lease generation.
  The manager's staging method and the journal's recovery method have no
  admitted clock proof or authorization verifier. The current journal binds
  two schedules, the lease, route and prepared deployment. It has no record
  of the authorization, its expiry, or consumption under an authoritative
  lease generation. Reopening local files verifies their MAC and selected
  generation. That alone does not establish protection against rollback of
  the entire store.

## Required authorization and recovery contract

A separately admitted owner action must authorize one exact replacement. Bind
the identity, active generation and active certificate ID, leaf and deployment
digests, the directory and account generations, the replacement order and
verified chain, the proposed next identity and signing route, and the current
policy generation. Also bind a unique, durably reserved lease and grant
generation, the explicit approval to shorten expiration, and an authorization
deadline and minimum remaining validity. The grant must be authenticated by an
admitted owner authority and checked against current policy. A caller-supplied
digest or an issuer-suggested time cannot make a grant.

Use an admitted clock with a bounded UTC interval and rollback detection.
Verify that the candidate's start time is no later than the earliest plausible
current time. Check that its expiration is later than the latest plausible
current time by at least the policy's required usable lifetime, and that the
lease, grant and validation are still fresh. The certificate evidence must
verify the chain, exact name set, admitted leaf key, and the authorized ACME
order and profile. Verify those bindings again immediately before publication
and at recovery before any new activation.

Reserve and consume the grant and lease in the same authenticated durable
transaction that admits the candidate. Persist the full verification bindings,
authorization evidence and replay-resistant generation before publishing.
Require the executor, manager and journal's recovery path to use the same
validation decision. With missing or unavailable time, lease or authorization
evidence, keep the existing strict expiry gate. Keep the prior deployment
available through candidate tests and verified commit. After uncertain
activation, reconcile the exact authoritative deployment before making any
change. Expired approval may allow reconciliation of an already-active
generation with exact evidence. It cannot authorize a new activation.

Before admitting such a path, qualify the 64-day case with a real scoped
authorization and negative cases for stale time, insufficient lifetime,
different order, chain, leaf, identity or policy, lease replay across restart,
and interruption around publication and commit. The current offline test
qualifies default refusal with a parsed ARI window and verifies restart
preservation. Approving a positive path requires the missing authorities and
durable evidence. Public startup remains gated.
