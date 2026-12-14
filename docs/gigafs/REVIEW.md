# Design decisions and Canadian clearance checklist

[Design index](README.md) · Maintainer review record · 2026-12-14

Patent review: **TRIGGERED**. Storage publication and sharing, compatibility
policy composition, key management, authenticated extents and compression
require review under the [Canadian review policy](../patents/README.md).
[Review log](../patents/REVIEW_LOG.md). This proposal authorizes no new
mechanism. No patent search, claim chart, grant verification, legal opinion
or freedom-to-operate determination has been completed for GigaFS.

## Provenance and decisions

Apple's public [About Apple File System](https://developer.apple.com/documentation/foundation/about-apple-file-system)
describes user outcomes including safe saves, sparse files, snapshots,
clones and shared space. Those outcomes motivate questions about consistency,
capacity and restore. The design starts from [MRML's own interfaces](BOUNDARIES.md)
and [native storage goals](../ARCHITECTURE.md#native-storage-direction).
No Apple code, patent implementation text, on-disk structures, algorithms
or format definitions are design inputs.

Use [Microsoft, Linux and upstream SELinux references](AUTHORIZATION.md)
for observable semantics. Use the [cipher authors, NIST publications and
RFCs](PROTECTION.md) for parameter and profile constraints. Treat the
cryptsetup warning there only as a comparison of key-retention outcomes.
Keep proofs, test vectors, source licenses and patent permissions distinct.

| Decision and reason for hold | Claim-level comparison required | Conservative scope while open |
| --- | --- | --- |
| Durable create, rename and safe save | Compare staged disjoint updates, descriptor binding, allocation, ordered barriers, root selection, receipt and freshness coupling as one sequence. | Document existing MRML behavior and model old-or-new outcomes only. Defer new publication mechanisms. |
| Snapshot, clone and sparse-file retention | Examine root retention, range sharing, reference tracking, writable divergence, hole handling and space reclamation. | Keep existing recovery roots private. Evaluate explicit fully charged copies after separate approval. No user snapshots or shared clones. |
| Space sharing and quotas | Compare cross-volume pools, dynamic reservations, attribution and pinned-block accounting. | Fixed capacity per volume, bounded reservations, no shared pool. Hold new accounting implementation. |
| Authorization profiles | Compare protected descriptor storage, principal mapping, cross-profile policy evaluation, revocation and inheritance propagation. | Native-only model. Reject foreign and mixed exports until semantics and mechanism are reviewed. |
| Encryption and recovery | Review the initial XTS-AES-256 design, tweak mapping, separate authentication of extents, metadata and roots, key wrapping, KEM route, suite and epoch migration, hardware path and rollback binding individually and together. | Hold implementation until resolved. Require fresh review for each future suite. No downgrade to an unapproved suite or plaintext. |
| Zstandard | Compare encoder decisions, compressed extent selection, resource controls and interaction with encryption, integrity and space accounting. | Raw extents only where expressly permitted. No dictionaries, deduplication or codec admission by default. |

These alternatives narrow the question for review. None is a finding of
non-overlap. If a candidate cannot be confidently distinguished from a
material limitation, defer the candidate or record a separately reviewed
alternative. A feature name, a standard, independent implementation, open
source, a public description or a search miss cannot grant clearance.

## Required record for each decision

Use CIPO's [Canadian Patents Database guidance](https://ised-isde.canada.ca/site/canadian-intellectual-property-office/en/patents/patent-applications-examination-and-patents/canadian-patents-database-help/canadian-patents-database-help-general-information)
and [search help](https://ised-isde.canada.ca/site/canadian-intellectual-property-office/en/patents/patent-applications-examination-and-patents/canadian-patents-database-help/canadian-patents-database-help-search).
These references describe research tools. They do not establish the status
of a particular right.

- [ ] Identify decision owner, revision, intended Canadian activities,
  data flow, state transitions, interfaces and specific candidate mechanism.
  Record the problem and smaller alternative.
- [ ] Record search date, CIPO coverage and availability, English and French
  terms, synonyms, classifications, applicants, priority families, exclusions
  and search limitations. Include combinations and third-party claims.
- [ ] For each Canadian application or grant record number, authoritative
  source, dates, current claim version and relevant independent and dependent
  claims. Chart each required limitation against a concrete step or omission,
  with source path and evidence. Mark unknowns explicitly.
- [ ] Verify ownership, prosecution, grant, amendments, re-examination,
  term, adjustments, fees, lapse, reinstatement, expiry and cancellation
  against current Canadian records. Distinguish pending and granted scope.
  Record status, search confidence, technical overlap and legal status
  confidence separately. A foreign family member cannot settle Canadian status.
- [ ] If relying on a grant of permission, verify claims, version, territory,
  beneficiaries, permitted activities, royalty terms, reciprocity, defensive
  suspension, termination, downstream rights, notices and CC0 compatibility.
- [ ] Record qualified review, decision, residual uncertainty, review date,
  expiry and triggers for renewed review in the [review log](../patents/REVIEW_LOG.md).
  Reopen on design, claim, ownership, status, version or jurisdiction changes.
  Keep new mechanisms on hold until resolved. Expansion beyond Canada follows
  the project's separate policy-amendment requirement.

Current status for every row is **UNKNOWN**. Search confidence and legal
status confidence are unassessed. Technical overlap is unresolved. This
record does not alter any earlier MRML review or authorize distribution.
