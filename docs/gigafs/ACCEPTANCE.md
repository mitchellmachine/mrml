# Offline acceptance plan

[Design index](README.md) · **PLANNED**. The rows below are proposed
oracles for future synthetic tests. Use fabricated
principals, inert in-memory block arrays, public vectors, disposable test
keys and a deterministic scheduler. Exclude live volumes, privileged
operations, real credentials, exploit reproduction, guest deployment and
physical-device claims.

## Existing evidence

The [native namespace checkpoint](NAMESPACE_MODEL.md) covers the first
slice of Gate 1 using bounded in-memory entries and fabricated identities.

At [the original source revision reviewed](BOUNDARIES.md), the existing
MRML Windows release suites passed with [Oracle 6](../compiler/oracles/ORACLE-0006.md).
`org.mrml.library.crypto` passed 78 tests, including AES-128 vectors, RFC
5869 case one and ML-KEM-1024 vectors and round-trip checks.
`org.mrml.library.zstd-core` passed 32 tests including bounded decode and
the allocation-free target subset. These hosted results do not qualify a
new cipher, disk profile, native codec, production recovery or other target.

## Milestones and stop conditions

| Gate | Scope and exit evidence |
| --- | --- |
| 0. Review | Confirm [ownership](BOUNDARIES.md), record [claim review](REVIEW.md) for each candidate and resolve every applicable hold before implementation. No ABI or disk format freeze. |
| 1. Native model | Reuse Storage fixtures. Demonstrate object lifetime, bounded parser rejection, stable allocation, quota conservation, two-root recovery and no premature visibility at every interruption point. |
| 2. Authority | Use synthetic supervisor, endpoint, provider and block identities. Exercise withdrawal before and after every decision, including resident reads. Require complete cleanup receipts and no stale data release. |
| 3. Compatibility | Run table-driven decisions independently for Windows, Linux DAC, SELinux and explicit intersections. Compare with primary semantic references. Record unsupported behavior per operation. No implicit expansion of Doors. |
| 4. Optional profiles | Qualify XTS-AES-256 with separate authentication, each key path and interrupted rotation. Qualify Zstandard independently. Require a separate review and migration evidence for each future suite. Hold snapshots and sharing behind separate retention and deletion evidence. |
| 5. Review only | Record exact source, toolchain, target, vectors, limits, failures, peak scratch, bytes written, latency and recovery work. Require independent review before any later isolated integration proposal. No production authorization follows. |

For each case capture the decision, externally visible bytes, owner of each
allocation, before and after root identities, effective rights, audit outcome
and remaining handles. Vary one input at a time. A denial returns no data or
new authority and leaves the prior logical state intact. An uncertain commit
instead follows the recovery contract.

## Authorization cases

Unless stated otherwise the subject is an ordinary non-owner, all unrelated
gates allow and the exact capability is live. R and W denote the requested
read and write data bits. Use the [permission contracts](AUTHORIZATION.md).

| ID | Given and operation | Required result |
| --- | --- | --- |
| W1 | Same R request with absent, explicit null, empty and unknown DACL in turn | First two pass the DACL gate with distinct preserved states. Empty grants no R. Unknown fails validation. |
| W2 | Same SID has allow R then deny R, or deny R then allow R | First order grants R, reversed order denies R. Preserve order on rewrite. |
| W3 | Request R+W with allow R, deny W, allow W | Deny the entire request. A deny-only group can match the denial but never an allow. |
| W4 | Parent has an inherit-only file ACE with no propagation beyond one level | No grant on parent. Apply to eligible immediate file only. Respect a protected child list. |
| W5 | Valid allow followed by an unsupported conditional ACE | Refuse the descriptor before walking it. No shortcut on the first allow. |
| W6 | Matching success and failure audit flags on R. Repeat with DACL denial | Produce the corresponding audit outcomes. An audit ACE alone neither denies nor grants R. |
| W7 | Data writer edits DACL, sets arbitrary owner or reads SACL without privilege | Deny each. A scoped DACL editor still lacks SACL and arbitrary owner rights. |
| W8 | Windows allows R, but original open lacks `DELEGATE` | No [application read grant](../storage/APPLICATION_FILE_READ.md). A token cannot mint a capability. |
| L1 | Create 0666 with umask 0027 and no default ACL | Mode 0640. Search denial on any parent prevents creation. |
| L2 | Default ACL owner rwx, group r-x, other --- with requested 0666 and umask 0077 | Access mode 0640. Do not mask twice. A child directory also carries the default ACL. |
| L3 | Named user rw-, mask r--, other rw- | W denied. No fallback. Changing mode group bits to rw- changes mask and makes W effective if other gates allow. |
| L4 | Two matched groups separately grant R and W with mask rw- | A combined R+W check fails without one entry covering both. |
| L5 | Setgid directory GID 40, creator GID 20. Ordinary owner requests unrelated GID 99 | Child inherits 40. Deny change to 99 without membership or authorized privilege. |
| L6 | Sticky directory, caller owns neither directory nor victim, parent writable | Deny victim replacement. UID 0 alone confers no MRML grant. |
| S1 | DAC allows R, enforcing policy denies file read or directory search | Deny in all views, including an explicitly shared Windows view. |
| S2 | Policy assigns a new file type on create, or required transition cannot resolve | First commit contains the new label immediately. Second creates no name or object. |
| S3 | Old-context relabel permitted but new-context or filesystem association denied | Preserve old label and revision. Generic metadata write cannot substitute. |
| S4 | Policy reload invalidates a cached allow, or only label storage is available | Fail stale or unavailable. Require fresh enforcing decision before delivery. |
| X1 | Dual view has Windows R and Linux denial, missing mapping or ambiguous SID binding | Deny each. No synthetic UID or permissive fallback. |
| X2 | Same-volume rename loses destination authority at the commit fence | Old name, target, ACL, label and charges remain. No partially replaced target. |
| X3 | Hard link to a restricted file, snapshot open after revocation, or cross-export rename | Deny. A retained root or alias cannot revive authority. |
| X4 | Replace media or launch a sibling guest with the same package while reply is staged | Invalidate the old association. No bytes to either stale or replacement recipient. |

## Durability and protection cases

| ID | Synthetic boundary | Required result |
| --- | --- | --- |
| D1 | Stop after each data write, readback, metadata write and flush before replacement | Recover the predecessor. A complete but unpublished staging graph remains invisible. |
| D2 | Stop during replacement, after its flush or before acknowledgement | Fence and reopen. Select exactly one complete permitted state or quarantine. Never mix ACL, label, data or charges across roots. |
| D3 | Conflicting equal roots, nonadjacent valid roots, invalid pointers or rolled-back authenticated image | Refuse ordinary recovery. An older sole fallback below the freshness floor cannot be used. |
| D4 | Unknown required feature on the newest root, older reader sees a parseable predecessor | Reject mount. No version fallback, reformat or repair. |
| D5 | One byte over logical quota despite compression, physical reserve short by one block, or exhausted ID counter | Reject before publication. Release reservations. No ID wrap or premature reclamation. |
| D6 | Reader still pins a block removed from the live graph | Count once as retained. Reclaim only after the last reference and an authorized allocator commit. |
| K1 | Model an admitted XTS-AES-256 profile with independent data and tweak keys and separate extent, metadata and root authentication keys. Omit each authentication role in turn | Only the complete set passes key-role validation. XTS alone never suffices. |
| K2 | Equal XTS keys, role swapped, missing epoch, stale bundle or unknown suite | Reject before use. Recheck equality on recovery and import. |
| K3 | Credential B rewraps key E1. Retain header A and credential A | Record that A can still unlock E1, including subsequent E1 writes. Removing live A does not establish erasure. |
| K4 | Install E2, migrate one of two E1 extents and interrupt | Resume with both epochs using committed references. E1 cannot unlock the new E2 copy. Old E1 copies remain exposed through A. |
| K5 | Separate recovery header remains for E1, compromised backup for E2 | Report each epoch's weakest independently usable route. Do not inherit the live credential's strength for either. |
| K6 | Corrupt KEM envelope, change recipient, remove a slot or lose freshness state | No release. No weaker recovery branch. A valid KEM result alone confers no authority. |
| K7 | Change ciphertext, metadata length, logical offset, object ID, generation, label, codec or unit ordering | Authentication fails before decode or delivery. Verify zero decoder calls and cleared scratch. |
| K8 | Present a newer required suite to an old reader, lower the policy floor or alter an object's authenticated suite or epoch | Reject the unsupported volume or inconsistent record. Never retry with another suite, an older root or plaintext. |
| K9 | Model an authorized suite change. Interrupt before destination installation, after cutover and after one migrated batch | No early reference to the new keys. After cutover only the destination accepts writes. Resume from authenticated per-record bindings and retain source recovery until retirement. |
| Z1 | Compressible, incompressible and equal-allocation extents | Keep only an actual rounded saving. Raw and compressed data round-trip independently with exact byte and quota totals. |
| Z2 | Authenticated fixture exceeds window, output, block, sequence, step or memory limit by one | Stop within budget, no partial output. Repeat at each exact admitted boundary. |
| Z3 | Trailing frame, wrong checksum, unknown dictionary, truncated data or mixed secret and attacker input | Reject malformed frames. Exclude mixed input from compression before encoding. |

Require independent known-answer encryption and decryption vectors, mode
and tweak cases, empty and boundary-sized records, authenticated wrapping,
rotation and restore vectors for every proposed suite. Repeat on supported
architectures with and without acceleration. Include cross-implementation
interoperability, side-channel review and independent cryptanalysis. Keep
the profile disabled when evidence is missing.
