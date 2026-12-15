# Volume protection and extent compression

[Design index](README.md) · **PLANNED**. These are requirements for
independent review. No cipher suite, wire format or implementation is
approved. A mandatory profile with no admitted implementation prevents
creation, unlock and ordinary mounting. Report the missing requirement.

## Initial encrypted-volume design

**Select XTS-AES-256 for storage confidentiality.** XTS alone provides
no authentication. Require independently keyed authentication of encrypted
extents, metadata and committed roots, with distinct keys for each of those
roles and neither XTS key reused. The authentication construction, tag
limits and complete suite still need review before implementation.

[FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) defines AES keys of
128, 192 or 256 bits. [SP 800-38E](https://csrc.nist.gov/pubs/sp/800/38/e/final)
and [CMVP implementation guidance C.I](https://csrc.nist.gov/CSRC/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf)
inform the design. Generate or establish a 256-bit data key and an
independent 256-bit tweak key. Check explicitly for equality before every
activation, including import and recovery. Reject equal components.

Each unit uses one pair. The two AES-256 keys contain 512 bits of combined
key material. This does not imply 512-bit security. Keep distinct
pairs for separate protection domains and overlapping migration epochs.
Bound the number of live slots. Refuse rotation without space for the new
epoch. Never evict a still-referenced pair.

Require fixed whole aligned data units within the standard's size bound
of 2^20 AES blocks per unit. Bind each tweak input to an unambiguous unit
number in the pair's domain. Reject collisions between distinct units,
overflow and ambiguous remaps. Re-encrypt relocations for the new address.
XTS can reveal repeated content at a rewritten unit. It provides no
authentication, freshness or protection for arbitrary messages.

## Adding a suite

A suite version identifies the complete combination of encryption,
authentication, key roles, unit addressing, limits and encoding rules.
Never change the meaning of an existing identifier. A new cipher requires
a new reviewed suite and explicit owner admission. A key length or a
provider announcement cannot select a suite.

| Authenticated binding | Reader and writer requirements |
| --- | --- |
| Volume and bundle | Bind format version, required reader version, permitted suite IDs and versions, active write suite, policy generation and key epochs to the selected root. Require the owner's current minimum versions and allowlist as well. |
| Object and extent | Bind object ID and revision, domain, suite ID, suite version and key epoch to each protected record. Verify against the parent reference and bundle. Reject conflicting bindings before decoding. |
| Migration | Authorize a bounded source and destination suite pair and their epochs. Keep the old suite readable only while explicitly permitted. Every new write uses the selected destination after cutover. |

An older reader must reject a volume requiring an unknown version or suite,
even during a mixed-epoch migration. A missing implementation, invalid tag
or unmet policy minimum stops the operation. Never retry with an older
suite, a different key, a previous root or plaintext. Use the
[rotation protocol](#credential-change-rotation-and-rollback) for a suite
change and prove recovery at every transition.

Before admitting any suite, review full-round classical and quantum
analyses, related-key and related-tweak limits, data-volume bounds,
authentication and replay guarantees, key generation and wrapping,
relocation and rewrite safety, partial units, side channels, portability,
independent vectors and [Canadian claims](REVIEW.md). Record a decision
per target and version. Leave unresolved choices closed.

## What a stolen disk reveals

Target offline theft of locked media without usable keys or recovery
credentials. Protect payloads, names, ACLs, labels, indexes and accounting
metadata. Minimize public bootstrap information to bounded identification
and unlock parameters, and authenticate it before trusting it. Capacity,
layout hints, access patterns, update timing, ciphertext lengths and changes
may remain visible. No protection against an unlocked compromised service,
a malicious hosted hypervisor, captured keys, compromised recovery copies
or destruction of all replicas. A stronger bulk cipher cannot fix a weaker
unlock route.

## Key custody and recovery

1. **Establish.** Use an owner-controlled key service with approved entropy,
   fresh independent bulk keys per volume, domain and epoch, and separate
   roles for data, tweak, extent authentication, metadata authentication,
   root authentication and wrapping. Never expand a low-entropy seed to
   claim more entropy. For auxiliary keys consider a reviewed
   [SP 800-108 Rev. 1](https://csrc.nist.gov/pubs/sp/800/108/r1/upd1/final)
   or [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html) profile with
   distinct purpose labels and unambiguous version, volume, domain, role,
   suite and epoch context. Neither is a password-hardening scheme.
2. **Bind.** Authenticate the entire versioned bundle including volume
   identity, domain membership, role labels, slot count and identities,
   permitted operations, algorithms, epochs, recipient identifiers,
   active and retiring states, bundle generation and minimum reader and
   policy versions. Bind the selected bundle to the committed root. Reject
   duplicates, omitted mandatory roles, mismatched labels, unknown required
   algorithms, stale versions and downgrade attempts. A disk cannot set its
   own minimum acceptable policy.
3. **Unlock.** The initial local route uses a separately protected
   high-entropy symmetric key-encryption key and authenticated wrapping
   such as AES-KWP under [SP 800-38F](https://csrc.nist.gov/pubs/sp/800/38/f/final).
   Include context inside the protected envelope and compare to independent
   expectations. Authenticate the whole slot directory against removal or
   substitution. A wrapping primitive alone cannot bind external metadata.
   Require every enabled route to meet the reviewed policy minimum.
   No unattended plaintext backup, default credential or direct
   password-derived bulk key.
4. **Recover.** Offer a separately authorized offline owner recovery route.
   An optional recipient profile may use ML-KEM-1024 under
   [FIPS 203 and current errata](https://csrc.nist.gov/pubs/fips/203/final)
   to establish a secret for a reviewed key-wrapping protocol. Authenticate
   recipient identity, public key, encapsulation, suite and volume context.
   Require authenticated unwrap and owner policy even after decapsulation.
   A KEM neither encrypts disk blocks nor signs a grant. Hold this route
   pending protocol review, with no bespoke hybrid combiner or weaker
   automatic fallback. Test recovery before depending on it.
5. **Use.** Separate unlock, key use, recovery, rotation and export grants.
   Supply scoped operations through opaque handles. Restrict plaintext
   buffers, exclude secrets from dumps and logs, quiesce mappings and erase
   temporary secrets on error, lock, revocation and teardown. Withhold use
   where custody or isolation cannot be established.

## Credential change, rotation and rollback

Rewrapping changes the credential protecting an unchanged key. Someone
holding an old header and its credential may still recover that key and
read later ciphertext under it. The upstream
[cryptsetup header-backup warning](https://kernel.googlesource.com/pub/scm/utils/cryptsetup/cryptsetup/+/refs/heads/master/man/cryptsetup-luksHeaderBackup.8.adoc)
illustrates this distinction. It is a comparison only. No LUKS integration
is proposed.

To rotate a key or change suites, qualify the destination reader, writer
and recovery path. Durably install and read back the authenticated new
bundle and recovery material **before** any root can reference that epoch.
Switch new writes and the minimum reader requirement in one authorized
transaction. Authenticate each source record and re-encrypt bounded batches
into new allocations. Commit each batch's suite and key references,
authentication records, charges and progress together. Resume from validated
references after interruption, checking the source generation again.
Retain both sets of keys and recovery support until every required root,
backup, reader and protected extent has migrated or been explicitly retired.
Stop on missing keys, policy conflicts, mismatched progress or inadequate
space. Never write plaintext as a migration step.

For each retained epoch inventory every independently usable local,
recovery, backup and historical header route. Record the weakest route,
including credential entropy, wrapper, recipient key, custody and compromise
state. An unknown route prevents a strength claim. A fresh epoch protects
newly encrypted copies only. Older copies remain exposed to old keys.
Removal of a live slot alone provides no evidence of cryptographic erasure.

Authenticate roots, bundle versions and policy floors against a separately
trusted, owner-controlled persistent freshness record bound to volume,
incarnation, generation and digest. Require a reviewed crash protocol
across that record and [root publication](STORAGE.md). Without it, a valid
older image can replay. Make no rollback-resistance claim. Refuse ordinary
mounts requiring freshness if the record is missing, inconsistent or behind.
Old software must reject unknown suites even if it can decode another slot.

## Compression and authenticated I/O

Zstandard is a native per-dataset choice, off by default. Permit only data
with a common trust domain and an accepted length-disclosure policy.
Exclude mixed attacker-controlled and secret input, including shared
compression histories and observable adaptive writes. Keep security records,
keys and control metadata out of compression. No dictionaries, cross-extent
history, deduplication or content sharing. A policy change must account for
already stored lengths and old copies.

| Proposed offline profile limit | Rule |
| --- | --- |
| Logical extent and decoded output | 1 to 65,536 bytes, exact declared size. Empty files and holes need no frame. |
| Encoded bytes before padding | At most 65,536. One complete [RFC 8878](https://www.rfc-editor.org/rfc/rfc8878.html) frame or explicitly raw. No trailing, concatenated, skippable or dictionary frames. |
| Window and structure | At most 65,536 bytes of history, 16 blocks and 65,536 decoded sequences per extent. Require declared content size. |
| Working memory | 1 MiB private total per operation including input, output, tables and scratch. Bound active slots by the caller's memory budget. |
| Work | At most 1,048,576 metered steps per extent per direction. Charge each input or output byte, table entry, symbol, match probe and copy iteration. Bound all loops and scheduling time independently. |

These initial limits are test hypotheses. Require proof of metering before
codec admission. An encoder may abandon an over-budget candidate and retain
raw data under the same protection policy. A failed decode never becomes raw.

**Write.** Reserve for raw storage. Compress a single extent before encryption.
Keep compressed bytes only if the complete rounded protected allocation
shrinks after framing, tags and padding. Otherwise record raw. Protect the
padded units, then authenticate ciphertext and metadata with independent
keys. Cover volume, domain, object and revision, logical offset, physical
unit, lengths, codec parameters, security revision, record type, transaction
generation, suite, key epoch and ordering. Protect index and root records
as well. Replay of a formerly valid extent must fail against the selected
root's expected version. Commit the full set and both [quota charges](STORAGE.md)
together.

**Read.** Bound the outer envelope using trusted limits. Authenticate the
root, expected record context, complete ciphertext and relevant metadata
before decryption, semantic decoding, decompression or exposure. Reject
unknown profiles and inconsistent sizes. Decrypt privately, validate padding,
then decode only the authenticated codec with exact output and input
consumption. Check any declared frame checksum. Recheck authority before
release. On failure clear staging and return no partial data. Every dataset
using this compressed profile requires keyed authentication, including when
encryption is disabled. Plain checksums are insufficient.

## Optional future research

Wider keys are outside the initial release criteria. Threefish-512 and
Threefish-1024 use key and block widths of 512 and 1,024 bits respectively
and a 128-bit tweak. Kalyna under DSTU 7624:2014 offers a 512-bit key
with 256- or 512-bit blocks. See the authors' [Skein v1.3, section 3.3](https://www.schneier.com/wp-content/uploads/2008/10/skein.pdf)
and the designers' [Kalyna paper, Table 1](https://opencryptology.org/2015/650).
Neither specification establishes an authenticated disk suite. Any future
candidate needs its own mode review and the same admission process.
Do not transplant XTS-AES rules to other ciphers.

Key width and idealized search estimates cannot establish effective
quantum security. [NIST's post-quantum FAQ](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs)
continues to allow AES-256 under current knowledge. No claim of quantum
immunity, FIPS validation or production security follows for GigaFS.

## Reuse inventory

[Crypto exports](../../packages/libraries/crypto/src/lib.rs) include
[AES-128 operations](../../packages/libraries/crypto/src/aes_gcm.rs),
[HMAC-SHA-256](../../packages/libraries/crypto/src/hmac.rs) and secret erasure.
[HKDF](../../packages/libraries/crypto/src/hkdf.rs) and
[ML-KEM](../../packages/libraries/crypto/src/ml_kem.rs) require the runtime
feature. Check [target selection](../../packages/libraries/crypto/mrml.toml)
before proposing native reuse. No XTS-AES-256 implementation, approved
bundle format or wrapping service follows from these exports.

[Zstandard core](../../packages/libraries/zstd-core/src/lib.rs) provides
`inspect_frame` and allocation-free `decode_into` for raw and run-length
blocks. That path rejects entropy-coded blocks and skips checksum bytes.
Host-gated `decode_bounded` and `encode_http` and the
[decompression service](../../packages/libraries/zstd/src/lib.rs) offer
reuse candidates. Native entropy decoding, bounded storage encoding,
checksum enforcement, work metering and protected extent integration need
their own evidence. See [offline gates](ACCEPTANCE.md).

### Raw-frame target compilation

On commit `6d619ca5ec0bea42a19128635fe0c67b439c28e0`, the pinned
[Oracle 6 r2 compiler](../compiler/oracles/ORACLE-0006.md) compiled
the allocation-free [Zstandard library](../../packages/libraries/zstd-core/src/lib.rs)
and a separate decode-only consumer for each target below. Both consumers
embedded the 17-byte, checksum-free stock libzstd 1.5.7 raw frame from
`decodes_stock_libzstd_1_5_7_raw_frame` and supplied eight bytes of
caller scratch. The builds used neither hosted runtime features nor
host libzstd.

| Compiler target | Compile-only result |
| --- | --- |
| `x86_64-unknown-none` | Target-matched Rust library archive and standalone ELF64 x86-64 relocatable consumer object. No installed Gigakernel image was produced. |
| `x86_64-unknown-uefi` | Target-matched Rust library archive and x86-64 COFF consumer object. No EFI binary was linked. |

Object inspection found the consumer entry and its reference to
`decode_into`. This check established no final-image linkage, boot,
execution, native Storage access, checksum verification, or compatibility
with entropy-coded compressed blocks. The hosted raw-frame selector was
outside this compile-only check.

A later linkage check needs a reviewed entry point, target-matched library
and linker inputs for the intended final image. Any Storage integration
also needs an admitted owner to furnish bounded input and scratch with an
explicit lifetime. The [namespace adapter boundary](NAMESPACE_MODEL.md)
describes the separate ownership requirement.
