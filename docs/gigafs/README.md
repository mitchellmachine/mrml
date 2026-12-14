# GigaFS

**PLANNED · native namespace model available.** GigaFS is the proposed
first-party native filesystem for MRML. A file keeps its identity across a
rename. A caller still needs a live capability for the operation, even if the Windows ACL or
Linux mode would allow it. Descriptors, ACLs and security contexts travel
with the object in the same durable change as its contents.

Start with one volume, one writer and bounded files and directories. Keep
the [native storage direction](../ARCHITECTURE.md#native-storage-direction)
and [storage dependency order](../storage/STORAGE_AND_OPTICAL.md). This
packet defines requirements and acceptance gates. It allocates no interface
numbers, feature bits, disk layout or release milestone.

| Review question | Decision record |
| --- | --- |
| Who admits a caller and owns a mount or a commit? | [Existing boundaries and proposed calls](BOUNDARIES.md) |
| What survives power loss, and who pays for space? | [Storage and recovery](STORAGE.md) |
| Which permission checks apply to this operation? | [Windows, Linux and SELinux](AUTHORIZATION.md) |
| What does a stolen disk reveal? How are keys changed? | [Native encryption and compression profiles](PROTECTION.md) |
| How would we know a design is ready? | [Offline acceptance cases](ACCEPTANCE.md) |
| What may proceed to implementation? | [Provenance and Canadian review holds](REVIEW.md) |

The [native namespace checkpoint](NAMESPACE_MODEL.md) exercises bounded file
entries and stable identity in a single synthetic volume.

## Scope and sequencing

1. Model object lookup, private reads, bounded creation and mutation, space
   reservation, durable publication and recovery against synthetic media.
   Require integrity checks even in this small model.
2. Add each authorization profile separately. A native-only volume makes no
   Windows or Linux promise. A volume requiring an unavailable profile stays
   closed. No caller may strip policy by selecting a simpler view.
3. Target XTS-AES-256 for the first encrypted volumes. Require separate
   keyed authentication for extents, metadata and roots. Permit future
   suites only after review, versioned admission and recovery testing.
   Qualify selectable per-dataset Zstandard independently. A requested
   protection profile becomes mandatory for that dataset or volume.
   There is no plaintext downgrade.
4. Retain capability-controlled snapshots as a native v1 goal. A recovery
   root alone does not implement a snapshot. Hold user snapshots, shared
   clones and pooled space until their own review and accounting gates pass.

Compatibility covers authorization and future Doors ABI behavior. Reading
or producing APFS, NTFS and ext4 volumes, importing their structures, host
path passthrough, transparent guest kernel support, deduplication and
replication are outside this design. Existing deployment, boot and optical
formats keep their own contracts. Mounted guest support,
hardware durability, cryptographic validation and patent clearance remain separate gates.

## Complexity budget

Under the [Engineering Constitution](../ENGINEERING_CONSTITUTION.md), the
score covers the full proposed design, including optional profiles.

```text
Complexity impact: HIGH
TCB impact: MEDIUM
New parser boundary: YES
New authority model: NO
New persistent state: YES
External dependency: NO
Failure isolated: PARTIAL
Existing-object reuse: HIGH
```

New security records, codec inputs and key envelopes require bounded
parsers. A faulty policy decision or persistence service can affect all
objects in its granted volume. Isolate per volume where practical and
withhold the profile if the boundary cannot be enforced. Keep the kernel
unchanged. Reuse Storage's identity, authority, transaction and recovery
machinery and require first-party Rust behind the existing service model.
One serialized writer buys a small recovery model at a possible throughput
cost. Measure before introducing parallel writers.

Patent review: **TRIGGERED** for the proposed storage, authorization,
protection and sharing mechanisms. [Review log](../patents/REVIEW_LOG.md)
