# Permission contracts

[Design index](README.md) ┬╖ **PLANNED**. These are acceptance rules for
explicit compatibility profiles. They describe a subset. Deny any operation
whose complete semantics cannot be decided.

## One decision at the Storage boundary

An export fixes the allowed personality, namespace, trusted identity source,
map revision, mandatory policies and rights ceiling. Each object records its
required profiles. A caller cannot select a weaker profile or manufacture
credentials in a guest packet. Storage accepts only authenticated subject
state tied to the current principal, endpoint and policy generation.

Require a current capability **and** an admitted mount and export **and**
all required discretionary and mandatory decisions. Include every involved
directory and object. A native client must meet the same object constraints.
In particular, a Windows allow cannot manufacture the exact-file `READ` and
`DELEGATE` that [Storage requires for application reads](../storage/APPLICATION_FILE_READ.md).
A permission lookup, read of security metadata, data read, append, overwrite,
truncate, map, execute, delete and delegate are distinct requests. Hold
unsupported operations closed. Never round a narrow right up to a broad one.

Store each complete typed record alongside a security revision. Preserve
other profiles byte-for-byte on a permitted single-profile edit. Use the
[publication fence](STORAGE.md) for data, namespace, inheritance, owner,
label, ACLs, revision and audit intent. If another profile also needs a change,
require one approved joint transaction or refuse the operation.

| Situation | Decision |
| --- | --- |
| Native-only object offered through Windows or Linux | Deny until an explicitly authorized policy assignment installs a complete record. |
| Windows object reached by Linux, or the reverse | Deny by default. No mode synthesis, SID hashing or ACL translation. |
| Explicit dual export | Require both authenticated identities for the same principal, both full records and both decisions on the same operation, plus any required SELinux decision. No equivalent operation means deny. |
| Unknown, many-to-one, expired or unmappable required identity | Deny. Never substitute anonymous, Everyone, UID 0 or an overflow ID. A valid stored SID may be compared directly without a display name. |
| Changed ACL, policy, map, mount, object revision or endpoint | Fail stale and require fresh authorization, including cached reads. No grandfathered access through an old file descriptor. |
| Administrative request | Require the specific delegated MRML operation and the profile privilege. Scope to objects, recipient, expiry and generation. No implied power from administrator membership, root, recovery shell or first-party status. |

## Windows and NTFS permission semantics through Doors

Persist owner and primary group SIDs, descriptor revision and control bits,
DACL and SACL presence, nullness, order and complete ACE fields. Preserve
explicit and inherited provenance. Validate lengths, masks, trustee SIDs,
flags and supported object types before evaluation. Unknown, malformed or
unsupported ACEs anywhere in a required descriptor block use, including
when a preceding allow could otherwise terminate evaluation. Preserve opaque
bytes only in separately authorized quarantine. Never treat parse failure
as a missing DACL.

| Resolved descriptor state | Ordinary discretionary result |
| --- | --- |
| DACL absent, presence bit clear | No restriction from this DACL. Retain the absence bit. |
| DACL present with null pointer | No restriction from this DACL. Retain explicit null. |
| DACL present with zero ACEs | Grants no ordinary rights. |
| Missing record, unknown state or invalid ACL | Deny and record a validation failure. |

An omitted descriptor at create time requires a complete defaulting decision
before it becomes any of these states. Use the authorized creator token,
explicit descriptor, parent inheritance, protection flags and token default
DACL as applicable. Never infer unrestricted access from omitted input.
Require explicit policy approval for an unrestricted result.

1. Map generic rights to the requested file or directory type. Use the
   effective token including user, enabled groups and deny-only groups.
   Disabled groups contribute nothing. Deny-only groups can match denies
   only. Reject unsupported token restrictions, object-specific conditions,
   mandatory integrity ACEs and maximum-access requests until modeled.
2. Resolve applicable owner rights separately. For the supported ordinary
   owner case account for implicit `READ_CONTROL` and `WRITE_DAC`. Do not
   infer data access. Hold owner-rights overrides and exceptional privilege
   paths closed unless fully handled.
3. For remaining requested bits walk applicable ACEs in stored order.
   Skip inherit-only entries for the object itself. A matching deny that
   intersects remaining bits fails. A matching allow removes granted bits.
   Stop when none remain. Any unmet bit at the end fails. Do not sort an
   existing ACL or apply a global deny pass.
4. On creation distinguish object and container inheritance, inherit-only,
   no-propagate, creator substitutions and protected lists. Build explicit
   entries before inherited ones in preferred order, preserving ancestor
   levels. Handle DACL and SACL independently. Refuse propagation changes
   unless every affected descendant can receive the correct update within
   the authorized transaction.
5. Require `WRITE_DAC` for DACL edits, `WRITE_OWNER` and a permitted target
   SID for ordinary ownership changes. Taking ownership and restoring an
   arbitrary owner require distinct enabled privilege paths. Withhold
   backup, restore and take-ownership shortcuts initially. Require
   `ACCESS_SYSTEM_SECURITY` obtained with enabled `SeSecurityPrivilege`
   for SACL access. Never use this privilege as permission to read data.
6. Match audit ACE trustee, requested mask, success or failure flags and
   effective audit policy. SACL auditing grants no access. Keep mandatory
   MRML audit independent of discretionary audit configuration.

Primary references from Microsoft cover [access checks](https://learn.microsoft.com/en-us/windows/win32/secauthz/how-dacls-control-access-to-an-object),
[SID attributes](https://learn.microsoft.com/en-us/windows/win32/secauthz/sid-attributes-in-an-access-token),
[ACL roles](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control-lists),
[DACL presence](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-getsecuritydescriptordacl),
[descriptor controls](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-control),
[null and empty lists](https://learn.microsoft.com/en-us/windows/win32/secauthz/null-dacls-and-empty-dacls),
[ordering](https://learn.microsoft.com/en-us/windows/win32/secauthz/order-of-aces-in-a-dacl),
[inheritance](https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-inheritance-rules),
[file rights](https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights),
[standard rights](https://learn.microsoft.com/en-us/windows/win32/secauthz/standard-access-rights),
[ownership](https://learn.microsoft.com/en-us/windows/win32/secauthz/owner-of-a-new-object),
[privileges](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
and [SACL access](https://learn.microsoft.com/en-us/windows/win32/secauthz/sacl-access-right).

## Linux discretionary access

Preserve filesystem UID and GID in an identified namespace, mode including
special bits, access ACL and optional directory default ACL. Map the subject's
filesystem IDs and supplementary groups through the admitted namespace and
mount mapping. Require representability in both directions.

- Without an extended ACL, choose owner, matching group or other in that
  order. With an ACL, validate unique qualifiers, one owner, owning group
  and other entry, and a mask whenever named entries exist.
- Test the owner entry first, then an exact named user limited by the mask.
  Otherwise test matching owning and named groups. At least one matching
  group entry must cover the requested set within the mask. A matched class
  that fails cannot fall through to other. Use other only for no match.
  The mask never clips owner or other.
- Mode group bits reflect the mask when present, otherwise the owning group.
  `chmod` updates corresponding entries and mask together, preserving named
  entries. Require owner or separately authorized equivalent privilege.
  Check directory search on traversal and write plus search for changes.
  Apply sticky-directory ownership rules to removal and replacement.
- With no default ACL, start from requested permission bits masked by the
  complement of umask. With a default ACL, derive the access ACL from it,
  limiting corresponding entries by requested mode without a second umask.
  A child directory also inherits the default ACL for its own children.
- Set creator ownership and use the parent's GID for a setgid parent under
  the selected Linux rules, propagating setgid to new directories. Otherwise
  use the creating filesystem GID for the initial profile. An ordinary
  owner may change group only to an eligible group. Changing UID requires
  explicit privileged authorization. Apply Linux set-ID and file capability
  clearing rules on ownership and content changes atomically. Deny if these
  effects cannot be represented. No set-ID execution or file capabilities
  in the initial profile.

See Linux [ACL evaluation](https://man7.org/linux/man-pages/man5/acl.5.html),
[umask](https://man7.org/linux/man-pages/man2/umask.2.html),
[open](https://man7.org/linux/man-pages/man2/open.2.html),
[chmod](https://man7.org/linux/man-pages/man2/chmod.2.html),
[chown](https://man7.org/linux/man-pages/man2/chown.2.html),
[path resolution](https://man7.org/linux/man-pages/man7/path_resolution.7.html)
and [kernel ID mapping](https://docs.kernel.org/filesystems/idmappings.html).

## SELinux enforcement

Persist the full validated security context, including range when applicable,
with the object. Expose `security.selinux` only through mediated operations.
Never persist a transient policy-local SID as the portable context. Label
storage alone provides no enforcement.

Require a trusted enforcing policy decision for the current subject context,
object context, class and requested permission set at the selected policy
revision. Check directories and targets separately. Bind cached decisions to
all inputs. On reload invalidate old decisions and revalidate contexts.
An unavailable policy, permissive-only evaluator, unknown context or missing
required label blocks ordinary access, including native and Windows views.

For creation, resolve the authorized filesystem and parent contexts. Ask
policy for the create transition using subject, parent, class and name where
required. Honor a requested create context only with policy approval.
Check parent search and add-name, child create and filesystem association
before publishing anything. Policy defaults for unlabeled media or file
context rules for provisioning and restore must be explicit. A pathname
match cannot overwrite a live label or replace a create decision.

Relabel requires a scoped MRML right plus policy authorization from the old
context and to the new one and permission to associate it with the filesystem.
Validate all constraints before commit. Deleting the attribute, writing a
generic extended attribute or renaming a file cannot bypass those checks.

See upstream [object classes and permissions](https://github.com/SELinuxProject/selinux-notebook/blob/main/src/object_classes_permissions.md),
[policy decisions and transitions](https://man7.org/linux/man-pages/man3/security_compute_create.3.html),
[create context](https://man7.org/linux/man-pages/man3/setfscreatecon.3.html),
[file context defaults](https://man7.org/linux/man-pages/man5/selabel_file.5.html)
and [file contexts](https://man7.org/linux/man-pages/man3/setfilecon.3.html).

## Namespace and audit

- **Rename** requires authorization for source removal, destination insertion,
  moved object, both parents and any replacement. Check sticky restrictions,
  Windows delete or parent delete-child rules, share constraints and policy
  hooks. Preserve identity and security metadata. Refuse cross-volume,
  cross-policy, ambiguous inheritance or unsupported replacement behavior.
- **Hard links** are initially refused. Future same-domain file links need
  source link authority and destination creation checks. Every alias must
  resolve to one security revision, with atomic link accounting and no
  inheritance reset. Never create directory links or cross-domain aliases.
- **Snapshots** require a separate create, read, export or restore grant.
  Apply historical object restrictions and current export, revocation and
  policy constraints together. If current restrictions cannot be resolved,
  deny. Restore revalidates ownership, labels, quotas and key epochs.
- **Audit** records a bounded event with principal, recipient, opaque object
  IDs, operation, granted or denied mask, policy and mount revisions, request
  ID, outcome and reason. Omit file bytes, secrets and unnecessary names.
  Restrict inspection separately. Reserve mandatory audit capacity before
  access. Bind a mutation's audit intent to the root and reconcile pending
  outcomes after recovery. If required recording fails, withhold success,
  report audit failure and keep denials denied.

## Synthetic metadata lookup

The [hosted profile inventory example](../../packages/services/storage/examples/gigafs_profile_inventory.rs)
uses the in-memory namespace to look up a stable ID within a caller-selected
view. `lookup_profile_metadata_in_view` checks the binding before calling the
provider with the exact ID. The example provider queries a fixed caller-owned
array. The view root has no binding within its own view.
The caller distinguishes an unavailable binding from a visible binding with
no record. A rename preserves the same record, and a same-name sibling
outside the view contributes no result.

The example returns recorded POSIX fields, opaque Windows-style ACL bytes
and SELinux label bytes separately. Its terminal output uses fixed profile
labels and never prints the trustee, security context, or native name.
The published Storage model has no complete native ACL record or admitted
profile-metadata read operation. These fabricated fields establish no
translation, policy evaluation, or authorization. A real Storage owner
would still need to bind a read to the authorized view and security revision
before disclosing metadata.

### Proposed POSIX ACL inspection

The [current profile API](../../packages/services/storage/src/directory/gigafs_profile.rs)
has one POSIX UID, GID and mode field plus independent borrowed Windows ACL
and SELinux byte fields. Use those fields for their original meanings.
An external caller that requests POSIX ACL detail today can report
“POSIX ACL inspection unsupported by this interface” once for the request,
independently of object lookup. Keep existing rows as presence summaries.
An omitted field or missing record supplies no evidence about the presence
of a native ACL. A hidden binding gets its ordinary unavailable result.

| Source observation | Lossless inspection | Unsupported inference |
| --- | --- | --- |
| POSIX UID, GID and mode | Record the values including special mode bits, scoped to the owner's identity domain. | Mode cannot recover named entries, a distinct mask, default ACLs or their history. |
| POSIX access ACL, including one derived from a parent default ACL | Preserve its observed entries, including qualifiers and the mask, as the child's access ACL. | The resulting entries alone cannot distinguish inheritance from an explicit setting or recover the source ACL. |
| POSIX directory default ACL | Preserve its own observed entries separately from the access ACL. | A default ACL alone cannot predict the effective rights of a child. |
| SELinux label | Preserve the exact supplied bytes and presence within their own field. | The label alone cannot recover an ACL or establish a policy decision. |
| Windows ACL bytes | Preserve the exact supplied bytes. ACE order or flags remain in those bytes if the source included them. | The field does not establish descriptor completeness, DACL presence versus null or empty, SID provenance, or effective rights. Use a complete native descriptor and its provenance for those questions. |

A future borrowed inspection result could use separate access and default
ACL slots in a caller-owned record. For a supported POSIX representation,
a slot holds the ordered entries as supplied. Each entry carries the tag
(owner user, named user, owner group, named group, mask, or other), its
native-domain numeric qualifier where applicable, and its recorded
read/write/execute bits. Preserve the mask as its own entry. Treat
inheritance provenance as a separate optional owner observation. Only
include it when the owner independently supplies it for the same stable
object and security revision. A native encoding or extension that cannot
be represented exactly should yield an unsupported slot instead of a
partial list. This is a design for an in-memory interface.

Each requested slot needs distinct states for unsupported, unobserved,
observed absent, and present. The owner must have observed absence before
returning that state. Keep these states behind the same disclosure boundary
as the data. View failure or a hidden binding should yield a single
unavailable observation before per-field classification and before any
provider call. A general presentation may advertise that ACL inspection
is unsupported at interface level. Per-object presentation should retain
only already-admitted summary states, with no entry count, qualifier,
source parent, native bytes or effective rights.

Keep slices borrowed from one immutable, owner-supplied observation.
Require an explicit cap on IDs and on entries per ACL before scanning or
copying any entries. Use checked arithmetic for the aggregate cap across
both slots and all IDs. A short caller buffer should return the required
row count before provider calls and preserve all rows. If a provider
exceeds the entry cap, reject the whole affected slot without copying a
prefix, and use a bounded refusal outcome. Select concrete limits and
state exposure with the owner before implementation.

Future synthetic checks should cover a mode-only record, a named user
and mask, separate access and default lists with overlapping values, and
a child access ACL with unknown provenance. Also cover an unsupported
encoding, an observed-absent versus unobserved slot, one-over-cap
refusal, stable-ID lookup after rename, and a hidden binding with no
provider call. Verify that presence-only output exposes no entry details
and that the existing Windows and SELinux byte fields stay independent.

### Presence-only inventory

`inventory_profile_presence_in_view` accepts a list of stable IDs and a caller
buffer. It writes one row per request in request order, including repeats.
Each row distinguishes an unavailable binding, a visible binding without a
record, and a record with independent POSIX, Windows ACL, and SELinux
presence flags. Empty fields carry no default or synthesized policy.
ACL and label bytes stay with the typed provider.

The input limit is `D * N` for a model with `D` directory slots and `N`
entries per directory. Short output, oversized requests, and invalid views
leave the buffer untouched. One bounded subtree walk establishes visibility
before provider calls. The caller discards the output prefix if traversal
fails. Provider calls then follow request order for visible IDs only.
The example covers rename, repeated IDs, a same-name sibling outside the
view, a missing record, short output, and a move out of view.

### Platform adapter guidance

A hosted adapter should supply an already-selected view and a provider scoped
to that view's admitted identity domain and security revision. Refresh both
when the namespace or provider observation changes. Windows adapters retain
their own descriptor and SID semantics. Linux adapters retain UID/GID, mode,
ACL and SELinux provenance separately. A recorded field carries neither an
allow decision nor a mapping into another platform's policy.

The hosted checks exercise fabricated records on Windows and Debian.
Gigakernel and EFI still need an owner-provided admitted view and a defined
record lifetime. Use only presence outcomes for a presentation summary and
keep the provider's raw ACL and label bytes out of display. The inventory
does not create grants or access authority.


#### Synthetic inspection profiles

The hosted [profile inventory](../../packages/services/storage/examples/gigafs_profile_inventory.rs)
accepts the same caller-owned records on Windows and Linux. A provider
can supply fields from one profile or a mixed record for the same stable
ID. Lookup preserves the supplied values and inventory projects presence.

| Profile | What the consumer can observe | What the adapter must supply separately |
| --- | --- | --- |
| Windows-shaped | The exact borrowed ACL bytes, including zero and high bytes. | Descriptor validation, identity provenance and policy evaluation. |
| POSIX-shaped | Recorded UID, GID and mode in the provider's identity domain, including special mode bits. | The identity domain, any separate POSIX ACL, and the applicable policy. |
| SELinux-shaped | Exact opaque label bytes. A present empty slice still sets the presence flag, while a missing field clears it. | Label validation, policy and security revision. |

A visible object with no provider record has its own outcome. The result
order follows requested stable IDs even when the namespace and provider
store different orders. Only presence belongs in the display summary.
For MRML-native right bitsets, use `StorageRights::from_bits` with the
intended object kind. A set containing an unknown bit or a right for
another kind returns `InvalidRights`. This check accepts MRML-native
rights only and does not interpret any of the recorded profile fields.
