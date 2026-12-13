# WHPX GPA range ledger reference

Source trace at `45e9ec8806920f4636a353a86e02855d8bc9c1eb`. Each
`OwnedMapping` records the original allocation range, a fixed array of
`GuestRange` subranges, and whether the host backing is owned. `GuestRange`
checks page alignment, size, permissions, and the exclusive end. A candidate
subrange must also lie inside its allocation and avoid installed ranges.
[Descriptors](src/abi.rs) · [Native allocation owner](src/native.rs)

`map_initialized_with_host_permissions` observes one mapping result before
publishing a slot. In that function the submitted WHPX permission flags can
differ from the logical range permissions. The installed descriptor must
capture the submitted GPA, length and flags. `replace_subranges` first unmaps the original range and
maps the requested subranges. It updates the recorded subrange array after
the loop. On error its rollback unmap and restore results are discarded.
`revoke_guest_mapping` marks a failed unmap uncertain, while the old array
can still include earlier successful unmaps. Each native boundary already
returns an `HRESULT`. The partition owner needs to preserve that observation
before a later call and record the exact affected descriptor. `S_OK` is the
documented success used by this reference.
[Map range](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvmapgparange) · [Unmap range](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvunmapgparange)

The private fixture starts with inert owned backing and an empty installed
set using the actual `GuestRange` and `MAX_SUBMAPPINGS`. It validates a
single disjoint install or exact removal before opening one observation.
An acknowledged operation changes only its table entry. An unconfirmed
return or abandoned observation preserves the last acknowledged entries
and keeps the backing in custody. The ledger then refuses reads of installed
state and further operations. The earlier entries remain diagnostic history.
[Test-only ledger](src/native/tests/gpa_range_ledger.rs)

A future partition owner must maintain this record from the first observed
install, route every relevant mutation through it, and retain the actual
allocation and its dependencies when native state becomes unknown. The AP
trampoline runner currently remaps using its own partition and backing views,
so it needs the same accounting before its partition can contribute to
checked retirement. Borrowed peer backing remains with its separate owner.
The fixture records only inert observations.
