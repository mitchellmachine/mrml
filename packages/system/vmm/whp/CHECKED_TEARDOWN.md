# WHPX checked teardown reference

`PreparedWhpPartition` owns its VP count and GPA mappings. Each mapping
tracks installed subranges and whether the backing is owned. The current
partition destructor discards the results of unmaps, VP deletions and
partition deletion. The backing destructor discards `VirtualFree` results.
The application path retires the admission, consumes the guest receipt and
releases the projection's ledger entries. Native return values are absent
from that handoff. [Native owner](src/native.rs) · [Application owner](../../../tools/vmm/whp-run/src/main.rs)

The private ledger fixture starts with a stopped, coherent inventory of
owned allocations. It confirms reverse-order VP deletions, each installed
GPA subrange removal, then partition deletion. It frees the original host
allocations after those confirmations. This is the fixture's conservative
order. The WHPX APIs document `S_OK` for success. `VirtualFree` uses a Win32
`BOOL` and `MEM_RELEASE` requires the original reservation base and size
zero. A failed or missing result retains pending state. A borrowed
allocation fails before the first operation.
[VP deletion](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvdeletevirtualprocessor) · [GPA unmap](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvunmapgparange) · [Partition deletion](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/funcs/whvdeletepartition) · [Host allocation release](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualfree)

A consuming `PreparedWhpPartition` owner still needs proof that its
workers and cancellation views have returned, an exact ledger of installed
subranges, and custody of unresolved resources after a failed operation.
The existing remap rollback can discard native results. A clear
`mapping_poisoned` flag alone gives insufficient evidence of a coherent
inventory. The fixture has no native authority or application receipt.
[Test-only ledger](src/native/tests/checked_teardown.rs)
