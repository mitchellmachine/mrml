# Off-by-default table-custody v5 prototype

This is a passive compatibility and hosted ownership-model checkpoint. It is
not a loader-to-kernel page-table owner transfer or an installed boot result.
The normal v4 entry, encoded handoff, and stop in
`packages/system/bootloader/src/normal_boot.rs` remain unchanged.

The opt-in build profiles are `normal_boot_v5_prototype` for the kernel image
and `package_boot_normal_v5_prototype` for the loader. The kernel image links
one 32-byte declaration marker in a read-only PE section. The loader checks
that marker only through the existing `VerifiedExecutable` returned by
authenticated kernel admission. Whether the marker is missing or present, the
opt-in loader refuses before image materialization, `ExitBootServices`, and
the non-returning jump. A marker is compatibility metadata, never authority.
The default profiles do not request or inspect it.

`boot_table_abi_v5` defines a bounded **40-byte passive carrier header**:
16-byte magic, little-endian version and total length, prepared-state byte,
three zero reserved bytes, exact original-root number, and release number.
The decoder requires exact length and canonical fields. It returns metadata,
not a page-table writer, allocation grant, or pointer. The hosted
`HostedOneUse<T>` test moves an opaque non-`Copy` owner once; wrong root or
release leaves that same value with the original holder. The model is compiled
only for tests and cannot issue a live table owner.

The actual carrier slot and machine-call ABI are deliberately absent. The
current loader keeps `BootTableRecords` inside `Transition`, while
`mrml_activate_address_space` passes only the scalar root and encoded
handoff. `ActivePageTables::current()` checks CR3 but requires independent
exclusive-writer safety facts. A real transfer needs a reviewed pinned slot,
one-use move of the original builder/store owner across the paired entry,
proven absence of other writers, post-jump quarantine on refusal, and explicit
old-loader behavior. Neither a serialized address nor these prototype bytes
can satisfy those requirements. See the private owner-ABI design checkpoint
for the proposed migration order.

The producer now also has a compiled, private final-map acceptance sequence.
`FirmwarePageTables` and `PageTableBuilder` write before `into_store` moves the
original allocation list into `BootTableRecords`; the firmware-services writer
is not a post-exit capability. Only the successful `ExitBootServices` attempt
produces `FinalFirmwareMap` metadata. The opt-in branch can consume the same
original records after checking every frame against that exact final map;
refusal returns the original records and acceptance stops in the loader. The
earlier opt-in refusal still prevents this branch from running in an installed
boot. The hosted tests exercise the sequence with inert maps, including a
rejected first attempt and a final map missing one original frame. They do not
exercise firmware or establish an exclusive writer. An accepted record list is
not pinned across the image jump and cannot be reused as a v4 or v5 write
grant. A reviewed resident carrier and proof that no other table writer exists
remain prerequisites for any actual cross-image move.

No installed uncached remapper mapping, requester quiescence, DMA exclusion,
guest start, or physical hardware validation follows from this prototype.

The fresh-kernel-table prototype uses the existing generic `PageTableBuilder`
and a safe `new_retaining` constructor. A first root-allocation refusal now
returns the supplied store. Its hosted fixture uses a noncopyable store and
an inline, bounded eight-table arena to build a separate root in that
owned array, and checks that a separate loader array remains untouched. The
numeric hosted frames are model indices, not native physical addresses. This
method neither opens the loader hierarchy nor changes the default builder or
boot entry. The native `PreallocatedPageTableStore` still requires a real
exclusive physical arena and mapping lifetime; the normal entry does not
receive that owner. No new root is installed or made runnable by this step.

The inactive builder can now prepare a bounded set of at most eight mappings
in its supplied store. Only completion returns a candidate root. Exhaustion
after one or more mappings returns the original store with its partial table
writes for explicit owner cleanup; it does not roll back the store or expose a
publishable root. The exact-fit hosted control uses eight owned table pages
and leaves the separate loader array untouched.

The loader's 256-page `BootHostTables` arena is a different reservation. Its
identity-map check and the supervisor, ECAM, and remapper slice checks establish
structural bounds and selected mappings, not a free, exclusive slice for this
fresh hierarchy. No slice is assigned here. A future native owner must retain
and prove a disjoint allocation, exclusive writer lifetime, and the remaining
runtime protection and quiescence facts before any root could be considered for
installation.

`FrameAllocator::reserve_inactive_tables` now accounts a separate bounded
contiguous run in the validated normalized memory map. It uses the allocator's
existing monotonic cursor: an exact-fit success excludes the run from that
same allocator's later allocations, while refusal restores its original
cursor and available capacity. The returned noncopyable reservation reports
base and page count only. `FrameAllocator` can still be independently created
from the same map, and the loader's firmware allocator is a separate owner;
neither is tied to this reservation by a native lifetime contract. No page is
opened for writing, passed to `PreallocatedPageTableStore`, or installed by
this step. The normal boot entry must first receive one retained allocation
owner and prove exclusivity against every other allocator and writer.

The consuming `reserve_inactive_tables_owned` path now moves the original
`FrameAllocator` into the pending reservation, returning that same allocator
on reservation refusal. In the hosted proof, a separate owned byte array is
indexed by the reservation while a bounded fresh set is built. Both complete
construction and late exhaustion return that original allocator only with
its permanently consumed range; the failing build also returns its partially
written host bytes for explicit cleanup. This excludes substitution of a
second allocator within that one scoped transaction, but does not authenticate
the physical bytes behind those numeric frames. It does not make the loader's
Boot Services allocation, another allocator over the map, or a kernel writer
part of the same native lifetime. A production `PageTableStore` still requires
an independently reviewed original allocation and exclusive mapped writer.
