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

No installed uncached remapper mapping, requester quiescence, DMA exclusion,
guest start, or physical hardware validation follows from this prototype.
