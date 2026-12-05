# Hosted stopped placement fixture

Select the Windows or Linux Config host-test profile `stopped_replacement_fixture`. The fixture uses public files from the signed source checkpoint `4c6482653d6ad98ae0adfc2af1bfe22fe8bf9167`. The public archive SHA-256 is `6fafae3fbfa2dcd7e27ea7f767bca4d29f13b6cc8e886af796baff4e7dfa9e3e`. Verify it and the individual inputs against REPLACEMENT-SHA256SUMS before use. The owner independently selects the activation, volume, checkpoint and boot signers. The verified signed supervisor and both service envelopes are required.

For the accounting case, set `MRML_STOPPED_SIGNED_BOOT` to the public stopped-replacement-v1 directory and `MRML_STOPPED_PING_PONG_FIXTURE` to stopped-public-inputs. List the fully qualified test with `--ignored --list --exact`, require one match, and run only that case with `--ignored --exact` and a 64 MiB test stack.

| Exact test | Evidence |
| --- | --- |
| `tests::mixed_images::fixture_parent_reserves_and_rolls_back_the_signed_pair` | When seven pre-existing supervisor pages prevent the second charge, the first is withdrawn and those seven remain. A separate second-workload refusal after staging moves into custody preserves the pre-existing workload charge and erases both slices. Two successive successful allocations exercise fresh object generations. The owner refuses swapped members, swapped supervisor charges, a different activation and withdrawn generations, then accepts the current ordered pair. Withdrawal erases both images and returns all fixture charges. |
| `tests::mixed_images::fixture_parent_places_and_withdraws_after_authenticated_recovery` | On the provisioned Linux fixture, the two designated unprivileged workers authenticate the checkpoint, consume the one-use placement exchange, restart the journal and reject the restored stale volume. The owner holds the guard through confirmed worker retirement. |

The ordinary host case `stopped_fixture::stopped_slot_plan_refuses_overlap_and_overflow` checks the proposed slot extents without allocating backend memory.

The two-worker case requires a protected parent executable, two independently verified non-root identities, private local journal storage outside the volume restore boundary and the owner's root-private selection. The completed Arch observation belongs to source `4c648265`, tree `25533edb3d7409f2fd7005d2d66e7a10cd572ff6`. Its local verification record has SHA-256 `2d88aa185ab24878809d03781eab8b3ee37669098827b353c7bd2124ee669f30`.

## Boundary for a native preflight

The fixture parent owns ledger registrations for two stopped vCPUs, 12 workload pages and 200 supervisor pages within a separate 206-page pool. The authenticated reply identifies this one-use transaction. It supplies no native backing or register state.

Before a native constructor opens a device, the actual backend owner would need a scoped borrow of both still-live workload image reservations and the supervisor charges under that same approval. It must compare both ordered registration triples and generations, check the exact signed activation and image identities, and preflight the disjoint memory-slot plan for each VM. Workload slot zero and supervisor slots one through four have separate owners and charges. On refusal, neither member proceeds. The fixture-only withdrawal guard retains both materialized image slices with their completed workload reservations and the two supervisor charges. Its pre-device check compares the active selection and generations against the retained resources and validates the five VM-local slot extents per member. The issuing owner retains cleanup responsibility through worker retirement. A receipt, digest or copied registration ID cannot reconstruct the borrow. Native registration, slot teardown and guest execution have separate evidence requirements.

## Consuming a completed pair for inspection

On the opt-in host fixture, `StoppedCustody::into_plan` takes the owner by value. It checks the supplied current activation, both ordered registrations and both supervisor charges against the live owner before returning either member's plan. A local selector mismatch returns the original guard. Success moves that guard into a non-cloneable `PlannedPair`. Each member plan identifies the original staging/RAM/vCPU triple and the separate supervisor object. Its five VM-local extents come from the materialized workload length, completed RAM charge, signed supervisor PE size and checked supervisor allocation phases. Slot 0 belongs to workload RAM. Slots 1–4 belong to supervisor RAM. Only the stacks in slot 4 allow guest writes at the slot layer. Staging does not require a guest slot.

`PlannedPair::inspect` consumes the plan once. The visitor receives immutable planning metadata. A refusal returns a cleanup-only `RefusedPlan` which holds **both** original members and both supervisor leases. The owner may inspect the retained identities and withdraw both members. The metadata contains no handle that can register memory or prove a slot vacant. The exact host case `tests::mixed_images::fixture_parent_inspects_completed_pair_once_and_withdraws` verifies selector refusal, successful inspection and refused inspection against the signed ping/pong fixture. Both inspections finish with zero new charges, erased staging and no runtime period.

### Boundary for native refusal

The Linux KVM constructor `PreparedStoppedWorkloads::with_completed` consumes the checked pair through `PlannedPair::prepare_workloads`. It validates both slot-zero extents before copying either image into page-aligned private backing. The inspection borrows both prepared images. Their pages erase on scope exit while Config still holds the original workload and supervisor reservations. Visitor refusal returns the cleanup-only pair guard. This step makes no VM or memory-slot registration.

The cross-crate host test is `packages/system/vmm/kvm/tests/completed_stopped_workloads.rs`, case `signed_completed_workloads_prepare_and_withdraw_before_device_access`. Build the ordinary Linux KVM release, then compile the Config test library with `--cfg test` and `feature="stopped-replacement-fixture"`. Compile the KVM library and the test against that exact Config library and the same release dependencies. Run the exact case with the two pinned public fixture directories and `RUST_MIN_STACK=67108864`. It prepares both images on acceptance and visitor refusal, compares the charged workload objects and page counts, then checks both ledgers, staging erasure and the absence of a CPU runtime period.

Once a VM or registration exists, withdrawal also requires confirmation from the backend owner.

| Point of refusal | Required disposition at the native owner |
| --- | --- |
| Either identity, activation, generation, or proposed range differs before the first backend action | Return both unspent members to the owner. |
| Native capabilities or slots are unavailable before binding | Refuse both. Close any newly created empty VM before releasing its backing. |
| A bind has begun on either member | Spend the attempt even if the second member fails. Retain both VM owners, backing, ledger charges and per-VM slot progress. Undo successful registrations in reverse order. |
| Detach, exclusive teardown, or erasure is unconfirmed | Keep both members in owner-managed quarantine with cleanup-only retry. Another placement cannot acquire either reservation. |
| Both VM lifetimes have ended and erasure is confirmed | Release both charges and retire the operation. An earlier failure remains a failure. |

The next native test requires a protected owner call **after** successful current-activation authentication and worker retirement, **before** deliberate stale-volume restore, plus exclusive stopped VM owners which accept the completed phases. Once those interfaces exist, select one construct-and-withdraw case. It should observe VM/vCPU creation, five matching slots in each VM, disjoint actual backing and developer-fixture charges, confirmed bilateral teardown, and zero vCPU run attempts. A hosted plan, spent request, or successful stale-volume refusal cannot establish that result.

### Inputs for resident control and rollback accounting

The host layout test packs one endpoint and one queue role beside the
fixture-shaped runtime with their actual Rust alignments. This fits in the
seven-page runtime span in the tested build. Queue role structs hold
identity and sequence state separately from the shared physical queue
frame. Charge that frame once while both VM aliases are held. The ordinary
component boot path accounts `AccountedTaskRuntime<3, 9>` and
`AccountedServiceSupervisor<3>` as separate memory objects. Its runtime
alone uses ten pages in the tested layout.

For an installed placement, the owner must supply the admitted build's
runtime and supervisor types and capacities, each resident object's size,
alignment, VM-local range, permissions, and charge identity. Packing
requires verified placement in the same owner-owned private extent. The
queue input must bind both role objects, each exact mapping generation and
the shared frame's single charge. Neither the host layout nor the
descriptor-only PE identifies where the installed dispatcher or queue
control would reside.

`PreparedWorkloadSlots::from_recovered` copies each staged image and retains
the Config owner. The slot transaction retains both VM descriptors, both
copied allocations and that owner across install and withdrawal. Attempted
slots remain pending until positive detach, including after a failed install.
On confirmed withdrawal the VM descriptors and copied allocations drop before
the Config owner. Uncertain detach retains that whole group for cleanup or
quarantine. Account the original staging charge and registered copy together
from copy completion through that boundary. A future earlier release needs
an explicit owner operation that proves the staging borrow has ended,
erasure completed and the staging charge was returned.
