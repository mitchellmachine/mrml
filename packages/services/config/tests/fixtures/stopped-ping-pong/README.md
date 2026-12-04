# Hosted stopped placement fixture

Select the Windows or Linux Config host-test profile `stopped_replacement_fixture`. The fixture uses public files from the signed source checkpoint `4c6482653d6ad98ae0adfc2af1bfe22fe8bf9167`. The public archive SHA-256 is `6fafae3fbfa2dcd7e27ea7f767bca4d29f13b6cc8e886af796baff4e7dfa9e3e`. Verify it and the individual inputs against REPLACEMENT-SHA256SUMS before use. The owner independently selects the activation, volume, checkpoint and boot signers. The verified signed supervisor and both service envelopes are required.

For the accounting case, set `MRML_STOPPED_SIGNED_BOOT` to the public stopped-replacement-v1 directory and `MRML_STOPPED_PING_PONG_FIXTURE` to stopped-public-inputs. List the fully qualified test with `--ignored --list --exact`, require one match, and run only that case with `--ignored --exact` and a 64 MiB test stack.

| Exact test | Evidence |
| --- | --- |
| `tests::mixed_images::fixture_parent_reserves_and_rolls_back_the_signed_pair` | When seven pre-existing supervisor pages prevent the second charge, the first is withdrawn and those seven remain. Success withdraws both workloads, both supervisors and both stopped vCPU reservations. |
| `tests::mixed_images::fixture_parent_places_and_withdraws_after_authenticated_recovery` | On the provisioned Linux fixture, the two designated unprivileged workers authenticate the checkpoint, consume the one-use placement exchange, restart the journal and reject the restored stale volume. The owner holds the guard through confirmed worker retirement. |

The second case requires a protected parent executable, two independently verified non-root identities, private local journal storage outside the volume restore boundary and the owner's root-private selection. The completed Arch observation belongs to source `4c648265`, tree `25533edb3d7409f2fd7005d2d66e7a10cd572ff6`. Its local verification record has SHA-256 `2d88aa185ab24878809d03781eab8b3ee37669098827b353c7bd2124ee669f30`.

## Boundary for a native preflight

The fixture parent owns ledger registrations for two stopped vCPUs, 12 workload pages and 200 supervisor pages within a separate 206-page pool. The authenticated reply identifies this one-use transaction. It supplies no native backing or register state.

Before a native constructor opens a device, the actual backend owner would need a scoped borrow of both still-live workload image reservations and the supervisor charges under that same approval. It must compare both ordered registration triples and generations, check the exact signed activation and image identities, and preflight the disjoint memory-slot plan for each VM. Workload slot zero and supervisor slots one through four have separate owners and charges. On refusal, neither member proceeds. The fixture-only withdrawal guard exposes a read-only lease and retains cleanup responsibility. A receipt, digest or copied registration ID cannot reconstruct the borrow. Native registration, slot teardown and guest execution have separate evidence requirements.
