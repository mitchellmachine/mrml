# Hosted Network packet lifecycle handoff

Status: **PLANNED** for an operator readout. The read-only Network snapshot is
implemented and exercised in the in-memory kernel inbox fixture. This note
reviews signed source `ef4e7364dc873ed2d758a2c353daae40cb653d33`. The hosted
formatter is preserved separately at `fc9ad21fc73bb4f8554d3aaf02065552858f3ca1`.

## Existing call sites

| Boundary | What the caller can observe |
| --- | --- |
| [Network startup and packet owner](../../packages/services/network/src/guest_dispatch/startup.rs) | `Startup::take_handoff` checks the trusted guest incarnation, exact installed routes and selected duplex. After authenticated install and lease acquisition, `Startup::with_packet_port` checks the live binding and packet registration before consuming it. The resulting `PacketStartup` owns the packet adapter and stream lifecycle. |
| [In-memory kernel inbox fixture](../../packages/services/network/src/guest_dispatch/tests.rs) | `bridge::hosted_kernel_inbox_retires_and_restarts_with_fresh_authority` contains the only call site of `with_packet_port` in the reviewed base. It reads `lifecycle` through pending delivery, retirement and confirmation. It has no operator output. |
| [Hosted stream adapter](../../packages/services/network/src/hosted.rs) and [retry caller](../../packages/services/network/src/update_attempt.rs) | `HostedEndpoint` and `HostedRequest` expose `Operation`, `Retirement` and `ReadResult` for a private pipe exchange. These values carry no joined packet lifecycle. |
| [Stopped Config fixture output](../../packages/services/config/src/broker_stopped_driver.rs) | `observed_error` formats `FixtureRegistrationObservation` as a refusal or unresolved backend custody while preserving the I/O error kind. The test-only driver has no Network owner or snapshot. |
| [System monitor](../monitor/SYSTEM_MONITOR.md) and [Storage provider health](../../packages/services/storage/src/block_provider_health.rs) | The monitor describes typed, generation-scoped observations as planned architecture. Storage's `BlockProviderHealthReceipt` is specific to its device service. Neither receives `PacketLifecycle`. |
| [Native Network entry](../../packages/services/network/src/guest_main.rs) | `efi_main` calls `serve_uninstalled`. The endpoint-aware receive ABI is available to the receiving contract. This entry constructs no installed bootstrap adapter or packet owner. |

## Read-only collector contract

The owning service can borrow the current `PacketStartup` and copy
`lifecycle()` after an ordinary state transition. The getter reads local flags
and pending slot state. It performs no clock read, I/O, lease validity check,
release request or custody transition. The value carries no generation,
sequence, timestamp or source authentication. `Running` means the current
owner has yet to observe retirement. It establishes neither present lease
validity nor connectivity.

Give the hosted formatter `Option<PacketLifecycle>` from this scoped read.
The caller is responsible for correlation to the current owner. An absent,
stale or mismatched owner yields `None`. Keep provenance at the collector
boundary and omit task, endpoint, operation and packet data from the display.
Read directly from the current owner. A detached copy cannot establish
freshness, and the current interface defines no cache freshness protocol.

| Input | Formatter output |
| --- | --- |
| `Running { delivery_pending }` | `phase=running pending_delivery=true` or `false` |
| `Stopping { delivery_pending }` | `phase=stopping pending_delivery=true` or `false` |
| `AwaitingReleaseConfirmation` | `phase=awaiting-launcher-confirmation pending_delivery=false` |
| `ReadyToReturn` | `phase=ready-to-return pending_delivery=false` |
| `None` | `phase=unavailable pending_delivery=unknown` |

An empty packet slot alone does not establish stream drain or release
confirmation. `AwaitingReleaseConfirmation` means local release completed.
`ReadyToReturn` means the Launcher confirmation arrived. Returning the
adapter consumes `PacketStartup`. The route owner handles actual withdrawal separately. The packet lifecycle readout supplies no withdrawn-route
status.

For a readiness inventory, borrow the same current owner and call
`PacketStartup::lifecycle_snapshot()`. It returns the phase plus two independent
stream obligations. Use `PacketLifecycleReport` for the phase and packet bit.
`PacketLifecycleSnapshotReport` accepts the complete optional snapshot and also
reports `transport_drain_pending` and `updater_retirement_reply_pending`. Both are
unknown when no current observation is available.

| Observed state | Outstanding evidence or action | Custody |
| --- | --- | --- |
| `delivery_pending: true` | Exact packet retirement using the receiver's original kernel envelope and delivery identifiers | Receiver and installed packet adapter |
| `transport_drain_pending: true` | Drain acknowledgement from the fenced stream | Stream owner in `OwnerDriver` |
| `updater_retirement_reply_pending: true` | Final retirement reply, which can still be owed after drain | `OwnerDriver` and the authenticated updater reply route |
| `AwaitingReleaseConfirmation` | Matching Launcher confirmation of local release | `Startup` and the Launcher route owner |
| `ReadyToReturn` | Adapter return followed by route withdrawal | Network returns the adapter. The route owner performs withdrawal. |

A snapshot copies flags already observed by the owner. It leaves the original
receipts in their existing custody and performs no clock, IPC or transport
operation. Packet retirement and transport drain can each finish first. The
hosted drain fixture verifies that the report clears only the transport drain
flag after an acknowledged drain. The retained packet and outstanding updater
reply stay pending across repeated reads.

### Reused operator configuration

Keep the selected activation in the collector even when successive
activations have identical visible configuration. The hosted presentation
fixture `packet_readout_uses_current_activation_with_identical_visible_configuration`
shows an old `ready-to-return` line retained as history. When the old
observation is the only one available for the successor's selection, the
current report is `unavailable`. Once the successor has its own observation,
the report uses that snapshot. Its final updater reply can already be
published while its packet phase is still `awaiting-launcher-confirmation`.
Only the successor's own matching confirmation permits its owner to record
`ready-to-return`.

After both activations have confirmed, the two lines can be identical. The
collector keeps their provenance before formatting and never reuses
display text as a selection key. A displayed phase is observational.
Returning the adapter and confirming withdrawal remain separate operations
of the owning components.


## Launcher handoff

Expose one scoped read from the supervisor's current installed activation
after Network has consumed its owner-backed packet registration. Bind access
to the same activation that holds the Network, updater and Launcher
incarnations, the authenticated control and reply routes, and the exact
admitted lease plus fixed-peer packet binding. Stop making that owner
available to the collector when it is consumed or replaced. The collector
needs only the snapshot. The capabilities and identifiers stay with the owner.

The receiving API already checks `InstalledRoutes` through `BootstrapIo`.
`ControlReceipt` binds the receive endpoint to the kernel delivery.
`ReleaseCompletion` names the same peers, endpoints and lease binding.
`BootstrapIo::poll_release_confirmation` needs a Launcher-directed,
authenticated confirmation for that exact record. The updater reply is a
different path. Kernel receipt confirmation and recovery of the directed
endpoint handles belong to the route owner through
[`LauncherReceiptRoute` and `TaskRuntime::withdraw_fixed_peer`](../../packages/system/kernel/src/fixed_peer.rs).
The current hosted fixture supplies these inputs only in memory.

Once the scoped read is available to an ordinary hosted operator entry, its
first qualification can exercise a pending delivery, local release awaiting
Launcher confirmation, confirmed readiness to return, and unavailable after
owner removal or replacement.
