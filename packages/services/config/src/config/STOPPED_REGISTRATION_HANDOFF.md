# Stopped registration handoff (fixture scope)

The signed pair and original Config charge establish **eligibility**, not a
registered task or a protected backing lease. `StoppedStartup::reserve_for_broker`
in `hosted_stopped_workloads.rs` retains the charged pair for the opt-in
fixture. `FixturePlacementOwner::recover_for_registration` in
`broker_stopped_driver.rs` must still acquire its original lock, complete the
authenticated worker exchange, check the same lease activation, registrations
and charges, and move the original plan and lock into
`RecoveredStoppedWorkloads`. Only then is the pair **prepared** for a receiver.

| Observation | Exact source state | What it establishes |
| --- | --- | --- |
| Eligible | Signed selection and original Config charge | No broker exchange, private copy, or registration. |
| Prepared | `recover_for_registration` returns `RecoveredStoppedWorkloads<(PlannedPair<C>, File)>` | The fixture's original pair and lock travel together to its receiver. |
| `fixture:refused-before-registration` | Receiver returns `FixtureWorkloadError::BeforeRegistration` with the original `RecoveredStoppedWorkloads`; `register` drops it under the original lock | No slot attempt occurred. The private copies must already have been scrubbed by the receiver before this return. |
| `fixture:backend-custody-unresolved` | Receiver returns `FixtureWorkloadError::Backend` | Config cannot tell whether withdrawal completed or backing remains with the cleanup owner. It cannot report a clean return. |

The last two strings are diagnostics from the default-off fixture error type,
not authority or retirement receipts. In KVM's `completed_binding.rs`,
`PreparedWorkloadSlots::from_recovered` copies privately without KVM. Its
fallible preparation returns the original owner; `return_unregistered` erases
both copies before returning it. After a slot attempt, `SlotPair::withdraw`
must confirm detach. A failed detach retains the pair, resources and original
Config owner for retry or quarantine. A successful detach may produce a
`Withdrawn` error, which is still not a successful operation. Config's
`Backend` variant deliberately cannot distinguish these outcomes.

**First missing installed producer:** the real boot and stopped-constructor
path does not issue this fixture-only `RecoveredStoppedWorkloads` with an
exclusive protected image backing lease and an original lock/withdrawal owner.
Its constructor is gated to the Linux stopped-replacement test. The fixture's
`fs::File` lock and private host copies are not native frame, translation, DMA,
or installed broker custody. The installed SATA path in
`implementation.rs` separately requires an independently admitted native
route, backend and `StoragePrincipal` before a READ session. None of these
can be inferred from the diagnostic strings.

An installed acceptance run would need one authentic original owner that
retains the charged stopped images and exclusive backing through placement,
the exact selected activation and task generations, and the original lock
through both withdrawals. For any attempted native mapping it would also need
the owning mapper's confirmed unmap and complete affected-CPU translation
retirement, plus separately admitted DMA exclusion. Without those producer
outputs, the installed handoff remains blocked.
