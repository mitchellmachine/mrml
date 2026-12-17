# MRML network and Bluetooth administration

**Status: PLANNED.** No current claim is made for native Ethernet, Wi-Fi,
Bluetooth, persistent profiles, GUI settings, installer/recovery networking, or
physical-device support. Existing virtual-device and service evidence remains
separately labeled.

Online update metadata has a separate [Tor-only transport policy](UPDATE_METADATA_PRIVACY.md). Ordinary network administration does not override that policy.

## Objects, frontends, and authority

Typed service objects include `NetworkAdapter`, `EthernetAdapter`, `WifiAdapter`,
`WifiNetwork`, `NetworkConnection`, `IpConfiguration`, `DnsConfiguration`,
`Route`, `BluetoothAdapter`, `BluetoothDevice`, `BluetoothBond`, and
`BluetoothProfile`. Shell, Network & Devices GUI, installer/recovery frontends,
automation, and capability-scoped AI use the exact same objects/services. Human
text and visual cards are views, never the configuration protocol.

Names, MAC/BSSID, SSID, device IDs, and discovery are identity/data, not authority.
Ordinary applications in admitted microVMs receive bounded connections rather than system
configuration. Configuration, connection use, raw packets, promiscuous capture,
injection, monitoring, secrets, and device reset are separately authorized.

## Ethernet

Structured shell operations enumerate and enable/disable adapters; inspect/set
DHCP/static IPv4, IPv6, DNS, and routes; inspect link state/speed and interface
identity; and connect/disconnect where meaningful. Conceptual rights separate
`NETWORK_ADAPTER_READ`, `NETWORK_ADAPTER_CONFIGURE`, `NETWORK_ROUTE_MODIFY`,
`NETWORK_DNS_MODIFY`, and `NETWORK_LINK_CONTROL`. None implies `RAW_PACKET`.

Multi-value changes use a validated `NetworkConfigTransaction` so address,
prefix, gateway, routes, and DNS do not become half-configured. Risky changes may
apply as candidates with health/confirmation timeout and restoration of prior
known state. Simple safe local changes need not always use delayed commit.

## Wi-Fi

Typed operations enumerate adapters/networks, start authorized scans, connect/
disconnect, inspect connections/profiles, forget profiles, and set applicable
power policy. Results expose SSID, policy-permitted BSSID, security, signal,
frequency/band/channel, state, and saved status without text scraping.

Scanning is separate authority because nearby-network enumeration leaks location.
Passphrases, enterprise credentials, identities, certificates, and private keys
use SecretObject-style references: services receive constrained authentication/
use, not credential export, and logs/output never reveal plaintext. Enterprise
support extends these objects without embedding keys in configuration.

Privacy policy may use temporary scan identities and per-network stable randomized
MACs, with hardware MAC only when required; do not claim fingerprint resistance
without tests. Regulatory-domain and transmit rules are trusted platform policy,
not arbitrary application parameters.

## Bluetooth and input convergence

Typed operations enumerate/control adapters, scan, inspect devices, pair/reject/
unpair, connect/disconnect, and inspect profiles. Rights separate adapter read,
radio control, scan, pair, connect, bond management, and exact device/profile use.
Conceptual rights include `BLUETOOTH_ADAPTER_READ`, `BLUETOOTH_RADIO_CONTROL`,
`BLUETOOTH_SCAN`, `BLUETOOTH_PAIR`, `BLUETOOTH_CONNECT`, and
`BLUETOOTH_BOND_MANAGE`; names are not frozen ABI.
HID, audio output, audio input, BLE GATT, object transfer, and serial compatibility
remain distinct; keyboard access grants no arbitrary BLE authority.

Bond keys are secret state and non-exportable where practical. GUI/shell expose
identity and bond state, not raw keys. Trusted pairing prompts show exact device,
claimed type, confirmation/passkey, and requested profile/authority; applications
cannot forge them. USB and Bluetooth keyboard/pointer events converge above
transport drivers in the same trusted Input Service/compositor semantic model.

## Network & Devices GUI and accessibility

The first-party semantic settings UI progressively exposes Ethernet status,
speed, DHCP/static IP, IPv4/IPv6, DNS/routes/power; Wi-Fi radio, networks,
security/signal, connection, saved/forget/auto-connect/MAC privacy; and Bluetooth
radio, discovery, pairing, connection, type, profiles, battery, and device policy.
Secret entry uses trusted input.

Every important GUI action maps to the same operation as shell/API—for example
GUI Forget and `Remove-WifiProfile` invoke the same profile removal. Keyboard,
HiDPI, focus, speech, Braille, and authorized AI receive equivalent semantic
state. SSID/device selection is never visual-only. AI may inspect connection state
without credential export, arbitrary pairing, route modification, or a privileged
special API. Intelligence does not imply authority.

The [unified system monitor](../monitor/SYSTEM_MONITOR.md) may show
adapter/link/connection state, throughput, safe
connection-capability use, Wi-Fi signal, Bluetooth devices, and power state, not
other domains' traffic content. Trusted notifications cover disconnect/change,
device connect, and pairing. Applications cannot impersonate trusted prompts.

## Persistence, power, recovery, and lifecycle

Authenticated capability-controlled configuration stores Wi-Fi profiles, DNS,
static interfaces, and Bluetooth bond references as data, never bearer authority;
fresh capabilities reconstruct after boot. Audit records profile/config change,
adapter disable, and pairing without nearby-SSID history, packets, passwords, or
keys.

System LowPower/Balanced/Performance policy may tune Wi-Fi saving/scans,
Bluetooth LE preference, or latency, but never expands network authority. Driver/
firmware identity/version/state are inspectable without low-level authority.

For a microVM component, network access is a separately authorized projection.
Projection failure may leave the guest offline where its policy permits or fail
the operation when networking is required; strict Total MicroVM mode never moves
the component to native placement to restore network access. See
[../ISOLATION_PLACEMENT.md](../ISOLATION_PLACEMENT.md).

One network service/driver crash remains one crash: revoke stale authority,
reset/reinitialize where authorized, restart a clean generation, and reconnect
under policy without requiring system reboot where practical. Recovery networking
is optional and narrowly capable; offline recovery and installation remain
complete. Text/GUI installers reuse the network API for optional online work
rather than inventing a separate stack, except for explicitly transitional
bootstrap constraints.

### Hosted packet shutdown reporting

The hosted Network owner can read `PacketStartup::lifecycle()` once startup has
joined the stream and packet adapter. `Running` and `Stopping` report whether a
packet delivery is pending. `Stopping` begins once the local owner observes the
stream fence. `AwaitingReleaseConfirmation` means local release completed.
`ReadyToReturn` means the matching Launcher confirmation arrived.

The snapshot contains only a phase and, where applicable, a pending bit. Reading
it does not wake the owner, check the clock or route, poll transport, or consume a
receipt. An expired deadline appears in the report after the normal owner path
observes it. The caller observes adapter return from a successful
`into_retired_io()`. Launcher then withdraws the original fixed-peer route and
recovers both directions from the kernel.

The hosted `PacketLifecycleReport::from_observation` formatter accepts a copy of
the current owner's snapshot. It produces one line with `phase` and
`pending_delivery`. The phases are `running`, `stopping`,
`awaiting-launcher-confirmation`, and `ready-to-return`. Pending delivery is
`true` or `false`. Pass no observation to produce
`phase=unavailable pending_delivery=unknown`. The line carries no identifiers.
A host collector still needs the current owner's observation. Report text
does not serve as an input to Network or Launcher custody operations.

For shutdown diagnostics, the same owner can copy
`PacketStartup::lifecycle_snapshot()` and pass it to
`PacketLifecycleSnapshotReport::from_observation`. This report adds
`transport_drain_pending` and `updater_retirement_reply_pending` to the phase
and packet delivery bit. Each added field reports an independent obligation
already recorded by the owner. If no current observation is available, all
three pending fields are `unknown`. During
`awaiting-launcher-confirmation`, the pending fields are false and the phase
shows the remaining Launcher confirmation. Route withdrawal remains separate.

An installed provider still needs an authenticated startup envelope, the exact
kernel-owned fixed-peer route, an admitted duplex circuit with its original
owner-local deadline, and release confirmation from the same activation. The
hosted report describes local custody and carries no authorization.

## Embedding the portable Tor library

Select the nondefault [Tor library](../../packages/libraries/tor/mrml.toml)
in the embedding package's `mrml.toml`.

~~~toml
[[dependency]]
alias = "mrml_tor"
compile_name = "mrml-tor"
package = "org.mrml.library.tor"
scope = "compile"
~~~

Windows, Linux, and MRML target the same `#![no_std]` library. The hosted
fixtures exercise the stream and framing APIs on pinned Windows and Debian.
The freestanding `x86_64-unknown-none` evidence covers compilation of a
consumer of those APIs. Installed Gigakernel networking requires its own
owner handoff and runtime evidence. Declare a separate
[Network lease dependency](../../packages/libraries/network-lease/mrml.toml)
if the embedding names `CircuitScope` directly.

At signed source
[`b92f815a`](https://github.com/mitchellmachine/mrml/commit/b92f815af4193d6b5649f22359785344a6ace0d5),
a standalone generic `no_std` consumer type-checked three public observations
for `x86_64-unknown-none` using unchanged Tor and Network lease compile inputs.
The compile-only check covered
[`ConsumerSlot::status`](https://github.com/mitchellmachine/mrml/blob/b92f815af4193d6b5649f22359785344a6ace0d5/packages/libraries/tor/src/consumer.rs#L38),
[`OutboundStream::observation`](https://github.com/mitchellmachine/mrml/blob/b92f815af4193d6b5649f22359785344a6ace0d5/packages/libraries/tor/src/stream.rs#L377),
and [`RetiringStream::status`](https://github.com/mitchellmachine/mrml/blob/b92f815af4193d6b5649f22359785344a6ace0d5/packages/libraries/tor/src/stream.rs#L314).
The generic functions remained uninstantiated. Executable linking, live
circuits and the installed runtime were outside this check. Installed use
still requires an authenticated transport-owner handoff.

For a caller-owned input buffer, follow the
[portable receive loop](TOR_PORTABLE_RECEIVE_LOOP.md)
from the initial VERSIONS offer to borrowed negotiated cells. The framing
adapter consumes supplied bytes. Opening a stream starts with a separate
owner-admitted circuit.

For a DNS name, select the exit family with
[`Destination::with_exit_address_family`](../../packages/libraries/tor/src/stream.rs).
`Default` sends no family flags; `Ipv6Allowed`, `Ipv6Preferred`, and `Ipv6Only`
allow, prefer, or require IPv6 respectively. Keep the selected destination in
both the consumer slot and the request, and pass it unchanged as the admitted
HTTP/2 authority. The exit resolves the name. A non-default policy on an IP
literal returns `Error::Destination`.

`connect_owner` accepts only the default family policy under the current owner
scope. An exact request the owner cannot authorize returns `Error::Unauthorized`
without opening a stream. For an already admitted stream, a family mismatch in
[`run_admitted_tor_h2`](../../packages/libraries/http/src/tor_h2.rs) refuses
the requested exchange before TLS or HTTP and returns `TorH2Error::Authority`
after the original owner confirms drain. Both refusals end the selected
attempt. Report a fixed message such as “Tor request refused” without including
the hostname, URL, scope, or arbitrary application error. Keep the selected
family and route unchanged on refusal.

### Supply the clocks and verification inputs

Set `Connect::deadline` in the monotonic domain used by
`CircuitTransport::now()`. The adapter chooses the ordered time type. The
hosted protocol fixture uses `Instant` and the socket-free example uses
scripted `u64` ticks. When claiming an existing circuit, the exact
`CircuitScope::deadline` carries through to the request with the matching
owner proof. Keep the original deadline through open and I/O. Failed clock
reads, backward samples and expiry end application I/O. Keep the original
handle and drive retirement on owner progress after expiry.
[Stream timing](../../packages/libraries/tor/src/stream.rs) ·
[Scoped admission](../../packages/libraries/tor/src/admission.rs) ·
[Hosted owner fixture](../../packages/tests/tor-protocol/src/tests/hosted_stream_fixture.rs)

For hosted HTTPS, open the admitted stream before calling
`run_admitted_tor_h2`. Pass the exact destination as
`TorH2Policy::authority` and supply HTTPS roots, trusted UTC as Unix seconds
in `trusted_seconds`, and send, receive, and pending-poll limits. TLS
verification uses the supplied UTC. The stream keeps the original monotonic
deadline for transport I/O. HTTPS roots verify the application endpoint.
The expected Tor responder identity comes from independently authenticated
directory selection, with separate time and same-channel leaf evidence.
[HTTP/2 policy](../../packages/libraries/http/src/tor_h2.rs) ·
[Responder inputs](TOR_RESPONDER_CERTIFICATE_INPUTS.md)

### Keep the request alive through retirement

- Keep the destination's hostname storage and the `ConsumerSlot` alive
  while the stream or its retirement handle borrows them. The application
  owns its scheduling, scratch buffers, result validation and publication.
  Keep any unsent bytes across pending writes. Consume only the count
  returned by a successful read or write.
- The allocator supplies a fresh `CircuitTransport` for the exact request.
  After `poll_open` succeeds, use the same owner for I/O, cancellation and
  drain. On failure, keep the handle for `poll_retire`. A slot can accept
  another request after confirmed drain and fresh admission.
- Move a completed application value and stream into `retire_with`, or
  keep the retirement handle returned by the hosted HTTP/2 adapter.
  `poll_complete` releases the value once after the owner confirms drain.
  For a withdrawn result, use `discard_result` and keep polling the
  drain-only handle. [Slot and reservation](../../packages/libraries/tor/src/consumer.rs) ·
  [Public stream contract](../../packages/libraries/tor/src/lib.rs)

Pass nonempty scratch to `poll_read` and consume `scratch[..count]` once
for each positive count. The stream retains a partially read cell until
its bytes are consumed, and the owner holds the next queued reply until
the stream polls for it. An empty scratch slice returns `Error::EmptyBuffer`
without consuming bytes or polling the owner. With nonempty scratch,
`Poll::Ready(0)` reports clean peer EOF. Keep the handle until the original
owner confirms drain. [Ordered read and EOF fixture](../../packages/libraries/tor/src/stream_lifecycle.rs)

The [socket-free echo example](../../packages/libraries/tor/examples/in_memory_client.rs)
shows this sequence with `echo.example`, scripted ticks and a fixture
owner. It opens one request, writes `ok`, reads through one-byte scratch,
and stages the returned length. Its first `poll_complete` is
`Ok(Poll::Pending)`. After the scripted drain acknowledgement the next
poll is `Ok(Poll::Ready(Ok(2)))`, and delivery is `Delivered`.

The signed [Tor-to-Git fixture](../../packages/tools/git/tests/socket-free-admitted-fetch.rs)
exercises the hosted HTTP/2 boundary with an in-memory transport and
disposable HTTPS trust material. It checks that pack validation completes
while delivery is pending and the slot is reserved, and that polling
confirmed drain releases the result and slot. Installed use still needs
an authenticated Network and Launcher circuit owner and independently
supplied trust inputs.

#### Build the socket-free embedding example

After selecting pinned Oracle 6 and bootstrapping
[the MRML frontend](../human/GETTING_STARTED.md#4-bootstrap-the-build-tool),
build the opt-in component on the host:

~~~text
mrml build org.mrml.test.tor-embedding --target host
~~~

Run `target/mrml-native/linux/debug/mrml-tor-embedding` on Linux or
`target\mrml-native\windows\debug\mrml-tor-embedding.exe` on Windows.
The executable prints `slow fast` from the bytes written into caller-owned
result buffers after each in-memory owner acknowledges drain. The bounded
loop gives each `FixedReply` a one-byte read budget per turn. The fast
reply completes first and starts an explicit close. While that owner's
END offer is pending, its slot stays reserved and application writes are
refused. The slow stream finishes its reply and retires independently.
The fast result becomes available once, after its original owner accepts
the close and confirms drain.
[Caller source](../../packages/libraries/tor/examples/freestanding_consumer.rs) ·
[Bounded loop](../../packages/libraries/tor/examples/consumer_loop.rs)

Build the freestanding link fixture with:

~~~text
mrml build org.mrml.test.tor-embedding --target native
~~~

Inspect `target/mrml-native/mrml_native/debug/mrml-tor-embedding` as a
statically linked x86-64 PIE with no interpreter or shared-library
dependencies. A loader would have to apply its relative relocations and
supply a valid C ABI stack. The freestanding proof covers build and
inspection only.

#### Resume a fixed-size reply

Borrow the open stream and its reply buffer in a `FixedReply`. Retain the
same reader when `poll_step` returns `Pending`, and set a nonzero byte
budget per turn. A successful short read returns `Ready(Reading { .. })`
with updated counts. Use `progress()` to inspect those counts without
polling the stream. Each stream can keep its own reader and
advance on its own readiness.

`Complete` means the buffer is full. `EarlyEof` reports the prefix length
and the bytes still missing at clean EOF. End the reader's borrow before
using the buffer or retiring the original stream. Validate a complete
reply before passing it to `retire_with`, or drive `poll_retire` directly
when the reply ends early. [Fixed-size reply reader](../../packages/libraries/tor/src/fixed_reply.rs)

#### Advance separately admitted streams

Keep one `ConsumerSlot`, owner and scratch buffer per active stream. The
[paired in-memory example](../../packages/libraries/tor/src/stream_lifecycle.rs)
uses two separate slots with distinct isolation labels. Each open or retire
poll returns `Result<Poll<()>, Error>`. Each data poll returns
`Result<Poll<usize>, Error>`. A clean EOF on one handle leaves the other
handle open. In the example, the caller reads the other reply while the
first result waits for drain, then sends and reads again after that drain.
Each retirement owns its completed four-byte result and delivers it with
`poll_complete` after its own owner confirms drain.

#### Drain a stream whose reply ends early

Clean peer EOF ends the byte stream. The application still checks its own
reply boundary. If a fixed-size reply ends after a partial prefix, discard
that prefix and keep the original handle for `poll_retire`. Continue
polling other ready streams. A complete result on another stream can
finish its own retirement while the short reply's slot remains reserved.
[Short reply fixture](../../packages/libraries/tor/src/stream_lifecycle.rs)

#### Offer a local stream close

After checking a complete application reply, the caller can use
`poll_send_end` to offer one Tor `RELAY_END` with the client reason
`REASON_MISC`. This stops application reads and writes on that stream.
`Pending` leaves the close offer with the caller. Wait for owner progress
before explicitly polling again, or call `cancel` to abandon the offer
and begin drain. An error also ends the offer. Either way, keep the
original stream for retirement.

`Ready` reports that the original owner took the close message. It may
still have accepted transport work to drain. Keep the caller-owned reply
buffer or hand a verified result to `retire_with` after the close offer
completes. Report confirmed retirement or reuse the slot only after the
original owner confirms drain. The close ends both directions, and each
independently admitted stream follows its own lifecycle.
[Tor closing streams](https://spec.torproject.org/tor-spec/closing-streams.html)

### Withdraw a completed response and re-admit

The [socket-free caller fixture](../../packages/libraries/tor/src/consumer.rs)
stages the completed `old!` response on a bounded in-memory owner, then
withdraws it before acknowledging drain. The caller handles three events:

1. **Withdraw the result.** Call `let mut drain = staged.discard_result();`
   once. The response is dropped immediately. Keep `drain` so the same owner
   remains responsible for retiring the stream.
2. **Confirm drain.** Poll `drain.poll_complete()` on owner progress. On
   `Ok(Poll::Pending)`, keep the handle and wait. On an error, handle the
   retirement failure without admitting a successor on that reservation.
   `Ok(Poll::Ready(()))` confirms authenticated drain of the original stream.
3. **Admit the next request.** Call `slot.connect(next_request, allocate_fresh)`
   after that confirmation. The callback supplies a fresh owner for the new
   request, with its own deadline. Drive the new stream open and handle its
   `new!` response under its own retirement. The old result is unavailable
   throughout the successor request.

The [deferred delivery example](../../packages/libraries/tor/examples/deferred_delivery.rs)
also accepts withdrawal between the owner's drain signal and the caller's
next poll. The slot stays reserved until that poll confirms drain, then
the caller receives `Ready(None)`. Once polling returns `Ready(Some(value))`,
the caller owns that value, and withdrawing through the handle leaves it
with the caller. The in-memory owner fixture exercises both orderings.

#### Decide when to retry

The [portable caller example](../../packages/libraries/tor/examples/deferred_delivery.rs)
uses `try_admit_next` to make one decision per invocation. A wrapper checks
the slot separately from the result retained by a retirement handle.

| Slot and attempt result | Caller action |
| --- | --- |
| `Reserved` yields `WaitForDrain` | Keep the original handle. Poll its retirement on owner progress, including after the application deadline. The wrapper does not call the allocator. |
| `Quarantined` yields `Stop` | End retry on this slot. An abandoned or failed drain requires owner recovery. |
| `Available` and admission returns `Error::Unavailable` | Return unavailability for this attempt. A later attempt requires a fresh provider availability event and remaining retry budget and time. |
| `Available` and admission returns another error | End the attempt and report the refusal or failure. Keep the route and scope unchanged. |
| `Available` and admission yields `Admitted(stream)` | Drive `poll_open` with the fresh owner and original deadline of the new request. Start application I/O only after opening succeeds. |

Set a finite retry budget and deadline for the application. When either is
exhausted, stop requesting new circuits and let the original owner finish
any outstanding retirement. Neither a slot snapshot nor drain completion
supplies permission to send Tor traffic. Fresh admission and the retained
owner's authorization checks provide that permission for the exact
destination, isolation, deadline and circuit. The in-memory example
demonstrates caller decisions without granting installed authority.

A slot can return `Error::Unavailable` while it is reserved. In that case
`connect` leaves the allocator untouched. When the slot is available and
the allocator itself returns `Error::Unavailable`, `drain_status()` retains
the previous record. It stays `Idle` before the first use and `Confirmed`
after a previous owner completed drain. Availability is local to this slot.
The embedding still decides whether to try again and must wait for fresh
owner capacity before doing so. The socket-free `run_slot_exhaustion`
example checks all three cases with a bounded, caller-owned fixture.
[Example source](../../packages/libraries/tor/examples/in_memory_client.rs)

#### Handle a queued request beside a busy slot

Keep each queued request in bounded caller-owned storage until its slot
admits it. The slot reports only its own reservation. The embedding
chooses whose request to dispatch and whose ready stream to poll.

| Local event | Caller-visible outcome |
| --- | --- |
| An independent request joins the queue | Its unused slot remains `Idle`. A queue entry has no stream or result. |
| Its allocator reports `Unavailable` | Keep the queue entry if its budget and deadline permit. Wait for another provider opportunity while the busy slot retains its current owner. |
| The queued request is withdrawn before admission | Remove the queue entry. Any already admitted stream keeps its own retirement handle. |
| The independent request is admitted | Poll its stream on its own readiness. It can complete while the earlier session still waits for a reply. |
| An original owner confirms drain | Poll that stream's retirement to release its slot and take its result once. Other slots keep their own reservations. |

The in-memory fixture starts one session, encounters a capacity refusal
for the later request, then admits it on its own slot. The later result
arrives while the original reply is still pending.
[Queued caller fixture](../../packages/tests/tor-protocol/src/cancelled_caller.rs)

The hosted embedding executable also runs the
[local queue example](../../packages/libraries/tor/examples/local_queue.rs).
It has two caller-owned lanes, each holding at most one queued request,
active exchange, or retirement. A full lane refuses submission before
calling the allocator. The caller can withdraw a queued request immediately.
An unavailable allocator leaves the request queued for a later provider
opportunity. The scripted turns advance each lane once, so the second reply
can be delivered after its own drain while the first is still waiting. A
live embedding must obtain admission and drain from its transport owner.

The caller checks the queued deadline before asking for an owner. Expiry at
the deadline and withdrawal before admission each free only the local queue
position. When the caller cancels an admitted request before its reply
completes, the slot stays reserved until that request's owner confirms drain.
The other lane can complete in the meantime, and the cancellation result is
delivered once on the retirement poll.

The ordering fixture keeps a separate, bounded queue for one slot. The
caller considers its oldest waiting request first. An expired head leaves
the surviving requests in their original order. An allocator refusal keeps
the head ahead of its followers until it is admitted, withdrawn, or expires.
The caller dispatches the next request on a later turn, after polling the
original owner's confirmed drain. A different slot's retirement has no
effect on that queue. Withdrawing a middle entry frees one position.
Repeating the withdrawal leaves the queue unchanged. A new request joins
behind the surviving entries.

#### Retry a read-only fetch after temporary owner loss

In the in-memory HTTPS/Git fixture, use the fake authority
`git-fixture.invalid:443`. The owner supplies the scopes and proofs. A caller
keeps the fetch unpublished until the return and drain checks finish.

1. **Return unavailable before claim.** With no current proof,
   `connect_owner(expected, None)` returns `Error::Unavailable`. There is no
   stream to poll or drain. Return unavailability and wait for the owner to
   provide a current, matching proof.
2. **Drain after a claim.** If an owner check fails during open, keep the
   returned stream and drive `poll_retire`. If the admitted HTTPS adapter
   already returned a retirement handle and the caller withdraws the fetch,
   use the discard path above. A pending drain keeps the slot reserved. A
   failed drain leaves that slot unavailable for reuse. Discard the old
   response or pack; drain confirmation alone carries no result.
3. **Admit a fresh attempt.** After the original drain succeeds, or when
   admission never returned a stream, use the new scope and proof supplied by
   the owner. Open that circuit, then perform normal hostname, certificate
   and TLS checks for the same authority before the next Git exchange. The
   next result belongs to that exchange and its own drain. Keep the fetch
   unavailable while fresh authority is absent.

#### When the owner stops before the reply exists

In the in-memory owner fixture, the caller has written `request` and a read is
still pending. The owner begins retirement, and the next read returns
`Error::Cancelled` without writing application bytes. The caller has no
completed response to pass to `retire_with`; report the failure and retain the
original stream for `poll_retire`. The Rust caller can keep the distinction
explicit:

    match stream.poll_read(&mut scratch) {
        Ok(Poll::Pending) => { /* Wait for a read event. */ }
        Ok(Poll::Ready(count)) => { /* Handle the bytes or clean EOF. */ }
        Err(error) => { /* Report error and schedule poll_retire on stream. */ }
    }

Keep driving retirement on owner progress, including after the request
deadline. Completion for a different circuit leaves this drain pending. Only
the original owner's authenticated confirmation releases its reservation;
any successor follows the fresh-admission flow above.

#### Observe drain across several slots

During a local stop, retain the stream or retirement handle for each
original owner while polling its drain. To observe those reservations
without polling, sample the slots you manage, for example
`[&first_slot, &second_slot].map(|slot| slot.drain_status())`.

- `Idle` means no owner has been handed to a stream on this slot.
- `Reserved` means allocation, an active stream, or retirement still
  holds the slot. Keep driving the appropriate handle or allocation.
- `Confirmed` records the previous owner's confirmed drain. It remains
  visible after the handle is dropped, until another reservation starts.
- `Unconfirmed` means the reservation ended without confirmed drain and
  the slot is quarantined.

Pause new local admission while checking the selected slots for a stop.
When all report `Idle` or `Confirmed`, none holds an outstanding
reservation. The fresh-admission flow still needs a matching, authorized
owner for each new request.
[Slot drain observation](../../packages/libraries/tor/src/consumer.rs)

While admission stays paused, repeating that snapshot observes the same
zero-reservation state without polling a provider. A retained stream that
has already retired also returns `Ok(Poll::Ready(()))` on another
`poll_retire` call without a second drain callback.
[Retired stream fixture](../../packages/libraries/tor/examples/in_memory_client.rs)

Result delivery has a separate completion boundary. Once the original
owner confirms drain, `RetiringStream::poll_complete` returns the outcome
once. A read-only `status()` query continues to report `Delivered`. A
second delivery poll returns `Error::Cancelled` without polling the owner
or yielding the outcome again. The socket-free fixture uses independent
owner acknowledgments to exercise delivery and slot release for each
result. [Two-owner completion fixture](../../packages/libraries/tor/examples/consumer_loop.rs)

## Verification and roadmap

The initial typed CLI milestone covers Ethernet enumerate/enable/DHCP/static/DNS/
state; Wi-Fi enumerate/scan/connect/disconnect/save/forget; and Bluetooth
enumerate/enable/scan/pair/connect/disconnect/unpair with capability checks. After
semantic GUI/services, Network & Devices proves CLI-equivalent behavior, keyboard,
HiDPI, Braille/speech where available, and secret non-disclosure.

Tests cover Ethernet DHCP/static/IPv6/DNS/routes, stale identity, denial, restart,
and bounds; Wi-Fi scan/association/authentication/profile/forget/wrong-secret/
redaction/MAC policy/denial/malformed input/restart; Bluetooth scan/pair/reject/
bond/reconnect/unpair/HID/audio/GATT separation/redaction/malformed traffic/reset.
Fuzz bounded network configuration, saved-profile, Wi-Fi management, Bluetooth
HCI/L2CAP/ATT/GATT/profile codecs. Physical claims require exact devices/firmware.

Patent review: `TRIGGERED` — connection configuration transactions, rollback,
privacy identities, pairing/profile mediation, and lifecycle compositions require
mechanism-specific Canadian review before implementation. See
[`../patents/REVIEW_LOG.md`](../patents/REVIEW_LOG.md).
