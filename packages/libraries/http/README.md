# MRML HTTP library

**Status: IMPLEMENTED for the bounded Canadian baseline; not production-ready.**
The library provides HTTPS/1.1, authenticated HTTP/2 client/server connections,
and single-path QUIC v1/v2 plus HTTP/3 client/server connections. URLs require a
DNS hostname until TLS supports IP-address certificate identities. Explicit IP
endpoints remain available when TLS can authenticate the original DNS name.

`Http2Client` and `Http2Server` encode and decode the HTTP/2 connection preface,
SETTINGS, HEADERS, DATA, PING, GOAWAY, and WINDOW_UPDATE frame envelopes. Their
HPACK profile uses the RFC static table, accepts the RFC Huffman code, advertises
a zero dynamic-table capacity, validates SETTINGS and flow-control fields, and
enforces continuation sequencing. `Http2ClientConnection` and
`Http2ServerConnection` require TLS 1.3 `h2` ALPN.

`Http3Client` and `Http3Server` encode and decode HTTP/3 control-stream SETTINGS
and request-stream HEADERS/DATA frame envelopes. Their QPACK profile uses the
RFC static table and Huffman code with dynamic capacity and blocked streams set
to zero. Critical control/QPACK streams, SETTINGS-first ordering, descending
GOAWAY identifiers, and request-stream frame ordering are checked.
`Http3WorkerPool` prepares independent response streams on a bounded number of
native workers with bounded queues and backpressure. The authoritative caller
alone applies prepared frames to QUIC, so packet numbers, recovery, congestion
control, path state, and UDP I/O remain single-owner. This accelerates QPACK and
response framing without introducing multipath or shared mutable QUIC state.

`QuicClientConnection` and `QuicServerListener` bind the protocol to bounded UDP
I/O. They implement RFC 9000 v1 and RFC 9369 v2 Initial, Handshake, and 1-RTT
packet protection; version-specific salts, HKDF labels, wire codepoints, and
long-header types; authenticated RFC 9368 `version_information` validation;
CRYPTO and STREAM reassembly; TLS 1.3 `h3` ALPN and transport parameters; the
anti-amplification limit; ACK processing; NewReno-like congestion accounting;
bounded timeout retransmission; flow control; server HANDSHAKE_DONE; and
PATH_CHALLENGE/PATH_RESPONSE validation before accepting a rebound address.
Initial datagrams are padded to at least 1200 bytes, and the hybrid TLS
ClientHello is fragmented across CRYPTO frames when needed.
Authenticated application packet numbers are classified through bounded receive
ranges before frame side effects; duplicates and too-old packets are suppressed.
Sparse stream chunks, gaps, buffered bytes, stream counts, final sizes, and
connection/per-stream receive credit are bounded before allocation. HTTP/3
retains request and completed-stream state so one stream delivers at most one
request.
Servers accept direct v1 and v2 connections. Clients retain v1 as the
compatibility default and expose `connect_v2`/`connect_version` for an explicit
v2 first flight. Missing or inconsistent version information fails closed for
v2; legacy v1-only peers may omit it. The implementation does not claim 0-RTT,
compatible-version switching during one handshake, or session tickets.

Reusable Retry-token and half-open admission primitives are implemented but are
not yet connected to `QuicServerListener`. Tokens bind the exact IPv4 endpoint,
original destination connection ID, issue time, purpose, and rotating key
generation, with bounded replay state. Admission is bounded by global count,
IPv4 source, memory, and lifetime and can require Retry under pressure. IPv6
`/64` policy awaits an IPv6-capable runtime address ABI. `QuicServerEndpoint`
persistently owns UDP and bounds handshake, established, and retired connection
ID routing before decryption. The one-shot listener remains non-production until
handshake and established protocol state move into that endpoint reactor.
Application traffic closes before conservative per-key packet/byte limits; full
QUIC key update is not implemented.

Verified TLS clients check the certificate chain and service identity for
HTTP/1.1, HTTP/2, and HTTP/3. They request OCSP stapling and validate any staple
provided. A missing staple does not fail the connection or establish revocation
status. OCSP responses may be
issuer-signed or signed by one bounded embedded delegated responder that chains
to the issuer, is time-valid, matches responderID byName, has the OCSP-signing
EKU, and has no unsupported critical extension. responderID byKey remains
unsupported because this profile has no SHA-1 identity primitive and therefore
fails closed. Servers can attach the staple through `TlsServerConfig`. Clients
and servers try X25519MLKEM768 first and retain standard X25519 as the negotiated
fallback.

`CrlSet` provides a bounded supplementary hard-deny import for a CRX-verified
Chromium CRLSet. It checks format/version, freshness, monotonic sequence,
blocked SPKIs, issuer hashes, serials, and allocation ceilings. `Unknown` is
never treated as approval. The opt-in
`ChromiumCrlSetUpdater` POSTs an Omaha request to Chromium's official component
endpoint and derives the current HTTPS CRX URL and advertised SHA-256 hash. It
does not install an artifact: the updater service must verify the CRX3
signature against the pinned CRLSet component key, verify the package hash,
parse freshness/sequence, and atomically commit owner-approved state.

The profile deliberately disables 0-RTT and excludes simultaneous multipath,
packet striping, MASQUE, QUIC-aware proxying, CDN/cross-server migration,
policy-encoded connection IDs, DATAGRAM retransmission, FEC, alternative
congestion controllers, bespoke TLS identity extensions, and hardware offload.

The focused Linux test is:

```text
./target/debug/mrml test org.mrml.library.http --target linux
```

Authenticated independent-client probes use the generated certificate, issuer,
private-key, and OCSP fixtures with `MRML_HTTP2_LOOPBACK_*` or
`MRML_HTTP3_LOOPBACK_*`, plus `MRML_HTTP2_CURL` or `MRML_HTTP3_CURL`. The curl
HTTP/2 probe also covers TLS 1.3 compatibility ChangeCipherSpec handling and
the default OpenSSL X25519MLKEM768-first negotiation.
Setting `MRML_HTTP3_LOOPBACK_V2=1` uses the MRML client for a direct,
authenticated end-to-end QUIC v2 HTTP/3 loopback.

Live HTTP/1.1 URL and range tests remain opt-in through their existing
environment variables. The focused tests exercise codecs, RFC vectors,
adversarial bounds, state machines, packet protection, and loopback UDP. They do
establish hosted Linux interoperability from independent curl 8.21.0/nghttp2
and curl 8.21.0/ngtcp2/nghttp3 clients to the MRML HTTP/2 and HTTP/3 servers.
A public Cloudflare HTTP/3 probe validated its ECDSA chain through the trusted
cross-signed root identity and then failed closed because the peer supplied no
stapled OCSP response; that is revocation-policy evidence, not a successful
public HTTP/3 request. Those independent curl probes do not establish Windows-native, physical
network, Internet-loss, public-client success, or production evidence.

Patent review: **TRIGGERED**, disposition **CONDITIONAL_PROCEED** for the exact
Canada-only bounded profile recorded in
[`../../../docs/patents/REVIEW_LOG.md`](../../../docs/patents/REVIEW_LOG.md).

## Direct IPv6 endpoints

Hosted Windows and Linux clients can use an exact IPv4 or IPv6 endpoint via
`Client::get_endpoint`, `Http2ClientConnection::connect_endpoint` or
`Http3ClientConnection::connect_endpoint`. The original DNS origin is still
used for TLS authentication and HTTP authority. The HTTP/1.1 method requires
the endpoint port to match the URL. These methods do not resolve again or
automatically follow redirects. QUIC's one-shot listener can bind an IPv6
address; the persistent endpoint and Retry admission remain IPv4-only.

The runtime exposes a bounded, ordered address snapshot from the host
resolver through `resolve_ip_endpoints`. It does not emit HTTPS/SVCB results,
send independent A and AAAA queries, or race connections. The existing
hostname-based APIs and Tor routes are unchanged. For IPv6 HTTP/TLS/QUIC
loopback tests, set `MRML_HTTP_IPV6_FIXTURE` to a directory with a disposable
localhost `leaf.pem`, `leaf-key.pem`, `leaf.der`, `ca.pem`, `ca.der`,
and current SHA-256 `staple.der`. Set `MRML_CA_BUNDLE` for the test process
only; do not install the fixture CA in the operating system.

The offline `service_binding` module decodes bounded HTTPS/SVCB record data
using [RFC 9460](https://www.rfc-editor.org/rfc/rfc9460.html#section-2.2) rules
for the supported fields. It does not send DNS requests or interpret optional
ECH configuration. Records with mandatory parameters must be filtered against
the caller's supported set before use. Resolving aliases, admitting endpoints,
staggering and cancelling socket/handshake attempts, and NAT64/network
transition handling are not wired up. This is not full Happy Eyeballs v3.

## Explicit DNS over HTTPS

The hosted HTTP library can query A, AAAA, or HTTPS records separately
through an explicitly configured [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html)
resolver. Construct a `dns::DohResolver` with its HTTPS URL and a trusted
bootstrap IPv4 or IPv6 socket address at the same port. Call
`query(&DnsQuestion::new(host, record_type)?)` for one exchange, or construct
the HTTPS question with `DnsQuestion::for_https_origin` for RFC 9460 port
prefixes. TLS authenticates the resolver URL's hostname, not the bootstrap
address. There is no system DNS lookup, plaintext retry, redirect, or DNS
cache. The configured resolver can see the questions; this API is direct
and must not be used to fall back from Tor or a capability-scoped route.

Reply parsing checks the exact question and follows bounded in-message
CNAMEs. Only records in the matched answer set are exposed, never address
records from the Additional section. The API distinguishes NXDOMAIN, empty
answers, and failures; this single-query API does not validate DNSSEC
locally, follow HTTPS AliasMode targets, or authorize any returned
destination. It is synchronous per query and does not change normal HTTP
hostname resolution.

## Explicit DNS over QUIC

For a dedicated [RFC 9250](https://www.rfc-editor.org/rfc/rfc9250.html) client,
construct `dns::DoqResolver` with the certificate hostname and a trusted
bootstrap socket address (normally UDP `dns::DOQ_DEFAULT_PORT`, 853).
Call `query` with the same `DnsQuestion` used for DoH. QUIC v1 is the default;
call `with_version` to select v2 explicitly. This uses the existing QUIC
TLS trust checks and requires the `doq` application protocol rather than
`h3`. A, AAAA and HTTPS queries share the bounded DNS parser.

To select DoQ for discovery or the opt-in direct HTTPS client, pass
`EncryptedResolver::Quic`. This example only constructs the configuration.
The dedicated DNS resolver's certificate hostname is separate from the
hostname in the HTTPS URL.

```rust
use core::net::SocketAddr;
use mrml_http::dns::{DOQ_DEFAULT_PORT, DnsError, DoqResolver, EncryptedResolver};

fn configured_resolver() -> Result<EncryptedResolver, DnsError> {
    let endpoint = SocketAddr::from(([192, 0, 2, 53], DOQ_DEFAULT_PORT));
    DoqResolver::new("resolver.example", endpoint).map(EncryptedResolver::Quic)
}
```

The encrypted resolver selection supports DoH and DoQ. [RFC 7858](https://www.rfc-editor.org/rfc/rfc7858.html)
defines DNS over TLS (DoT), which uses a separate TCP/TLS session and has
no variant in this API.

The hosted stub client sends one query on a fresh connection and requires
one complete response and stream FIN. There is no connection pooling, 0-RTT,
resolver discovery, peer migration, or transport fallback. This does not
change default DNS, Tor, or capability-scoped routes. It is not a DoQ server
and does not implement zone transfers. Native loopback tests exercise both
address families and QUIC versions, including confirmation without a
separate Handshake ACK. The client confirms using authenticated
`HANDSHAKE_DONE` and discards optional `NEW_TOKEN` values rather than caching
them. The Windows release client also completed a live lookup through
AdGuard's configured IPv4 resolver; that is not a claim about every resolver.

## Parallel HTTPS discovery checkpoint

`dns::DnsDiscovery::start` accepts one explicitly configured
`dns::EncryptedResolver` (DoH or DoQ). It dispatches independent HTTPS, AAAA,
and A questions to that resolver and yields replies as they finish, rather
than waiting for the slowest query. HTTPS AliasMode follows at most eight
targets, rejects loops, and distinguishes the root target from NXDOMAIN.
An alias changes only the DNS query name, never the URL or TLS authority.
No application data or HTTP path is sent to the resolver.

The batch owns up to three joinable workers, with a process-wide maximum
of eight active batches. Stopping a batch prevents additional queries once
the current socket operation returns; it does not interrupt native I/O.
These are DNS observations, not permitted endpoints or connection winners.
The API does not select an address, interpret ECH policy, discover NAT64
prefixes, or enable the full [Happy Eyeballs v3 draft](
https://datatracker.ietf.org/doc/html/draft-ietf-happy-happyeyeballs-v3-06).
It does not change default DNS, Tor, or capability-scoped routes.

Choose `EncryptedResolver::Https` or `EncryptedResolver::Quic` from the
caller's configured resolver policy. Construct it with the configured
resolver identity and an explicit bootstrap `SocketAddr` that the caller is
allowed to use. The resolver identity and origin URL are separate inputs.
Use `DnsQuestion::new` for validated, bounded ASCII DNS names and
`DnsQuestion::for_https_origin` to apply the HTTPS port prefix when needed.
`DnsDiscovery::start` bounds the batch and alias traversal. It has no
caller-supplied deadline. Use the opt-in direct client entry points when an
existing route policy and caller deadline govern connection establishment.

Each `DnsObservation` carries its question and an independent result. For
HTTPS AliasMode the question reflects the final lookup name.

| Observation | Meaning |
| --- | --- |
| `Ok(DiscoveryAnswer::Reply(reply))` with records | Parsed answer for this question. An HTTPS ServiceMode record still needs a compatibility check. |
| `Ok(DiscoveryAnswer::Reply(reply))` with no records | `reply.is_nxdomain()` distinguishes a missing name from a successful reply with no matching records. |
| `Ok(DiscoveryAnswer::ServiceUnavailable)` | HTTPS AliasMode returned the root target. A and AAAA observations may still be reported independently. The opt-in direct client treats this HTTPS result as terminal. |
| `Err(DnsError)` in the observation | This lookup failed. Start and worker failures are reported separately as `DiscoveryError`. |

A hosted diagnostic can report an A answer alongside “no AAAA records” when
an AAAA lookup succeeds with an empty answer. If the AAAA lookup instead
returns `DnsError::DnsFailure(2)` (SERVFAIL), report the server failure and
keep the A result visible. DNS names compare
case-insensitively, including in the reply's echoed question.

`next_answer` returns `None` after the batch is consumed. `poll_answer`
distinguishes `Pending` from `Finished`. An address observation alone does
not authorize a connection or a fallback through another resolver or route.

The [socket-free operator report example](src/dns_operator_report_example.rs)
reads a matching `DnsObservation` from the caller's current batch, such as
one returned by `next_answer`. Keep the caller's configured IPv6 expectation
separate from what the AAAA question observed. For example, the report can
produce either of these fixed-field lines.

```text
dns-observation|question=AAAA|resolver-ipv6-expected=true|outcome=no-records
dns-observation|question=AAAA|resolver-ipv6-expected=true|outcome=transport-timeout
```

The first line records a successful negative answer. The second records the
typed QUIC socket timeout without guessing whether another attempt would
succeed. A missing observation or one for a different question is
`not-observed`. Even a `records-present` result says only that the reply
contained records. The report carries no addresses, route decision, or
readiness claim.

When displaying both families, show the caller's preference alongside two
independent outcomes. A returned A answer stays visible when the AAAA lookup
reports an empty reply, NXDOMAIN, or a timeout. The labels describe separate
observations, so they can reflect different DNS state.

```text
dns-address-report|preferred-family=ipv6|a=records-present|aaaa=no-records
dns-address-report|preferred-family=ipv6|a=records-present|aaaa=name-not-found
dns-address-report|preferred-family=ipv6|a=records-present|aaaa=transport-timeout
```

The combined report labels a SERVFAIL reply `server-failure`. For example,
with an A lookup returning SERVFAIL and an independently observed AAAA reply,
report `a=server-failure|aaaa=records-present`. This describes the two results
without promising retryability or reachability.

For a current batch, start with `AddressFamilyStatus::new(prefer_ipv6)` in
the example. Pass each `poll_answer` observation to `observe` with the
expected name and render `line` for the view. A pending poll leaves the
existing view intact. HTTPS and other names leave the address outcomes
alone. An unobserved family stays `not-observed` and observations may arrive
in either order. Use `Finished` from the batch to end the readout.

```text
dns-address-report|preferred-family=ipv6|a=not-observed|aaaa=not-observed
dns-address-report|preferred-family=ipv6|a=records-present|aaaa=not-observed
dns-address-report|preferred-family=ipv6|a=records-present|aaaa=name-not-found
```

The walkthrough renders the open report while polling. On `Finished`, call
`close` once with the caller's elapsed time and keep the closed summary.
The example injects 25 ms as a model time. Duplicate or late callbacks that
reach the caller after closure leave both family outcomes and the original
closing time intact. The route diagnostics field stays `unavailable` in
this walkthrough because it has only DNS observations.

```text
dns-address-report|preferred-family=ipv6|a=records-present|aaaa=not-observed|request=open|route-diagnostics=unavailable
dns-address-report|preferred-family=ipv6|a=records-present|aaaa=name-not-found|request=closed|closed-at-ms=25|route-diagnostics=unavailable
```

## HTTPS ServiceMode compatibility checkpoint

`service_binding::ServiceBinding::https_service_protocols` checks one parsed
HTTPS ServiceMode record against the HTTP versions available in the caller's
backend. It implements the [RFC 9460 ALPN transport rules](
https://www.rfc-editor.org/rfc/rfc9460.html#section-7.1.2): match to admit a
transport, then offer the supported ALPNs for that transport. For example,
`h3` with `no-default-alpn` cannot admit TCP. An alternative port is
connection metadata, not a change to the origin's TLS hostname or HTTP
authority. An advertised ECH parameter is reported as unsupported instead
of being silently ignored; this library does not establish ECH connections.

This helper performs no I/O, consumes no address hints, ranks no endpoints,
and decides neither authorization nor fallback.

## Opt-in direct HTTPS connection racing

`Client::get_happy_eyeballs` uses the bounded hosted profile of the IETF
[Happy Eyeballs v3 Internet-Draft, revision 06](https://datatracker.ietf.org/doc/html/draft-ietf-happy-happyeyeballs-v3-06).
Pass one configured `EncryptedResolver` (DoH or DoQ), an existing direct
`DirectRoutePolicy`, and a connection deadline. Existing methods keep
their prior resolver and behavior. The returned `DirectResponse` wraps
the existing HTTP/1.1 streaming response or the bounded HTTP/2 or HTTP/3
response.

Keep the DNS hostname in the HTTPS URL when this opt-in client selects an
IPv6 peer. The [socket-free hosted fixture](src/happy_eyeballs.rs#L3607)
selects an IPv6 peer on port `9444` for `https://origin.example:8443/` and
captures the HTTP authority as `origin.example:8443`, preserving the explicit
origin port. [URL parsing](src/lib.rs#L144) rejects a bracketed IPv6 literal
as the origin before route selection.

The opt-in client requires lowercase caller header names and rejects ASCII
space or tab at either end of a field value before it starts discovery.
This also applies to the configured User-Agent. Empty values and interior
spaces are accepted. The rule keeps the request valid across eligible
transports. [HTTP/2 field validity](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.1)

ServiceMode hints can start the resolution delay while the matching address
family is unresolved. An A or AAAA reply received at or before the HTTPS record
supersedes that family's hints for timing, even if the scheduler drains the
HTTPS result first. Later definitive replies replace unsent hint candidates.
A hint that was eligible when received can still anchor the original wait.

The opt-in client accepts HTTPS links with fragments. For example,
`https://example.com:8443?tag=a%23b#details` uses the authority
`example.com:8443` and the request target `/?tag=a%23b`. The fragment stays
local. [HTTP target URI](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.1)

Callers of the opt-in GET can use
`Client::get_happy_eyeballs_with_address_source` to also receive a
`DirectAddressSource`. It distinguishes an A or AAAA answer from an HTTPS
ServiceMode address hint for the same selected response. The category carries
no hostname, address, port, resolver identifier, or route capability. Reading
it requires no additional lookups or connection attempts.

`Client::get_happy_eyeballs_with_attempt_report` additionally returns a
`DirectAttemptReport` on success or error. The last admitted start can be
initial, timer-driven, or opened by a failure of the most recently started
attempt. An older failure leaves the newer attempt's timer in force. An elapsed
establishment deadline is recorded separately and can coexist with any start
reason. An invalid budget does not count as elapsed, and a run that starts no
attempt has no start reason. This summary describes scheduler decisions and can
differ from the winning connection. Its fields contain no endpoints or elapsed
times. This is an opt-in diagnostic for the draft's Section 6 pacing behavior.

Use the returned result to distinguish an HTTP response from a stopped request.
A successful request and a route withdrawn before dispatch can both report an
initial attempt with no elapsed deadline. Route withdrawal can return
`NetworkChanged`. A `Deadline` result with `deadline_exhausted` set means
the accepted establishment budget elapsed. The client has no separate
caller-cancellation result.

The [socket-free operator example](src/operator_outcome_example.rs) pairs
one returned result with its report. Before a result is available, show
`NotObserved`. After it returns, show the response's address-source label,
route withdrawal, elapsed deadline, rejected budget, or other failure.
Keep the last started reason alongside the outcome as scheduling context.
The view carries no peer address, origin, headers, or response body.

For a bounded batch, assign one fixed observation slot to each request. Keep
pending slots out of the terminal totals and record the first terminal outcome
once per slot. Keep completed slots assigned until the batch ends, so repeated
reads leave totals unchanged. Independent requests with the same outcome still
count separately. An observation outside the batch capacity leaves totals intact.

`Client::get_happy_eyeballs_on_snapshot` also accepts a
`DirectNetworkSnapshot` captured from one `DirectNetworkOwner`. The owner
supplies the configured resolver for its active network and admission
generation. Source and path observations are checked against that generation.
A platform owner can collect its existing state with `DirectNetworkChanges::observe`
after registering scoped notifications. Reported changes invalidate the observed
snapshot. Loss of observation or subscription shutdown retires that source, so a
new subscription must collect fresh state. The client checks both the owner's
generation and the observation revision through request dispatch.

`Client::get_happy_eyeballs_on_owned_sockets` requires the owner to supply a
`DirectSocketProvider` for the captured generation. The provider opens fresh
authorized TCP streams or concretely bound UDP sockets for the exact resolver
or service endpoint. The provider remains responsible for the network
binding and reports retirement to worker threads. TCP checks the connected
peer and operation budget before TLS. UDP checks the concrete local bind and
address family before sending QUIC Initial packets. The captured resolver
and existing TLS hostname checks still govern authentication. A missing
provider or a retired generation stops this path.

A caller can subscribe a read-only runtime `RouteChangeMonitor` before invoking
`DirectNetworkChanges::observe_with_host_routes`. On Windows this covers route,
interface and unicast-address notifications. On x86-64 Linux it watches
routing netlink interface, address and route groups in the current namespace
without sending requests or reading notification payloads. After an event or
observation failure the caller must subscribe again and collect fresh state.
Changes outside those notifications, including resolver and admission changes,
remain the owner's responsibility.

The monitor neither selects a source address nor binds sockets to a route or
resolver. Those bindings still need an existing platform owner. An owner can
read an existing TCP stream's source and peer or an explicitly bound UDP
socket's local endpoint through `observe_endpoints`. A wildcard bind leaves
the concrete source unavailable. Socket readback supplies neither preferred
routes nor prefix, deprecation, or path type for source ranking. A returned
response uses the existing transport's application I/O lifetime.

| Area | Hosted behavior |
| --- | --- |
| Discovery | Independent HTTPS, AAAA and A queries, bounded AliasMode and target lookups, address hints until scoped address answers arrive, TTL filtering for unstarted choices. The client waits for the authenticated HTTPS service decision before TLS and gives the preferred family up to a 25 ms resolution delay after usable addresses appear. During an active attempt, the client can refresh one expired positive RRset per address family through the same resolver and current HTTPS binding. |
| Endpoints | Apply compatible ServiceMode ALPNs and ports, then ascending service priority and destination preference. Use the default precedence and scope of [RFC 6724](https://datatracker.ietf.org/doc/html/rfc6724#section-6) as updated by [RFC 10076](https://datatracker.ietf.org/doc/html/rfc10076#section-3.1). If the existing route owner supplies a selected source for every eligible candidate in a service, also compare matching scope, preferred source, matching label and the same-family common prefix. Preserve resolver order on ties, and alternate families starting with the best destination and after each actual attempt. |
| Connections | Admit each exact endpoint and transport with the caller's policy. Stagger fresh TCP/TLS and QUIC v1 attempts by 250 ms, with bounded concurrency, immediate advance on a failure of the latest attempt, and extra time for TLS after TCP connects, capped by that attempt's original deadline. Only an authenticated usable winner sends an HTTP request. Outstanding workers are cancelled and joined before that request. |
| Identity | TLS and HTTP retain the original hostname and authority. The existing certificate, OCSP and TLS requirements apply. Protected HTTPS lookup failure and advertised ECH fail closed, since ECH is unavailable. The profile sends no cleartext and makes no ambient resolver or route selection. |
| Network scope | State belongs to one selected route and is discarded if that selection changes. The client rechecks the selection after draining and after final endpoint approval before writing the request. The route owner either supplies its PREF64 or opts in to RFC 7050 using the same configured resolver. RFC 6052 synthesis applies when the owner reports no IPv4 route. Known synthesized answers are sorted as IPv4; eligible translations preserve the endpoint port and the existing endpoint authorization check. |

If a direct HTTPS reply lists only explicitly named alternative hosts with
no shared ALPN, this profile skips those alternatives and keeps the original
host and port eligible for authenticated TCP/TLS through the caller's route.
The published port and hints apply only to the advertised alternative.
Origin-bound records, alias results, and other incompatibilities keep their
existing handling, including refusal when ECH is advertised. This is a
bounded opt-in fallback rule.

Ready service groups are tried in ascending numeric priority. During the
initial resolution window, a higher-priority group whose address lookup is
still pending gets the remainder of that window before a lower group can
start. Once that group has started an attempt or its lookups finish, it no
longer holds the other groups. A later address joins at its service's
priority. Unassociated origin addresses remain at the end of that order.
If an address answer arrives during route admission, the
planner incorporates it before starting the next attempt. An eligible
alternate-family address can then take the next turn while the previously
selected endpoint remains available.

The source observation comes from the existing route policy and does not bind
the outgoing socket. A service with any missing source observation uses only
destination precedence and scope. When every eligible endpoint in a service
has an owner-reported path type, ordering prefers native over encapsulated
transport after address precedence. Platform source lookup, home-address
state, known-local ULA discovery, custom OS policy tables and automatic
network-change detection still need corresponding route-owner inputs.
This bounded ordering does not establish full RFC 6724 conformance. There is
no cached path history, active latency probe, or interface configuration change.

Optional PREF64 discovery has a one-second budget within the original
deadline. Native candidates can start while it runs. A network-specific
prefix supplied by the route owner uses the existing endpoint admission
policy. Native IPv4 eligibility is independent of synthesis.

The 25 ms resolution delay starts when the first usable address or HTTPS
address hint is received. The planner uses the earliest receipt time across
the usable answers it processes, even when queues are drained out of order.
An explicit failure of the latest attempt can advance connection pacing.
The next candidate still has to meet its own address-family and service
readiness conditions.

Positive HTTPS alias-hop and address-record lifetimes start at receipt.
Expiry limits new attempts while existing attempts can finish. A fresh
address answer re-enters the planner at the service's existing priority
with its published port and protocol requirements. A request can issue at most
one A refresh and one AAAA refresh, counted when each lookup starts. Both
use the original operation budget and preserve the HTTPS lifetime. A pending
refresh in one family does not block a refresh in the other.
After HTTPS expiry, an active attempt can still win. Once no attempt
remains, the client cancels and joins outstanding address lookups because
their results cannot authorize another attempt in this operation. Services with
equal priority are shuffled within each request. Each call examines
at most 128 distinct logical endpoint and transport pairs and starts at most
32 admitted attempts. Reaching either limit leaves any active attempts running.

Loopback tests on Windows and non-root Debian cover direct HTTP/1.1, HTTP/2,
and HTTP/3. Standalone DoQ tests exercise the resolver directly. A separate
IPv4 loopback test runs Happy Eyeballs through an authenticated DoQ resolver
and reaches a distinct HTTP/3 service port while preserving the requested
origin. Live resolvers and routed IPv6 DoQ remain unverified. NAT64 tests use
synthetic addresses. The RFC 6052 well-known prefix is limited to global IPv4
unicast, and a live NAT64 translator remains unverified.

The client validates lowercase caller header names and values before DNS.
It accepts at most 252 caller fields under a shared 16 KiB request-head
budget with allowance for generated fields. The serializers use the
authenticated origin for authority and own the connection and body framing
of the GET on all three HTTP versions.

Before dispatch, the client checks joins for initial DNS and all outstanding
connection and address jobs, then confirms the route and checks the original
monotonic deadline again. Ordinary candidate exhaustion before the cutoff
returns the applicable connection error. At or after the cutoff it returns
`Deadline`, as does a completed connection whose cleanup or final route
check uses the remaining budget. The authenticated winner is detached from
the race's cancellation signal before cleanup. A DNS lookup already in
progress may finish while workers are being joined. Queued losing
connections are discarded before dispatch and later results do not reopen
selection. The selected HTTP protocol continues with its existing
application-data timeouts. This API does not follow redirects, migrate QUIC
paths, add a proxy route, or substitute for Tor, updater or capability-scoped
routing.
