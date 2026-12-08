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
and decides neither authorization nor fallback. The live racing hold remains.
