# Embedding the portable Tor receive loop

MRML software on Windows and Linux can use the same caller-owned buffers to
replay synthetic Tor v4/v5 link bytes. Start with the socket-free
[CellFeed pull example](../../packages/libraries/tor/examples/cell_feed_pull.rs).

1. **Separate the initial cell.** Use `InitialOffer::receive` with
   `INITIAL_OFFER_CAPACITY` bytes of caller-owned storage when VERSIONS may
   arrive in pieces. Keep supplying chunks until it returns
   `Some(negotiated)`. It leaves any coalesced suffix in the input slice.
   For a complete initial cell, `Negotiated::from_initial` takes that exact
   cell. The initial header is five bytes. Negotiated v4/v5 headers use
   four-byte circuit IDs. [Initial offer example](../../packages/libraries/tor/examples/initial_versions_handoff.rs) ·
   [VERSIONS reader](../../packages/libraries/tor/src/wire/versions.rs)

2. **Drain buffered cells first.** Create a `CellFeed` using the negotiated
   framing and caller-owned storage sized for the largest expected cell.
   Call `pull_step` with the current unread input slice. On `CellDelivered`,
   inspect the borrowed cell during the visitor and call again with the same
   input slice. On `Appended(n)`, the helper has advanced the slice by exactly
   `n` bytes. Keep those unaccepted bytes in caller storage and call again.
   The feed retains any incomplete cell until enough bytes arrive.
3. **Refill on `NeedInput`.** The feed has no complete cell ready, the
   current input slice is empty, and capacity remains. Read at most the
   smaller of nonempty scratch space and `feed.remaining_capacity()`.
   The caller observes end of input. After delivering any complete cells,
   `feed.unread()` reports the remaining bytes, which may belong to an
   incomplete cell. `ReadLimit` means an incomplete cell has filled the
   feed. Stop the replay or revisit the storage bound before retrying.
   [CellFeed contract](../../packages/libraries/tor/src/wire/cell_feed.rs)

The socket-free example exercises framing progress on supplied bytes. The
[embedding guide](NETWORK_ADMINISTRATION.md#embedding-the-portable-tor-library)
covers the separate stream lifecycle and caller-owned deadline. For live
use, the transport owner must authenticate the channel, admit the exact
circuit and confirm retirement. Application completion and peer EOF can
precede that confirmation. [Responder certificate inputs](TOR_RESPONDER_CERTIFICATE_INPUTS.md)
