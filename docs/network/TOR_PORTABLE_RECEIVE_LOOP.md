# Embedding the portable Tor receive loop

MRML software on Windows and Linux can use the same caller-owned buffers to
replay synthetic Tor v4/v5 link bytes. Start with the socket-free
[CellFeed pull example](../../packages/libraries/tor/examples/cell_feed_pull.rs).

1. **Separate the initial cell.** If the fixture starts before version
   selection, collect the bounded initial VERSIONS cell and pass exactly that
   cell to `Negotiated::from_initial`. Its narrow header is five bytes. If the
   read also contains post-negotiation bytes, retain that suffix in the same
   scratch buffer. Both modeled versions use four-byte circuit IDs after the
   initial cell. [VERSIONS reader](../../packages/libraries/tor/src/wire/versions.rs)
2. **Drain buffered cells first.** Create a `CellFeed` using the negotiated
   framing and caller-owned storage sized for the largest expected cell.
   Call `pull_step` with the current unread input slice. On `CellDelivered`,
   inspect the borrowed cell during the visitor and call again with the same
   input slice. On `Appended(n)`, the helper has advanced the slice by exactly
   `n` bytes. Keep those unaccepted bytes in caller storage and call again.
   The feed retains any incomplete cell until enough bytes arrive.
3. **Refill on `NeedInput`.** The feed has no complete cell ready, the current
   input slice is empty, and feed capacity remains. With nonempty scratch
   space, read at most the smaller of its length and
   `feed.remaining_capacity()`. Handle source EOF separately. A
   `ReadLimit` means an incomplete cell filled the feed in this loop. Stop
   the replay or revisit the storage bound before retrying.
   [CellFeed contract](../../packages/libraries/tor/src/wire/cell_feed.rs)

These steps report framing progress on supplied bytes. Installed use requires
the transport owner to authenticate the peer, admit the exact circuit, enforce
the operation's monotonic deadline, and confirm retirement before the stream
slot can be reused. Application completion or EOF can precede that owner
confirmation. [Responder certificate inputs](TOR_RESPONDER_CERTIFICATE_INPUTS.md)
