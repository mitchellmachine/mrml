# Doors hosted Linux input

The Linux personality's [FiniteInput](src/input.rs) owns one sequential
cursor over immutable bytes supplied by the caller. The destination slice
defines the request length. Each operation copies the smaller of that
length and the remaining input. It advances the cursor by that count and
leaves the destination suffix untouched. The signed 64-bit
ReadByteCount reports the bytes copied by that operation.

| Sequential case | Result |
| --- | --- |
| The destination fits the remaining input | Fill the destination and advance by the number copied. |
| Destination exceeds the remaining bytes | Copy the remaining bytes and return a short count. |
| Empty destination | Return zero and preserve pending input. |
| Nonempty destination at the end of the finite source | Return zero and leave the destination unchanged. |

The hosted source begins after a caller has selected and supplied the
bytes. The finite-source contract excludes open-ended streams, waiting,
signal interruption and native descriptor errors. An installed stdin
owner would first resolve an authorized readable descriptor on the active
endpoint and authenticate delivery of the admitted bytes. Descriptor
resolution and EOF policy for a live terminal belong to that owner.
[POSIX read](https://pubs.opengroup.org/onlinepubs/9799919799/functions/read.html) ·
[Linux read](https://man7.org/linux/man-pages/man2/read.2.html)

The [sequential fixture](fixtures/read_sequential_hosted.rs) checks partial
progress, the untouched destination suffix, EOF and an empty request before
the first byte. It uses synthetic slices only.

## Positional reads from seekable fixture data

[read_at](src/input.rs) takes caller-supplied seekable fixture bytes and an
explicit signed 64-bit offset. It returns the same count as a sequential
read of the suffix from that offset, with no sequential cursor in the call.
An offset at or beyond the end returns zero. An empty destination returns
zero for a valid offset. A negative offset returns None before any copy,
which represents offset rejection only. A future ABI adapter would map
that case to EINVAL after authenticating the descriptor and selecting this
seekable profile. Nonseekable descriptors require an independent ESPIPE
decision from their owner and stay with the sequential path. No native
errno, descriptor lookup, or file operation occurs in these fixtures.
[POSIX read and pread](https://pubs.opengroup.org/onlinepubs/9799919799/functions/read.html) ·
[Linux pread](https://man7.org/linux/man-pages/man2/pread.2.html)

The [positional fixture](fixtures/read_positional_hosted.rs) checks a short
read near the end, subsequent sequential cursor position, zero counts at
and beyond EOF, and negative-offset rejection with an untouched buffer.
