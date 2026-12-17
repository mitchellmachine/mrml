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

## Seek a caller-owned input

Use [FiniteInput::new_seekable](src/input.rs) when the hosted caller
already has a seekable open file description backed by finite,
immutable bytes. The same instance retains the position for both
seek and sequential reads. The constructor for sequential-only
input refuses seek.

Start, current position, and end of input are the three supported
origins. Seek returns the new signed 64-bit byte offset. A seek
past EOF changes the offset without growing the source, and a
subsequent read returns zero until the cursor is moved back into
range. A negative resulting position or signed overflow leaves the
cursor unchanged. The hosted API reports typed refusals. A future
syscall adapter must resolve the granted open file description
before selecting this profile or translating its result to an errno.

The [seek fixture](fixtures/seek_hosted.rs) checks the three origins,
the next ordinary read, refusal with the previous cursor, and reads
at offsets past EOF. The model uses caller-supplied bytes and has
no descriptor table or host file access.
[Linux lseek](https://man7.org/linux/man-pages/man2/lseek.2.html)

## Borrow aliases of one input description

An [OpenInputDescription](src/input.rs) takes ownership of a hosted
caller's already-admitted FiniteInput and keeps its current cursor.
Borrowed aliases of that description share the cursor and its seek
policy. A separately constructed description starts with its own
cursor even when its input borrows the same bytes. Each alias is
bound to the lifetime of its description, which remains responsible
for the cursor after the alias borrow ends.

The [alias fixture](fixtures/open_description_alias_hosted.rs) shows a
read through one alias advancing the second, a seek through the second
changing the first alias's next read, and a separate description
reading in its own order. The contract covers single-threaded hosted
borrows. Descriptor allocation, native duplication and revocation belong
to the future runtime owner.
[Linux dup and shared offsets](https://man7.org/linux/man-pages/man2/dup.2.html)

## End a hosted alias borrow

The [lifetime fixture](fixtures/input_alias_lifetime_hosted.rs) keeps one
alias alive while another goes out of scope. The surviving alias reads
the next byte from the shared cursor. After that entire description
leaves scope, an independently opened description over the same bytes
continues from its own position.

The hosted example exercises Rust borrows. A future process-local
descriptor owner would end a guest handle's binding on close and retain
any other aliases of the same description. On ordinary process exit it
would drain that process's bindings and report termination through its
separate lifecycle path. The shared description's final release belongs
to the resource owner after its last reference and outstanding use have
ended. The typed termination status describes the exit or signal outcome.

## Close a hosted slot and drain accepted reads on exit

For Linux, closing one file descriptor removes that numbered binding.
Aliases of the same open description keep their shared cursor. Linux
can let an already accepted blocking read keep the description alive
after another thread closes its descriptor.
[Linux close](https://man7.org/linux/man-pages/man2/close.2.html)

The [slot-close fixture](fixtures/descriptor_slot_lifetime_hosted.rs)
models that lifetime with caller-owned bytes. After either alias slot
closes, an accepted read keeps its shared description until the read
finishes. A separately opened description retains its own cursor, and
the backing remains with the caller after the descriptions retire.

The [exit-drain fixture](fixtures/descriptor_exit_loan_hosted.rs) consumes
both slots at modeled process exit. No new read can begin through that
table. The already accepted read can finish, and the original fixture
lender receives one return only after the read has finished. This
single-threaded model covers ownership and ordering. The Linux guest
operations, thread-group exit, interruption and errno remain outside
its contract. [Linux process exit](https://man7.org/linux/man-pages/man2/exit_group.2.html)

A real Linux process supervisor still needs an authenticated descriptor
table and a place to retain pending reads after its task stops. Storage
must accept the exact lease return from that owner. Task termination,
address-space cleanup and the guest's terminal result are separate
events from the Storage lease return.
[Application result ownership](../../../docs/platform/LAUNCHER_APPLICATION_RESULT_OWNER.md)

## Observe an admitted input position

The [position query](src/input.rs) returns a read-only snapshot of the
receiver's admitted description. Seekable input reports its current
nonnegative signed 64-bit byte offset. Sequential-only input reports
SequentialOnly even after a read, so callers can distinguish readable
input with no exposed seek offset from a seekable input at offset zero.
The snapshot is a value that stays fixed while the cursor advances.

A caller can read the first two bytes through one alias, observe offset
two through a second alias, then seek to offset three through the second.
The first now observes offset three and its next read takes the byte at
that offset. An independently opened description over the same bytes
still reports zero. The receiver identifies the description for each
observation. Reading the snapshot or copying it does not change that
description's cursor.

The [position fixture](fixtures/input_position_hosted.rs) continues through
the last byte and a nonempty read at EOF. The zero-byte result preserves the
end offset on both aliases and leaves the destination unchanged. The
independently opened description can still read its first byte. The same
fixture also checks the sequential-only observation.

## Run the hosted I/O example

The [standalone example](fixtures/hosted_io_example.rs) starts a private
sequential cursor on five input bytes and reads the first three. It makes an
empty request, then reads one available byte at offset four without moving
the cursor. Its local sink accepts two bytes from the first read. The next
sequential read returns the final two bytes, and the following call reports
EOF. The example checks the admitted bytes and untouched suffixes in private
buffers and prints only counts.

Build the two provider libraries with the pinned MRML frontend. Use
mrml build org.mrml.library.doors-common --target windows --release and
mrml build org.mrml.library.doors-linux --target windows --release on Windows.
Use the same package IDs with --target linux on Linux. ARTIFACTS is the
matching target/mrml-native/<host>/release directory. REPLAY is a local
output path with an .exe suffix on Windows. Use the pinned RUSTC for the
selected host. Set TARGET to x86_64-pc-windows-gnullvm and LINKER to the
toolchain's bundled x86_64-w64-mingw32-clang.exe on Windows. On Linux, set
TARGET to x86_64-unknown-linux-gnu and LINKER to the host's /usr/bin/cc.
Substitute the paths in the command and run REPLAY with no arguments.

~~~text
RUSTC --edition 2024 --target TARGET -D warnings -C linker=LINKER -C panic=abort -C opt-level=3 --extern mrml_doors_common=ARTIFACTS/libmrml_doors_common.rlib --extern mrml_doors_linux=ARTIFACTS/libmrml_doors_linux.rlib packages/doors/linux/fixtures/hosted_io_example.rs -o REPLAY
REPLAY
~~~

Expected output:

~~~text
Byte counts (sequential 3, empty 0, positional 1, accepted output 2, resumed 2, EOF 0)
~~~

The example uses a local scratch sink. The printed counts grant no access to
an installed stdin or stdout endpoint.

## Drive and close a hosted console reader

`ConsoleReadSession` borrows a caller-owned `FiniteInput`. Use
`ConsoleReadAvailability::Ready` with a positive byte budget or supply
`WouldBlock` for an unavailable source. A ready request copies at most
the budget and destination length. `Progress` carries the positive
count. An unavailable request leaves the input position and destination
unchanged, and an empty destination returns `NoRequest`.

A ready nonempty read that copies nothing marks terminal `Eof`.
Subsequent nonempty requests retain that outcome even when the caller
supplies `WouldBlock`. Closing returns `Closed` once, and repeat calls
return `AlreadyClosed`. Reads on that session return `Closed` without
consuming any unread bytes. Once the borrow ends, the caller owns the
unchanged remaining input and can lend it to another session. A peer's
input and close state are independent. A lifecycle observer supplies any
modeled wait word separately.

Run the same hosted I/O example with `--read-lifecycle`. The no-argument
invocation retains its original byte-count transcript. The new mode
prints:

~~~text
Read lifecycle: short 1, would block, resumed 2, EOF, closed, wait exited 7
~~~

## Read bounded lines in the hosted example

Run the ordinary hosted I/O example with `--line-buffer N`, where `N` is
a caller-selected capacity from 1 through 8. The example lends that
slice to a small line reader over the existing hosted byte reader.
It retains partial bytes through temporary unavailability. LF completes
a line and counts toward the capacity. A full buffer without LF yields
a chunk and leaves the next source byte unread. The caller explicitly
clears a reported line or chunk before continuing. EOF reports the
number of trailing bytes, including zero if there are none.

The mode prints status and byte counts only. The existing no-argument
and `--read-lifecycle` modes keep their byte-stream behavior and output.

## Observe clean exit after buffered output and EOF

The hosted fixture reads `ok\n` into a four-byte buffer and appends only
the three bytes reported by `FiniteInput::read_into`. `WriteByteCount`
reports three bytes accepted into the caller-owned sink. A subsequent
nonempty read reports zero at EOF and preserves the read buffer. The
fixture then decodes a separately supplied ordinary wait status as
`LinuxTermination::Exited(0)` and checks the retained output.

An installed caller still needs authenticated console delivery and
termination for the same admitted launch. These checks use in-memory
bytes and a supplied wait value.
[Linux read](https://man7.org/linux/man-pages/man2/read.2.html) ·
[Linux write](https://man7.org/linux/man-pages/man2/write.2.html) ·
[Linux wait](https://man7.org/linux/man-pages/man2/wait.2.html)

Build the same example as a test harness by adding `--test
-Zpanic-abort-tests` to the command above. Run just
`REPLAY reads_to_eof_and_observes_clean_exit_after_a_buffered_write --exact --test-threads=1`.

## Drain short writes before observing wait status

The [hosted console client fixture](fixtures/hosted_console_client.rs) shows
a four-byte read buffer and a caller-owned sink. A short write advances
only the accepted prefix. The client drains the remaining bytes of that
read before reading again. A zero return from a nonempty read on
`FiniteInput` marks EOF. A zero return on a nonempty write leaves pending
bytes, so this one-shot client stops, preserves output already accepted,
and returns a stalled result. The resumable session below retains the suffix
for callers that drive it again.

After the client drains output and observes EOF, it asks the supplied
lifecycle observer for a `LinuxWaitStatus`. In the clean-exit fixture, that
observer supplies an ordinary zero wait word. EOF and write counts
describe I/O progress. The wait status comes from the separate observer.

Use the test-harness build command above with
`packages/doors/linux/fixtures/hosted_console_client.rs` as the source.
The focused selectors are shown below.

~~~text
REPLAY forwards_all_short_writes_before_observing_wait_status --exact --test-threads=1
REPLAY stops_on_zero_write_progress_without_reading_more_or_observing_wait --exact --test-threads=1
~~~

## Resume a console session across drives

[`ConsoleSession`](src/console.rs) borrows a finite input and nonempty
scratch storage. Each drive offers at most one write. `Progress` reports a
positive accepted count. A short write leaves the unwritten suffix in
scratch. `WouldBlock` reports a zero count on a nonempty request and leaves
that suffix intact for a later drive with the same logical sink. The
session reads again after the pending bytes are accepted or cancelled.

`Eof` reports a zero read after the pending output is drained or cancelled. Later
drives keep returning `Eof` without calling the writer. The hosted client
consults its separately supplied wait observer after that result. The
session uses caller-owned I/O values and grants no console or lifecycle
authority.

The [interleaved fixture](fixtures/hosted_console_interleaved.rs) gives two
sessions separate input, scratch storage, output budgets and wait observers.
A full two-byte budget leaves the first session's suffix pending. Its peer
still offers its own next bytes, reaches EOF and observes its own exit
while the first session is blocked. When the caller makes the remaining
space available in the first sink, that session finishes and observes a
different exit. Stable EOF calls neither write nor observe wait again.

Build the fixture with the pinned test-harness recipe above, replacing the
source path with `packages/doors/linux/fixtures/hosted_console_interleaved.rs`.
The selector is
`REPLAY saturated_session_preserves_peer_progress_and_independent_waits --exact --test-threads=1`.

Run the resumable client controls from the original hosted console client
harness.

~~~text
REPLAY resumes_the_retained_tail_after_short_and_zero_writes --exact --test-threads=1
REPLAY resumed_client_observes_wait_after_drained_eof --exact --test-threads=1
REPLAY independent_console_sessions_keep_distinct_pending_bytes_and_eof --exact --test-threads=1
~~~

## Preserve hosted writer errors

`ConsoleSession::drive_with_status` lets the supplied writer return a
successful byte count or an explicit x86-64 Linux write errno.
The hosted profile admits `EBADF` (9) and `EAGAIN` (11). A refusal
retains the pending suffix and leaves the neighboring session's
cursor and output alone. A short success advances only the accepted
count. An impossible writer count remains a fixture contract error.
A successful zero count retains the existing hosted `WouldBlock`
result. The legacy `drive` entry point still reports unclassified
writer refusal as `Rejected`. Neither entry point looks up a real
descriptor or reads a native errno or wait status.
[write(2)](https://man7.org/linux/man-pages/man2/write.2.html)

## Cancel a pending hosted write

`ConsoleSession::cancel_pending_write` detaches the unwritten suffix of the
current request and returns a borrowed view of those bytes in the
caller-owned scratch buffer. Copy or consume the view before the next
mutable use of the session. Bytes already accepted stay in the sink.
The canceled bytes will not be offered again by the session.

Cancelling calls neither the reader nor the writer, and leaves the input
cursor at its current position. A later drive can read the next input.
Cancelling again without a pending request returns `None`. EOF is still
observed by driving the session to an empty read. The caller separately
supplies the wait status after EOF, as in the existing client.

A caller that wants to retry can copy the cancelled suffix before ending the
session borrow. Use those bytes as a new finite input and send them to the
same sink before continuing the original unread input. Retry receives only
the unwritten bytes, even if the retry itself writes in short steps. Ending
the session borrow releases caller storage. EOF still comes from a drive of
the input, and the wait word comes from the caller's lifecycle observer.

Build the hosted console client test harness described above and run:

~~~text
REPLAY cancels_only_the_unwritten_tail_and_leaves_the_peer_usable --exact --test-threads=1
REPLAY cancellation_after_zero_progress_keeps_eof_a_separate_drive_result --exact --test-threads=1
REPLAY retries_cancelled_tail_once_before_draining_unread_input_and_observing_wait --exact --test-threads=1
~~~

## Finish a drained hosted write side

After a drive reports `ConsoleDrive::Eof`, call
`ConsoleSession::finish_write` to finish that session's write side.
Before EOF, `AwaitingEof` asks the caller to drive again. If there are
buffered bytes, `PendingBytes(n)` leaves the entire unwritten suffix
in place so it can be drained or explicitly cancelled. Temporary
backpressure (`WouldBlock`) leaves the write side open.

The first successful finish returns `Finished`. Later finish calls
return `AlreadyFinished`, and either drive method reports
`WriteFinished` without invoking the writer. Another hosted session
remains usable. Finishing records no process exit. The caller supplies
the wait observation separately.

~~~text
REPLAY finish_preserves_backpressured_bytes_and_keeps_peer_writable --exact --test-threads=1
REPLAY repeated_finish_preserves_accepted_bytes_and_separate_wait_observation --exact --test-threads=1
~~~

## Run the standalone hosted console workload

The [standalone workload](fixtures/hosted_console_workload.rs) starts at
offset one of the synthetic input `#hello\n` and saves a position
snapshot. Its bounded sink first accepts two of four offered bytes, then
accepts zero. The workload checks the pending byte count around the zero write. It
then cancels that pending write and offers the returned suffix to the
same sink before driving the remaining input. The final drive reports
EOF without offering a write. The workload finishes its write side,
encodes both input positions, and consults a separate observer for a
clean wait status.

Use the pinned MRML frontend to build this opt-in host tool. The build
selects the Common and Linux libraries automatically. Run the resulting
executable with no arguments.

On Windows:

~~~powershell
mrml build org.mrml.tool.doors-linux-console-workload --target windows --release
.\target\mrml-native\windows\release\mrml-doors-linux-console-workload.exe
~~~

On Linux:

~~~sh
mrml build org.mrml.tool.doors-linux-console-workload --target linux --release
./target/mrml-native/linux/release/mrml-doors-linux-console-workload
~~~

The workload exits with status zero and prints the following.

~~~text
short write: 2/4 bytes
would block: 2 bytes pending
resumed: 4 bytes
snapshot: [01, 00, 00, 00, 00, 00, 00, 00]
EOF: 6 bytes, position [07, 00, 00, 00, 00, 00, 00, 00]
console: "hello\n"
wait: exited 0
~~~

The input, pause and wait value are supplied by the workload. It exercises
the caller's use of the hosted library. Installed console delivery, host
readiness, native syscall dispatch and authenticated termination require
separate evidence.

## Drive both hosted console directions

Run the standalone console workload with `--duplex`. It uses separate
caller-owned input and output sources. Both directions make short
progress, then pause. The read-first case closes the read side before
draining and finishing output. The write-first case finishes the write
side before reading another byte and closing input. The caller then
seeks and reopens its input, reads the exact suffix, and observes EOF.
A separate observer supplies the modeled wait status for each case.

The no-argument console workload retains its original transcript.
The separate hosted I/O example also retains its original modes.

## Run a hosted worker through input, output and exit

Build the standalone workload as above. Run the hosted fixture from the
repository root and read the command's exit status immediately afterward.

On Windows PowerShell:

~~~powershell
.\target\mrml-native\windows\release\mrml-doors-linux-console-workload.exe --worker-io
$LASTEXITCODE
~~~

On Linux:

~~~sh
./target/mrml-native/linux/release/mrml-doors-linux-console-workload --worker-io
printf '%s\n' "$?"
~~~

The fixture lends immutable synthetic stdin in one-byte and two-byte read
windows, with a temporary unavailable result between them. The worker echoes
those bytes.
Its two-byte stdout sink fills, accepts nothing on a retry, then accepts the
remaining byte after the consumer drains one byte. A separate stderr capture
accepts its diagnostic while stdout is full. Empty transfers change neither
capture nor read position. After the producer finishes, the consumer reads
the last stdout bytes and observes EOF. The lifecycle records and transfers
one modeled exit.

~~~text
Worker stdin: abc (EOF)
Worker stdout: abc (EOF)
Worker stderr: !
Worker exit: 7
~~~

Expect these four lines on command stdout, empty command stderr, and command
exit status `0`. The `Worker stderr: !` line reports the fixture's separate
stderr capture. `Worker exit: 7` reports the modeled process exit supplied
to the hosted wait observer. The fixture drives readiness, EOF, drainage and
completion using caller-owned buffers. Installed stdio, process launch and
authenticated wait delivery require their own evidence.

## Drive two line requests in one worker session

Use the same command as above with `--worker-lines`. The fixture reads
`ping` and `help` as LF-terminated requests and releases one scripted reply
per completed line. Each five-byte reply fills a three-byte sink. A retry
reports backpressure, then the caller drains the accepted prefix
and collects the remainder before reading the next line. The independent
diagnostic stream advances during the blocked writes. Once both requests
are handled, the fixture observes input and output EOF, finishes the streams,
and takes one modeled completion.

~~~text
Reply 1: pong
Reply 2: okay
Worker stderr: 12
Worker exit: 7
~~~

The command exits `0` with empty command stderr. All four lines are command
stdout. The captures and exit value describe the synthetic hosted session.

Add `--partial-eof` to run the fixture with `help` as the final request
without its LF. EOF reports the four buffered bytes as incomplete. The
worker emits a reply and diagnostic only for `ping` and takes the same
modeled exit after closing the streams.

~~~text
Reply 1: pong
Incomplete request at EOF: 4 bytes
Worker stderr: 1
Worker exit: 7
~~~

The command exits `0` with empty command stderr.

Use `--worker-lines --mixed-newlines` for one LF request and one CRLF
request. The reader keeps both CRLF bytes and can receive them on separate
reads. The worker removes LF or CRLF only when comparing a completed text
request with its command. A trailing CR without LF counts toward an
incomplete request at EOF. Both complete requests produce the standard
two-reply transcript and the same modeled exit. This framing applies to
the hosted text fixture.

## Refresh a hosted view while a peer finishes

Build the standalone console workload as above and pass `--fair-view`.
The long job uses independent two-byte stdout and stderr buffers. Its
writers encounter backpressure in stdout, stderr, then stdout order. The
caller refreshes the view once per turn and drains at most one byte from
each stream. The short peer completes on turn two, while the long job
still has output to deliver. View refreshes come from the caller's
schedule. The fixture uses in-memory streams and supplied wait values.

~~~text
view=1 refresh=output blocked=stdout stdout_read=1 stderr_read=1 stdout_total=1 stderr_total=1
job=peer event=complete stdout_bytes=3 stderr_bytes=1 exit=19
view=2 refresh=peer-exit blocked=stderr stdout_read=1 stderr_read=1 stdout_total=2 stderr_total=2
view=3 refresh=output blocked=stdout stdout_read=1 stderr_read=1 stdout_total=3 stderr_total=3
view=4 refresh=output blocked=none stdout_read=1 stderr_read=1 stdout_total=4 stderr_total=4
view=5 refresh=output blocked=none stdout_read=1 stderr_read=1 stdout_total=5 stderr_total=5
view=6 refresh=output blocked=none stdout_read=1 stderr_read=0 stdout_total=6 stderr_total=5
job=long event=complete stdout_bytes=6 stderr_bytes=5 exit=7
~~~

The command exits `0` with empty stderr. The job lines show separate
modeled exit values. The long job's exit is taken after both writers
finish and the view drains both buffers.

## Run the hosted event view

Build the standalone workload as above and pass `--event-view`. The
example starts a bounded local notice relay, disconnects stdout with a
notice in flight, and reconnects it with a new registration. The view
discards the old notice and reads the first stderr byte before the
replacement stdout notice. It drains the synthetic stdout `abc` and
stderr `xy` one byte per notice, observes both EOFs, then closes
submission and joins the relay. The last line is
`event=shutdown stdout_bytes=3 stderr_bytes=2`. The command exits `0`
with empty stderr.

The view retains its buffers and validates each notice after receipt.
The relay carries only stream and registration values over blocking
in-process channels. The example exercises the local hosted fixture.

## Inspect hosted console state between operations

`ConsoleReadSession::status` copies its open, last-read-would-block,
observed EOF, or closed state. An empty request leaves the last nonempty
outcome alone. `ConsoleSession::status` copies the write side's open,
last-drive-would-block, observed EOF, or finished state and the count of
currently buffered bytes. Cancellation can reduce that count to zero
while the last drive still records backpressure. A classified writer
refusal is reported by its drive and is distinct from `WouldBlock`.

Both methods observe only local state. They do not consult readiness, move
cursors, offer pending output, or obtain a wait result. A past pause says
nothing about availability for the next operation. The existing
`--duplex` workload checks these observations before and after both
closure orders and still takes wait status from its separate observer.

### Readiness delivery for a hosted view

`ConsoleReadAvailability` is supplied to the reader by its caller.
`ConsoleRead::Eof` latches when a ready, nonempty request reads zero
bytes from the finite input. `NoRequest` and `WouldBlock` leave the cursor
in place.
[Hosted input types](src/input.rs)

`ConsoleSession::drive` calls the writer inline and retains any unaccepted
suffix. `ConsoleWriteSnapshot::pending_bytes` counts bytes still held by
the producer. Bytes already accepted live in the caller's sink, where they
can remain unread after the writer reaches `Finished`. The lifecycle
also takes its wait result inline and accounts for its own read and write
sides. A consumer with a separately owned stderr writer must account for
that stream independently. [Hosted output and lifecycle types](src/console.rs)

The stream owner would need to supply a readiness registration for each
admitted job and stream. Establishing the registration must include
observing current state or otherwise guarantee delivery of a change that
races registration. The owner signals when bytes become available or the
producer finishes, including a finish with an empty sink. A full sink's
transition to free capacity lets the owner resume the blocked writer.
Disarming a registration must prevent a late notification from being
applied to a replacement stream.

A host consumer can use the same bounded read budget as `--fair-view`.
On notification it services each ready stream once, then queues another
turn only for work it can still observe. If no work is available it
returns to waiting. It delivers remaining accepted bytes before reporting
output EOF, once the producer is finished and that sink is empty. It then
disarms just that stream. Other streams and jobs retain their interests,
and the terminal result comes from the separate wait observer.

The hosted library leaves readiness registration to the caller. The
owner integration should verify a registration racing the first write,
producer finish with unread bytes, and separate EOF and peer progress
without periodic probing. The fixtures exercise caller fairness and bounded local notice delivery.
[Fair hosted view](#refresh-a-hosted-view-while-a-peer-finishes)
[Hosted event view](#run-the-hosted-event-view)

#### Missing stream-owner operations

In the workload, [`BufferedOutput`](fixtures/hosted_console_workload.rs)
owns the accepted byte count and drains bytes with `drain_into`.
`ConsoleSession::finish_write` tracks producer finish separately, and
`print_fair_view` drives both on one call stack. A host that wakes a
waiting view needs a queue owner at this sink boundary with access to
both the accepted bytes and the writer's finish transition.

The owner needs these operations on an already admitted output stream.
The names below describe the required behavior.

- `arm_read` checks the queue and arms one waiting view in the same
  serialized operation. It returns readable immediately for queued bytes,
  EOF with no remaining registration for a finished and empty queue, or
  an armed registration for an open and empty queue. A successful nonzero
  offer to the empty queue or a successful writer finish makes the
  armed registration ready in that same
  serialization domain. The owner can coalesce wakeups into one pending
  wake per registration and schedule the view after releasing queue access.
- `read_ready` copies at most one destination's worth of accepted bytes.
  A nonempty read of an empty open queue would block. A nonempty read of
  an empty finished queue returns EOF and disarms that stream atomically.
  An empty destination requests no read and leaves the registration intact.
  When an open queue goes from full to having space, its writer can resume.
- `disarm_read` cancels only that stream's registration. A scheduled wake
  must still match the live registration when the view handles it, including
  after slot reuse. The view rearms after its bounded read if it still
  needs data. That check also finds bytes left in the queue.

The first owner-level check should run one write on either side of arming,
finish with unread bytes and with an empty queue, and deliver a queued wake
after disarm and replacement. Use an independent peer stream to verify
progress and show that a queue wake leaves the modeled wait result alone.

## Check independent hosted startup snapshots

Run the hosted console workload with `--startup-sessions`. It opens two
caller-owned byte snapshots and reads them again in reverse order using
the existing startup argument-table planner. The smaller table's exact
capacity admits only that table. Each lookup checks the original argument,
environment and directory bytes internally. The mode prints only counts
and sizes.

Startup snapshots and the terminal result have separate owners in this
fixture. The terminal tests exercise two local console sessions and check
that recording or refusing a result in one session does not change its
peer. They do not use startup data to associate a result with a session.

## Copy planned startup metadata locally

Run the hosted console workload with `--startup-copy` to copy opaque
metadata bytes between two disjoint layouts in one local window per
session. It exercises populated and empty tables, short and overlapping
destination refusal, exact-fit retry, and unchanged bytes outside the
destination. The output contains only argument-prefix and auxiliary
byte counts. It also checks that a zero-length window and a same-size
layout with different slot counts leave both buffers intact. Alternating
between two sessions with equal layout shapes copies each session's own
record and preserves both windows outside the selected destination.
The fixture never assigns guest addresses or places strings.

## Drive a hosted startup request to a result

The `--startup-to-result` mode plans the argument table for each already validated
request, then drives two independent hosted consoles using caller-owned
buffers. The first handles a short write and temporary backpressure before
draining and taking the observed exit. The peer reaches its bounded drive
limit and takes a cancellation receipt for its still-pending output.
The mode prints only counts and typed results.

The example chooses the drive limit and cancellation policy. A refused
startup window returns the original console untouched. A refused write
retains pending output. If the wait is absent after output finishes, the
same workflow can retry the observation without driving the writer again.
Startup planning does not place guest arguments or associate a wait with
a process.

## Collect a terminal result without input text

Run the standalone workload with `--terminal-summary`. The hosted
frontend collects the read and write statuses only after the read side
is closed and the write side is finished. `HostedConsoleLifecycle` owns
those two sides and the terminal result together. Its read-only status
reports pending drain until both sides finish, then awaiting observation
until a terminating wait is recorded. EOF alone leaves the drain pending.
An absent, continued or stopped wait leaves the lifecycle ready for a
later observation. Completed status can be read repeatedly. A further
recording attempt refuses before calling the observer. An exit code and
a signal with the same numeric value remain distinct.

Dropping a hosted lifecycle releases its borrowed input and scratch. A
new lifecycle over that caller-owned backing starts with no completion
and no pending output.

`HostedConsoleLifecycle::cancel` consumes a lifecycle before a wait result
is recorded. Its cancellation receipt counts the discarded buffered output.
Already accepted output stays with the sink and unread input stays unread.
The call releases both sides without invoking I/O or observing wait. A
lifecycle with recorded completion is returned intact.

An external caller uses `into_completion` to take the first recorded
Linux termination and release both console borrows. Before completion,
the call returns the intact lifecycle so the caller can drain or wait for
an observation. Successful completion and `cancel` both consume the
lifecycle. The resulting values carry no I/O handles. Reusing the backing
creates a fresh hosted lifecycle with its own observation.

The result contains only the two direction statuses, the pending write
count and the observed termination. The example prints those values
without copying input or output bytes into the result. Add
`--signal` to the `--terminal-summary` command to supply a modeled signal
15 and report `wait signaled 15`. The default summary reports the separately
modeled `wait exited 7`. This local example does not establish any
relationship to an installed process.
