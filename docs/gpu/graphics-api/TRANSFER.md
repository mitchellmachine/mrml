# GPU-0 transfer contract

**PLANNED.** GPU-0 takes a buffer from allocation to a known byte result through an admitted queue. It requires byte fill, copy, host upload and readback of owned content, reusable command graphs, monotonic timelines and loss notification. It has no shader or display prerequisite.

| Operation | Precondition and effect |
| --- | --- |
| Create buffer | Nonzero extent, supported usage and available commitment. Return a fresh initialized generation or reject before publication. Never expose prior contents or padding. |
| Map / finish mapping | Require the proper host-visible property, map right and content direction on the exact range. Multiple readers or one exclusive writer. Finish publishes writes before device consumption and removes the CPU view. A failed flush or loss invalidates the result. |
| Fill | Transfer domain, writable transfer-destination view. Write the byte value throughout a nonempty half-open interval. |
| Copy | Transfer domain, readable source and writable destination with matching usages. Check both ends with checked arithmetic. Reject overlapping intervals of the same backing, including aliased views. Other bytes remain untouched. |
| Submit / complete | Reserve bounded execution, bytes and a completion slot. Completion means writes are visible to admitted dependent operations. CPU reads still require a synchronized read mapping. |
| Retire | Block new uses immediately. Keep the backing charged until pending uses finish or revocation completes. Reusing a slot never revalidates an old reference. |

### Graphs and timelines

Sealing a graph snapshots nodes, typed input/output views, access modes, dependencies and bounds. Validate all nodes before any command of this submission executes. Reject unknown operations, cycles, excessive nodes/edges, invalid ranges, unordered conflicting accesses and undeclared resources. Detect conflicts on underlying ranges, including distinct handles for the same allocation. Independent reads may overlap. An ordered write then read permits the backend to infer transitions. A reusable graph may bind new values only through predeclared, typed, bounded parameters validated at submission.

A timeline has one producer, one generation and increasing finite point values. The baseline admits waits only on earlier accepted points with a live producer. This prevents a cross-queue cycle through a promise that nobody will fulfill. Retire before counter wrap. The scheduler cannot publish success past an unsatisfied earlier point. Loss poisons affected points and wakes waiters. A deadline ends a wait and does not cancel work. A timeline point signals rendering or transfer completion only. Presentation release has a separate owner and point.

### Normative example

The following service calls describe the expected sequence. The broker has already granted the client a bounded transfer queue, pool and mapping rights.

```text
a = pool.buffer(8, usage = [host_write, copy_source])
b = pool.buffer(8, usage = [copy_destination, host_read])
with a.map_write(0..8) as upload:
    upload.write([10, 11, 12, 13, 14, 15, 16, 17])
finish(upload)
g = graph()
f = g.fill(b[0..8], byte = 0xEE)
g.copy(a[2..6], b[1..5], after = f)
p = queue.submit(g.seal())
wait(p, deadline)
read = b.map_read(0..8)
expect(read, [238, 12, 13, 14, 15, 238, 238, 238])
finish(read)
```

After successful completion, submitting the same immutable graph again produces that same byte result at a later point. Changing the destination to `b[6..10]` rejects the entire graph, including the fill. Revoking `a` after sealing denies a new submission. A read mapping while a conflicting write is in flight must fail with a typed busy result or wait on an explicitly supplied dependency within its deadline. No automatic escalation to pin, share or DMA is permitted.

Typed outcomes distinguish invalid description, unsupported feature, authority denied, stale generation, conflicting access, quota exhaustion, queue full, deadline, revoked, device lost and uncertain execution. Avoid diagnostics revealing other domains' resources. An invalid request consumes bounded validation effort but cannot advance a successful point or partly modify the destination.
