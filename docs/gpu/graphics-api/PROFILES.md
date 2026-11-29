# Compute, ray tracing and backend profiles

**PLANNED.** The graphics service supports transfer, desktop rendering, general compute and ray tracing as distinct contracts. A headless client may request compute alone. Discovery returns a versioned, bounded set of operations, limits, formats and synchronization scopes for the selected projection. It identifies supported, authorized features separately from current resource availability. Required features outside the intersection reject admission. Unrequested or unknown features confer no authority.

| Profile | Portable meaning | Additional bounds and authority |
| --- | --- | --- |
| GPU-0 Transfer | Buffer fill, copy, host mapping and timelines | Transfer direction, content rights, bytes and mapped ranges |
| GPU-1 Desktop | Sample and render images, hand off a frame | Graphics domain, attachment access and scoped presentation |
| GPU-2 Compute | Typed module dispatch into explicit bindings | Independent compute right, permitted address spaces, workgroup dimensions, invocation count, shared bytes, instruction/time budget |
| GPU-3 Matrix | Typed tensor and matrix operations | Matrix right, element formats, shapes, strides, quantization, backing and placement |
| GPU-4 Advanced graphics | Ray traversal and optional mesh/task stages | Independent ray authority, geometry inputs, acceleration-structure generation, scratch, ray count, traversal and output bounds |
| GPU-5 Media | Decode, encode and video processing | Separate engine rights, sessions, format and output limits |
| GPU-6 Fabric | Peer transfer and RDMA | Peer-specific memory views, NIC queue, export capability, IOMMU and revocation |

Profile numbers describe dependency milestones. An advertised subset must enumerate exact operations and limits. A subset cannot be reported as a complete profile. Graphics does not imply compute. A GPU-4 implementation can advertise ray support independently of mesh/task support.

### GPU-2 dispatch

Seal an admitted, typed compute module and bind each declared slot to an exact buffer, image or tensor view. The validator must derive the read/write footprint or require a safe runtime bounds check. Bindings include element type, address space, length, alias rules and permitted atomics. Check each nonzero group dimension, product of groups and lanes, dynamic scratch and total work before accepting. Bound loops and indirect work with enforced execution limits. Forbid undeclared effects, opaque native binaries, data races and out-of-scope barriers in Safe GPU. Require compiler-derived metadata with a verified module identity. Guest declarations alone are insufficient.

For a reference case, dispatch four independent invocations. Invocation i reads unsigned 32-bit element i from an immutable binding and writes its value plus one modulo 2^32 to a disjoint four-element result. Input [0, 1, 41, 4294967295] yields [1, 2, 42, 0]. A fifth invocation, a writable input alias or a graphics-only grant rejects before any output write. Signal the completion timeline only after all four results are visible. A fixed trusted reference kernel can test this vector before support for admitting general modules exists.

### GPU-4 ray tracing

The first portable ray operation traces bounded rays against an immutable scene snapshot and returns nearest-hit or miss records. Geometry references typed finite triangle vertices, bounded indices, transforms and instance masks. Building a scene requires authorized geometry reads, exact generation, bounded scratch/storage and build work. The resulting acceleration structure is an opaque, revocable derived resource. Rebuilding or updating geometry creates a new scene version. Revoke dependent use when backing authority expires. Internal trees, hardware handles and addresses stay private.

A trace binds an admitted scene, typed ray input and disjoint writable result, a finite interval per ray, a mask and a maximum ray/work count. Reject zero direction, non-finite input, invalid intervals/indices, unresolved versions and undersized output before dispatch. The baseline computes closest in-range hit with a defined primitive/instance identity and distance, or a miss. Equal-distance tie-breaking, shared edges, precision and tolerance require reproducible CPU/physical test vectors before freezing a schema. Recursive/user hit programs require separate advertised stage limits and depth/work budgets. They cannot call into other domains or obtain raw scene memory.

Example conformance scene: one two-sided triangle with vertices (0,0,1), (1,0,1), (0,1,1), identity transform and one enabled instance. A ray from (0.25,0.25,0) in direction (0,0,1) over [0,2] hits primitive 0 at distance 1. A parallel ray from (2,2,0) misses. A trace through a stale scene generation fails with no new successful point. A future CPU reference may use bounded exhaustive triangle traversal. A physical backend may select acceleration privately. Both must pass the same visible hit/miss, bounds, stale-generation and loss cases. Neither path is required by GPU-1.

### What crosses the service boundary

Safe GPU uses typed objects, address spaces, bounded graphs and safe synchronization. Advanced GPU adds scoped, validated constraints only after a benchmark against inference and a complexity review. Raw/Vendor is separately authorized, audited and revocable for driver/compiler research. There is no general unsafe GPU right. Require separate self and device profiling grants.

MRML High IR describes typed operations, memory effects and synchronization. Libraries can evolve reductions, matrix algorithms, attention and fusion without adding graph opcodes. Machine IR, workgroup scheduling, instruction selection, packet formats, cache operations, barriers and device layout belong to the backend. Subgroup widths are discovered. No portable requirement assumes 32 lanes or NVIDIA layout. Keep CPU ownership/CFG compiler gates in their established order. A future vendor feature supplies a versioned namespace, portable use case, safe bounds, measured need and an unsupported result on other backends. [GPU architecture](../GPU_ARCHITECTURE.md) · [Compiler](../../COMPILER.md)
