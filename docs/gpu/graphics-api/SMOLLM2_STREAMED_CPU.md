# SmolLM2 CPU inference from verified extents

On 2026-12-01 the hosted MRML evaluator ran all 32 SmolLM2 layers and the tied vocabulary projection on Windows and Arch under WSL2 using one open model backing. It authenticated metadata, tokenizer and tensor bytes through the bounded reader from source checkpoint `df129f07f2d6d7ca74703f6a618525a0220eee45`. The ordinary native guest still lacks delivery of that backing.

## Ordinary application launch

The package launcher verifies package identity, class, selected root, version floor and executable envelope. It selects a single executable payload by purpose and architecture. Both launchers admit one application interface projection with `Rights::SIGNAL`. Neither binds a storage principal's open model handle to that application. The kernel defines the `FilePortal` projection kind. The documented single-file `READ` share still needs a backing, application-bound descriptor and read service. [Package input](../../../packages/libraries/vmm-task-package/src/lib.rs) · [KVM application admission](../../../packages/tools/vmm/kvm-run/src/main.rs) · [WHP application admission](../../../packages/tools/vmm/whp-run/src/main.rs) · [Projection definition](../../../packages/system/kernel/src/microvm_projection.rs) · [File share design](../../PARAVIRTUAL_DEVICES.md)

The storage broker can reserve and activate an attenuated child handle for an authorized directory principal. It requires an authenticated provider lookup tied to the mount generation, parent and stable child object. The provider launch code binds transfer memory to a filesystem provider task. The existing microVM block-read adapter requires an independently bound queue, session and selected provider. None supplies the ordinary model application with a read grant for one exact immutable file. Native execution needs an owner-authorized handoff of that object, bounded reads bound to the live guest identity, and retirement on revocation, restart or teardown. Native backing and private resident charges remain unmeasured. [Storage broker](../../../packages/services/storage/src/filesystem_open.rs) · [Provider launch](../../../packages/services/storage/src/filesystem_provider_launch.rs) · [Block-read adapter](../../../packages/services/storage/src/microvm_block_read.rs)

## Execution and memory

The opt-in CLI opens the pinned external GGUF once. The reader verifies the entire object, builds a private page hash index and rechecks each newly fetched page. The header parser requests at most 16 KiB at a time. Shape and architecture checks use the parsed metadata. The verified 33-token prompt runs through each layer in causal position order before the evaluator releases that layer's seven packed matrices and two normalization vectors. Cached decode rereads the weights, reusing each layer's FP32 keys and values. The output head uses the original embedding extent in tiles of at most 64 rows. A failed layer or head read discards the partial evaluation and resets the cache. The diagnostic bounds a sequence to 64 positions. [Streamed graph](../../../packages/tools/graphics-projection/src/cpu_logits/graph/streamed.rs) · [Reader contract](MODEL_EXTENTS_AND_JOINER.md)

| Item | Bytes | Lifetime |
| --- | ---: | --- |
| External GGUF backing | 386,404,992 | One read-only host file handle |
| Digest index and verified page | 188,704 + 65,536 | Reader lifetime |
| Packed matrices and FP32 norm payload in one layer | 10,444,800 + 7,680 | One layer per pass |
| Final norm | 3,840 | Model lifetime |
| Tied head tile | 65,280 | Vocabulary projection |
| FP32 KV for all layers at 34 positions | 2,785,280 | Logical cache payload |
| Hidden states for a 34-token replay | 130,560 | One forward call |
| Returned FP32 vocabulary vector | 196,608 | Per result |

These payload sizes exclude allocator capacity, metadata, reference outputs, transient activations and runtime overhead. Layer staging and head tiling occur at different times. Process measurements below include the diagnostic and its oracle. OS file-cache residency is outside those measurements.

## Full-vocabulary comparison

The GGUF SHA-256 was `48ab3034d0dd401fbc721eb1df3217902fee7dab9078992d66431f09b7750201`. The saved independent Transformers logits had SHA-256 `621c01e7d0b5d7f859e0bec8587f95ccb05b98a6e682bcc11c0f227db91b7090`. Each run checked all 49,152 values at the final prefill position and after appending token 14297. The original gates require finite outputs, maximum absolute error at most 0.30, RMS error at most 0.060 and identical top ID. Both hosts produced tops 57 and 22806, and all cached logits agreed bit for bit with the freshly reset 34-position replay. The ordered output digests matched the prior compact evaluator on each host. [Independent oracle](SMOLLM2_CPU_LOGITS.md) · [Resident baseline](SMOLLM2_COMPACT_CPU.md)

| Oracle 5 host | Cold ready s | 33-token prefill s | Cached token s | Process peak MiB | Prefill max / RMS | Cached max / RMS |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| Windows | 2.008 | 5.001 | 1.296 | 26.38 | 0.0000333786 / 0.0000069580 | 0.0000219345 / 0.0000047713 |
| Arch under WSL2 | 4.370 | 7.165 | 2.648 | 26.11 | 0.0000329018 / 0.0000068664 | 0.0000205040 / 0.0000040493 |

The release processes ran separately on the same host with the GGUF on the Windows volume. Cold ready includes opening and verifying the oracle and backing (1.957 s Windows, 4.317 s Arch), parsing metadata, verifying prompt IDs and preparing the streamed evaluator. The OS file cache could be warm. Windows reports the largest observed process peak-working-set counter at 10 ms sampling intervals, 27,664,384 bytes. Arch reports the completed process's peak RSS, 26,740 KiB. Rereading and authenticating weights costs time on every decode. These are single-run hosted CPU measurements. Speech processing, guest IPC and interactive generation require separate evidence.

Build with `mrml build org.mrml.tool.graphics-projection --target windows --release` or its Linux counterpart. Run `mrml-graphics-projection MODEL.gguf --cpu-logits-streamed REFERENCE.f32le` against the two pinned external files. Run the release tensor and model-cpu test suites for each host. The tensor suite covers bounded sequential header refills and propagation of a backing read error.
