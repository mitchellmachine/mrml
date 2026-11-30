# CUDA evidence from the MRML inference CLI

On 2026-11-29 the Windows host build of `org.mrml.app.cli` loaded a synthetic GGUF, reported a Blackwell execution plan, generated one token and exited with status 0. The Blackwell plan requires successful CUDA device creation and device information lookup in [model.rs](../../packages/gpu/tensor/src/model.rs). The portable fallback has a different label. The workload contained zero transformer layers. Its result establishes CUDA discovery in the actual CLI. A subsequent instrumented one-layer run verified GPU execution and vocabulary scores, as detailed below.

## Build and reproduction

| Item | Value |
| --- | --- |
| Host | Windows x64 build 26300, NVIDIA GeForce RTX 5070 Ti, NVIDIA driver 621.40 |
| Source | `mitchellmachine/mrml`, revision `2c5d3b4a0ac4aeb2a98cb94f50b4bbd9d3733ce8`, isolated checkout |
| Compiler | Installed Oracle 5, rustc 1.102.0-nightly `df75c16c9`, LLVM 23.1.6, x86_64-pc-windows-gnullvm |
| Application | mrml-cli 0.0.1, Windows debug, SHA-256 `03244a19513d9c8f8c9ef0c9df7f6f0893dcbf3460033dea90e63c25d790a525` |
| Fixture | 768-byte GGUF v3, SHA-256 `6a55e1887778220917069849e2f4c663d2d6edb5e2423c9a6a1526604eec8d42` |

With the installed Oracle bin directory first on PATH and its rustc selected, the build commands were:

```powershell
cargo build --locked --offline
./target/debug/mrml.exe build org.mrml.app.cli --target windows
```

The build emitted Rust-generated CUDA PTX. The synthetic file uses little-endian GGUF v3. In order, its metadata comprises U32 `general.embedding_length=32`, U32 `general.block_count=0`, and string array `tokenizer.ggml.tokens` containing `<unk>`, `<bos>`, `<eos>`, `x`. The sole F32 tensor `token_embd.weight` has dimensions [32,4], offset zero and 128 values of 0.125. Tensor data starts on a 32-byte boundary with zero padding.

Run in an empty fixture directory with the executable on PATH, empty HF_MODEL, closed stdin, a dummy API key, and the server URL set to an unused loopback port. The first run used a 15-second parent timeout.

```text
mrml-cli --model tiny.gguf --workspace-root . --backend cuda --ctx-size 32 --max-tokens 1 --no-auto-approve --prompt x
```

The log reported 4 vocabulary entries, effective context 8192, zero planned or resident layers, then `Blackwell matmul=Q4F32 moe=IndexedGemv attention=Causal graph=false prefill=128 kv-page=64`. These are selected algorithms. In [engine.rs](../../packages/libraries/model/src/engine.rs), the model constructor accepts but ignores the backend and GPU-layer hints. A successful exit or the CUDA command-line switch alone is insufficient evidence of GPU computation.

## Capture boundary

No usable Nsight Systems CLI, legacy nvprof or CUPTI library was found in the installation locations searched. No profiler options were applied and no profiler report was produced. The initial zero-layer run yielded only its console log. The subsequent application diagnostic measured Driver API returns and stream completion. Raw GPU commands were unavailable. The application console log and synthetic fixture are retained outside Git.

For a repeat on a host with NVIDIA tracing provisioned, launch the executable directly with Nsight Systems CLI using CUDA tracing, process-tree scope, CPU sampling and context-switch collection disabled, CUDA memory usage tracking enabled, a short duration and a private report destination. Check the installed CLI's option support. Start with this fixture, then a small supported nonzero-layer fixture. Require a CLI-attributed driver call correlated to GPU kernel or copy activity, plus the expected numerical result, before claiming execution. Preserve stream/context IDs and correlation IDs when sorting by timestamp. Distinguish host API duration, enqueue time, device start/end, and stream completion. Separate streams may overlap. [Nsight Systems User Guide](https://docs.nvidia.com/nsight-systems/UserGuide/index.html) and [CUPTI activity and correlation](https://docs.nvidia.com/cupti/main/main.html).

## One-layer application trace

The same CLI revision rebuilt with a local opt-in diagnostic generated one token and exited successfully on the same RTX 5070 Ti. The fixture used one dense layer, dimension 32, four vocabulary entries, Q8_0 embeddings with nonzero values, and seven correctly sized Q4_0 projection tensors with zero weights. The existing trainer emits F32 tensors for a different architecture. A local fixture generator wrote the quantized shapes the inference path actually consumes. Fixture size was 336,064 bytes, SHA-256 0682a62760ac376af2235e0d9788a5d334cc5feceac5eaa460b796ec7ab2c518. The diagnostic binary SHA-256 was f6181c1abb37bd2e6ea1b9f79fa9449d6197e0d294bc7d825eb79b1472d61961.

The model reported one CUDA-planned layer and zero fully resident layers. During inference the instrumented Driver API boundary recorded 163 successful kernel launches on one stream. A diagnostic event recorded immediately after each launch on that stream completed successfully. Every recorded API status was zero. Synchronizing each event serializes the diagnostic run, so elapsed time and natural overlap cannot be inferred. No hardware activity timestamps, raw commands, CUDA Runtime API calls or lower-level submission records were collected. [NVIDIA event semantics](https://docs.nvidia.com/cuda/cuda-driver-api/group__CUDA__EVENT.html).

| Observed operation | Calls | Total bytes |
| --- | ---: | ---: |
| Device allocation / free | 30 / 30 | 9,047,068 allocated |
| Host to device, synchronous | 21 | 354,956 |
| Host to device, asynchronous | 55 | 7,040 |
| Device to host, synchronous | 55 | 6,928 |

The CLI initialized the driver, retained the primary context, created a stream, allocated and uploaded weights, then loaded PTX and resolved six kernel functions. In each of 27 passes the observed launch order was fused Q4 QKV projection, QKV postprocessing, attention, Q4 output projection, fused Q4 GeGLU, then Q4 down projection. A Q8 vocabulary projection ran once between passes 26 and 27. The capture also includes a graph capture begin/end and graph destruction; there was no graph replay. The model used both host and device operations.

The diagnostic copied the four vocabulary logits back before sampling. A CPU calculation dequantized each embedding row, took its dot product with the host hidden state and applied the kernel's 30 × tanh(dot / 30) soft cap. GPU logits were 5.633232, 10.882747, 15.462709 and 19.234375. Maximum absolute error was 9.54e-7 against a 1e-4 tolerance. This checks vocabulary projection for this fixture. Its zero layer projections and constrained vocabulary make the generated token a weak independent correctness check.

Repeat with the local diagnostic patch and fixture generator, the same Oracle build instructions, a 15-second process timeout, and the two process-local flags below. The trace records the application's own source-level returns in host observation order. DIAG entries are added completion probes. The trace, patch and fixture generator are retained outside Git.

```powershell
$env:MRML_LOCAL_CUDA_TRACE = '1'
$env:MRML_FULL_LOGITS = '1'
mrml-cli --model one-layer.gguf --workspace-root . --backend cuda --ctx-size 32 --max-tokens 1 --temperature 0 --no-auto-approve --prompt x
```

## Numerical check with nonzero layer weights

A second one-layer GGUF used nonzero weights in every projection and distinct token embeddings. The same Windows host, RTX 5070 Ti, driver 621.40, Oracle 5 compiler and CLI base revision listed above were used. The instrumented executable SHA-256 was df74e820ab2a2b1f57a5a629050607f88d862287497c8118bdf23d26fba729a8. The 336,064-byte fixture SHA-256 was a162cc26eaf0dc258a32c1b44d7043b39bc2e014a6e0ff1c6bb23a2ded62276f.

The fixture has four Q8_0 embedding rows of width 32. Each Q4_0 projection has the following [output rows, input columns] shape. Q is [4096,32], K and V are each [2048,32], attention output is [32,4096], FFN gate and up are each [2112,32], and FFN down is [32,2112]. Sixteen query heads share eight KV heads of width 256. Normalization weights default to one; RMS epsilon is 1e-6. The first layer uses rotary base 10000 and F16 KV storage. The fixture generator uses a fixed seed for each matrix and Q4 codes spanning both signs. The scales are 1/64 for 32-column matrices and 1/512 for wider matrices.

Run the previous diagnostic command with model nonzero.gguf, prompt ~ and the additional process-local flag MRML_LOCAL_LAYER_CHECK=1. The absolute timeout was 15 seconds. For each position, the diagnostic recorded every element of the existing successful device-to-host readbacks for attention output projection and GeGLU down projection, before either residual addition. The CLI processed token IDs [1,3] and evaluated the generated ID 3 at position 2. All 19 kernel launches and all 19 following same-stream event waits succeeded.

An independent Node.js v24.22.3 scalar reference reads the GGUF bytes, dequantizes the weights, and computes the forward pass from token IDs alone. It uses binary64 arithmetic, Float16Array rounding for cached K and V, split-half rotary embeddings, grouped causal softmax with scale 1, tanh-approximated GELU, residuals, RMS normalization and vocabulary soft-capping. GPU hidden states and the CLI's own CPU estimates are excluded from the reference inputs. The per-element acceptance rule was absolute error at most 0.0005 + 0.0002 × |reference|. Counts and token positions were also checked.

| Tensor | Position 0 max absolute error | Position 1 | Position 2 | Elements compared |
| --- | ---: | ---: | ---: | ---: |
| Attention output projection | 3.03e-8 | 4.13e-7 | 1.33e-7 | 96 |
| Feed-forward down projection | 1.50e-9 | 3.15e-9 | 1.97e-9 | 96 |
| Four pre-sampling vocabulary logits | — | 1.75e-6 | — | 4 |

All 196 comparisons passed. The independent logits were [-5.39629375, 1.40801179, -2.95274033, 13.96483158]. The GPU readback was [-5.3962955, 1.4080106, -2.9527402, 13.964832]. The fixture has only one eligible ordinary output token, so the per-element comparisons carry the numerical evidence. Coverage is limited to this hosted mixed CPU/CUDA dense layer, three positions, and the measured tensors. MoE, graph replay, long-context numerics, native CUDA ABI compatibility, and production performance remain untested here.

The diagnostic patch, fixture generator, independent reference, raw trace and comparison log stay outside Git. The reference script SHA-256 is 377973dc74aecbbe442eb27b6062094919ea08fed78e10c3e0b3ebb5c9e71039; the trace SHA-256 is 58a4cb67e6a53923fe81bec4fc22d2ff0a5537d0a7e2231f9a7322b3bbf60cc6.

## Compatibility milestones

The [tensor backend](../../packages/gpu/tensor/src/cuda.rs) resolves CUDA Driver API entry points. Its source suggests the following implementation and test sequence. It does not establish the order or frequency of calls in this run.

1. Discover a device, report attributes and driver version, retain a primary context and make it current. Test thread-local context selection and error returns.
2. Allocate and free device memory. Round-trip a known byte pattern using host-to-device, device-to-device and device-to-host copies. Cover asynchronous copies, memset and synchronization on a named stream.
3. Load MRML's generated PTX, resolve a function, launch it with a known grid, block, shared-memory count and argument layout, synchronize, and compare output with a CPU reference. Check asynchronous errors as well as launch results. The launch signature and pointer/byte-count conventions can be checked against [NVIDIA's Driver API](https://docs.nvidia.com/cuda/cuda-driver-api/group__CUDA__EXEC.html) and the [public dynamic-loading header](https://github.com/FFmpeg/nv-codec-headers/blob/master/include/ffnvcodec/dynlink_cuda.h).
4. Demonstrate a resident layer and one-token inference with correlated GPU activity. Then test the backend's optional stream capture, graph instantiation, replay and destruction on a workload that selects graphs.

A **mediated hosted backend** can implement these operations by forwarding typed requests to a trusted process using the installed NVIDIA driver. Keep context ownership, device addresses, object lifetimes and stream ordering explicit at that boundary. A **native CUDA ABI** must let an unmodified client resolve the expected versioned symbols with compatible calling conventions, data layouts, handle and pointer semantics, results and asynchronous behavior. Running this Windows binary against NVIDIA's driver validates the hosted client path. A native implementation also needs an execution provider for device memory and PTX launches. API records describe observable behavior and do not specify vendor packet encodings.
