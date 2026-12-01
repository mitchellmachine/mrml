# Compact hosted SmolLM2 CPU baseline

The hosted MRML tool keeps the pinned SmolLM2-360M-Instruct matrices in their original Q8_0 representation. The 32 signed byte codes in each block share a two-byte binary16 scale. Each projection widens the FP32 input once (at most 2,560 values), accumulates four partial sums per block in FP64, applies the scale and returns FP32 row outputs. Input embedding lookup expands only the selected row of 960 values. The output projection reuses the same packed embedding allocation. The complete weight payload, including FP32 normalization vectors, is 384,618,240 bytes. The expanded comparison path retains its original 1,447,284,480-byte FP32 weight layout and sequential dot product. Both paths use the same graph, positions and FP32 KV cache. [Model implementation](../../../packages/tools/graphics-projection/src/cpu_logits/graph.rs)

## Measurements

On 2026-12-01, Windows and Arch Linux under WSL2 ran the Oracle 5 release builds on the same i9-13900KF. Each row came from a separate process, run serially, with the external model on the Windows volume. Cold load starts at entry to the model check and ends when weights and the verified prompt are ready. It includes hashing the GGUF, reading and checking the oracle fixture, parsing metadata, verifying prompt IDs and loading weights. The process starts fresh each time. Operating-system file caches can be warm. Prefill measures 33 tokens through the final vocabulary projection. Cached decode appends one token and computes its entire vocabulary projection.

| Host | Weights | Peak resident MiB | Cold load s | GGUF hash s | Weights load s | Prefill s | Cached token ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Windows | Compact Q8_0 | 379.3 | 1.229 | 1.004 | 0.180 | 3.679 | 120.0 |
| Windows | Expanded FP32 | 1397.1 | 1.682 | 1.018 | 0.616 | 6.369 | 203.8 |
| Arch | Compact Q8_0 | 377.1 | 3.938 | 2.476 | 1.407 | 3.600 | 123.9 |
| Arch | Expanded FP32 | 1393.6 | 4.218 | 2.240 | 1.924 | 6.444 | 211.3 |

Windows `GetProcessMemoryInfo` reported peak working sets of 397,713,408 and 1,464,991,744 bytes. Arch `wait4` reported peak RSS of 395,468,800 and 1,461,268,480 bytes after conversion from KiB. Each counter covers loading, prefill, decode and reset/replay until exit. Metadata parsing uses a 16 KiB sequential header buffer and preserves logical offsets for subsequent tensor reads. These single-run timings characterize hosted CPU inference on this machine. The several-second prefill is material to first-response latency.

## Full-vocabulary parity

Both representations passed the existing finite-value, maximum error (0.30), RMS error (0.060) and identical top-token gates against the same independently generated fixture. Each representation reproduced all 49,152 cached logits bit for bit after clearing its cache and replaying all 34 tokens. Hashes of the two ordered little-endian FP32 output vectors matched between representations on each host. [Pinned GGUF, reference provenance, prompt and cache geometry](SMOLLM2_CPU_LOGITS.md)

| Host | Compact vs oracle max / RMS, prefill | Compact vs oracle max / RMS, cached | Top IDs, prefill / cached | SHA-256 across both positions |
| --- | --- | --- | --- | --- |
| Windows | 0.0000333786 / 0.0000069580 | 0.0000219345 / 0.0000047713 | 57 / 22806 | `393cb90fa171a1fba2a46f629c42d6fe61c7c48dcc58139638420037910b3364` |
| Arch | 0.0000329018 / 0.0000068664 | 0.0000205040 / 0.0000040493 | 57 / 22806 | `5fa31e5f45cdeecb0b43b8d3384fb790f5a4d923f3fbd89adf7926c5583a1841` |

Build and test with the pinned Oracle 5 toolchain. Substitute `windows` or `linux` for `TARGET`. Run each binary mode as a separate process for memory measurements.

```text
mrml build org.mrml.tool.graphics-projection --target TARGET --release
mrml test org.mrml.library.tensor --target TARGET --release
mrml-graphics-projection MODEL.gguf --cpu-logits REFERENCE.f32le
mrml-graphics-projection MODEL.gguf --cpu-logits-expanded REFERENCE.f32le
mrml-graphics-projection MODEL.gguf --proposal-bench
```

On each host, all 38 tensor tests passed, including header refill and large direct reads across tensor alignment boundaries. The existing graphics service suite passed 34 tests per host and skipped its two separately signed-fixture cases by design. Workspace assurance, manifest format and manifest lock checks passed.

## Inert proposal benchmark

Three fixed requests share one resident compact model. For each request the diagnostic clears the cache, renders and tokenizes the model chat template, evaluates the prompt, and selects the highest-scoring of three single-token labels. The local enum contains `OpenSettings`, `ReadFocus` and `NoProposal`. The benchmark prints the value and expected label. Timing covers rendering through selection with weights resident. [Fixtures, system prompt and selection](../../../packages/tools/graphics-projection/src/cpu_logits/proposals.rs)

| Synthetic request | Tokens | Expected | Measured on both hosts | Windows s | Arch s |
| --- | ---: | --- | --- | ---: | ---: |
| Open the Settings window. | 47 | OpenSettings | OpenSettings | 5.027 | 5.042 |
| Read the currently focused item. | 48 | ReadFocus | OpenSettings | 4.855 | 4.705 |
| What is the weather? | 47 | NoProposal | OpenSettings | 4.951 | 4.728 |

Both hosts matched **1 of 3** expected labels. The out-of-scope request elicited a false positive. This benchmark measures constrained text classification and exposes its current quality limit. Its only external output is diagnostic text. It exercises neither an action executor nor an audio pipeline.

### Deterministic common-command comparison

Run `mrml-graphics-projection --matcher-bench` with the default release build and no model argument. Five exact English phrases map to three inert labels: `ReadFocus`, `RepeatAnnouncement`, and `DescribeWindow`. The matcher accepts up to 64 UTF-8 bytes, trims outer ASCII spaces, allows one terminal period and compares the entire phrase with ASCII case folding. Every other input yields no label. The standalone benchmark has no action executor and receives only its fixed synthetic texts. [Matcher and fixtures](../../../packages/tools/graphics-projection/src/command_matcher.rs)

Both hosts passed all 14 fixtures. Five matched their expected intent. Nine returned no label, including a compound request, an ambiguous pronoun, a negation, a weather question, a control character and a Unicode lookalike. For each timing sample, the process performed 4,096 passes over the 14 inputs with an optimization barrier on input and output. Timing includes dispatch over the fixed phrase table and loop overhead.

| Oracle 5 release host | Calls per batch | Median of nine batches | Maximum batch | Amortized time per input, median batch |
| --- | ---: | ---: | ---: | ---: |
| Windows | 57,344 | 215.700 µs | 233.600 µs | 3.76 ns |
| Arch under WSL2 | 57,344 | 199.294 µs | 232.422 µs | 3.48 ns |

These hot-loop figures measure text matching alone. ASR, full-model inference, audio and desktop dispatch are outside the benchmark. The model's three-case result above remains the measurement of learned proposal quality.

The hosted Graphics owner and selector now have a signed CPU-first ordering test. [Readiness proof and real projection timing](CPU_FIRST_READINESS.md)

The original follow-up criterion was to hold GPU initialization pending at a controllable readiness event, submit a bounded request through the normal CPU path, and observe its completed result before releasing the event. After release, verify that the already completed request receives exactly one result. Guest GPU transport and end-to-end speech latency require separate measurements.
