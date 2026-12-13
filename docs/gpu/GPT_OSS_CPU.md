# GPT-OSS on MRML

The hosted preview runs GPT-OSS 20B and 120B with MRML's Rust tensor library. It
does not download weights, call an API, execute tools, or fall back to
another runner. Use a trusted local copy of the
[tested MXFP4 GGUF](https://huggingface.co/ggml-org/gpt-oss-20b-GGUF/blob/41e8a94d15d62070b36cf4553a0250717ecf46b8/gpt-oss-20b-MXFP4.gguf).
The file is 12,109,566,624 bytes. Its SHA-256 is
`27cd6c432c7672cb812a92f611cf3ba7bbc35928262bb1e1253ff4ee6ae35901`.
The runtime validates model geometry and file extents, not authenticity.
The weights are not part of the repository or its license.

## Interactive chat

```text
mrml-cli gpt-oss /path/to/gpt-oss-20b-MXFP4.gguf --chat --backend cuda
```

Enter one message per line. The model stays loaded and the chat retains
the latest turns in memory. `/reset` clears the conversation without
reloading the model. `/context` shows the retained token count; `/quit`
or end of input exits. The CLI does not save a transcript.

The interactive limit is 1,024 model tokens, including framing and the
next reply budget. When needed, the CLI tells you it dropped the oldest
whole turns. The default reply limit is 96 tokens; set it explicitly after
`--chat` (for example, `--chat 64 --backend cuda`). Input is limited
to 512 printable ASCII bytes per message. Answers appear after each
reply finishes; the chat does not stream tokens.

## Single prompt and backends

```text
mrml-cli gpt-oss /path/to/gpt-oss-20b-MXFP4.gguf "What is 2 + 2? Reply with one number." 4 --backend cuda
```

The single-prompt path retains the 256-token limit and prints benchmark
timings to stderr. Both modes allow 1–128 output tokens and use greedy
decoding in the final channel. CPU is the default. Explicit CUDA for 20B
keeps projections, attention, routing, and the FP32 key/value cache on
the GPU. It replays a captured graph for each token and reads back a
status and selected token ID rather than intermediate vectors.
Tokenization and the embedding lookup stay on the host. The upload
omits the token embedding (about 587 MiB). Allow about 12 GiB of free
VRAM for the tested weights and graph workspace. A CUDA failure is
reported without a CPU retry.

See the [patent engineering record](../patents/REVIEW_LOG.md#2026-12-09---hosted-gpt-oss-interactive-chat).

### Experimental INT8 experts on CUDA

Use **--backend cuda-int8-experts** with the hosted GPT-OSS 20B MXFP4 model
to try the packed expert path. It rearranges only that session's resident
expert weights and uses groupwise signed 8-bit activations for expert
projections plus the INT8 vocabulary head. Attention and routing retain
their ordinary CUDA arithmetic. **--backend cuda-int8** also uses signed 8-bit
activations for the dense projections and a tiled vocabulary projection.
Expect different generated tokens from
regular CUDA; matching throughput does not establish matching quality.

This does not enable the mode by default, change files on disk, or fall
back to another backend. To compare outputs, open a separate session
with **--backend cuda**. The 120B hybrid path is not supported in this mode.

### Experimental FP32 paired prefill

Use **--backend cuda-paired** with the hosted 20B model to reduce the
wait while evaluating a long prompt or rebuilding shifted chat history.
It processes complete 16-position groups, then one 8-position group if
enough tokens remain. The final prompt token always uses ordinary CUDA.
Within each layer, attention runs in the original causal order. A pair
of inputs routed to the same expert can share its decoded weight read,
but each input keeps its own binary32 dot product and residual order.
Q/K/V projections share a decoded Q8 row across two prompt positions with
independent FP32 sums. The same CUDA stream publishes and consumes keys and
values in order. Each position saves its completed attention vector before
the next reuses scratch. The attention output projection then shares its Q8
row across two positions, retaining each original residual and routing step.
The final vocabulary projection and one-token decode use ordinary FP32
CUDA. There is no CPU fallback, INT8 head, 120B, or Gigakernel support
in this mode. The existing CPU default and explicit CUDA mode are
unchanged. Both group sizes share the same extra GPU arena, about 2.5 MiB apart from CUDA graph
overhead.

On the RTX 5070 Ti with the checksum-pinned weights above, a prior
prototype cut median rollover first-token time from 4.29 s to 3.11 s
across six interleaved pairs on two synthetic conversations. Rebuilding
evaluated 832 or 855 positions after dropping the oldest turn. All 60
paired replies matched the ordinary CUDA token IDs. This measures
long-context prefill rather than decode tokens/s, and does not establish
the same gain for other GPUs or prompts.

On that GPU and those two conversations, the Q/K/V change reduced rollover
first-token time by a median 129 ms (3.9%) in six matched pairs against the
previous paired backend. All 60 paired replies matched the generated token
IDs and stop IDs. The change targets prompt processing, not decode throughput.

Against that Q/K/V build, paired attention output projections reduced
rollover first-token time by a median 92 ms (3.1%) across six matched
pairs, all faster. All 60 replies matched byte for byte, with the same
token counts and stop reasons. Decode timing was effectively unchanged.
In isolation, a 16-position projection using four real model layers
took 30% less GPU time, with all 184,320 output floats bit-for-bit equal.
That isolated result is not an end-to-end throughput measurement.


On the same two conversations, the eight-position remainder reduced
first-token latency by a median 9.8 ms (3.2%) on the 27 measured
non-rollover turns that used it; 26 of those 27 turns were faster.
Those turns evaluated 29 to 96 tokens. Across all 60 matched turns,
including turns that did not use the remainder, the median saving was
0.7 ms. All replies matched byte for byte. Long history rebuilds and
token generation showed no material change in these runs.


The expert scheduler now assigns each expert to one GPU warp lane when
building the paired request list. It writes the same expert, token and
rank ordering as the former single-lane planner. When a request has no
partner, its projection evaluates just one dot product and preserves the
original FP32 sum and residual.

On the same RTX 5070 Ti, these two changes reduced rollover first-token
latency by a median 205 ms (7.2%) in six interleaved
pairs on the same two conversations. All 60 replies matched byte for
byte, with no meaningful change in token generation speed. A separate
timing pass at the paired graph boundary measured less than 5 ms of
uploads and readbacks per long rebuild; this is not GPU counter data.


Normalization, router scoring, and router selection now schedule the
independent prompt positions together. Each position still reads and
writes its own record, with the original reduction and ranking order.
This removes 1,440 graph nodes from each full sixteen-position batch
and 672 from each eight-position batch. On the same two RTX 5070 Ti
conversations, first-token time after a long rebuild fell a median
128 ms (4.8%) across six matched pairs, and all 60 replies matched
byte for byte. Token generation speed was effectively unchanged.


For the direct comparison with regular CUDA, see the [replay benchmark](GPT_OSS_REPLAY_BENCH.md).

Pointwise activation and residual work are also scheduled together
across the independent prompt records. The two stages stay separate
from the expert projections that produce and consume them. This removes
720 graph nodes from each sixteen-position batch and 336 from each
eight-position batch. In six further matched long-chat comparisons
against 7f6d2287, the median internal first-token saving was 35 ms
(1.4%). All 60 replies matched byte for byte.


See the [engineering screen](../patents/REVIEW_LOG.md#2026-12-09---hosted-gpt-oss-20b-paired-prefill).

### Experimental INT8 vocabulary head

Use `--backend cuda-int8-head` on the 20B model to try packed CUDA
integer dot products in the final vocabulary projection. The mode
uses a single scale for the entire final activation and leaves the
model weights, expert and attention projections, and FP32 KV cache
unchanged. Rounding can change which token wins the greedy selection.
Use `--backend cuda` for the original FP32 activation path; its
numerical behavior is unchanged.

On the RTX 5070 Ti, five interleaved fresh-process trials with the same
pinned model, 55-token water-cycle prompt, and 128-token output cap had
median decode rates of **114.4 tokens/s** with FP32 activations and
**114.0 tokens/s** with the INT8 head. Both modes reached the cap and
produced repeatable but different text. The INT8 head showed no
end-to-end decode speedup in this test; it is not a quality-equivalent
replacement for FP32.

See the [INT8 patent engineering record](../patents/REVIEW_LOG.md#2026-12-09---hosted-gpt-oss-20b-int8-vocabulary-projection).

## Earlier Windows CUDA batching benchmark

RTX 5070 Ti, release build, the same checksum-pinned MXFP4 model, and a
24-token reply cap. Median of three fresh processes per build with
alternating order. The OS file cache was not flushed, and the saved
weights and executable were on the same Windows volume. Times are wall
seconds; each reply is measured from submitting the line until the
complete answer is printed.

| Phase | Before | After |
| --- | ---: | ---: |
| Process start to ready | 3.01 s | 2.90 s |
| First reply, after ready | 2.49 s | 1.30 s |
| Reverse the previous answer | 1.34 s | 0.72 s |
| Restore the original order | 1.32 s | 0.73 s |
| Repeat the first prompt after `/reset` | 2.48 s | 0.62 s |

The conversation starts with `Name the three primary colors of light. List only the colors.`,
then `List the same colors in reverse order. Reply with just the three colors.`,
then `List them in the original order again. Reply with only the colors.`
The same text was printed by both builds on every trial. The optimization
batches existing GPU kernel launches without changing model weights or
precision, keeps small CPU-read weights in memory, and retains the static
system prefix when clearing or rotating the conversation.

A separate 96-token, single-prompt run changed decode throughput from
**21.1 to 38.1 tokens/s**, using the 95 generated tokens after the first
token. Both builds stopped at the budget and returned the same answer
text. End-to-end wall time for that sample changed from 10.22 to 6.78 s.

## Windows 20B resident CUDA graph benchmark

On an RTX 5070 Ti, using the same pinned 20B MXFP4 file, the previous
host-stepped CUDA backend and the resident CUDA graph were each run
three times in fresh processes with interleaved order. The OS file
cache was not flushed. The prompt was `Explain the water cycle in detail,
including each major stage and its role.` (55 framed tokens), with a
128-token generation cap. All runs reached the cap and printed
identical text.

| Median | Host-stepped CUDA | Resident CUDA graph |
| --- | ---: | ---: |
| Time to first token, excluding load | 1.161 s | 0.431 s |
| Decode rate, 127 tokens after the first | 39.0 tokens/s | 114.1 tokens/s |
| End-to-end, including load | 7.294 s | 4.360 s |

The three graph runs measured 114.0–114.2 decode tokens/s. This is a
single-stream, short-context result, not a claim for all prompt
lengths, GPUs, or a comparison against llama.cpp. The interactive
CUDA path also passed a two-turn arithmetic check and repeated
the first answer after `/reset` without reloading the model.


### Exact weight-decoding follow-up

On the same RTX 5070 Ti, the earlier CUDA graph and the revised graph
were compared in five fresh processes per build in interleaved order,
the same pinned GGUF, and the same 55-token prompt and 128-token output
cap. The revised graph expands MXFP4 magnitudes directly into FP32 and
uses aligned loads for Q8 scale words. The model, activation precision,
attention, and accumulation order are unchanged.

| Median | Earlier graph | Revised graph |
| --- | ---: | ---: |
| Time to first token, excluding load | 0.460 s | 0.427 s |
| Decode rate, 127 tokens after the first | 105.7 tokens/s | 114.5 tokens/s |
| End-to-end, including load | 4.301 s | 4.166 s |

The earlier graph measured 114.1 tokens/s in the separate prior session;
the speedup above is relative to the baseline remeasured in this session.
All runs printed the same text. One additional 130-token prompt with a
64-token output cap returned identical text and measured 101.6 versus
111.1 decode tokens/s. This is not a long-context, cross-model, or
llama.cpp comparison.

### Parallel expert routing follow-up

GPT-OSS 20B now scores its 32 experts in parallel across eight CUDA
blocks rather than serializing the work in one block. A second
same-stream launch selects the four experts and normalizes their
scores. This preserves the FP32 dot product order and low-ID tie rule.

In five interleaved fresh-process trials per build on the RTX 5070 Ti,
the pinned model, 55-token water-cycle prompt, and 128-token generation
cap were unchanged. All runs produced the same text.

| Median | Single-block scoring | Parallel scoring |
| --- | ---: | ---: |
| Time to first token, excluding load | 0.387 s | 0.319 s |
| Decode rate, 127 tokens after the first | 123.8 tokens/s | 146.1 tokens/s |
| End-to-end, including load | 3.888 s | 3.659 s |

A separate 103-token prompt and 64-token output cap produced identical
text while decode rose from 123.5 to 145.5 tokens/s. The experimental
INT8 head also retained its own output across the router change in a
single matched trial. These are short-context, single-stream results,
not a comparison with other runtimes.

### Exact expert decode and normalization follow-up

The 20B CUDA graph now constructs the same MXFP4 magnitudes using a
byte permutation and retains the input samples across the FP32
normalization reduction. This does not quantize activations, change
the reduction order, or alter the KV cache.

On the same RTX 5070 Ti workload, five interleaved fresh processes per
build measured **146.3 to 151.9 decode tokens/s** with the same output
text in all runs. Median time to first token, excluding load, changed
from 0.319 to 0.305 s. A separate 103-token input and 64-token generation
matched output and measured 145.2 to 151.1 decode tokens/s. The opt-in
INT8 head also retained its own output across the change in one paired
trial. These numbers describe single-stream, short-context inference.

A separate CUDA node trace of 64 complete decode intervals found mean
expert kernel time fell from 3.44 to 3.33 ms/token and normalization
from 0.59 to 0.44 ms/token. The throughput above was measured without
the profiler.

### Separate expert projection scheduling

The resident 20B CUDA graph now assigns gate and up projections to
separate blocks in one launch, then applies the original activation in
a small following launch. It reuses down-projection scratch for the
temporary up results. The model bytes, FP32 dot and reduction order,
routing, and KV state are unchanged.

On the RTX 5070 Ti, five interleaved fresh runs per build with a
55-token framed prompt and 128 generated tokens measured a median
**151.7 to 166.0 decode tokens/s** (+9.4%) with identical generated text.
Median time to first token excluding model load was 0.304 to 0.274 s.
A separate 103-token prompt and 64-token generation matched its text
and measured 151.8 to 165.8 decode tokens/s. The opt-in INT8 head
retained its own output in one paired trial.

A separate CUDA trace of the final 64 decode intervals measured
2.43 to 1.86 ms/token in the gate/up projections and activation,
while down projection was essentially unchanged (0.90 to 0.91 ms).
The speed figures above are uninstrumented. These are short-context,
single-stream results and are not a general quality or portability claim.

### Parallel exact normalization

The resident graph partitions the 2,880-element normalization output
across 16 CUDA blocks. Each uses the same existing 128-lane FP32
reduction and writes only its assigned tiles, including the partial
tail. There is no second launch or new scratch allocation. The graph
still waits for the normalization launch before consuming the vector.

On the RTX 5070 Ti, five interleaved fresh runs per build with the
same pinned GGUF, 55-token framed prompt, and 128-token generation
cap measured **165.2 to 175.4 decode tokens/s** (+6.2%) with byte-identical
answers. Median first token excluding model load was 0.275 to 0.256 s;
median reply-ready time including load was 3.574 to 3.489 s. Two
separate 74-token prompts with 64- and 48-token output caps also
matched their original answers byte for byte.

Separate Nsight Systems captures of the last 64 decode intervals
measured normalization at 0.442 to 0.091 ms/token, with the same 49
normalization launches per token. Total interval time fell from
6.102 to 5.749 ms/token. The gate/up and down projections were
essentially unchanged. The throughput figures above are uninstrumented,
single-stream hosted CUDA results, not Graphics API or native-device timings.

## GPT-OSS 120B hybrid preview

The [pinned 120B MXFP4 GGUF](https://huggingface.co/ggml-org/gpt-oss-120b-GGUF/blob/7200b74bea78b0a2964ef9f3897eefa401e890ff/gpt-oss-120b-MXFP4.gguf)
is about 63.4 GB on disk. Verify its SHA-256 before use:
`582bd40f6886200101f4c4ed9f25f3fe80cc14c86e9e2b37746cd8904a0c622d`.

```text
mrml-cli gpt-oss /path/to/gpt-oss-120b-MXFP4.gguf --chat --backend hybrid
```

The hybrid backend checks actual free VRAM at startup. It keeps the dense
attention projections and output head, then as many complete expert layers
as fit, on one GPU within a 12 GiB cap and at least 1 GiB driver-reported
headroom. CPU-owned experts are read by checked file offsets and evaluated on
the CPU. Cache and attention accumulation remain host-side. There is no
per-token PCIe transfer of nonresident expert weights, adaptive placement,
or change to the GGUF encoding. When host memory is tight, the OS may need
to re-read weights from storage. On x86-64 hosts with AVX2 and enabled YMM
state, the CPU expert rows use packed FP32 arithmetic; other hosts use the
scalar decoder. CPU mode remains available without a GPU.

### Windows 120B benchmark

RTX 5070 Ti (16 GiB), Core i9-13900KF, pinned 120B weights, and six
of 36 expert layers on the GPU. The two release builds used the same
hybrid placement and prompt, a 56-token framed input and a 24-token
output limit. Each build ran once in a fresh process; the OS file cache
was not flushed.

| Measure | Scalar CPU expert rows | AVX2 CPU expert rows |
| --- | ---: | ---: |
| Prefill to first token, excluding load | 75.33 s | 30.49 s |
| Decode, tokens after the first | 0.77 tokens/s | 1.88 tokens/s |
| End-to-end, including load | 108.17 s | 47.89 s |

Both builds produced identical text, but the answer did not follow the
requested counting format. This measures throughput, not answer quality
or parity with another inference engine. The interactive build answered
the separate arithmetic smoke test correctly.

### Grouped prompt processing

For 120B, MRML processes up to 32 prompt tokens per chunk, completing
one layer at a time. Attention still appends positions in causal order.
Each CPU-owned expert gets one read of its existing packed matrices per
chunk, shared only by the tokens that already selected it. Outputs go
back to those tokens in their original route order. The weights, router,
per-token math, and static CPU/GPU placement are unchanged.

This is a first-party implementation of grouped expert projections,
an optimization family also used by [llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/docs/ops.md).
No external code is linked or vendored.


In single-token decoding, the four selected CPU experts run in two
projection waves: gate/up together, then down together. The checked
reads overwrite the same scratch buffer (under 34 MiB). This avoids
starting and joining a separate set of worker jobs for each matrix.

On the same RTX 5070 Ti/Core i9-13900KF machine and 120B GGUF, six of 36
expert layers stayed on the GPU. Each 24-token run used the same
56-token framed prompt; the OS file cache was not flushed.

| Measure | Per-token baseline | Grouped prompt only | Grouped prompt and decode waves |
| --- | ---: | ---: | ---: |
| Prefill to first token, excluding load | 30.20 s | 11.70 s | 11.94 s |
| Decode, tokens after the first | 1.81 tokens/s | 1.87 tokens/s | 2.57 tokens/s |
| End-to-end, including load | 45.84 s | 26.92 s | 23.83 s |

Separate repeats with a one-token cap measured 29.82 s before grouping
and 11.86 s after. Text matched across the benchmarks; the counting
answer still did not follow the requested format. No comparison with
llama.cpp performance is implied.


### Limits

Only the validated 20B and 120B model layouts are supported. For 120B use
`--backend hybrid` or `--backend cpu`, not `--backend cuda`. Hybrid
failure is explicit. This does not use a remote runner or integrate any
other inference implementation.
