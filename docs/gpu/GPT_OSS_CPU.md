# GPT-OSS 20B on MRML

This hosted preview runs GPT-OSS 20B with MRML's Rust tensor library. It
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
decoding in the final channel. CPU is the default. Explicit CUDA runs
MXFP4 expert and Q8_0 linear projections on the GPU, while attention,
routing, and tokenization stay on the CPU. The upload omits the host-only token embedding (about 587 MiB). Allow about 12 GiB of free
VRAM for the tested weights. A CUDA failure is reported without a CPU retry.

See the [patent engineering record](../patents/REVIEW_LOG.md#2026-12-09---hosted-gpt-oss-interactive-chat).

## Windows CUDA benchmark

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
