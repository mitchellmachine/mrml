# GPT-OSS 20B on MRML

This hosted preview evaluates the fixed GPT-OSS 20B graph with MRML's Rust
tensor library. It does not download weights, call an API, execute tools, load
an embedded prompt template, or fall back to another runner.

Use a trusted local copy of the [tested MXFP4 GGUF](https://huggingface.co/ggml-org/gpt-oss-20b-GGUF/blob/41e8a94d15d62070b36cf4553a0250717ecf46b8/gpt-oss-20b-MXFP4.gguf).
The tested file is 12,109,566,624 bytes. Its SHA-256 is
`27cd6c432c7672cb812a92f611cf3ba7bbc35928262bb1e1253ff4ee6ae35901`.
The runtime checks the model geometry, tensor extents, and fixed token layout;
it does not authenticate the file. Verify the download separately.
Model weights are not part of the repository or its license.

```text
mrml-cli gpt-oss /path/to/gpt-oss-20b-MXFP4.gguf "What is 2 + 2? Reply with one number." 4
mrml-cli gpt-oss /path/to/gpt-oss-20b-MXFP4.gguf "What is 2 + 2? Reply with one number." 4 --backend cuda
```

CPU remains the default. CUDA holds the tensor-data payload in VRAM during
the command and runs MXFP4 expert and Q8_0 linear projections using MRML's
embedded Rust CUDA kernels. Tokenization, attention, expert selection, and
other scalar work stay on the CPU. No GPU kernel or command can be selected
by model text. A CUDA request fails explicitly if its kernels, device, or
memory are unavailable; it does not silently retry on CPU. Allow about 12 GiB
of free VRAM for these weights, including 512 MiB of headroom.

The output budget is 1–128 new tokens (default 32); input is ASCII and the
overall context budget is 256 tokens. Both modes start directly in the
Harmony final channel and use greedy decoding. This is a single-prompt
preview, not interactive conversation, a full-context runtime, or a
quality comparison.

The answer goes to stdout after generation finishes. The timings on stderr
separate model load (including CUDA upload), calculation to first token
after loading, remaining decoding, and total time until the complete reply
is ready. See the [patent screening record](../patents/REVIEW_LOG.md#2026-12-09---hosted-gpt-oss-20b-cpu-inference-preview)
for the engineering scope.
