# GPT-OSS 20B on the MRML CPU runner

This hosted preview evaluates the fixed GPT-OSS 20B graph with MRML's Rust
tensor library. It does not download weights, call an API, execute tools,
load an embedded prompt template, or fall back to another runner.

Use a trusted local copy of the [tested MXFP4 GGUF](https://huggingface.co/ggml-org/gpt-oss-20b-GGUF/blob/41e8a94d15d62070b36cf4553a0250717ecf46b8/gpt-oss-20b-MXFP4.gguf).
The tested file is 12,109,566,624 bytes. Its SHA-256 is
`27cd6c432c7672cb812a92f611cf3ba7bbc35928262bb1e1253ff4ee6ae35901`.
The runtime checks the model geometry, tensor extents, and fixed token layout;
it does not authenticate the file. Verify the download separately.
Model weights are not part of the repository or its license.

```text
mrml-cli gpt-oss /path/to/gpt-oss-20b-MXFP4.gguf "What is 2 + 2? Reply with one number." 4
```

The third argument is the maximum number of new tokens (1–128; default 32).
Input is limited to 512 printable ASCII bytes plus accepted tab and line-ending
characters, within a total context budget of 256 tokens. The runner starts
directly in the Harmony final channel and uses greedy decoding. It does not
yet support interactive conversation, separate reasoning, Unicode input,
tool calls, GPU offload, or the model's full context length.

The answer goes to standard output. Load time, time to the first generated
token after loading, remaining decode time, token counts, and stop reason go
to standard error. Prefill is serial and the first answer can take well over
a minute. This is a functionality preview, not a throughput or quality
comparison. See the [patent screening record](../patents/REVIEW_LOG.md#2026-12-09---hosted-gpt-oss-20b-cpu-inference-preview)
for the engineering scope.
