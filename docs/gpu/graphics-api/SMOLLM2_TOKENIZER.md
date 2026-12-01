# SmolLM2 prompt token parity

The CPU validator for the exact SmolLM2-360M-Instruct Q8_0 GGUF reproduces the upstream rendered UTF-8 and token IDs for six fixed, single-user-turn prompts. On 2026-12-01, Windows and Arch under WSL2 each passed all 221 IDs and decoded all six sequences back to the original rendered bytes. Both used the pinned Oracle 5 toolchain. [Codec](../../../packages/gpu/tensor/src/smollm_tokenizer.rs) · [Inputs and expected outputs](../../../packages/tools/graphics-projection/src/tokenizer_cases.rs)

| Fixture | What it checks | IDs |
| --- | --- | ---: |
| Plain command | Model's default system message and assistant generation prefix | 33 |
| Spacing | Explicit system message, doubled and trailing spaces, tab, digits, omitted generation prefix | 28 |
| Punctuation | Apostrophe contractions, quotation marks, filename punctuation and a clock time | 46 |
| Unicode | Composed and decomposed accents, CJK ideographs and a four-byte emoji | 47 |
| Literal control markers | Adjacent chat delimiters and a filename marker inside user text | 26 |
| Lines | A full-width digit, CRLF and a tab | 41 |

## Model and oracle identity

The validator hashes the complete external GGUF before opening its metadata. The expected file SHA-256 is `48ab3034d0dd401fbc721eb1df3217902fee7dab9078992d66431f09b7750201`. Its `llama` architecture declares width 960, 32 blocks and a vocabulary of 49,152. Its tokenizer declares `gpt2` with the `smollm` pretokenizer, 48,900 ranked merges, no automatic BOS and no space prefix. Control tokens occupy IDs 0–16. BOS is 1, EOS and padding are 2, and the unknown ID is 0. The actual GGUF and upstream tokenizer have identical token-to-ID assignments, ordered merge rules and template bytes. The vocabulary lacks six byte-alphabet symbols for bytes 4, 6, 19, 20, 22 and 29.

The independent oracle used revision `29ba36fc600930f3cfe6e1a93ab43af299542dc4` of the upstream Instruct tokenizer. SHA-256 digests of `tokenizer.json` and `tokenizer_config.json` were `9ca9acddb6525a194ec8ac7a87f24fbba7232a9a15ffa1af0c1224fcd888e47c` and `4ec77d44f62efeb38d7e044a1db318f6a939438425312dfa333b8382dbad98df`. The UTF-8 chat template alone had SHA-256 `872be49dbb638044ad01b60388f48d469ff2980e5f0dccdc22ec907db54d0788`. [Upstream tokenizer](https://huggingface.co/HuggingFaceTB/SmolLM2-360M-Instruct/blob/29ba36fc600930f3cfe6e1a93ab43af299542dc4/tokenizer.json) · [Upstream chat template](https://huggingface.co/HuggingFaceTB/SmolLM2-360M-Instruct/blob/29ba36fc600930f3cfe6e1a93ab43af299542dc4/tokenizer_config.json)

To regenerate the fixture expectations, supply each fixture's optional system message followed by its user message to the upstream template. The reference used Jinja2 3.1.6 `ImmutableSandboxedEnvironment` with `trim_blocks=True` and `lstrip_blocks=True`, MarkupSafe 3.0.3 and the fixture's `add_generation_prompt` flag. Hash the rendered UTF-8, then pass the text to Hugging Face Tokenizers 0.21.4 `Tokenizer.from_file(...).encode(..., add_special_tokens=False)`. Compare the full ID array and decode with `skip_special_tokens=False`. The pinned wheels and reference assets were retrieved into a separate local oracle directory. Rechecking the committed expectations only needs the tool and the external GGUF.

## Supported input

The renderer specializes the verified template to one user message, an optional preceding system message and an optional assistant generation prefix. Literal control markers retain their upstream token IDs even inside user content. This operation only produces text and numeric IDs. The codec isolates individual digits, splits ByteLevel pieces, maps UTF-8 bytes to the model's alphabet and applies pair-specific merges in rank order. It performs no Unicode normalization. [Upstream digit pretokenizer](https://github.com/huggingface/tokenizers/blob/v0.21.4/tokenizers/src/pre_tokenizers/digits.rs) · [Upstream ByteLevel implementation](https://github.com/huggingface/tokenizers/blob/v0.21.4/tokenizers/src/pre_tokenizers/byte_level.rs)

This milestone supports rendered prompts up to 4,096 UTF-8 bytes. Its explicit character set includes ASCII with represented byte symbols, Latin-1 letters in U+00C0–00D6, U+00D8–00F6 and U+00F8–00FF, nonbreaking space, U+0300–036F combining marks, U+4E00–9FFF ideographs, full-width digits, U+1F600–1F64F emoji and selected typographic dashes and quotes. It rejects unsupported characters and absent byte symbols. Multi-turn chat, arbitrary Jinja templates and general Unicode tokenizer parity are outside this milestone. [Character classification and splitting](../../../packages/gpu/tensor/src/smollm_tokenizer/split.rs)

Build `org.mrml.tool.graphics-projection` with `mrml build`, `--release` and `--target windows` or `--target linux`. Run `mrml-graphics-projection MODEL.gguf --tokenizer` from the target's release directory.

## Next CPU generation comparison

Use the verified token IDs as inputs to a distinct Llama CPU execution path. Validate the 32 layers and their tensor shapes, 15 query heads, five KV heads of width 64, RoPE configuration, RMSNorm epsilon and SiLU gate/up computation. The exact GGUF has a token embedding matrix of shape [960, 49152], an output norm and no separate output weight. Use the tied token embedding matrix for all 49,152 vocabulary logits. [Upstream architecture configuration](https://huggingface.co/HuggingFaceTB/SmolLM2-360M-Instruct/blob/29ba36fc600930f3cfe6e1a93ab43af299542dc4/config.json)

Pin a trusted CPU runtime for the same quantized file, feed identical token IDs without sampling, and compare last-position prefill logits for the full vocabulary. Append a fixed next token and compare cached-decode logits to both the reference and a fresh full-prefix computation. Record cache positions and shapes, largest absolute error, the tolerance and top-token agreement. Tokenizer parity provides the input to this test. The hosted FP32-activation diagnostic now compares every logit at both positions on Windows and Arch. [CPU logits results and scope](SMOLLM2_CPU_LOGITS.md)
