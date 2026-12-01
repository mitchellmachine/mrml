# SmolLM2 CPU prefill and cached decode

The hosted MRML diagnostic loads the external 386,404,992-byte SmolLM2-360M-Instruct Q8_0 GGUF (SHA-256 `48ab3034d0dd401fbc721eb1df3217902fee7dab9078992d66431f09b7750201`). It verifies the existing “Open Settings.” single-turn fixture's rendered bytes and all 33 token IDs. It evaluates the entire 32-layer Llama graph, compares all 49,152 logits at the final prefill position, appends the fixed token ID 14297 and compares all 49,152 cached-decode logits. Token IDs are data throughout the check. [Driver](../../../packages/tools/graphics-projection/src/cpu_logits.rs) · [Model graph](../../../packages/tools/graphics-projection/src/cpu_logits/graph.rs) · [Verified tokenizer fixture](SMOLLM2_TOKENIZER.md)

## Measured parity

Windows and Arch under WSL2 used the pinned Oracle 5 release build on 2026-12-01. Errors below are over every vocabulary entry.

| Host and position | Maximum absolute logit error | Root mean square error | MRML / reference top token ID |
| --- | ---: | ---: | --- |
| Windows, prefill 32 | 0.0000333786 | 0.0000069580 | 57 / 57 |
| Windows, cached decode 33 | 0.0000219345 | 0.0000047713 | 22806 / 22806 |
| Arch, prefill 32 | 0.0000329018 | 0.0000068664 | 57 / 57 |
| Arch, cached decode 33 | 0.0000205040 | 0.0000040493 | 22806 / 22806 |

The executable requires finite logits, maximum absolute error at most 0.30, RMS error at most 0.060 and identical top-1 IDs independently at both positions. It also requires bit-for-bit agreement between incremental decode and evaluation of the full 34-token prefix after clearing the MRML cache. The reported measurements give the actual precision achieved by this floating-point execution path.

## Execution contract

The loader checks all 290 tensor names/roles, shapes and types against the fixed graph. The expanded reference mode expands the original signed Q8_0 block values and binary16 scales into FP32 weights in memory. Matrix products accumulate in FP64 and publish FP32. Activations and the KV cache use FP32. The model's 361,821,120 parameters occupy 1,447,284,480 decoded weight bytes, before allocator, staging and cache overhead. This diagnostic evaluates one sequence at a time and bounds it to 64 token positions.

All layers use 15 query heads and five KV heads, each 64 elements wide. MRML rotates adjacent Q/K pairs in the GGUF's stored row order, applies causal attention, RMSNorm with epsilon 0.00001, SiLU gate/up and the residual updates. The model has no separate output-weight tensor. The same embedding allocation supplies input rows and the final 49,152-row output projection. The upstream oracle checked that its input embedding and output head share storage. [Upstream Instruct configuration](https://huggingface.co/HuggingFaceTB/SmolLM2-360M-Instruct/blob/29ba36fc600930f3cfe6e1a93ab43af299542dc4/config.json)

The driver checks every layer's K and V lengths at positions 0, 33, 34, 0 after reset, and 34 after a fresh full-prefix evaluation. Each entry has five 64-element heads. Windows and Arch reproduced all 49,152 cached-decode FP32 values exactly after reset.

## Independent reference and reproduction

The independent oracle used upstream Transformers 4.57.6, PyTorch 2.10.0+cpu, gguf 0.17.1, NumPy 2.5.5 and Accelerate 1.12.0 on Arch. It loaded the same original GGUF via `LlamaForCausalLM.from_pretrained` with `gguf_file` set to the local file, `dtype=torch.float32`, eager attention and local-only loading. The upstream Q8_0 importer expands the same weights in memory. The local configuration came from Hugging Face revision `29ba36fc600930f3cfe6e1a93ab43af299542dc4` and had SHA-256 `224f72354f10d617a359cc82ad15a3c96e866b9b2ffadb81997eeea9e88e22ee`. The model ran in eval/inference mode with one intra-op and one inter-op CPU thread and highest FP32 matmul precision. Model loading and inference ran offline. [Transformers GGUF loader](https://github.com/huggingface/transformers/blob/v4.57.6/src/transformers/modeling_gguf_pytorch_utils.py) · [Upstream Llama implementation](https://github.com/huggingface/transformers/blob/v4.57.6/src/transformers/models/llama/modeling_llama.py)

Run the reference with the verified prompt, save its final-position logits and pass its 33-position cache into a one-token forward pass with ID 14297. Save that position's logits second. Both vectors have length 49,152. The external fixture contains exactly 393,216 bytes of little-endian FP32 in vocabulary order and has SHA-256 `621c01e7d0b5d7f859e0bec8587f95ccb05b98a6e682bcc11c0f227db91b7090`. The reference repeated prefill exactly from a fresh cache. Its batched full-prefix and cached-decode results differed by at most 0.00002718. The models, external reference driver and output fixture stay outside the MRML source tree.

Build `org.mrml.tool.graphics-projection` with `mrml build`, `--release` and either `--target windows` or `--target linux`. Run `mrml-graphics-projection MODEL.gguf --cpu-logits REFERENCE.f32le`. The tool checks both full-file digests before accepting the result. The default CPU mode now keeps packed weights. Use `--cpu-logits-expanded REFERENCE.f32le` for the original FP32 weight representation. [Compact CPU memory, latency and proposal results](SMOLLM2_COMPACT_CPU.md)

A separate experiment compared MRML with Q8-quantized activations to the CPU llama.cpp implementation vendored in `llama-cpp-python` 0.3.9, using the original GGUF directly. Both produced the same top tokens, but full-logit parity failed. Against the scalar CPU build, the final trial measured maximum/RMS errors of 0.47043 / 0.10022 for prefill and 0.79762 / 0.22248 for cached decode on both hosts. The signed diagnostic implements only the floating-point activation path checked above. Quantized-activation parity, longer contexts, GPU inference and end-to-end voice latency remain open.
