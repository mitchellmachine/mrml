# Verified model extents and complete Zipformer joiner

The portable MRML CPU library evaluated the complete original English INT8 joiner from two FP32 inputs through all 500 output logits. Six synthetic input pairs matched the unmodified ONNX graph on Windows and Arch. The largest absolute difference was 0.000000953675. The same library's extent reader authenticated the original SmolLM2 GGUF and checked two known tied-embedding rows. These measurements are hosted CPU results. The library also built for the MRML native target. [Portable joiner](../../../packages/libraries/model-cpu/src/joiner.rs) · [Diagnostic](../../../packages/tools/graphics-projection/src/model_checks.rs)

## Read authority and memory

The reader takes an already-owned object supporting only length and bounded reads. The caller supplies the expected SHA-256 and exact length from independent trusted metadata, plus private scratch. Opening scans the entire object once and constructs a per-page digest index. The index becomes usable only when the whole-object hash matches. Every newly fetched page is reverified against the index before use. A single private verified page may be reused. This binds the returned bytes to the original content even if an adapter's backing later changes. Object admission, lifetime and revocation belong to the owner of a future transport. [Reader and contract tests](../../../packages/libraries/model-cpu/src/extent.rs)

Objects are bounded to 1 GiB, requests to 65,536 bytes. A valid range may span two pages. Short reads or integrity failures clear any partially returned output. Oversized requests are rejected before touching the destination. Dropping the reader clears its page and index. Verification needs one linear pass over the backing and hashes each page both individually and as part of the whole object. It retains one verification page and 32 index bytes per page.

| Hosted backing | Backing bytes | Index bytes | Verification page | Index plus page |
| --- | ---: | ---: | ---: | ---: |
| Pinned SmolLM2 Q8_0 GGUF | 386,404,992 | 188,704 | 65,536 | 254,240 |
| Pinned Zipformer joiner ONNX | 259,335 | 128 | 65,536 | 65,664 |

These are exact buffer sizes, excluding caller output, operator workspace, stack frames and OS file cache. No full weight copy is retained by the reader. The SmolLM2 check reads the original 1,020-byte rows for IDs 57 and 22806 from `token_embd.weight` and compares their concatenated SHA-256 against the prior independent reference. The joiner reads its weight initializer in 500-byte rows. [Pinned GGUF row reference](SMOLLM2_NATIVE_HEAD.md)

The application launchers on this base still project only `InterfaceTransport/SIGNAL`. The documented read-only `FileObject` projection is unavailable to an ordinary launched application. The hosted CLI adapts its explicit input file to the read-only interface. No file path or transport capability enters the portable library. The prior native application comparison covered eight integer joiner columns. The complete joiner still needs an admitted immutable backing object and a private budget for the reader and operator. No additional guest probe was used here. [Prior native evidence](ZIPFORMER_NATIVE_INTEGER.md) · [Projection design](../../PARAVIRTUAL_DEVICES.md)

## Numeric contract and results

The source joiner SHA-256 is `d944208d660d67c8d72cd2acaeac971fa5ceb8c80e76c1968148846fedd6e297` from original revision `672fbf1b30579d6585301139bb363f42a0ad4a24`. The portable implementation requires that exact identity before using the serialized initializer offsets. It adds encoder and decoder inputs, computes tanh, includes zero in the dynamic unsigned quantization range, uses nearest-even rounding and clamps to uint8. It centers each activation and signed weight at the corresponding zero point, accumulates 512 products per output in int32, casts to FP32, multiplies by the combined activation and weight scales, and adds the original per-output bias. The fixed graph reads the bias at byte 822, weight scale at 2828, signed zero point at 2866 and [512,500] weights at 2948. It returns all 500 logits together. Input validation requires finite values and a representable nonzero FP32 quantization scale for nonconstant ranges. [Operator implementation](../../../packages/libraries/model-cpu/src/joiner.rs)

The reference used ONNX Runtime 1.32.0 with CPUExecutionProvider, one intra-op and one inter-op thread. It loaded the original graph bytes, executed each pair twice, required identical finite outputs and serialized the six [1,500] vectors as little-endian FP32. The independent output is 12,000 bytes with SHA-256 `ef2518a7bf790786f49007dc7a16ac81825668296d6946b3aa2ddd98073f856a`. The external Linux cp314 wheel SHA-256 was `48b878f9551d465aa79ee94ecaf49a1f6b5d27f2975efa775ded374db14d0af1`. The comparison reused that saved output. Before inference the acceptance limits were fixed independently for each case at maximum absolute error 0.0001, RMS 0.00002 and identical top token ID.

| Input pair | Maximum absolute error | RMS error | MRML and ONNX top ID |
| --- | ---: | ---: | ---: |
| Zero | 0 | 0 | 34 |
| Mixed 1 | 0.000000953675 | 0.000000205658 | 314 |
| Mixed 2 | 0.000000953675 | 0.000000198709 | 221 |
| Positive-only | 0 | 0 | 86 |
| Negative-only | 0 | 0 | 207 |
| Saturation | 0 | 0 | 181 |

To reproduce the oracle, use indices `i=0..511` for each input, cast both vectors to FP32, and call the graph with input names `encoder_out` and `decoder_out` and output name `logit`. The zero case uses two zero vectors. Mixed case `k=1,2` uses `((i*(13+k))%31-15)/16` and `((i*7)%19-9)/16`. The positive pair uses `(i%23+1)/16` and `(i%5+1)/32`, and the negative pair negates both. Saturation repeats `[-24,24,0,4,-4,12,-12,1]` for the encoder and uses `((i%3)-1)/8` for the decoder. All external artifacts stay outside source control.

Build `org.mrml.tool.graphics-projection` with Oracle 5 for Windows or Linux in release mode. Run `mrml-graphics-projection JOINER.onnx --joiner-logits ORIGINAL.f32le` and `mrml-graphics-projection MODEL.gguf --model-extents`. Run `mrml test org.mrml.library.model-cpu --target windows --release` or its Linux counterpart. The native library build uses `mrml build org.mrml.library.model-cpu --target native --release`. Remaining transcription work includes native feature extraction, the two-token prediction network and encoder parity across adjacent chunks with all 98 state pairs. [Streaming cache contract](ZIPFORMER_RATE_LAB.md)

The complete SmolLM2 CPU graph now streams the pinned GGUF through this reader in the opt-in hosted diagnostic. [Memory, timing, oracle results and native admission boundary](SMOLLM2_STREAMED_CPU.md)

The storage owner now stages bounded reads for one live application incarnation. [Broker checks, resident-page revocation and pending native scratch](../../storage/APPLICATION_FILE_READ.md)
