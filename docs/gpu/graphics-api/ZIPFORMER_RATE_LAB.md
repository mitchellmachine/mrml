# Paired Zipformer sample-rate test

Protocol fixed before recognition. Use eSpeak NG en-us, en-gb and en-gb-scotland, and Microsoft David Desktop and Microsoft Zira Desktop. Each source is mono signed PCM16 at 22,050 Hz. Compare native-rate input with external normalization of those same samples to 16,000 Hz. Retain the original David 16 kHz and eSpeak US 22.05 kHz controls. Score only final transcripts using the existing matcher. Every file starts a fresh stream.

| ID | Literal stimulus | Expected label |
| --- | --- | --- |
| focus | read focus | ReadFocus |
| focused_item | read the focused item | ReadFocus |
| repeat | repeat the last announcement | RepeatAnnouncement |
| window | describe this window | DescribeWindow |
| paraphrase | tell me what has focus | Abstain |
| unrelated | the weather is sunny today | Abstain |
| compound | read focus and describe this window | Abstain |
| silence | two seconds of zero samples | Abstain |
| noise | two seconds of deterministic white noise | Abstain |

Use the same two non-speech controls across voices. Record wrong positive labels separately from supported-command abstentions and false accepts on negative inputs. Repeat every condition and preserve failures. This is a synthetic-fixture study.

## Final results

Explicit 16 kHz conversion changed five of 35 speech transcripts and **zero intent decisions**. The earlier David/eSpeak gap persisted at the common rate. Sample-rate handling alone therefore cannot explain it on these recordings. This comparison does not isolate the acoustic properties responsible or establish anything about real speakers.

| Synthetic voice | Correct commands at 22,050 Hz | Correct commands at 16,000 Hz | Supported-command abstentions at either rate | False accepts on negative speech at either rate |
| --- | ---: | ---: | ---: | ---: |
| Microsoft David Desktop | 4/4 | 4/4 | 0/4 | 0/3 |
| Microsoft Zira Desktop | 3/4 | 3/4 | 1/4 | 0/3 |
| eSpeak US | 0/4 | 0/4 | 4/4 | 0/3 |
| eSpeak Britain | 0/4 | 0/4 | 4/4 | 0/3 |
| eSpeak Scotland | 0/4 | 0/4 | 4/4 | 0/3 |

At **each** rate there were seven correct commands, 13 command abstentions, zero wrong positive labels and zero false accepts on 17 negatives (15 speech, one silence and one noise). Both non-speech controls yielded empty final transcripts. Zira's missed command yielded `READ THE FOCUS ITEM`. The differing transcripts were Britain/focus, Britain/weather, US/weather, Scotland/repeat and Scotland/paraphrase. All five abstained in both conditions. All 14 original David/eSpeak controls reproduced the previous final text and label. [All condition-level finals and PCM hashes](ZIPFORMER_RATE_FINALS.tsv) · [Prior controls and source asset hashes](ZIPFORMER_RECORDED_PCM.md)

## Reproduce the recorded lab

The x86-64 Linux runner uses the previously installed sherpa-onnx 2.0.3 CPU libraries and the original five external assets. It pins those files and the ordered sample fingerprints of the 51 source clips, including the historical and generated controls. It compares two independent streams per condition, retrieves only final text, and sends final UTF-8 through the sibling MRML matcher's existing stdin protocol. No device or dependency download is needed. All 88 conditions repeated exactly (176 decodes per run). Independent complete runs also matched byte for byte. The matcher source and phrase table are unchanged. [Runner](../../../packages/tools/zipformer-lab/src/main.rs) · [Host-only C API adapter](../../../packages/tools/zipformer-lab/src/recognizer.rs)

1. Generate the seven speech inputs per voice from the literal text above. Use filenames `VOICE-ID.wav`, with prefixes `david`, `zira`, `en-us`, `en-gb`, and `en-gb-scotland`. For eSpeak NG 1.52.0 use `espeak-ng -v VOICE -s 150 -p 50 -a 100 -w FILE.wav "STIMULUS"`. For Windows System.Speech use Microsoft David Desktop or Microsoft Zira Desktop, rate 0, volume 100, mono PCM16 file output at 22,050 Hz. Speak one literal phrase per file, then close the output. All 35 regenerated WAVs matched their original file hashes. The earlier baseline directory uses the file names and rates in the prior report.
2. Build `org.mrml.tool.graphics-projection` and `org.mrml.tool.zipformer-lab` using `mrml build PACKAGE --target linux --release` with Oracle 5. Verify `mrml test org.mrml.tool.zipformer-lab --target linux --release`.
3. Run `mrml-zipformer-lab MODEL_DIR WHEEL_LIB CORPUS_DIR BASELINE_DIR`. Supply the original model directory and the external wheel's `sherpa_onnx/lib` directory. Keep these private, owner-controlled inputs stable while the host loader and recognizer use them. The verified C API library SHA-256 is `641cea8ebc697d550212f781852d400a58295b51f4f55ee7854e84a82020fb4e`. The ONNX Runtime library digest is `4b3607aebd1784b26b6f9b20e4bd974c7ab8287043e4d095cb7d2cb40b5e566e`. The expected aggregate source PCM digest is `4d509c9f784434d7d25b529e16013e0f561a9488861e686e779ae55ad71faf5c`.
4. For each condition compare the pass-1 trial row with the signed TSV. Fields after the trial prefix give voice, case, condition, rate, sample count, PCM digest, pass, expected label, actual label and quoted final transcript. Every condition uses a fresh stream, greedy decoding on one CPU thread, 20 ms chunks, an 800 ms zero tail and explicit recorded EOF.

The native branch lets sherpa resample the source. The normalized branch first applies a fixed 320/441 rational resampler to the same PCM: 65 Blackman-windowed sinc taps, 7,360 Hz cutoff, unity DC gain per phase, edge extension, rounding and PCM16 saturation. Both branches retain the recording's level. The runner generates two seconds each of silence and deterministic noise (32-bit LCG seeded with `0x243f6a88`). Filter tests check duration, DC, preservation of 1 kHz and rejection of a 9.5 kHz alias. [Resampler and test](../../../packages/tools/zipformer-lab/src/pcm.rs)

## Exact Zipformer and GGUF

**MRML cannot currently execute this Zipformer from GGUF.** GGUF can carry the weights and architecture metadata. The existing generic reader returns metadata and tensor bytes, while the executable model paths consume language-model tokens and maintain transformer KV caches. A working conversion requires a Zipformer2 loader and execution graph, including streaming features, state updates, the prediction network and transducer decoding. [GGUF reader](../../../packages/gpu/tensor/src/gguf.rs) · [Token forward API](../../../packages/gpu/tensor/src/model.rs) · [Fixed SmolLM2 graph](../../../packages/tools/graphics-projection/src/cpu_logits/graph.rs)

- The original encoder accepts FP32 `x[N,45,80]` and declares a chunk advance of 32. Its six stacks contain 2, 2, 3, 4, 3 and 2 layers, widths 192, 256, 384, 512, 384 and 256, and left contexts 128, 64, 32, 16, 32 and 64. The top-level graph contains **264 DynamicQuantizeLinear, 290 MatMulInteger, 80 floating MatMul and 70 Conv nodes**, with 580 signed INT8 initializers. A converter must preserve the original tensor axes, scales, zero points, dynamic activation quantization and integer accumulation. Substituting Q8_0 block dots changes that arithmetic.
- Of 99 inputs and 99 outputs, **98 are state pairs**. Every state input has a corresponding `new_` output. For one stream the inputs occupy **1,850,888 bytes**, comprising 97 FP32 tensors and an INT64 processed-length counter. Each of 16 layers retains keys, nonlinear attention, two value caches and two convolution caches. Layer zero has keys `[128,N,128]`, nonlinear attention `[1,N,128,144]`, two value caches `[128,N,48]` and two convolution caches `[N,192,15]`. Layer seven has keys `[16,N,256]`. The embedding cache is `[N,128,3,19]`; output temporal extents can be symbolic.
- The prediction network accepts INT64 token context `[N,2]` and emits FP32 `[N,512]`. The joiner combines this with FP32 encoder values `[N,512]` to produce 500 logits. Both graphs include dynamic quantization and integer matrix multiplication. The joiner also applies tanh. The frontend, blank decisions, history updates and token IDs are part of the executable contract.
- The next parity test for a future implementation is two consecutive identical feature chunks supplied to both runtimes. Compare encoder outputs and **every returned cache**, feed each implementation's own state into chunk two, check integer counters exactly, and predeclare floating tolerances. Check reset, then the two-token decoder, all 500 joiner logits, blank decisions and emitted IDs. Only the original ONNX graphs ran here.
