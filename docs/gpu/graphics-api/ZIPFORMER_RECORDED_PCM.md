# Recorded PCM to inert accessibility intents

An offline hosted replay on 2026-12-01 exercised the original English **Zipformer2 INT8 ONNX transducer** and MRML's bounded exact-phrase matcher. Of eight supported command recordings, four produced the expected intent and four abstained. All six negative recordings abstained. No wrong intent was emitted. The two synthetic voices gave very different results on identical words. The sample is too small to estimate real-world accuracy.

Arch under WSL2 ran sherpa-onnx on CPU. MRML received only the final UTF-8 transcript via the compiled `mrml-graphics-projection --match-final-stdin` diagnostic. The process reads up to 64 bytes framed by EOF, prints one inert label or `Abstain`, and erases its input buffer. The dictionary and exact-phrase matching rules are those of the signed baseline. An empty transcript, unsupported phrase, invalid UTF-8 or overlength input yields abstention. A read error fails the diagnostic. [Matcher](../../../packages/tools/graphics-projection/src/command_matcher.rs) · [Original matcher and model results](SMOLLM2_COMPACT_CPU.md)

The paired study followed the original controls across five synthetic voices. [Sample-rate comparison and GGUF requirements](ZIPFORMER_RATE_LAB.md)

## Measured streaming behavior

File replay supplied 20 ms of mono signed 16-bit PCM per arrival at its original sample rate. Each file had a fresh stream and shared the loaded recognizer. Measurements start immediately before stream creation. “First” is the first nonempty partial, potentially an incomplete word. Finalization uses the known file boundary, followed by 800 ms of zero samples supplied without waiting and an explicit end-of-input signal. “Intent” includes the private pipe, fresh MRML process and reading its result. The last column starts after consuming the last recorded frame and draining any ready decode. All times are wall-clock milliseconds on the same i9-13900KF. ∅ indicates an empty result.

| Voice | Recording | First ms / partial | Final transcript | Final ms | Inert result | Intent ms | EOF to intent ms |
| --- | --- | --- | --- | ---: | --- | ---: | ---: |
| eSpeak | focus | 1139.2 / `O` | `O CASPART` | 1362.8 | Abstain | 1368.3 | 60.1 |
| eSpeak | focused item | 1138.9 / `THE FO` | `THE FOLK HAS TIED THEM` | 1894.3 | Abstain | 1900.1 | 43.8 |
| eSpeak | repeat | ∅ | ∅ | 2097.9 | Abstain | 2103.1 | 68.4 |
| eSpeak | window | 1457.8 / `THIS` | `THIS` | 1803.3 | Abstain | 1808.7 | 65.1 |
| eSpeak | unrelated | 1138.4 / `IN` | `INSTANTAY` | 2001.7 | Abstain | 2007.6 | 61.7 |
| eSpeak | compound | 1138.0 / `FOC` | `FOCUS AND DESCRIBE THIS WIND O` | 2985.9 | Abstain | 2990.0 | 58.0 |
| eSpeak | silence | ∅ | ∅ | 2052.5 | Abstain | 2058.1 | 57.9 |
| David | focus | 819.5 / `READ` | `READ FOCUS` | 1691.0 | ReadFocus | 1696.3 | 61.1 |
| David | focused item | 819.7 / `READ` | `READ THE FOCUSED ITEM` | 2104.5 | ReadFocus | 2110.2 | 65.1 |
| David | repeat | 818.6 / `REPE` | `REPEAT THE LAST ANNOUNCEMENT` | 2330.3 | RepeatAnnouncement | 2336.3 | 66.2 |
| David | window | 819.7 / `DES` | `DESCRIBE THIS WINDOW` | 2043.8 | DescribeWindow | 2049.2 | 69.1 |
| David | unrelated | 822.4 / `THE WEA` | `THE WEATHER IS SUNNY TO DAY` | 2153.3 | Abstain | 2160.6 | 45.4 |
| David | compound | 818.5 / `READ` | `READ FOCUS AND DESCRIBE THIS WINDOW` | 2817.4 | Abstain | 2822.3 | 42.1 |
| David | silence | ∅ | ∅ | 2059.1 | Abstain | 2068.2 | 68.0 |

David yielded four correct intents in four supported cases. eSpeak yielded four abstentions in four supported cases. Both voices abstained on the unrelated and compound requests, and both silence fixtures abstained. David's compound stream emitted the partial `READ FOCUS` along the way. The final transcript included both clauses, and the matcher correctly abstained. The system never submitted partials for matching.

In a separate unpaced replay, both voices produced exactly the same fourteen transcripts and labels as the paced run. Resident unpaced stream start to final took 94.9–158.8 ms, and start to intent took 99.0–163.1 ms. Fresh recognizer construction took 1.270 s for the eSpeak unpaced run, 1.629 s for the David unpaced run and 1.817 s for the combined paced run. These timings exclude package staging, model hashing, synthesis and input-file loading. Recorded EOF avoids estimating when a live speaker has stopped. Microphone, live endpointing, guest execution, model conversion and desktop actions were outside the run.

## Pinned model and runtime

Local files matched the upstream revision `672fbf1b30579d6585301139bb363f42a0ad4a24`. The three graph names use the suffix `-epoch-99-avg-1-chunk-16-left-128.int8.onnx`. The three graphs and BPE file matched the revision's LFS object hashes. The token table also matched the upstream Git blob `b4d1bf82e68de1354f2a3f5fd51094d61d65c77c`. [Pinned model inventory](https://huggingface.co/csukuangfj/sherpa-onnx-streaming-zipformer-en-2023-06-26/tree/672fbf1b30579d6585301139bb363f42a0ad4a24)

| Artifact | SHA-256 |
| --- | --- |
| Encoder | `563fde436d16cf7607cf408cd6b30909819d03162652ef389c2450ced3f45ac1` |
| Decoder | `98da299f471e38bb4e1a8df579b8cc9122d6039576a77e357b3c60f17dd83b02` |
| Joiner | `d944208d660d67c8d72cd2acaeac971fa5ceb8c80e76c1968148846fedd6e297` |
| tokens.txt | `49e3c2646595fd907228b3c6787069658f67b17377c60aeb8619c4551b2316fb` |
| bpe.model | `c53433de083c4a6ad12d034550ef22de68cec62c4f58932a7b6b8b2f1e743fa5` |

The host lacked an installed compatible recognizer. Two upstream x86-64 wheels were staged in an external test directory and installed there with `--no-index --no-deps`. Inference used only local files. The CPython 3.14 `sherpa-onnx` 2.0.3 wheel had SHA-256 `449cc737d771de3b930d54219bb9c33462f7874e4cbb183fcd3de0951a625f52`. The matching manylinux2014 `sherpa-onnx-core` 2.0.3 wheel had SHA-256 `3c4e54ed9ac03ef8cc9b7340dc18a1203017bdd0e4ecc9923562560006d881e0`. No dependency was added to the MRML build. [Binding release](https://pypi.org/project/sherpa-onnx/2.0.3/) · [Native library release](https://pypi.org/project/sherpa-onnx-core/2.0.3/)

## Reproduction

1. Build the hosted tool with Oracle 5 using `mrml build org.mrml.tool.graphics-projection --target linux --release`. Verify the five external file hashes above before opening the recognizer.
2. Generate the eSpeak files with eSpeak NG 1.52.0, using `espeak-ng -v en-us -s 150 -p 50 -a 100 -w OUTPUT.wav "PHRASE"`. These WAVs contain 22,050 Hz mono PCM16. On Windows, select the installed offline `Microsoft David Desktop` voice using `System.Speech.Synthesis.SpeechSynthesizer`, rate 0 and volume 100. Set output to a WAV file with `SpeechAudioFormatInfo(16000, Sixteen, Mono)`, call `Speak` once with the literal phrase, then close the file. The tested SAPI library reported 5.3.29131.00. Generate silence with a 44-byte PCM WAV header and exactly two seconds of zero samples at each voice's rate. All twelve speech files were byte-identical on a separate synthesis pass.
3. Create one upstream `OnlineRecognizer.from_transducer` with the exact encoder, decoder, joiner, tokens and BPE vocabulary, `modeling_unit="bpe"`, provider `cpu`, one thread, 16 kHz features, dimension 80, dither 0, greedy search and endpoint detection disabled. The runtime resamples eSpeak PCM internally. Keep the version's other defaults. [Pinned streaming API](https://github.com/k2-fsa/sherpa-onnx/blob/v2.0.3/sherpa-onnx/python/sherpa_onnx/online_recognizer.py)
4. On a new stream for each file, convert signed little-endian samples to float by dividing by 32,768. Feed 441 samples per eSpeak chunk or 320 per David chunk, including any shorter last chunk. Pace cumulative samples against a monotonic clock. After every `accept_waveform`, call `decode_stream` while `is_ready`, then inspect `get_result` after each decode. At EOF, feed 40 zero chunks with the same drain loop, call `input_finished`, drain again, and obtain the final text. No transcript normalization or model correction is applied.
5. Launch `mrml-graphics-projection --match-final-stdin` directly. Write the exact final UTF-8 bytes to its stdin and close the pipe. Do not append a line ending. Read its stdout as a single label. The second, unpaced comparison omits only the wait for chunk arrival.

| Recording | Literal synthesis input | eSpeak WAV SHA-256 | David WAV SHA-256 |
| --- | --- | --- | --- |
| focus | read focus | `0a8311c0d9f12f3bc5b3b866dcc18f797e36b993372ffb63d211b84dd000b2a7` | `7633aed243de40898e214722c6a67084faa31f964e55b4d0eaa94d9a2aee1cf4` |
| focused item | read the focused item | `fe6787b2ec792b0d5fc5e72c71a06d00e25f6024acbdc8990b8e86c4279475ff` | `0534570419e7cf7f198c8e26a40f60c481a109cece7e12ec9f734cc68f1afbb9` |
| repeat | repeat the last announcement | `a2ed7f8df72a89378ea9a16155c32e61dacb984c460f38faf2a98ac7f582d5ac` | `3ecff514e46917db635a295572606987f96c9bc6ff29a1bedd57b5b7b3acc071` |
| window | describe this window | `07162b83ec68310c4b055ed8cfb1214da617bd54d75198c695a04785376e0839` | `5ac91399a027bec1b4e3ff1f96c1fab05df78b6a913ac265e433333e90838a4f` |
| unrelated | the weather is sunny today | `e3cbf53b1b29a4973625083ac88f8203662fb57dfe190d9699a8e1407c935680` | `3fcd60d4bff610c9d5837770f40cda8a523f39a92636caf2ac1dea231637165f` |
| compound | read focus and describe this window | `fe4573c515b519f37ad9de7a1082892f3196f3609f5cdc012d4a75ef43c51ee6` | `a8465a8b832e641a5d91e682cb054f01267858277a5d3bff71798258bf34b0f7` |
| silence | two seconds of zero PCM | `5ba66f0b9a8dd400b3037d65e5febd0620a46b9f03b9f913e00e02fca7830685` | `20eaebffe1816e0ffa6f7f854f5ef4ea80d5349faaf0ce1fec1b713e7fde58fa` |

The Windows and Arch release executables passed 18 final-pipe checks each, including all recorded finals, and the original 14 matcher cases. The runtime suites passed 54 tests on Windows and 53 on Arch, with one ignored on each host. A dedicated test writes four bytes to a real subprocess pipe, closes it, and checks that the bounded reader returns all four. Windows reports a closed anonymous pipe as `ERROR_BROKEN_PIPE`. The runtime now translates that condition to EOF and preserves other read failures. [Runtime regression](../../../packages/libraries/runtime/src/stdin.rs) · [Windows ReadFile contract](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-readfile)
