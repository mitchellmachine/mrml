# Resident Zipformer latency after an explicit release

This opt-in x86-64 Linux lab measures a simulated push-to-talk button on one resident copy of the pinned English INT8 Zipformer. The five cases, annotations, release policy and three passes were fixed before recognition. All audio is synthetic. The only consumer of final text is the existing inert matcher.

| Case | David Desktop synthesis input | Expected final label |
| --- | --- | --- |
| Command | read focus | ReadFocus |
| Negation | do not read focus | Abstain |
| Paused composite | read focus / describe this window | Abstain |
| Feedback playback simulation | You said read focus | Abstain |
| Paused supported phrase | read / focus | ReadFocus |

The slash represents 700 ms of inserted digital silence between separately synthesized components. The feedback case feeds the whole recorded response through the same open stream as a command. It tests the final-only matching behavior on that phrase. It does not simulate room acoustics, a physical speaker, echo cancellation or source identification.

## Measured results

On 2026-12-01, the Arch WSL2 CPU run used one recognizer in a fresh process. Verifying the model and library files took **681.3 ms**. Loading the library and constructing the recognizer then took **1,657.4 ms**, for **2,338.7 ms** from opening the assets to a resident recognizer. Fixture preparation and executable launch precede this interval. The OS page cache was uncontrolled and verification reads the model files before construction. No recognition warm-up was discarded.

| Clock interval | Median ms | Min–max ms |
| --- | ---: | ---: |
| Recorded speech end to simulated release | 200.1 | 200.1–200.3 |
| Recorded speech end to final text | 252.5 | 235.0–295.9 |
| Recorded speech end to inert label | 256.1 | 238.4–303.2 |
| Simulated release to final text | 52.4 | 34.9–95.6 |
| Simulated release to inert label | 55.8 | 38.3–102.9 |
| Final text to inert label | 4.0 | 3.1–12.7 |

These are the middle and observed extremes of 15 paced replays of five clips. Release to handler entry was 0.040–0.144 ms. Maximum chunk lateness was 16.582 ms on the first command, and at most 0.853 ms on the remaining trials. This measures the local resident ASR and final-label pipe with a simulated release. Operator reaction, microphone capture and guest or desktop delivery are outside the measurement. [All trial timestamps and raw finals](ZIPFORMER_RELEASE_TRIALS.tsv)

| Case | Raw final on all three passes | Inert label |
| --- | --- | --- |
| Command | `READ FOCUS` | ReadFocus |
| Negation | `DO NOT READ FOCUS` | Abstain |
| Paused composite | `READ FOCUS DESCRIBE THIS WINDOW` | Abstain |
| Feedback playback simulation | `YOU SAID READ FOCUS` | Abstain |
| Paused supported phrase | `READ FOCUS` | ReadFocus |

Both supported cases returned the expected intent on all six replays, with zero supported-command abstentions. All nine negative replays abstained, for zero false accepts in these three distinct cases. This includes the feedback phrase containing an exact command. The matcher and thresholds were fixed throughout. The historical paced David control for `read focus` measured 61.1 ms from drained WAV EOF to label. Its clock and waveform boundary differed from this release test.

## Release and timing policy

Prepare a mono PCM16 recording at 16,000 Hz. Trim each component to its first and last sample of absolute magnitude at least 32 counts, keeping all intervening samples. The boundary immediately after the last retained sample of the last component is the **recorded speech end**. This is a deterministic fixture annotation. It does not detect a live end of speech. Append 200 ms of zero PCM to simulate the operator continuing to hold the button.

Each new stream starts a monotonic media clock. Chunks of at most 320 samples become available at their cumulative sample deadlines. A second thread timestamps release at its actual wake-up, scheduled for speech end plus 200 ms, independently of decoder progress. The recorder admits only samples through that scheduled boundary. Decoding drains those samples in order, including any backlog when the simulated release occurs. The runner separately records release delivery to the finalization handler and maximum observed chunk feed lateness. There is no intermediate release at a pause and no partial-text submission.

After release the handler supplies 800 ms of synthetic decoder padding immediately, sends EOF, drains remaining work and copies the final text. This preserves the historical tail policy. The padding contributes processing time, with no extra 800 ms capture wait. The final timestamp follows stream teardown. Label delivery is when the parent has received and validated one response from the sibling matcher over its existing EOF pipe. The measured interval includes launching and waiting for that process. All release intervals start at the independent event timestamp, including any late handling. All speech-end intervals start at the marked sample's scheduled media time.

## Reproduction

1. Generate the six external WAV files below in an empty private fixture directory. Use Windows System.Speech, Microsoft David Desktop, rate 0 and volume 100. For each literal, use a fresh synthesizer, bind the file with `SpeechAudioFormatInfo(16000, Sixteen, Mono)`, call `Speak` once and close file output. No output device is involved. The binary checks whole-file SHA-256 before loading. Both model and wheel-library pins are inherited from the previous lab. [Original asset pins](ZIPFORMER_RECORDED_PCM.md)
2. With Oracle 5 build `org.mrml.tool.zipformer-lab` and `org.mrml.tool.graphics-projection` using `mrml build PACKAGE --target linux --release`. Keep the release executables together. Run `mrml test org.mrml.tool.zipformer-lab --target linux --release`.
3. Run `mrml-zipformer-lab --release-lab MODEL_DIR WHEEL_LIB FIXTURES`. Use the original three ONNX graphs, token table and BPE model, and the sherpa-onnx 2.0.3 x86-64 Linux wheel's `sherpa_onnx/lib` directory. The host CPU recognizer uses one thread, greedy decoding and disabled endpointing. Each case gets one fresh stream per pass in the declared order, sharing the recognizer. Record all finals, labels and monotonic microsecond timings, including the first stream.

| File | Exact literal |
| --- | --- |
| command.wav | read focus |
| negation.wav | do not read focus |
| window.wav | describe this window |
| feedback.wav | You said read focus |
| read.wav | read |
| focus.wav | focus |

The original recorded EOF benchmark remains the historical control. It used full WAVs including synthesis padding and measured its last interval from the last drained input frame. Neither that starting point nor the previous unpaced rate comparison is a button-release timestamp. [Historical benchmark](ZIPFORMER_RECORDED_PCM.md) and [sample-rate controls](ZIPFORMER_RATE_LAB.md)
