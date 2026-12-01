# Native integer tile from the original Zipformer joiner

**Experimental.** The same signed CPL3 application ran on Arch KVM and Windows WHP on 2026-12-01. Both isolated MRML guests executed eight output columns of the original English Zipformer's `MatMulInteger` node for three synthetic 512-element input vectors. Each verified the input digest and all **24 integer accumulators exactly** before the normal task-exit syscall. This is a native operator milestone. The application receives its quantized activations from the fixture. It does not execute the full joiner, predict tokens or transcribe audio. [Guest source](../../../packages/apps/isolation-probe/src/joiner.rs)

## Original graph and reference

The external joiner has SHA-256 `d944208d660d67c8d72cd2acaeac971fa5ceb8c80e76c1968148846fedd6e297`, from the previously pinned revision `672fbf1b30579d6585301139bb363f42a0ad4a24`. Its actual graph adds the encoder and prediction outputs, applies tanh and dynamically quantizes the 512 activations. It multiplies the resulting unsigned bytes by a signed [512,500] weight matrix with a scalar weight zero point of 0. The graph casts the int32 accumulators, scales them, and adds the 500-element output bias. The native slice stops at the integer accumulator. Signed Q8_0 scale blocks have different semantics. [Model inventory and ONNX baseline](ZIPFORMER_RECORDED_PCM.md)

For independent host expectations, read the original `output_linear.weight_quantized` initializer as row-major signed INT8 and take columns 0 through 7 in every row. Widen activations, zero point and weights to int32 before matrix multiplication. The inputs and independent NumPy results below come from this operator-level reference. No ONNX Runtime intermediate output was captured in this run. The previous sherpa-onnx hosted baseline exercised the whole original graph on recorded PCM. The current native executable links neither sherpa nor Linux ONNX Runtime.

| Case | Activation zero point | Reference accumulators for columns 0 through 7 |
| --- | ---: | --- |
| Zero | 0 | 0, 0, 0, 0, 0, 0, 0, 0 |
| Mixed 1 | 128 | 5636, -8173, -8046, 3394, -3934, -14699, -25643, -27407 |
| Mixed 2 | 128 | -9265, 759, 764, -37763, 14551, 2125, -46795, 2231 |

For each index `i=0..511`, case zero uses two zero vectors. Mixed case `k=1,2` sets encoder input to `((i*(13+k))%31-15)/16` and decoder input to `((i*7)%19-9)/16`. Compute their sum and tanh in NumPy FP32. Include zero in the min/max, set the unsigned scale to the span divided by 255 (one for the zero vector), round minus-minimum divided by scale to nearest-even for the clamped zero point, then round the scaled activations to nearest-even, add the zero point and clamp to [0,255]. Both mixed vectors used scale 0.0070992014. The guest consumes the resulting activation bytes explicitly; the fixture does not establish parity of a native tanh or quantizer.

## Asset and memory accounting

Serialize the 4,096 selected weight bytes in row-major order, followed by three records of one unsigned zero point and 512 unsigned activation bytes. The 5,635-byte fixture must hash to `1aab038b72266281de5ae88ccbbafb25f0f7e65595ae74059083e70c3438891f`. Its only runtime destination is a signed image's read-only data section. The integer projection needs eight int32 sums (32 bytes) in addition to bounded verification and call stack. There is no heap or model cache in either native diagnostic.

| Application-specific guest RAM charge | SmolLM2 head | Zipformer tile |
| --- | ---: | ---: |
| Logical fixture bytes | 9,720 | 5,635 |
| Signed envelope, bytes / rounded pages | 116,848 / 29 | 112,240 / 28 |
| Mapped application image, pages | 7 | 6 |
| Private stack reservation, pages | 8 | 8 |
| Application page tables, pages | 32 | 32 |
| Subtotal of those reservations, bytes | 311,296 | 303,104 |

Page size is 4,096 bytes. The envelope and mapped PE are separate guest charges and both contain the small fixture. The table excludes common guest kernel, handoff and monitor overhead. It counts declared reservations, not measured resident physical usage or peak stack depth. The external model backing remains host-owned; this test establishes no native file-backed paging or sharing. The fixed layout leaves eight pages between the image start and the private stack. Expanding these probe images to hold a complete model or joiner matrix would not be a usable model loader. [SmolLM2 boundary and ordinary launch](SMOLLM2_NATIVE_HEAD.md)

## Reproduction and remaining coverage

Build with Oracle 5 using `mrml build org.mrml.app.isolation-probe --target native --release --feature-profile zipformer_joiner --compile-env MRML_ZIPFORMER_JOINER_FIXTURE=ABSOLUTE_EXTERNAL_FILE`. Use the same ordinary package and device-free launch recipe as the SmolLM2 head, with separate disposable one-use signers and purpose `native-joiner`. Use only that profile's own application public root for its kernel. The native PE was 13,824 bytes, SHA-256 `e1887b35b7406884b876c2fa07b7fd082b9d80707098ab852be84c18978940b2`. The application package SHA-256 was `fc298239e5073c2fdf93e5a5003a151d5b2de08650e859c1566284bbfbfae23a` and the kernel package SHA-256 was `855bd87781e01dedf6e2b0b91033ddfcff16d1ff19bae12bf4b4c67edec2c7f5`.

Both launchers observed a single admitted application microVM, authenticated CPL3 exit and teardown with zero native fallback. KVM reported 1.465 ms execution and 86.112 ms total. WHP reported 3.250 ms execution and 372.861 ms total. The times include guest-kernel stages and describe only single launches. They do not measure ASR latency.

The next native numeric check is the complete joiner: stream all 500 output columns through bounded read-only tiles, reconstruct the input quantizer and output scale/bias, and compare all final logits with the original ONNX Runtime graph. The encoder still needs the 80-bin feature frontend, adjacent-chunk execution with all 98 state pairs, exact integer counters, independently tracked per-stream state and reset. Full transcription also needs the two-token prediction network and blank/token handling. [Cache shapes and parity plan](ZIPFORMER_RATE_LAB.md)

The complete portable joiner subsequently passed hosted all-logit comparisons on Windows and Arch using verified bounded extents. [Complete joiner and reader evidence](MODEL_EXTENTS_AND_JOINER.md)
