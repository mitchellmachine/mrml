# CPU completion during hosted GPU startup

A hosted Graphics owner keeps one monotonic readiness event per provider generation. At each new request or utterance boundary the broker samples the event once. Pending startup skips provider acquisition entirely and gives the normal selector a CPU-only session. The authorized initializer publishes readiness after successful preparation. Subsequent sessions can use the existing measured-latency, deadline and hysteresis rules. A signal holds no request, result, grant or callback to replay. [Readiness event and selector](../../../packages/services/graphics/src/matvec/latency.rs)

## Signed hosted ordering test

A worker acknowledges reaching a controlled startup gate. The owner then submits an ordinary one-row Q8_0 request using the development-signed application, its admitted route, a dedicated execute grant and a 128-byte activation view. Before releasing the worker, the owner collects −48 on CPU with the matching fence. After publication, a second collect and a second submit on that lease both return unavailable. A separately admitted request acquires the ready provider once. The policy fixture has no timing samples, so the selector returns the correct CPU result with the unknown-latency reason. A separate regular selector test checks session pinning through a readiness transition and deadline-based GPU eligibility on the next session. [Signed owner test](../../../packages/services/graphics/src/compute_endpoint/tests.rs) · [Selector test](../../../packages/services/graphics/src/matvec/tests.rs)

The signed suite also covers an absent compute grant, wrong launch or grant, expiry during submission and before collection, an explicit withdrawal, and retirement or drop with a result pending. Outcomes are checked through the normal submit/collect methods. These measurements and tests use hosted processes.

## Actual host-driver run

On Windows and Arch under WSL2, the opt-in diagnostic submitted all three tiles of the pinned real SmolLM2 gate projection to the normal selector while readiness was pending. All three completed on CPU. Next, separate calibration operations prepared and exercised the existing CUDA bindings on the RTX 5070 Ti. After publication, a fresh adaptive projection selected GPU for all three tiles on both hosts. Each full projection compared all 2,560 outputs to the independent FP64 reference. [Exact model, weights and tile validation](Q8_MATVEC.md) · [Hosted diagnostic](../../../packages/tools/graphics-projection/src/hosted_cuda.rs)

| Hosted elapsed time | Windows | Arch |
| --- | ---: | ---: |
| CPU completion with readiness held | 1.104 ms | 0.942 ms |
| First direct CUDA projection, including initialization | 88.163 ms | 145.386 ms |
| Fresh adaptive projection after calibration | 0.227 ms | 0.353 ms |

Maximum absolute error was 0.000009463 on CPU (rounded up) and 0.000001476 on GPU (rounded up). Timings cover one feed-forward projection. The controlled ordering test uses an initializer thread and an eligibility fixture. The real CUDA diagnostic performs calibration sequentially after the observed CPU completion. Concurrent GPU driver startup, model generation and speech latency were outside this measurement.

Build and run on each host with the pinned Oracle 5 frontend. Run the regular Graphics tests, then explicitly run the signed test with the independent development application root and matching application envelope.

```text
mrml test org.mrml.service.graphics --target TARGET --release
mrml_graphics_tests --ignored --exact compute_endpoint::tests::signed_app_scoped_row_lifecycle
mrml build org.mrml.tool.graphics-projection --target TARGET --feature-profile cuda --release
mrml-graphics-projection MODEL.gguf --hosted-cuda
```

Supply the root digest in `MRML_GRAPHICS_CLIENT_ROOT` and the application envelope in `MRML_COMPUTE_APP`. Use `windows` or `linux` for `TARGET`. The normal suites passed 35 tests on each host and skipped two external-fixture tests by default. The signed owner test passed when invoked explicitly on both hosts.
