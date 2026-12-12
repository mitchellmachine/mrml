# Hosted PCM deadline measurements from 2026-12-02

These historical Windows release-test measurements timed delivery to a verified in-memory sink. The fixture released stereo S16LE at 48 kHz through two scoped service receivers. The 1 ms diagnostic used 48 frames per release. The configured 10 ms comparison used 480 frames. The load was a separate thread repeatedly rasterizing the reference desktop in software. The timestamp at sink acceptance measures fixture delivery. Playback position, underruns and physical output remain unmeasured.

## Six-run replication

| Release period | Software rendering | Missed / measured | Release-to-sink p99 |
| --- | --- | ---: | ---: |
| 1 ms | Idle | 6 / 12,288 | 684.4 µs |
| 1 ms | Active | 10 / 12,288 | 688.2 µs |
| 10 ms | Idle | 0 / 12,288 | 624.4 µs |
| 10 ms | Active | 0 / 12,288 | 599.9 µs |

All 16 misses occurred after the producer had already passed the deadline at its first timestamp following the wait. The paired rendering comparison raised the 1 ms miss count four times, reduced it once and tied once. The slowest 10 ms delivery was 9.6945 ms. These counts describe the tested conditions and leave a graphics-specific explanation unresolved.

## Four-run wait-marker follow-up

Each run counterbalanced four conditions. The producer recorded timestamps around its sleep calls in marked windows. Control windows retained the original wait loop and release-to-sink timestamps. All times within each run used the same Windows performance-counter-backed clock.

| Software rendering | Wait markers | Missed / measured | Release-to-sink p99 |
| --- | --- | ---: | ---: |
| Idle | Off | 2,422 / 8,192 | 2.3210 ms |
| Idle | On | 3,221 / 8,192 | 2.9957 ms |
| Active | Off | 2,803 / 8,192 | 2.9525 ms |
| Active | On | 2,576 / 8,192 | 3.0547 ms |

Of the 5,797 marked misses, 5,239 crossed the deadline between the reads immediately before and after a sleep call. Another 550 were already late at the first wait check, two crossed after the return marker and before or at the producer-start marker, and six crossed after producer start. The prior buffer's sink acceptance was already late relative to the current buffer's deadline in 548 of the 550 first-check cases. The bracket includes time before the thread returns to user code. It cannot distinguish late readiness from a thread waiting to be scheduled. No readiness or switch-in events were collected.

Marking increased idle misses in all four pairs. Under rendering the marker comparison changed direction across runs. The controls also missed considerably more often than in the six-run session, for an unknown reason. The different sessions and marker treatments therefore have separate denominators. The historical results leave both the Windows scheduler mechanism and a repeatable graphics effect unresolved.

Current audio routing retains a modular [PCM service fixture](../packages/services/audio-routing/src/pcm_service_fixture.rs) with the scoped receivers and generated sink. The timing harness used for this record is historical. A forward-port would first bind the timing to that fixture and independently verify any playback endpoint and its clock before making playback claims.
