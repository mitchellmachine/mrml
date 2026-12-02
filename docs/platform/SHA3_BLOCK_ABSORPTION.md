# SHA3 block absorption on signed startup inputs

## 2026-12-02 measurements

The portable sponge absorbs each complete rate block as little-endian 64-bit lanes. A partial block continues at its saved byte position. SHA3-512 uses nine lanes per full block. SHA3-256 and SHAKE use the same update path at their own rates. The permutation, padding, output, package normalization and authentication paths retain their existing implementations.

The signed research reference was `ba94a66d0101d673fa8f0ee2f2f046662073027f`. The implementation came from `90aa1b51a0ce6c7bc790451cf926239ec62bce15`. Signed local evidence `f9cadb1cd77c86b0569ca9e8066fdae73a1e3d5c` retains individual observations, both runner digests and the fixture procedure. The release compiler was Oracle 5. Both runners received identical signed guest bytes and public roots. Each launch performed all package and executable checks.

| Interval, fresh non-strict WHP process | Reference p50 | Candidate p50 | Paired median saving | Pairs faster |
| --- | ---: | ---: | ---: | ---: |
| First authenticated FAT32 mount | 48.428 ms | 39.472 ms | 9.120 ms | 158/160 |
| First Configuration schema reply | 47.945 ms | 38.976 ms | 9.229 ms | 157/160 |

Each fixture had 160 candidate/reference pairs with alternating order and 80 identical-reference pairs. All 960 launches completed the terminal proof. Identical-reference median differences were 0.016 ms and 0.125 ms respectively. FAT32 replacement mount saved 0.001 ms at the paired median. Most of the improvement occurred during host verification before the first vCPU run. The results apply to those runner builds, signed fixtures and warm filesystem caches.

On Arch/WSL2, pinned to logical CPU 4, aggregate throughput on the 2,411,614-byte canonical package input rose from 255.9 to 327.5 MB/s. The distinct 2,411,120-byte decoded kernel rose from 251.5 to 327.2 MB/s. Each arm had 64 observations per input. Payload p99 rose from 10.101 to 12.608 ms and the 32-byte median rose from 270 to 274 ns. Windows CPU 4 showed package throughput of 232.7 to 292.1 MB/s and payload throughput of 187.0 to 260.1 MB/s, with one identical-reference payload block differing by 4.19×. Host contention limits tail comparisons. Fresh startup timing on the integration revision and physical-hardware timing remain unmeasured.

To exercise the published boundary vectors, run `mrml test org.mrml.library.crypto --target windows --release` and repeat with `--target linux` on Arch. The suite checks every split of independent SHA3-512 answers near one and two full rates, including an empty update, and checks SHA3-256 and SHAKE at chunk sizes around all three rate boundaries.
