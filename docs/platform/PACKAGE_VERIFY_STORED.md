# Verifying stored package payloads

## 2026-12-03 hosted measurements

The release command `mrml package verify FILE --require-signature --output structured` checks the package content digest and signature, then the decoded length and digest of each payload. A stored (uncompressed) payload already has its decoded representation in the CLI's owned file snapshot. The verifier now hashes that slice directly, saving one allocation and one full payload copy. Compressed payloads still use the decoder. The decode API continues to fill the caller's output buffer.

The reference was `4d55aa1bd228622c5840b288c8546673114aa2ad` and the measured candidate was `9324a24d9ec6eacd692dda3fa1ebbff48378f011`. Both used release Oracle 5 (`df75c16c97e310baa8accd9e056daa44cc2450c2`). Fresh CLI processes ran on logical CPU 4 of the same shared i9-13900KF, with warm filesystem caches. Each platform used 64 alternating-order candidate/reference pairs and 32 identical-reference pairs per signed fixture. Every CLI had to return success and the expected signed kernel identity and digest. FAT32 contained 2,411,120 stored payload bytes and supervisor contained 2,406,000.

| Host and fixture | Verification p50, reference to candidate | Median paired verification saving | Peak resident memory p50, reference to candidate | Median paired memory saving |
| --- | ---: | ---: | ---: | ---: |
| Arch on WSL2, FAT32 | 14.614 to 13.894 ms | 0.801 ms | 9,140 to 6,888 KiB | 2,296 KiB |
| Arch on WSL2, supervisor | 14.671 to 13.825 ms | 0.830 ms | 9,188 to 6,864 KiB | 2,312 KiB |
| Native Windows, FAT32 | 15.152 to 14.695 ms | 0.441 ms | 13,732 to 11,396 KiB | 2,312 KiB |
| Native Windows, supervisor | 15.128 to 14.653 ms | 0.467 ms | 13,720 to 11,392 KiB | 2,324 KiB |

Paired savings subtract the candidate observation from its reference in the same block. The internal verification timer starts after reading the package. Arch measured whole-process peak RSS through `getrusage`. Windows measured peak working set on a retained child-process handle, calibrated against a 16 MiB increase in touched memory. Each platform recorded a lower peak in all 128 candidate/reference pairs. The memory counters include shared and private pages.

### Windows latency limits

In the original Windows session, whole-process p99 rose from 76.306 to 119.947 ms for FAT32 and from 66.229 to 75.278 ms for supervisor. Nearest-rank p99 here is the single slowest of 64 launches. The candidate finished verification sooner than the paired reference in both of its slowest launches. Three later sessions timed entry to and return from the CLI using identical benchmark wrappers. Across 1,344 launches, the largest supervisor candidate observations in the three sessions were 52.389, 53.997 and 54.852 ms. In each of those three runs, the largest extra interval versus its paired reference was before entry to main. The original supervisor observation lacked those timestamps and its cause remains unresolved. One later FAT32 candidate also had a slower payload check. The measured benefit is lower peak memory and faster median host verification. Guest startup, cold-storage latency and a repeatable whole-process tail improvement remain unverified.

### Signed research evidence

The following local evidence checkpoints retain the raw rows, drivers and reproduction commands.

- Arch verification and peak RSS: `13c2d3e54ea3a5ecdec4b26353e2c5473851a001`.
- Native Windows verification and peak working set: `6d87cb6f215030ed3f5fef2055dc2a83f1ada33c`.
- Windows entry and exit timing with marked and stock controls: `a6d6bad834e41537d23cc3a34c18daee23421827`.

The signed FAT32 kernel package SHA-256 was `4281916a9561be958765981a344fe4cfc7a4a51637370cbfdb9946017cdd7ba4`. The signed supervisor kernel package SHA-256 was `20610324060a5530eb216b7078fbe22fb5bffac68102866a9e7f1eb56f6026ed`.
