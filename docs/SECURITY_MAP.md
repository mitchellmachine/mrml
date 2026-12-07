# MRML codebase security impact map

Source revision fccff225c5e82971692aa62125bfbedaedae5367 (committed 2026-12-07T00:15:07-03:30). Classification path baseline 637a7276c0a080ee1888443e13fa037ff7c8c4c1.

This inventory measures tracked regular Rust blobs at the selected commit. Physical LOC includes blank lines and comments, with one line for a nonempty final segment without LF. Exact characters are Unicode scalar values from the tracked UTF-8 bytes. Inline tests count with their source. Standalone tests have their own area. Other languages, manifests, docs, submodule contents, untracked files, and build outputs are outside the LOC scope.

Impact tiers describe the worst credible consequence within an area's trust boundary. They are triage judgments about code roles. This report generation runs no security scan or code review.

See [usage, scope and refresh instructions](SECURITY_MAP_USAGE.md).

## GPT-6 Sol Standard usage scenarios

**One uncached read.** Pretend each selected Rust file enters the model once as uncached input. The source-token range is the ceiling of characters divided by five to the ceiling of characters divided by two. It is a heuristic. The purchase-credit range models eligible personal Codex overage for that source input only. A real task can include repeated reads, prompts, history, tool results, cache hits, reasoning, and output. The total is calculated from the aggregate character count. It can differ from the sum of rounded rows.

Personal Codex Standard rates verified 2026-12-07 are 50 credits per million uncached input tokens, 5 for cached input, and 250 for output. [OpenAI personal Codex rate card](https://learn.chatgpt.com/docs/pricing?codex-pricing-plans=individual#token-rates)

**Pro 500 weekly included usage.** OpenAI publishes no fixed token or credit denominator for this meter. Uncalibrated. Weekly percentage points are unavailable. Run this command locally after measuring an isolated comparable GPT-6 Sol Standard run within one weekly reset window:

~~~sh
./mrml-security-map report HEAD --calibrate-weekly
~~~

Enter one line with five space-separated values: total input tokens, cached input tokens, output tokens, weekly percent used before, and weekly percent used after. Use the same meter and exclude all other work. Keep the generated local projection private.

**Hypothetical example only.** An isolated run with 100,000 input tokens, of which 40,000 were cached, and 20,000 output tokens has a weighted workload of 8.2 credits. If the weekly meter moved from 18 to 20 percent used, another comparable workload half that size would project to one weekly percentage point. This example supplies no estimate for your account.

## Impact totals

| Impact | Rust files | Physical LOC | Characters | Bytes | One-read tokens | Purchased credits | Pro 500 weekly pp |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Critical | 221 | 214734 | 7812799 | 7812803 | 1562560–3906400 | 78.128–195.320 | Uncalibrated |
| High | 542 | 466744 | 17676505 | 17676570 | 3535301–8838253 | 176.765–441.913 | Uncalibrated |
| Medium | 201 | 102291 | 3637587 | 3638243 | 727518–1818794 | 36.376–90.940 | Uncalibrated |
| Low | 6 | 1195 | 36829 | 36896 | 7366–18415 | 0.368–0.921 | Uncalibrated |
| Very Low | 137 | 37263 | 1546491 | 1546534 | 309299–773246 | 15.465–38.662 | Uncalibrated |
| Unmapped | 0 | 0 | 0 | 0 | 0–0 | 0.000–0.000 | Uncalibrated |
| **Total** | 1107 | 822227 | 30710211 | 30711046 | 6142043–15355106 | 307.102–767.755 | Uncalibrated |

## Trust boundaries

| Impact | Area | Rust files | Physical LOC | One-read tokens | Purchased credits | Pro 500 weekly pp | Impact rationale |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| Critical | Boot trust and recovery | 29 | 32714 | 246619–616547 | 12.331–30.827 | Uncalibrated | Early privileged boot, owner trust, recovery and authenticated artifact admission |
| Critical | Hypervisor and platform execution | 35 | 36237 | 272994–682484 | 13.650–34.124 | Uncalibrated | Host and guest isolation, virtual device admission and protected execution |
| Critical | Kernel privilege and isolation | 71 | 93911 | 664855–1662137 | 33.243–83.107 | Uncalibrated | Privileged memory, devices, capability issuance, IPC and execution isolation |
| Critical | Signing and release authority | 86 | 51872 | 378093–945233 | 18.905–47.262 | Uncalibrated | Owner signing keys, protected repository decisions, deployment and trusted boot images |
| High | Compiler and build integrity | 32 | 164210 | 1370776–3426938 | 68.539–171.347 | Uncalibrated | Generated code and build inputs shared by trusted software |
| High | Cryptographic and identity primitives | 73 | 38325 | 271403–678506 | 13.570–33.925 | Uncalibrated | Authentication, confidential data, signature and identity verification across trust boundaries |
| High | Network and repository inputs | 139 | 91699 | 675713–1689282 | 33.786–84.464 | Uncalibrated | Externally reachable parsing, repository objects, remote requests and session or routing policy |
| High | Runtime and host adapters | 77 | 40382 | 283211–708027 | 14.161–35.401 | Uncalibrated | File and process capabilities, OS calls, runtime memory and service message boundaries |
| High | Session and user input | 65 | 36918 | 279700–699249 | 13.985–34.962 | Uncalibrated | Trusted interaction, clipboard or keyboard boundaries, and local configuration authority |
| High | Storage and devices | 156 | 95210 | 654501–1636252 | 32.725–81.813 | Uncalibrated | Raw devices, persistent user data and shared storage ownership |
| Medium | Display and audio services | 66 | 13486 | 91712–229279 | 4.586–11.464 | Uncalibrated | Display, rendering, accessibility and audio data crossing service interfaces |
| Medium | Local model and accelerator execution | 54 | 20386 | 140457–351142 | 7.023–17.557 | Uncalibrated | Model inputs, local inference and native GPU computation within application authority |
| Medium | Package and data parsing | 81 | 68419 | 495350–1238373 | 24.768–61.919 | Uncalibrated | Structured untrusted data parsed within the caller's authority |
| Low | Local command and utility logic | 6 | 1195 | 7366–18415 | 0.368–0.921 | Uncalibrated | Local application control, presentation, and generic math or encoding helpers |
| Very Low | Repository inventory tooling | 3 | 977 | 7091–17728 | 0.355–0.886 | Uncalibrated | Read-only source inventory and arithmetic; report accuracy is the primary concern |
| Very Low | Test fixtures | 134 | 36286 | 302208–755518 | 15.110–37.776 | Uncalibrated | Standalone development testing, probes, benchmarks and samples outside live authority |

## Completed scan and review evidence

Last recorded scan completion (scopes below) · 2026-12-07

Last verified review · Never verified. Coverage · Unknown.

| Kind | Completion date | Revision | Exact Git scope | Coverage at report revision |
| --- | --- | --- | --- | --- |
| scan | 2026-12-07 | 637a7276c0a080ee1888443e13fa037ff7c8c4c1 | <code>.</code> | Stale (scope changed) |

Paths outside recorded scopes have unknown coverage.

## Unmapped Rust paths

None.

## Rust paths added since the classification baseline

- <code>tools/security-map/main.rs</code>
- <code>tools/security-map/tests.rs</code>
- <code>tools/security-map/usage.rs</code>

## Source folders requiring a priority-map update

None.
