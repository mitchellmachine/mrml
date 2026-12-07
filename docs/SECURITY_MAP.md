# MRML codebase security impact map

Source revision a59f9ca10ef935b5415fdad50dc6132a2b3efaca (committed 2026-12-06T23:11:40-03:30). Classification path baseline 637a7276c0a080ee1888443e13fa037ff7c8c4c1.

This inventory measures tracked regular Rust blobs at the selected commit. Physical LOC includes blank lines and comments, with one line for a nonempty final segment without LF. Exact characters are Unicode scalar values from the tracked UTF-8 bytes. Inline tests count with their source. Standalone tests have their own area. Other languages, manifests, docs, submodule contents, untracked files, and build outputs are outside the LOC scope.

Impact tiers describe the worst credible consequence within an area's trust boundary. They are triage judgments about code roles. This report generation runs no security scan or code review.

See [usage, scope and refresh instructions](SECURITY_MAP_USAGE.md).

## Impact totals

| Impact | Rust files | Physical LOC | Characters | Bytes |
| --- | ---: | ---: | ---: | ---: |
| Critical | 221 | 214734 | 7812799 | 7812803 |
| High | 542 | 466744 | 17676505 | 17676570 |
| Medium | 201 | 102291 | 3637587 | 3638243 |
| Low | 6 | 1195 | 36829 | 36896 |
| Very Low | 136 | 37064 | 1537625 | 1537652 |
| Unmapped | 0 | 0 | 0 | 0 |
| **Total** | 1106 | 822028 | 30701345 | 30702164 |

## Trust boundaries

| Impact | Area | Rust files | Physical LOC | Impact rationale |
| --- | --- | ---: | ---: | --- |
| Critical | Boot trust and recovery | 29 | 32714 | Early privileged boot, owner trust, recovery and authenticated artifact admission |
| Critical | Hypervisor and platform execution | 35 | 36237 | Host and guest isolation, virtual device admission and protected execution |
| Critical | Kernel privilege and isolation | 71 | 93911 | Privileged memory, devices, capability issuance, IPC and execution isolation |
| Critical | Signing and release authority | 86 | 51872 | Owner signing keys, protected repository decisions, deployment and trusted boot images |
| High | Compiler and build integrity | 32 | 164210 | Generated code and build inputs shared by trusted software |
| High | Cryptographic and identity primitives | 73 | 38325 | Authentication, confidential data, signature and identity verification across trust boundaries |
| High | Network and repository inputs | 139 | 91699 | Externally reachable parsing, repository objects, remote requests and session or routing policy |
| High | Runtime and host adapters | 77 | 40382 | File and process capabilities, OS calls, runtime memory and service message boundaries |
| High | Session and user input | 65 | 36918 | Trusted interaction, clipboard or keyboard boundaries, and local configuration authority |
| High | Storage and devices | 156 | 95210 | Raw devices, persistent user data and shared storage ownership |
| Medium | Display and audio services | 66 | 13486 | Display, rendering, accessibility and audio data crossing service interfaces |
| Medium | Local model and accelerator execution | 54 | 20386 | Model inputs, local inference and native GPU computation within application authority |
| Medium | Package and data parsing | 81 | 68419 | Structured untrusted data parsed within the caller's authority |
| Low | Local command and utility logic | 6 | 1195 | Local application control, presentation, and generic math or encoding helpers |
| Very Low | Repository inventory tooling | 2 | 778 | Read-only source inventory and arithmetic; report accuracy is the primary concern |
| Very Low | Test fixtures | 134 | 36286 | Standalone development testing, probes, benchmarks and samples outside live authority |

## Completed scan and review evidence

Last verified scan · Never verified. Coverage · Unknown.

Last verified review · Never verified. Coverage · Unknown.


## Unmapped Rust paths

None.

## Rust paths added since the classification baseline

- <code>tools/security-map/main.rs</code>
- <code>tools/security-map/tests.rs</code>

## Source folders requiring a priority-map update

None.
