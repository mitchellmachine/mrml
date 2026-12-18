# Rust compile-time checks ledger

Baseline is Windows branch `work/compiler-rustc-checks-20261218` at signed MRML commit
`af4674549788d9732de4e5e790e1efade263f9a0`. The local `origin/main` ref
matched that commit. Git verified its SSH signature against the P-521
fingerprint in the [verification guide](../human/VERIFY_COMMITS.md).

The local Oracle reported `725c06fe9f32c87125361fadd06faa19be82ee0a`,
`x86_64-pc-windows-gnullvm`, and LLVM 23.1.7, matching
[Oracle 6 r2](oracles/ORACLE-0006.md). Byte-literal qualification is recorded below.
Historical receipts apply to their recorded revisions. Source assertions
show coverage intent, with execution still open at this baseline.

| Observable behavior | Already verified or covered by existing source assertions | Demonstrated mismatch | Unsupported construct or scope | Later-phase dependency |
| --- | --- | --- | --- | --- |
| Parsing and cfg | [Checkpoint](CHECKPOINT.md) records focused Windows and Linux parser and feature-argument passes. [Driver tests](../../packages/compiler/driver/src/main.rs) cover inactive modules and dependency declarations. | None recorded here. | Source inspection accepts the explicit bounded cfg inputs in the [CLI contract](../COMPILER.md). | Existing cfg packet stays in the compiler architecture lane. |
| Names, modules, and macros | [Parser tests](../../packages/compiler/core/src/parser/tests.rs) cover duplicate fields. [Driver tests](../../packages/compiler/driver/src/main.rs) cover local signature names and alias cycles. | None recorded here. | Whole-crate name resolution across files, macro expansion, and hygiene have no coverage through this inspection entry point. | A module graph and expanded items with source origins are needed to check names introduced across files or by expansion. |
| Types, inference, and coercion | [Driver tests](../../packages/compiler/driver/src/main.rs) cover direct parameter, Boolean and suffixed integer return mismatches. [Core semantics](../../packages/compiler/core/src/semantics/implementation.rs) resolves the bounded local scalar signatures. | Baseline source trace: a valid byte literal reaches the single-token check, misses the Boolean and integer branches, and is skipped by the identifier branch. The selected-function path already types it as `u8` in [runtime analysis](../../packages/compiler/core/src/codegen/runtime_analysis.rs). The differential check below confirms the fix. | General expression inference and coercions are outside source inspection. | A typed body with expected types and resolved bindings is needed for compound expressions and contextual coercions. |
| Traits and obligations | [Trait tests](../../packages/compiler/core/src/trait_goals/tests.rs) cover bounded implementation selection, inherited requirements and projection equality. [Selected-function validation](../../packages/compiler/core/src/pipeline.rs) invokes that phase. | None recorded here. | General inferred operation obligations and unbounded source trait solving. | Source inspection needs an obligation-producing typed body and an existing proof environment before reporting those results. |
| Constants and overflow | [Semantic tests](../../packages/compiler/core/src/semantics/tests.rs) cover checked const evaluation and overflow. [Driver tests](../../packages/compiler/driver/src/main.rs) cover checked and wrapping emission options. | None recorded here. | Inspection does not evaluate const initializers or implement the overflow lint. | A typed const evaluator is needed for value errors, and lint options and levels are needed for lint policy. |
| Moves, borrows, and lifetimes | [Codegen tests](../../packages/compiler/core/src/codegen/tests.rs) cover selected bounded loan liveness, reborrows and conditional initializedness. | None recorded here. | General region inference and arbitrary projected-place analysis remain outside this inspection entry point. | Use the architecture lane's typed places, body control flow and ownership facts for broader coverage. |
| Exhaustiveness and control flow | [Expression tests](../../packages/compiler/core/src/expression/tests.rs) assert non-exhaustive errors for bounded match forms. [Codegen tests](../../packages/compiler/core/src/codegen/tests.rs) cover selected conditional return paths. | None recorded here. | General typed pattern usefulness and exhaustiveness are outside source inspection. | Typed scrutinees, pattern constructors, guards and control-flow edges are needed for general coverage. |
| Diagnostics, options, and lints | [Checkpoint](CHECKPOINT.md) records focused diagnostic formatter passes. [Driver tests](../../packages/compiler/driver/src/main.rs) assert UTF-8 spans, CRLF columns and JSON read errors. | None recorded here. | Rustc lint levels and warning promotion are outside the inspection CLI contract. | A lint registry and phase diagnostics with source origins are needed for lint comparisons. |

## Byte literal return fixture

The implementation uses the existing byte-character decoder in core semantics.
It checks a valid byte literal returned directly by a function with a locally
resolved scalar result type. The existing integer literal mismatch kind and
the literal token's byte span carry the error.

| Fixture | Source | Expected check-only result |
| --- | --- | --- |
| `byte_return_pass.rs` | `pub fn sample() -> u8 { ((b'\x41')) }` | Accept |
| `byte_return_fail.rs` | `pub fn sample() -> u16 { ((b'\x41')) }` | Reject at the literal. MRML should report `IntegerLiteralReturnTypeMismatch` and half-open bytes `27..34`. |

## Qualification

On pinned Oracle 6 r2, the focused Core test and the actual MRML
source-inspection CLI passed on Windows and non-root Debian. Both hosts
accepted the first input and rejected the second. Oracle reported E0308
at half-open bytes 25..36, including parentheses; MRML reported its own
integer-literal mismatch at bytes 27..34, the literal only. This confirms
the accept/reject behavior for these fixtures, not exact diagnostic parity.

To replay, run the exact inputs through
the pinned Oracle with metadata-only output, then through
mrml-rustc source inspection with an explicit host target and empty features.
Use the existing direct-byte-return component fixture for the API check.

Compound returns still require a typed body with source spans and resolved
bindings. This change only reuses the byte-character decoder and the existing
primitive type comparison for a direct return.
