# MRML security map and token calculator

The [checked-in map](SECURITY_MAP.md) is a readable snapshot. Its source
revision identifies the Git blobs counted. It can predate a snapshot-only
commit. The **MRML Security Map** workflow regenerates the Markdown on every
push. Open the push's Actions run and download **mrml-security-map**. The
artifact creation time records the hosted refresh. The Markdown uses source
commit time so identical inputs produce identical output. Scan and review
dates are independent of both.

The workflow requires repository read access and Git history containing
the classification baseline and any recorded evidence revisions. It uses
no model tokens, API calls, scan, write credentials, or auto-commits.

## Local use

Run from the repository root with an existing Rust installation:

~~~sh
rustc --edition 2021 -D warnings tools/security-map/main.rs -o mrml-security-map
./mrml-security-map report HEAD docs/SECURITY_MAP.md --strict
./mrml-security-map tokens HEAD --scope packages/libraries/runtime
~~~

On Windows build with `-o mrml-security-map.exe` and call
`.\mrml-security-map.exe`. The reporter reads Git blobs. Uncommitted source
edits and checkout line ending conversion do not affect counts. Omit the report
file name to write Markdown to standard output.

### Usage estimates

Pass one or more `--scope` options for exact files or directories.
Overlapping scopes count each path once. The default includes all tracked
regular Rust files in the selected revision. The tool counts physical
lines, UTF-8 bytes, and Unicode scalar values. The character count includes
whitespace and counts each combining mark independently.

The heuristic range rounds up characters divided by five and by two.
A tokenizer may produce a count outside this range. ChatGPT and Codex may
also use system instructions, prior turns, tool results and reasoning.
The calculator cannot see those inputs or predict repeated reads or cache
reuse.

For a hypothetical measured run with 100,000 total input tokens, including
40,000 cached, and 20,000 output tokens, the eligible personal Codex Standard
overage estimate is **8.1 credits** using GPT-6.2 Sol reference rates verified
on 2026-12-07. The rates per million tokens are 50 for uncached input, 2.5
for cached input, and 250 for output.
[Personal Codex Standard rate card](https://learn.chatgpt.com/docs/pricing?codex-pricing-plans=individual#token-rates)

~~~sh
./mrml-security-map tokens HEAD --scope packages/libraries/runtime --usage 100000 40000 20000 --rates 50 2.5 250
~~~

Enter measured usage when available. Omit `--rates` for counts only. Supply
applicable credit rates for eligible Codex overage or verified rates in one
currency for an API estimate. The calculation estimates neither included
subscription quota percentage nor an actual charge. API billing, included
usage and purchased credits have separate terms.
[Personal plan credits and included usage](https://help.openai.com/en/articles/12642688-using-credits-for-flexible-usage-in-chatgpt-personal-plans)

## Maintain the priority map

Update [the priority rules](security-map.tsv) in the same change that adds,
moves, removes or changes the trust boundary of a Rust source folder.
Use the worst credible impact of the affected boundary. Critical includes
root trust, signing and privileged isolation. High includes shared security
primitives, authority-bearing services and remote inputs. Medium includes
bounded processing and application data. Low covers local utilities with
limited authority. Very Low covers standalone fixtures and inventory tools.
These priorities describe potential impact and guide review effort.

The tab-delimited config supports these rows:

- `basis <commit>` identifies the original inventory of directories directly
  containing tracked Rust files.
- `area <name> <tier> <impact rationale>` defines an impact area.
- `path <repo-relative file or directory> <area>` assigns a path or its
  descendants. The longest matching path wins. Standalone `tests`
  directories inherit the test-fixture area within mapped paths unless a rule
  explicitly covers the test directory or a descendant.
- `folder + <directory>` acknowledges a new Rust source folder and
  `folder - <directory>` acknowledges its removal against the baseline.
  For a move, account for both ends and update the path rules as needed.
  For an added folder that is later removed, remove its addition row.
- `evidence <scan|review> <YYYY-MM-DD> <full commit ID> <exact path or directory>`
  records a completed check. Use `.` only for whole-repository scope.
  For a narrower check record its exact scope. Keep private details elsewhere.

Strict coverage writes the report and returns a failing exit status for
unmapped files and unacknowledged new, moved or removed Rust source folders,
including folders under an inherited rule. New filenames are visible even
within previously mapped folders. A trust-boundary change in existing paths
requires human review of the rule in the same change.

Evidence freshness compares tracked paths, modes and object IDs within the
recorded scope and revision. Added, removed or changed paths make coverage
stale. Paths outside recorded scopes have unknown coverage. Refreshing the
report and running CI tests do not advance scan or review dates.
