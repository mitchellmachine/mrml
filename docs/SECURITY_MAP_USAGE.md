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

The map models **one uncached read** of each tier and review area. The source
token range rounds up characters divided by five and by two. An actual
tokenizer may produce a count outside this range. A real ChatGPT or Codex
task can also incur system instructions, prior turns, repeated reads, tool
results, cache hits, reasoning and output. File size alone cannot predict
those costs or determine whether the entire input fits in context.

The example below uses a hypothetical measured run with 100,000 total
input tokens, including 40,000 cached, and 20,000 output tokens. The
eligible personal Codex Standard overage estimate is **8.2 purchased
credits** using GPT-6 Sol reference rates verified on 2026-12-07. The rates
per million tokens are 50 for uncached input, 5 for cached input, and 250
for output.
[Personal Codex Standard rate card](https://learn.chatgpt.com/docs/pricing?codex-pricing-plans=individual#token-rates)

~~~sh
./mrml-security-map tokens HEAD --scope packages/libraries/runtime --usage 100000 40000 20000 --rates 50 5 250
~~~

Enter measured usage when available. Omit `--rates` for counts only. Supply
rates for the service and unit you want to model. Personal Codex purchased
credits, API billing, and included subscription usage have separate terms.
[Personal plan credits and included usage](https://help.openai.com/en/articles/12642688-using-credits-for-flexible-usage-in-chatgpt-personal-plans)

### Calibrate Pro 500 locally

There is no published token or credit denominator for the Pro 500 weekly
included meter. The public report always shows **Uncalibrated**. To estimate
weekly percentage points locally, measure a comparable GPT-6 Sol Standard
run whose entire usage is charged to included allowance. Record actual total
input, cached input and output counts, plus weekly **percent used** before
and after. If your meter shows remaining usage, subtract each reading from
100 before entering it. Both readings must be from the same reset window
and exclude activity from other tasks and shared surfaces. Use a run that
produces a clear meter change and stays below 100% used.

~~~sh
./mrml-security-map report HEAD --calibrate-weekly
~~~

Enter the five values on one line, separated by spaces, then press Enter.
The command reads the values from standard input and rejects an output file
argument. Keep the input and projected report private and out of Git and CI
logs. The program does not print the measurements, although your terminal
may display interactive input.

The ratio uses the observed change in percentage points divided by the
measured run's workload weighted at the GPT-6 Sol purchased-credit rates.
The estimate applies that ratio to each row's one-read weighted workload.
It assumes linear metering and comparable workload and can be noisy,
especially with a rounded display or a small measured change. A projection
above 100 points is an extrapolation, and has no implication for whether a
single task fits a weekly allowance or the model's context window.

For example, if the hypothetical 8.2-credit workload above moved a fictional
weekly meter from 18 to 20 percent used, a comparable half-size workload
would project to **one weekly percentage point**. This is an illustration,
with no estimate for your account.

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
