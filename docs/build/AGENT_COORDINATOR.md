# Hosted MRML agent coordinator

`mrml agent` coordinates ordinary code and documentation review on a local
Windows or Linux checkout. It schedules a plan written by the owner, captures
explicit source snapshots, and gives each worker only its file and the
completed reports its step depends on. Source and reports are text data.
MRML does not apply proposals, run report instructions, push, or deploy.

## First run

Run these commands from the MRML checkout root. Build the `mrml` frontend as
described in [the build guide](BUILD_SYSTEM.md). Save the following as
`target/review.tsv` with literal tabs between columns.

```text
mrml-agent-plan-v1
overview	-	README.md	Identify one unclear sentence in the build overview.
build	-	docs/build/BUILD_SYSTEM.md	Identify one ambiguous command example.
summary	overview,build	README.md	Summarize any mismatch and propose one documentation edit.
```

```text
mrml agent run docs-review target/review.tsv
mrml agent status docs-review
mrml agent show docs-review summary
mrml agent integrate docs-review
```

The offline fake reports what it received and runs up to four independent steps
at once. A plan may have 16 steps, each with up to four dependencies and one
explicit UTF-8 file from the README, `docs/` Markdown, or `packages/` Rust.
Review files for sensitive content before supplying a plan. Each source snapshot
is limited to 128 KiB. Each report is limited to 4 KiB. Provide ordinary review
or test-design requests. Steps sharing a file require a dependency ordering.

## Queue scoped local edits

The `local-edits` backend runs a deterministic literal-edit worker. Put the
following plan in `target/edits.tsv` with literal tabs. This example assumes
you are using a fixture with these exact Markdown sentences.

```text
mrml-agent-edit-plan-v1
first	-	docs/BUILD.md	Run the tool.	Run the MRML tool.
overview	-	README.md	The guide is below.	See the build guide.
follow	-	docs/BUILD.md	Run the MRML tool.	Run the MRML build tool.
```

```text
mrml agent run docs-edits target/edits.tsv --backend local-edits
mrml agent status docs-edits
mrml agent show docs-edits follow
mrml agent preview docs-edits
mrml agent integrate docs-edits
```

Each row authorizes one exact path and one literal replacement. An explicit
dependency list is optional. Use a single path spelling everywhere in the
plan. An expected literal must occur once in the worker's effective source.
Both literals are single-line UTF-8 with a 1 KiB limit per side. Use an empty
replacement to remove the expected text. File size, worker and attempt limits
match the review queue. Up to four steps on independent paths run concurrently.
Steps sharing a path run in dependency order, with input order breaking ties.
Each later step on that file sees the earlier validated proposals.

If a process stops mid-attempt, `resume` records the interruption. Use `retry`
and `resume` to start another attempt. A worker can reuse a validated checkpoint
containing the effective source digest and byte offset. The plan and initial
source snapshots have recorded digests, and the queue holds one typed result
per completed attempt.

`preview` checks the current workspace against the original snapshots and
replays the proposals to an isolated batch under the session directory.
Compare its `baseline/` and `proposed/` copies. `review.tsv` lists the exact
paths and SHA-256 digests for both versions, and the terminal prints the
digest of that batch receipt. `integrate` repeats the checks and records
validation. Adopt any changes through your ordinary review process.

A future hosted batch approval screen can use the same receipt pattern to
bind one owner decision to the exact input snapshots, ordered worker scopes,
model, destination and maximum request count. Display any available output
and usage bounds separately from an estimated cost. The documented preview
has no server-side output token cap, and the owner's account and workspace
settings determine eligible allowance and credits. The local edit backend
performs zero provider requests. The ChatGPT plan client continues to ask for
owner confirmation before each review request.

## Bring your own review

Use the manual backend to coordinate reviews done outside the worker process.
Each dispatch produces an immutable source snapshot in a local text handoff.
Read the exact payload before sharing it. Import the reviewed draft report
from a UTF-8 text file and specify the attempt printed by dispatch.

```text
mrml agent backends
mrml agent run docs-manual target/review.tsv --backend manual
mrml agent dispatch docs-manual overview
mrml agent dispatch docs-manual build
mrml agent record docs-manual overview 1 target/overview.report
mrml agent record docs-manual build 1 target/build.report
mrml agent dispatch docs-manual summary
mrml agent record docs-manual summary 1 target/summary.report
mrml agent show docs-manual summary
mrml agent integrate docs-manual
```

## Use an eligible ChatGPT plan

Build the hosted first-party plan tool with
`mrml build org.mrml.tool.chatgpt-plan --target native --release`.
Find `mrml-chatgpt-plan` under `target/mrml-native/<host>/release/` and put
that directory on your PATH for this terminal. The coordinator and plan tool
run without the Codex CLI.

```text
mrml-chatgpt-plan login --profile personal
mrml-chatgpt-plan status --profile personal
mrml-chatgpt-plan models --profile personal
mrml agent run docs-plan target/review.tsv --backend chatgpt-plan
mrml agent dispatch docs-plan overview
mrml-chatgpt-plan review target/mrml-agent/docs-plan/overview-1.handoff.txt target/overview.report --model MODEL_SLUG --profile personal
mrml agent record docs-plan overview 1 target/overview.report
```

Choose a slug printed by `models` for that specific profile. Model selection
uses the account's catalog at submission time. Continue with `build` and then
`summary`, using the printed attempt and a new output file for each. Finish
with `mrml agent integrate docs-plan`. Each `review` displays its exact
source and request in the owner terminal. The owner's explicit confirmation
permits one Responses POST. The tool reserves the attempt before submission
and never retries it. If the result is uncertain, check usage and the saved
report before explicitly arming another attempt. Report contents remain drafts.

Login opens the host system browser for OpenAI's
[open-source OAuth registration](https://developers.openai.com/siwc/token-sharing-open-source/sign-in).
Choose the intended account and workspace and review consent. Identity-only
permission keeps inference off. Run `mrml-chatgpt-plan enable-plan --profile
personal` to explicitly retry consent for an existing registration. Run
`login` to renew saved sessions and `logout` to clear the local grant. Logout
reports when provider revocation could be confirmed. Plan inference requires
an unexpired, consented profile and performs no automatic reauthentication.

Windows protects records with current-user DPAPI under
`%LOCALAPPDATA%\MRML-ChatGPTPlan-v1`. Linux requires a private
`/run/user/<uid>`, the system `libsecret-1.so.0`, and an unlocked desktop Secret
Service collection. Browser sign-in uses the default browser on Windows and
`/usr/bin/xdg-open` on Linux. The credential store is independent of the
checkout, coordinator session, native guest, and other applications.
Use distinct labels for separate accounts or workspaces.

The preview accepts [public Responses streaming](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference)
with the app's OAuth token. The request has no tools and disables response
storage. MRML accepts only a completed text result and bounds local input,
transport time, stream bytes and report size. The preview currently omits a
[server-side output token cap](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations).
MRML has no automated ability to verify the account's credit preference.

Confirm included usage, app limits and credit permissions in
[ChatGPT Settings > Usage](https://chatgpt.com/settings/usage) before submission.
For eligible personal accounts, app credit use requires separate opt-in and
a full app limit. Workspace controls can differ. See
[OpenAI's app usage guide](https://help.openai.com/en/articles/20001542-using-your-chatgpt-plan-in-other-apps-and-sites).
A limit response pauses the profile. Use `mrml-chatgpt-plan resume-plan
--profile personal` only after checking those settings. The older explicit
project-key Responses route remains separate and can use metered API project
credits. The coordinator and plan tool implement no billing fallback.

## Recover and validate

Session files are local to the checkout under `target/mrml-agent/`. Keep that
directory on a local filesystem under your user account. Keep its plan, state,
and snapshots together. The commands run in the foreground.

`status` shows blocked dependencies, interrupted work, active handoffs, and
completed steps. `resume` runs ready offline steps and marks previously
running attempts interrupted. A manual handoff stays active across restarts.
Check the previous outcome yourself before running `retry SESSION STEP`.
Retry arms a new attempt only when you later dispatch or resume. Completed
steps cannot be retried, and `record` only accepts the active attempt.

`integrate` serializes validation across sessions in this checkout. It requires
completed reports and byte equality with the original reviewed sources. Start a
new plan if the source changed. Validation records the result of those checks at
that moment. Read the drafts and run the ordinary MRML test and integration
workflow for any edits you adopt.
