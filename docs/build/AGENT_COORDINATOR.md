# Hosted MRML agent coordinator

`mrml agent` coordinates ordinary code and documentation review on a local
Windows or Linux checkout. It schedules a plan written by the owner, captures
explicit source snapshots, and gives each worker only its file and the
completed reports its step depends on. Source and reports are text data.
MRML does not apply proposals, run report instructions, push, or deploy.

## Check sign-in before opening a browser

If ChatGPT setup stops before opening the browser, run
`mrml-chatgpt-plan preflight`. It checks public identity keys, registration
metadata, and a temporary loopback listener. The command reports only stage
and error categories. It does not access account storage, open a browser,
or send an inference request.

Windows uses the operating system's HTTPS trust for fixed-origin account
requests. Chat setup reports the failed stage and keeps the draft. Press
Enter to reopen the setup prompt if the account still needs attention.

## Start a terminal chat

Put `mrml` and `mrml-chatgpt-plan` side by side. Run `mrml agent` in a
Windows or Linux terminal to open the main chat. Up and Down move through the
indented chat tree; Enter opens the selected chat. Tab changes focus. There is
no plan file to create first. Use `mrml agent chat --plain` for Plan-only line
mode if you prefer ordinary scrollback.

- `/spawn ID TASK` creates a child of the open chat. The same command in a
  child creates a nested chat. `/focus ID` opens a chat by name.
- Press Enter to send one message on the selected route. If setup is needed, the draft stays in the composer. Confirm ChatGPT setup or enter a masked API key, then press Enter again when ready.
  Up to four requests can be active while the TUI remains usable.
- `/done [RESULT]` posts a completion note to the parent (and to main for
  nested chats). `/results` shows recent child results.
- `/model` opens a three-choice picker: Sol 6.2 (default), Astra 6.3, and
  Sol 6. Provider eligibility is checked before inference; unavailable models
  are not substituted.
- `/plan` uses the signed-in ChatGPT profile; `/api` uses the OpenAI project
  key supplied via `OPENAI_API_KEY` or the masked session prompt. These are explicit per-chat changes. Hitting a plan limit
  pauses Plan requests without interrupting local work or switching billing.
- `/daybreak` requests Daybreak Blue with Sol 6 on the API route only.
  The API project must have access; the provider makes that decision.
  `/daybreak off` clears the request. The standalone Plan route does not
  assume the entitlements of the separate Codex CLI.
- The weekly balance is shown as unavailable because the standalone Plan
  route does not provide a verified balance. `/usage` points to
  [ChatGPT Settings > Usage](https://chatgpt.com/settings/usage).

Keyboard commands for persistent local worker sessions include
`/queue SESSION PATH REQUEST`, `/status SESSION`, `/dispatch SESSION STEP`,
`/inbox SESSION`, `/hold SESSION STEP`, `/allow SESSION STEP`, and
`/steer SESSION STEP ATTEMPT NOTE`. Dispatch stages a local handoff, not a
provider request. Model replies cannot create chats, run commands, or edit
files. The separate worker dashboard is `mrml agent tui SESSION`.

Chat context keeps a bounded window of recent turns plus extracts of older
exchanges. User-assigned tasks, pending approvals and child results are tracked
separately; these aren't silently summarized away. TUI conversations are held
in memory and not restored after exit. Persistent local worker sessions are
separate. The chat sends only typed prompts and bounded chat context; it does
not automatically upload checkout files.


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

The offline fake reports what it received. Give each logical worker one step
with up to four explicit dependencies and one UTF-8 file from the README,
`docs/` Markdown, or `packages/` Rust. Queue admission uses a 1 MiB plan,
16 MiB journal and 64 MiB source snapshot budget. Each source is limited to
128 KiB and each review report to 4 KiB. Review files for sensitive content
before submitting a plan. Steps sharing a file require a dependency ordering.

Set the active local pool at initialization with `--workers N` (1 to 32,
default 4). The host's available parallelism can lower it. The pool governs
execution, so a plan can list many more logical workers than run concurrently.
The plan edit backend stages at most four independent requests per batch and
sends zero. The owner controls submission and account usage.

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
match the review queue. Independent paths use the configured active pool.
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

## Prepare and import scoped plan edit batches

The `plan-edits` backend stages typed proposals for the declared edits using
the same five-field plan format. Prepare up to four ready, independent
requests with an explicit profile and model slug. The printed SHA-256 binds
the session, profile, model, fixed destination, request count, attempts,
source bytes and authorized literal replacements.

```text
mrml agent run docs-batch target/edits.tsv --backend plan-edits
mrml agent prepare-batch docs-batch personal example-model 4
mrml-chatgpt-plan batch-view BATCH_DIRECTORY BATCH_SHA256
mrml-chatgpt-plan batch-fixture BATCH_DIRECTORY BATCH_SHA256 target/batch-report.tsv
mrml agent record-batch docs-batch target/batch-report.tsv
mrml agent status docs-batch
```

Use the directory and full digest printed by preparation. `batch-view` prints
the exact JSON request drafts. `batch-fixture` exercises the plan client's
Responses builder and completion parser entirely offline and writes a receipt
marked by the command as simulated. These commands need no signed-in account,
and the model slug in the example is a local fixture label.

The coordinator accepts a complete receipt in manifest order after comparing
every result with its active attempt, source digest, exact byte range and
authorized replacement. A failed or incomplete result yields no accepted
receipt. To resolve a failed batch, use `mrml agent abandon-batch docs-batch
BATCH_SHA256`. Then explicitly `retry` the intended steps before preparing
another batch. A receipt from an abandoned or completed batch cannot be
imported again. A batch awaiting approval or import reserves only its own
attempts. Other ready steps may be prepared and imported independently while
that batch is held. Once all dependencies finish, run `preview` and
`integrate` as for local edits.

Live batch sending is unavailable. MRML can bind the exact draft set but has
no verified way to read the account's app credit controls, and the OSS
preview omits a server-side output token cap. The existing owner-confirmed
single-review command remains available.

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

## Central session and terminal console

Use `mrml agent init SESSION PLAN` to prepare a queue without starting it.
`status` remains available in a plain terminal. `inspect SESSION STEP` shows
one worker's attempt history, and `inbox SESSION` shows structured completion
and failure receipts. `status SESSION --page N` displays another page of
workers. `inbox SESSION --ack` acknowledges the displayed page; receipts
remain in the local session. `watch SESSION 30` emits new local attempt events
for 30 seconds. It uses the journal, with zero provider requests.

Use `hold SESSION STEP` on a queued step to wait for owner approval and
`allow SESSION STEP` to release it. Other ready branches keep working.
Dependents stay blocked until the held step finishes.

```text
mrml agent init docs-review target/review.tsv --backend offline
mrml agent steer docs-review build 1 "Check the target names in the supplied example."
mrml agent tui docs-review
mrml agent resume docs-review
mrml agent inbox docs-review --ack
```

The optional console uses Enter-delimited keys. Use `j` or `k` to select a
worker, `s NOTE` to steer, `a` to acknowledge the inbox, `r` to refresh and
`q` to quit. Redirected output is a plain status and inbox snapshot. The
console picks up durable worker updates on refresh. It does not start work.

Steering specifies the exact next attempt. The mailbox accepts a short
owner note, even when a worker holds the session execution lock. A note is
queued until the next review attempt receives its input. The history records
delivery to the attempt input. Typed literal-edit scopes have no steering
channel because a note cannot change an authorized edit or batch.

## Foreground service runner

```text
mrml agent init local-docs target/edits.tsv --backend local-edits
mrml agent serve local-docs --attempt-cap 12 --preview
mrml agent runner-status local-docs
mrml agent stop local-docs
```

`serve` is opt-in and foreground. Start it under an operator-managed local
supervisor for continuous operation while the host is running. One runner
owns a session, with separate short-lived locks for worker state and
steering. `--max-seconds` limits when new waves can start. `--attempt-cap`
counts prior attempts in this session, including across restarts. An
in-progress bounded local wave finishes before a graceful stop. Idle queues
wait with bounded backoff. For a plan-edits session, opt in to
`serve SESSION --stage PROFILE MODEL --attempt-cap CAP` to stage independent
batches locally. The cap includes prior staged attempts. This mode creates
reviewable drafts and waits for operator import. It never submits a request.

`--preview` automatically creates a missing isolated preview after all local
edits validate and reuses the exact verified preview on restart. Existing
preview contents that differ require operator attention. The runner classifies
drift, failure and external approval as held, and it leaves interrupted
attempts for explicit retry. It executes only the existing offline review and
literal-edit operations. Production builds, live tests and Git actions are
outside the runner's typed capabilities.

The selected worker policy and source digests are recorded with the session.
An MRML checkout selects the versioned MRML policy by default. Use
`--policy generic` for a generic policy or `--policy mrml` to select MRML
explicitly. The selected instructions are used by the plan batch request
builder separately from the source payload. A recorded Git revision gates
runner work and scoped plan batches. For layouts whose Git revision cannot
be verified locally, the session reports its exact source scope digest.

## Reuse worker folders and preview retirement

Each logical worker gets one directory on first activation under
`target/mrml-agent/SESSION/workers/STEP/`. Retries reopen it and verify the
owner marker and checkout snapshot. Use `mrml agent workspace SESSION STEP`
to locate it. The typed hosted workers use a one-file checkout projection
instead of a repository clone. Their `build/` and `scratch/` locations are
per worker. They have no authority to run a general build command. The
retained source snapshots are bounded at 64 MiB per session, as are their
worker checkout projections. Receipts and proposals stay in the session
directory, outside the disposable worker workspace.

Run `mrml agent cleanup-check SESSION STEP` after integration validation.
The check requires an idle session and runner, completed dependent work,
an exact workspace marker and snapshot, no extra workspace entries or
redirected paths, and a result that survives reloading the session. It
writes a dry-run receipt outside the worker folder.

For a completed typed edit from a pinned Git revision, arm retirement
through the owner terminal. Use the repository URL configured by the
publication authority.

```text
mrml agent cleanup-prepare SESSION STEP https://git.example.org/owner/repo.git
mrml agent cleanup-retire SESSION STEP /owner-trust/approval.tsv PUBLICATION.mrp
```

The first command writes a worker-specific offer under the session directory.
Give the offer to the independent publication authority. That authority checks
the authorized repository's published `refs/heads/main`, verifies ancestry
from the offer's baseline revision, and reads the scoped file as a Git blob
at the verified main tip. It must confirm the blob's exact SHA-256 against
`published-sha256` in the offer. The offer also binds the session, worker,
attempt, source snapshot, typed proposal and completion journal. Compare raw
bytes, including line endings.

The authority writes the following UTF-8 statement with literal tabs and
a final LF. Use the SHA-256 of the exact offer bytes and the exact blob
digest from its independent readback.

```text
mrml-agent-publication-v1
repository	https://git.example.org/owner/repo.git
ref	refs/heads/main
tip	FULL_VERIFIED_MAIN_COMMIT_ID
offer-sha256	OFFER_SHA256
published-sha256	PUBLISHED_GIT_BLOB_SHA256
expires-unix	UNIX_SECONDS
```

The authority can use `mrml-sign keygen PRIVATE PUBLIC` and get the public
key fingerprint with `mrml-sign key-digest PUBLIC`. Issue a separate one-use
key for each receipt. From an MRML checkout, package the exact statement:

```text
mrml package create org.mrml.tool.build agent-publication 1 any publication CLAIM.tsv PUBLICATION.mrp --private-key PRIVATE
```

The owner obtains the verified tip and publisher fingerprint over a trusted
channel independent of the worker and the incoming package. Create the UTF-8
trust file outside the checkout in owner-controlled storage. Use literal tabs
and a final LF.

```text
mrml-agent-retirement-trust-v1
repository	https://git.example.org/owner/repo.git
ref	refs/heads/main
tip	FULL_VERIFIED_MAIN_COMMIT_ID
publisher-sha3-512	TRUSTED_ONE_USE_PUBLIC_KEY_FINGERPRINT
expires-unix	UNIX_SECONDS
```

`cleanup-retire` checks the signature against the explicit pin and restores
the original completion under the coordinator locks. It archives and rereads
the signed receipt, trust record, offer, original snapshot and proposal before
unlinking the known generated files and empty directories of this one worker.
The publication authority attests the verified main observation. The retirement
command runs offline and uses the owner's tip pin and expiry.

Keep the local agent state under the owner's control. Leave the worker tree
idle while retiring it. Shared workspaces, Git metadata, and other workers'
folders stay outside the removal scope. Unknown files or redirected paths
hold the operation. If an interruption leaves a `started` record without
`completed`, the retained evidence and any parked projection remain for
operator inspection. A later invocation refuses to replay that removal.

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
