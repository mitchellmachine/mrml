# Accessible development desktop

**EXPERIMENTAL.** Run the same signed desktop guest on Windows WHP or Linux KVM. The guest owns a three-workspace tiled desktop, a CLISHELL fixture and its Graphics API image. The local VMM hosts the virtual screen, refreshable Braille device and test reader. This entry boots a disposable, non-strict development guest and admits its desktop route in Total MicroVM mode.

## Run it

From the repository root, build the host tool with the pinned MRML frontend. Choose `windows` or `linux` for the host target. The Linux window uses SDL2 and local speech uses eSpeak NG. Windows uses GDI and the installed SAPI voice.

```text
mrml build org.mrml.service.desktop --target native --release
mrml build org.mrml.tool.desktop-vmm --target windows --release
mrml build org.mrml.tool.sign --target windows --release
```

The native build produces `target/mrml-native/mrml_native-x86_64-unknown-uefi/release/mrml-accessible-desktop-guest.efi`. Use the existing MRML development signer in the host release directory. In a private disposable directory, choose fresh output paths. Signing consumes the one-time private key. Supply the matching public key to the launcher independently of the signed envelope. Never reuse a Lamport key or select a production boot root for this guest.

```text
mrml-sign keygen desktop.once desktop.public
mrml-sign sign-bundle vm 1 PATH_TO_GUEST_EFI desktop.once desktop.signed
mrml-desktop-vmm desktop.signed desktop.public --screen --voice
```

Host binaries are in `target/mrml-native/windows/release` or `target/mrml-native/linux/release`. On Windows the executable names end in `.exe`. Omit `--screen` for the line-oriented console. Omit `--voice` for silent operation. Each launch creates a fresh guest. A wrong root, unavailable hypervisor, invalid reply or failed admission stops the session.

| Keyboard in the window | Action |
| --- | --- |
| Tab / Shift+Tab | Next / previous visible object in reading order, wrapping at either end |
| Enter | Activate the focused control or submit the focused command line |
| Super+Enter | Open or find CLISHELL. Enter on the initial focused launcher also works. |
| Super+1 / 2 / 3 | Select a workspace when the host forwards the shortcut. The workspace tabs also support Tab and Enter. |
| Letters, digits, space, Backspace | Edit the focused CLISHELL line |
| Page Down / Page Up | Pan within a Braille label, then review the next / previous object |
| F5 | Route the first displayed cell to focus. Routing over Close terminal leaves the terminal open. |
| F6 | Read the visible terminal's retained public history |
| Escape or close the window | End the disposable session |

Press Super+Enter to open or focus CLISHELL. From the terminal, press Tab to focus **Close terminal**, then Enter to close it. Focus returns to **Open terminal**. Press Tab again to focus **Task manager**. In the ordinary text console, enter `open`, `next`, `enter`, and `next` on separate lines. Use `tree` after any step to see which control has focus.

Try opening CLISHELL, typing `status` and pressing Enter. The reader announces “Shell ready.” The `help` command gives the built-ins. Ordinary echo arguments and unknown command text remain private to the local visual session. The public history represents these submissions with “Private output.” Private input is never sent to speech, Braille, the event stream or the text tree.

## Use a host screen reader

Launch the semantic window with the same signed guest and independent verification key. The default leaves built-in speech off. The default reader window works without a framebuffer grant. On Windows, a local keyboard user can add `--screen` to show the guest scanout and virtual Braille strip alongside the public controls in one window. Both views follow the same guest seat. The Windows reader test can exercise this mode on its own private desktop. Add `--inspect-only` for inspection and local review with guest keyboard and routing endpoints withheld.

```text
mrml-desktop-vmm desktop.signed desktop.public --reader --cells 80
```

On Windows, the UI Automation control tree uses the guest's reading order and full `slot.incarnation` as AutomationId. Workspaces are tab items with SelectionItem state. Launch and close are buttons, regions are panes and CLISHELL is a document. Its read-only Value pattern contains up to six public rows. The child named **Public output history** provides native text ranges for review. HelpText carries the public output cursor or “No public output cursor.” Native keyboard focus follows committed guest focus. Destroying a terminal retires its provider before publishing the replacement.

A submission produces a UI Automation Notification containing the already-redacted output. History changes also produce a Value property event; live speech does not require diffing history. The provider accepts no guest action callbacks. Use the keyboard table above to operate the local seat. Page Down reviews the next Braille label or segment and F5 routes the first mapped cell. Screen-reader character echo is a separate local reader setting. MRML publishes no keystrokes or editing buffer in its automation tree or notification payloads. [Windows Terminal accessibility notes](https://github.com/microsoft/terminal/blob/main/doc/terminal-a11y-2023.md#ui-automation-notification-related-improvements) · [Microsoft UI Automation providers](https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-serversideprovider)

On Linux, `--reader` opens a GTK 3 window on the session display. GTK's accessibility bridge publishes labelled controls on AT-SPI with the same guest IDs. Workspaces are a group of radio buttons, CLISHELL is a read-only text widget with the terminal role, and GTK supplies text, focus and child-change events. Installations running the console or SDL entry can use those paths without GTK. [GTK widget accessibility](https://docs.gtk.org/gtk3/method.Widget.get_accessible.html) · [AT-SPI interfaces](https://gnome.pages.gitlab.gnome.org/at-spi2-core/devel-docs/)

### Repeat the Windows client check

```text
mrml-desktop-vmm.exe --reader-client-check desktop.signed desktop.public
mrml-desktop-vmm.exe --reader-client-check desktop.signed desktop.public --screen
```

The command starts a standard Microsoft UI Automation client and the actual WHP guest on a private, unshown Windows desktop. A kill-on-close job covers both test processes. It leaves the user's desktop selected. It directs Tab, Enter, text, Page Down and F5 to the fixture window only. The client independently checks ordered focus, selected workspace, CLISHELL's role and name, public history and cursor, submitted-text notifications and ValueChanged payloads. It checks that routing focuses Close terminal while CLISHELL remains available, then closes and reopens it and queries the retired ID. The SDK reports element-unavailable for new name and ID queries. A previously acquired value pattern can return an empty string after disconnection.

The screen variant samples the real GDI child before and after opening CLISHELL. Both variants type `statuz`, press Backspace, move focus to Close terminal and check that the draft produced no public text or notification. They return to CLISHELL, finish `status` and check the submitted announcement and independently readable history.

### Repeat the Arch BRLTTY check

Build the launcher and its tests from the repository root. Supply absolute paths to the disposable signed desktop image and its independent public key. Run the test as an unprivileged account with access to `/dev/kvm`.

```sh
mrml build org.mrml.tool.desktop-vmm --target linux --release
mrml test org.mrml.tool.desktop-vmm --target linux --release
export MRML_DESKTOP_TEST_IMAGE=/absolute/path/to/desktop.signed
export MRML_DESKTOP_TEST_PUBLIC_KEY=/absolute/path/to/desktop.public
./target/mrml-native/linux/release/mrml-desktop-vmm_bin_tests --ignored --exact brltty_check::public_terminal_edit --nocapture
```

The test starts GTK Broadway, D-Bus and BRLTTY's `a2` driver in private namespaces. It runs the ordinary KVM launcher with `--reader --check`. This mode asks the private display server to focus its mapped GTK window, drives the edit through the guest seat IPC and allows time for the external client to query the terminal. BRLTTY runs with virtual devices only, speech disabled and diagnostics capped at 128 KiB. The test checks the reader's own focus event, text changes and fresh history read after refocus. [BRLTTY AT-SPI driver](https://github.com/brltty/brltty/blob/master/Drivers/Screen/AtSpi2/screen.c) · [GTK window presentation](https://docs.gtk.org/gtk3/method.Window.present_with_time.html)

### Native calls in the editing fixture

| Operation | Ownership, bounds and authority |
| --- | --- |
| Find and sample the WHP scanout | The UIA worker searches its unshown desktop for the live fixture process's `STATIC` root. Each sample looks up the directly parented `STATIC` child again by exact title, PID and owning thread. The worker acquires and releases its client DC for one in-bounds point. Both samples precede typing. UIA receives public controls and events. |
| Size the Windows reader | The reader's STA creates the root at 540 or 960 pixels wide according to the local screen option. The screen uses that root as its parent and drops before the reader. |
| Present the Arch fixture | On the first update in check mode, the GTK owner thread presents its own mapped `GtkWindow` using the display server's current time. Broadway delivers focus through its normal event path. GTK owns the event's contents and lifetime. |
| Serve AT-SPI queries | Both interactive input and fixture review use the same GTK iteration call on the owner thread. The fixture requests nonblocking iterations within a 650 ms review window. GTK callbacks retain their boxed state until widget teardown. Guest edits continue through the existing seat IPC. |

### Manual reader acceptance

Use a disposable interactive session with one already-configured reader at a time. Repeat separately with Narrator and NVDA on Windows, or Orca on Linux. Start the semantic window with 80 cells and built-in voice off. Record the reader version, navigation mode, speech or Braille output and any duplicate or skipped announcements.

1. Tab through the six initial controls back to Open terminal. Check the workspace selection, names and order. Press Enter. Check that the reader follows focus to CLISHELL.
2. Type `status` and press Enter. Listen for “Shell ready,” then independently review the public history and cursor. Type a disposable `echo` canary and submit. The new history entry and app-originated live message should contain only “Private output.” Distinguish local keyboard echo from an application announcement.
3. Press Page Down and F5. Confirm the focused item is Close terminal and the same terminal remains available. Press Enter to close it and Enter again to reopen it. Confirm the new terminal has empty history, a new ID and fresh focus.
4. Repeat inspection with `--reader --inspect-only`. Enter and routing cannot open or close a guest control. End the session with Escape.

## Text and Braille

Pass `--inspect-only` for a local session with semantic inspection only. Pass `--agent` to also grant ordinary semantic focus and activation. Both modes exclude screen capture, keyboard and Braille routing rights. The platform boundary independently validates the task's endpoint capability. Flags select fixture grants at startup. Scope is this disposable workspace, including only visible tiles. This tool exposes no remote listener.

In the console, `tree` prints the parent, explicit reading order, slot and incarnation, role, name, focus, selection and public value. For example, `activate 4.0` opens the terminal. `focus 7.1` addresses its first incarnation. Closing and relaunching the terminal invalidates the old incarnation. Use the ID returned by the current tree. `history` shows up to six output rows, their sequence numbers and the guest-reported public output cursor. The editing buffer and private cursor stay in the guest.

Local seat commands include `next`, `previous`, `enter`, `open`, `workspace 2`, `type status`, `backspace` and `quit`. The window displays the virtual device as a separate strip of six-dot cells below the guest image. Select between 1 and 80 virtual cells with `--cells N`; the default is 40. In the ordinary text console, `cells N` changes the virtual width during the session. The first visible character and keyboard focus stay in place. A changed width issues a fresh cell-routing generation. Repeating the same width keeps that generation. `cells` returns the current display generation, text window and Unicode rendering of the six-dot cell patterns. `pan next` and `pan prev` review labels and terminal history without changing desktop focus. `route CELL` routes a one-based cell in the current display. `route CELL GENERATION` rejects a press captured before a pan or refresh. Padding has no target.

When new public output is appended to the focused terminal, a reader keeps its first visible character if the earlier rows are still present, even when widening the strip left padding after the text. Newly appended text can fill that space. During a consecutive refresh, a reader anchored inside a retained terminal row keeps its character position as the six-row history rolls. If the row leaves history, that reader sees `Review: earlier row expired; showing oldest retained row` once and starts at the first character of the oldest remaining row. Use `pan next` to read toward the new line. `review focus` returns to the first page of the focused control.

For a step-by-step session using focus, review, and public results, see [Walk through the terminal using only the text console](#walk-through-the-terminal-using-only-the-text-console).

## Device and event contracts

This MRML-specific development transport carries scalar commands on intercepted port 0x506 and replies on 0x507. It has no physical device mapping. The controller delivers each command through the kernel task IPC endpoint for its operation, checks the envelope's sender, endpoint, sequence and absence of delegated capabilities, then completes the stopped guest's two word reads. The second word is the expected desktop revision. A valid action advances it exactly once. An unexpected VM exit, reserved bits, stale revision, oversized reply or invalid padding fails the operation.

| Operation | Scope and bounded result |
| --- | --- |
| 1, snapshot | Semantic inspection. The 40-byte versioned record contains at most nine ordered object slots, focus, workspace state, terminal incarnation, six closed-vocabulary output rows and public cursor. |
| 5, reader events | Semantic inspection. A 20-byte committed batch names the revision, snapshot-dirty flag, at most one focus announcement and six output announcements. Unchanged lines are silent. A new reader resynchronizes from the current snapshot. |
| 6 / 7, focus / activate | Ordinary semantic interaction endpoint. The controller resolves the exact visible ID and incarnation. The guest rechecks the live revision and visibility. |
| 3, key | Separate local keyboard endpoint. The existing decoded USB seat keymap applies ordinary focus policy. |
| 4, Braille routing | Separate local routing endpoint. The device validates the display generation, mapped cell and desktop revision. The guest focuses only. |
| 2, render | The signed guest draws a private 400 × 216 opaque BGRA image with the Graphics API CPU backend and returns a four-byte completion fence. The stopped vCPU cannot change the snapshot during capture. |

The monitor derives the fixed video backing from the independently verified VM image's unique, page-aligned, exact-size readable/writable non-executable region tagged `MRMLVD01`. The guest supplies no pointer, stride, dimensions or transfer length. The compositor rechecks the live Total route, current display identity and exact output CONTROL capability before projecting into private host scanout. GDI or SDL presents this copy in a window. The host has no access to another guest through this interface.

The public terminal rows contain fixed ASCII text. For example, on an eight-cell strip, `review latest` on the public help result shows `Commands`. Two successive `pan next` commands show `: status` and then `, help, ` (including the trailing space). The Unicode symbols beside the text represent the emulated six-dot cells: a space is blank, a comma is dot 2, and a colon is dots 2 and 5. The vocabulary contains no accented characters. Upper- and lower-case letters share the same cell pattern. Panning preserves the logical target. Speech uses the same admitted events and public values. Normal playback runs outside the keyboard loop with a bounded local queue. New focus replaces obsolete pending focus speech. If the Linux audio sink stalls for 12 seconds, the adapter stops its own voice process. Interactive text, Braille and keyboard operation continue. The explicit voice verification reports the failure. There is no microphone, cloud voice, raw HID, trusted prompt or global desktop access.

### Reader acknowledgement boundary

The hosted bridge has one controller task and one desktop task. Snapshot and event reads share the inspection endpoint. The IPC sequence identifies a request on that endpoint. The desktop revision identifies the public state requested. Neither value identifies an individual reader. [Controller bindings and delivery](../../packages/tools/vmm/desktop/src/transport.rs) · [Desktop request handler](../../packages/services/desktop/src/accessible_guest.rs)

The existing consumer, `Console::refresh_to`, validates the event batch, fetches a dirty snapshot and updates its virtual cells. It records `last_announcement` locally before writing the text announcements. The publisher receives no acknowledgement from this step. The hosted fixture can instead inspect a directly referenced subscriber's accepted view while the source holds the current publication. [Console refresh](../../packages/tools/vmm/desktop/src/main.rs) · [In-memory publication fixture](../../packages/tools/vmm/desktop/src/keyboard_workflow/two_instances/codec/adapter.rs)

An installed bridge would need to bind each admitted inspection session to one publisher lifetime and keep that session's last offered and accepted revisions. The bridge must derive the reader identity from the session. An acknowledgement advances only that session, after its consumer accepts the offered public state. Disconnect retires the binding. A replacement session starts from a full current snapshot. Acceptance here means that the semantic view was committed; speech, physical cells and window presentation require their own evidence.

The first bridge acceptance check needs two independently owned inspection sessions and the existing console consumer. Deliver revision 2 to both, then revision 3 to only one. At revision 4 the lagging session should receive the current redacted history and cursor without replaying historical rows. Its acknowledgement must leave the peer's cursor and accepted revision unchanged. Both should receive the next live result once. The observed acknowledgement must come back through the bound session before this can count as transport coverage.

### Walk through the terminal using only the text console

Start a fresh ordinary hosted console. Enter each command on its own line. The console starts in plain event mode. `status` reports the current virtual width and keyboard focus. To run the **shell** command named status, use `type status` and then `enter`.

| Commands in order | What to check |
| --- | --- |
| `cells 20`, `pan next`, `pan next`, `status`, `tree` | Review reaches **Task manager button**. Status still reads `Virtual cells=20 \| Keyboard focus=Open terminal (button)`, and the tree marks **Open terminal** focused. |
| `review focus`, `review focus` | Review returns to the first page of **Open terminal**. Both queries show the same cells and display generation. Recentring emits no keyboard-focus event. |
| `events labeled`, `open`, `tree` | The console prints `Keyboard focus: CLISHELL terminal` once. **CLISHELL** is focused; **Close terminal** is also visible. |
| `type echo ambernote`, `enter`, `history` | Typing adds no public event. Enter prints `Input submitted \| Result ready: Private output`. History has row `1 Private output`. The echoed text stays private to the shell. |
| `type status`, `enter`, `history`, `tree` | The result is `Input submitted \| Result ready: Shell ready`. History adds `2 Shell ready`, and the focused terminal has `value=Shell ready`. CLISHELL commits the submission and its result together. An unrecognized command uses the same public placeholder as private echo. |
| `next`, `tree` | One `Keyboard focus: Close terminal button` line accompanies the move. CLISHELL remains visible. |
| `events plain`, `enter`, `tree` | Enter activates **Close terminal**. The console prints `Open terminal button` in the default format. The terminal and its Close button disappear from the tree. |
| `next`, `tree`, `status`, `quit` | **Task manager** has keyboard focus and role `button`. The virtual width is still 20. |

`history` and `tree` are explicit reads of public state. Reading the same revision again produces no new focus or result event. This walkthrough checks the hosted text interface.

In the ordinary text console, `review latest` moves this reader to the first character of the newest retained public terminal row. Use `pan next` for the rest of a long row. With no public row, the console reports **No public terminal output** and keeps your place. Keyboard focus and other readers keep their positions. The jump happens once. When another result arrives, the console announces it and keeps review on the previous row while that row remains in history. Use `review latest` again to read the new result, or `pan prev` to read earlier text.

#### Read an earlier page, then catch up

Use the silent, line-oriented console described under **Run it**, or replay the same commands in memory with the selector below. Type `review help` at the console prompt any time to repeat the review commands. Use `cells` to read your current page and `status` to check your virtual width and keyboard focus. Help prints the full command list in console text at every cell width. Below it, **Reviewing** names the control on your strip, **Keyboard focus** names the control that receives input, and **Visible page** shows the strip text. When the first cell lies within a public history row, help also prints its number and full public text. These reads keep your place. In the command list, `pan next` and `pan prev` move the virtual strip, `history` lists numbered public rows, and `review latest` jumps to the newest one. The separate commands `next` and `previous` move keyboard focus. Start with a fresh session. Use `events labeled` and `cells 16`, then enter `open`, `type help`, and `enter` on separate lines. Type `type status` and leave it pending while you review the public help result.

| Operator command | Expected public output or strip position |
| --- | --- |
| `pan next`, then `pan next` | The second pan reaches `ds: status, help` at offset 32. |
| `enter`, then `cells` | The terminal publishes `Shell ready`. The text console announces the result once. The strip still reads `ds: status, help`. |
| `review latest` | `Shell ready` begins at offset 55. The remaining cells are blank. |
| `pan prev` | The page begins at offset 39 with `tus, help, echo` followed by a space. |
| `review focus` | The page returns to offset zero and reads `CLISHELL termina`. Keyboard focus has stayed on the terminal throughout. |
| `history` | Read `1 Commands: status, help, echo`, then `2 Shell ready`, then `output cursor 2 column 11`. This read keeps your page. |
| `next` | Focus moves to **Close terminal**. The 16-cell strip begins with `Close terminal b`. Leave Enter untouched so the terminal stays open. |
| `previous` | Focus returns to **CLISHELL terminal**. Its label starts at offset zero. Reading the current view again is quiet. |

To replay with a second reader, build the desktop package using the platform command below, then run the corresponding selector from the repository root:

```powershell
.\target\mrml-native\windows\release\mrml-desktop-vmm_bin_tests.exe --ignored --exact keyboard_workflow::two_instances::public_review_walkthrough --nocapture
```

```sh
./target/mrml-native/linux/release/mrml-desktop-vmm_bin_tests --ignored --exact keyboard_workflow::two_instances::public_review_walkthrough --nocapture
```

The transcript labels operator and peer commands. Each `display` line includes the reader's redraw generation, visible text and Unicode six-dot cells. The replay sends `history` through the 20-cell peer. That reader has its own page and observes the same keyboard seat. The operator sends the focus commands. The peer pans once before submission. Its strip stays at offset 20 on `cused Commands: stat` while it receives the new result, the operator catches up, and the peer reads history. Each actual focus move then returns both strips to the start of the newly focused control. The fixture uses one in-memory desktop with window, voice and native reader disabled. It measures public console output and emulated cells only.

#### Run the keyboard and first-frame checks

From the repository root, the package test command builds the desktop harness and runs its ordinary tests. If the harness is already built from these sources, run just the two exact selector commands below. On Linux, the desktop package also needs its usual SDL2 development library at link time.

**Windows (PowerShell)**

```powershell
mrml test org.mrml.tool.desktop-vmm --target windows --release
.\target\mrml-native\windows\release\mrml-desktop-vmm_bin_tests.exe --ignored --exact keyboard_workflow::public_transcript --nocapture
.\target\mrml-native\windows\release\mrml-desktop-vmm_bin_tests.exe --exact presentation::tests::first_desktop_frame_reports_region_before_first_full_match --nocapture
```

**Linux**

```sh
mrml test org.mrml.tool.desktop-vmm --target linux --release
./target/mrml-native/linux/release/mrml-desktop-vmm_bin_tests --ignored --exact keyboard_workflow::public_transcript --nocapture
./target/mrml-native/linux/release/mrml-desktop-vmm_bin_tests --exact presentation::tests::first_desktop_frame_reports_region_before_first_full_match --nocapture
```

To check registration before running the walkthrough, append `--list` to each exact selector command. Each must list one test by its full name. Run each selector without `--list` and check for `1 passed; 0 failed`. The keyboard test starts the same executable to capture the 26 commands through the console parser, using an in-memory terminal and request exchange. It checks the complete UTF-8 public transcript against the [expected output](../../packages/tools/vmm/desktop/tests/keyboard_workflow.stdout), including focus, review, history and unchanged refreshes. The private echo is checked inside CLISHELL and must be absent from stdout. The fixture runs with its window, voice and native reader disabled. It needs no signed guest image or physical accessibility device.

After opening the terminal, the fixture renders the same session into two private output layouts and checks both reports in a separate text sink. The original 26 commands and public transcript stay in order. The keyboard selector prints the validated public transcript with `--nocapture`. The first-frame selector prints two lines for a separate in-memory desktop. Its regional match leaves full-frame history empty until the full comparison records frame 1. Both lines end with `installed submission unobserved`.

### Open, close and reopen a terminal on Workspace two

Start with an empty hosted desktop and 40 virtual cells. In the text console, `next` means Tab and `enter` activates the focused control.

1. Use `workspace 1`, then `next`. The strip reads **Workspace two tab focused**. Press `enter` and it reads **Workspace two tab selected focused**.
2. Use `next` twice to reach **Open terminal**, then `enter`. Use `type status`, `enter`, and `history`. The strip includes **Shell ready**. The text console reports row 1, column 11.
3. With CLISHELL focused, use `next` to reach **Close terminal**, then `enter`. Focus returns to **Open terminal** on Workspace two. The strip shows the button label and `history` reports **No public output cursor**.
4. Press `enter` to open a fresh terminal. Its history starts empty. Submit `status` again to obtain its own first public row.

Run the in-memory walkthrough with the desktop test binary and `--ignored --exact keyboard_workflow::workspace_keyboard_close_and_reopen --nocapture`. It also keeps an independent console open during the close and checks that both public views stay free of draft text.

To check reverse navigation, use the same desktop test binary with
`--ignored --exact keyboard_workflow::reverse_navigation --nocapture`.
The fixture opens the terminal, types part of a private command, and uses
`next` then `previous` to move to Close terminal and back. It checks the same
terminal instance regained focus, completes the draft, and verifies that the
public transcript announces each focus move once and reports only
`Private output` for the result.

Two opt-in checks use the same Windows or Linux desktop test binary and its in-memory console.

- `--ignored --exact keyboard_workflow::workspace_return --nocapture` starts a draft in workspace one. `workspace 2` focuses the selected tab and removes the terminal from the visible tree. `open` returns to the existing terminal with its draft intact. After submission the public result reads `Private output`.
- `--ignored --exact keyboard_workflow::workspace_repaint --nocapture` compares the entire empty workspace before and after hiding an edited terminal. Returning to the terminal restores its edited frame byte for byte. Reading it again emits no focus event. The comparison uses caller-owned pixel buffers.

#### Read and navigate the task panel

With CLISHELL focused, use `previous` then `enter` to open **MicroVM task manager**. The keyboard focus moves to that region. Its public value is `Task list unavailable`. While it covers the terminal, `history` reports `No public output cursor`. Use `open` to return to the same terminal and `history` to read its public rows again. A private echo appears there as `Private output`.

At 40 virtual cells, `pan next` from the focused task panel reviews **Diagnostics**. Use `status` to read the keyboard focus, which stays on the task manager. `next` moves keyboard focus to Diagnostics. Two `previous` commands then reach the task manager button. Press `enter` to dismiss the panel. When the terminal was already open, `next` reaches its input and a second `next` reaches **Close terminal**.

Run the following opt-in selectors with the hosted desktop test binary:

- `--ignored --exact keyboard_workflow::task_panel_projection --nocapture`
- `--ignored --exact keyboard_workflow::task_panel_review_and_traversal --nocapture`

These checks use the console parser, public semantic model, virtual review cells and an in-memory software frame. Native screen-reader delivery, physical Braille and display scanout require separate evidence.

## Verification and limits

```text
mrml test org.mrml.service.desktop --target windows --release
mrml test org.mrml.tool.desktop-vmm --target windows --release
mrml-desktop-vmm desktop.signed desktop.public --screen --voice --check
```

Pass `--check-images EXISTING_DIRECTORY` with `--check --screen` to save the two public fixture images, including the Braille strip. The tool requires new filenames and captures only its own presentation buffer.

Repeat with `--target linux` on KVM. The window check posts a synthetic Enter to its own platform event queue, consumes it through ordinary keyboard handling, and compares a window-target pixel with the compositor before and after opening CLISHELL. It checks public and private output events, changed Braille cells and a routing press that moves focus to Close terminal. Windows reads a pixel from the Win32 client DC. Linux reads the SDL software renderer and presents it on WSLg. With `--voice`, the check waits for each actual local voice operation. With `--check` alone it exercises compositor memory and semantic events without opening a window or producing speech.

### Windows WHP review of the latest public row, 2026-12-17

On signed source `b97d2820efd2cdce1bcccac55c5a348d016f26f0`, the Oracle 6 r2 Windows release runner admitted a disposable, non-strict `VmImage` version 1 with its per-run public root. Submitting `status` produced the semantic announcement `Input submitted | Result ready: Shell ready`. After `next` moved keyboard focus to **Close terminal**, `review latest` changed the eight emulated cells from `Close te` (epoch 10) to `Shell re` (epoch 11). Both status reads reported **Close terminal** as the keyboard target. Review help identified **CLISHELL** as the reviewed control and **Shell ready** as public row 1. The review command emitted no additional announcement.

For an authorized replay, start the silent line console with the matching development envelope and public verifier. Key material stays outside the repository.

```text
mrml-desktop-vmm.exe desktop.signed desktop.public --cells 8
```

Send the following lines on stdin, including the final newline. Retain stdout and stderr separately and record the process exit code.

```text
events labeled
open
type status
enter
next
status
cells
review latest
status
review help
quit
```

The runner exited 0 with empty stderr. An independent offline replay of the captured input, output and exit receipt matched the ordered announcements, focus reports, public row and eight-cell patterns, and exited 0. This records guest semantic output and emulated cells. Physical GPU output, physical Braille and native teardown were outside the check.

| Recorded item | SHA-256 |
| --- | --- |
| Windows release runner | `6ec92363d9edd2e023676269e73f9ddf6967889d0985d2d4bcda6d8e50bcd69e` |
| Guest EFI payload (371,200 bytes) | `4515ee029a9556bdddf52b4784f8e17e67556315fac1d1ba8bab9cb565200d39` |
| Signed envelope | `eb3c1d5702e5ed18c8670b929fe655d0eeb907de3bdcd804341660b65688db01` |
| Per-run public verifier | `d631ece1efbc1e596a7e4fbb65c562bbe9ccecc99cd71b5427bf277f7c0d8015` |
| Raw stdin (LF) | `8d9108ddbc127dc9daf7252b874eb41a178abcbd529f3c81bc94b97b2205c9eb` |
| Raw stdout | `724685f9d551fb68a0c297eef1a9d5fabe01269539806a53385ae7728143e190` |

### Routing the first emulated cell on Windows WHP

A second disposable, non-strict session used the runner, signed guest and public verifier identified above. With `--cells 40`, `pan next` displayed **Close terminal**. Review help named that button as the reviewed control while status and the guest semantic tree still showed keyboard focus on **CLISHELL** (ID `7.1`).

`route 1` moved keyboard focus to **Close terminal** (ID `8.1`) and produced one focus announcement for the button. The second tree showed that button as the sole focused control and the same terminal still open. Routing the first cell focused the button without activating its close action.

For an authorized replay, use the same silent console invocation with `--cells 40` and send these lines, including the final newline.

```text
events labeled
open
status
pan next
review help
status
tree
route 1
status
tree
quit
```

| Routing capture | SHA-256 |
| --- | --- |
| Raw stdin (LF) | `30c9cb328d6dd08ee3ef8f37c4985ceecadeaf5d0f58b406bca3e6c55fc9adb4` |
| Raw stdout | `4e24da055b0b9bb15c14e07ef1b5f1b9b9e6e15540338795092976e3e13cae3c` |

The runner exited 0 with empty stderr. The capture covers guest keyboard focus and emulated cells. Native teardown, physical Braille and GPU output were outside the check.

#### Activate the routed Close terminal button with Enter

In a separate run of the same disposable, non-strict WHP guest, the 40-cell input above continued with three additional lines immediately before `quit`.

```text
enter
status
tree
```

Immediately before `enter`, the tree still contained **CLISHELL** (`7.1`) and showed **Close terminal** (`8.1`) focused. Enter activated that button. The guest announced **Open terminal** once, status reported it as the keyboard target, and the final tree showed **Open terminal** (`4.0`) as the sole focused control. Both terminal-specific nodes were absent.

| Activation capture | SHA-256 |
| --- | --- |
| Raw stdin (LF) | `2cd64d14d7f8a8f68e62bda7db9073f6cc4ca11c41306efa9c9c580679219750` |
| Raw stdout | `1e9e487400a100d8b78e30b6e7f832849a32e424a9231d1f924840e2f15ad3a7` |

The runner exited 0 with empty stderr. This check covers keyboard activation after emulated cell routing. Native teardown and physical Braille or GPU output remain unverified.

#### Reopen the terminal and identify the new session

Use the same 40-cell route and close sequence. The captured setup used `events labeled`, `open`, `tree`, `pan next`, `route 1`, `enter`, `status` and `tree`, in that order. With **Open terminal** (`4.0`) focused, send these final lines:

```text
enter
status
tree
cells
review help
history
quit
```

The second Enter opened **CLISHELL** (`7.2`) with sole keyboard focus. Its **Close terminal** button was `8.2`. Neither `7.1` nor `8.1` appeared in the new tree. The terminal value was `Empty`, and `history` reported `No public output cursor`. Review and keyboard focus both named CLISHELL. The 40 emulated six-dot cells spelled `CLISHELL terminal focused` followed by 15 blank cells.

Raw stdout SHA-256 was `21b8139015cd1b3d4b8a53da5e345a99a6007477a2e4920d7926fc5deef84f6e`. The offline checker verified all three trees and all 40 cells. The runner exited 0 with empty stderr. Native teardown and physical output were outside this check.

#### Read public history before and after reopening

In the same 40-cell non-strict WHP fixture, submit `status` in the first terminal. Read its public history before closing it, then query the replacement. The recorded input used one LF after each command, including `quit`.

```text
events labeled
open
type status
enter
tree
history
next
enter
enter
tree
review latest
history
quit
```

In terminal `7.1`, `history` printed `1 Shell ready` and `output cursor 1 column 11`. The `next` command focused **Close terminal**. The first Enter closed it, and the second activated **Open terminal**. The new tree showed sole keyboard focus on terminal `7.2` with value `Empty`. There, `review latest` printed `No public terminal output` and `history` printed `No public output cursor`. Neither command returned the old row.

| History capture | SHA-256 |
| --- | --- |
| Raw stdin (LF) | `00b46e5c1c6a883b939a59c91ffb02f1a3980d525a68e2be6bd99fc808430790` |
| Raw stdout | `ebfc7472c17d6aa18cc75e40bd7c94b5f89ac67d29728907a337c75bfb879d70` |

Offline replay verified the retained guest console capture. The runner exited 0 with empty stderr. This check covers emulated console history. Native teardown was outside its scope.

#### Review the replacement terminal's first public row

This 40-cell WHP capture used `status` in terminal `7.1` and `help` in its replacement, `7.2`, so each session produced a distinguishable public line. The recorded input used LF after every command, including `quit`.

```text
events labeled
open
type status
enter
tree
next
enter
enter
type help
enter
tree
review latest
review help
history
quit
```

In `7.1`, the terminal value was `Shell ready`. After reopening, `review latest` selected the help result in `7.2`. The first emulated cell belonged to public row 1, and the visible page read `Commands: status, help, echo`. The same text was the only row in `history`, whose output cursor was at row 1, column 28. Keyboard focus stayed on CLISHELL during review. `Shell ready` did not appear after reopening.

| Capture | SHA-256 |
| --- | --- |
| Raw stdin (LF) | `d42a1e508e1c3462e970386061eb95384f5eb0599fabdfd5a3f4b0d471e532e3` |
| Raw stdout | `912bfbd63917cd2c450e463b528ad26208362cc4e32c5e4e2943576ccbf20b54` |

### Recorded development run, 2026-12-01

The base was GitHub main `fc8f8115af3c01939284a44edb7a0197cd783531`. Oracle 5 built the guest against the CPU Graphics API. Its SHA-256 was `3359bca919f53b98196085fc2144536c8e7e8e8c08235260ee919de553e08f1f`. Both native backends loaded the same independently verified development envelope, SHA-256 `7eca60f9103cb33a9ee7d4f192e3c130cea2d850ddcba3499b4a082f629b7673`.

| Check | Observed result |
| --- | --- |
| Windows WHP, 40 cells, `--screen --voice --check` | Passed through the launcher. The Win32 key queue delivered Enter. GDI client-area readback matched the guest compositor tile before and after opening CLISHELL. SAPI completed the focus, public output, redaction and routed-focus announcements. |
| Arch Linux in WSL2, native KVM, 20 cells, `--screen --cells 20 --check` | Passed through the launcher. SDL accepted Enter in its window event queue. The software renderer presented the two images in WSLg. Both platforms sampled BGR [207, 193, 174] followed by [48, 36, 25]. The visible six-dot device changed. Routing focused Close terminal and left the terminal running. |
| Linux speech | eSpeak NG synthesized the live KVM “Shell ready” event to a 39,462-byte WAV. Peak signed PCM magnitude was 24,368. WSLg PulseAudio intermittently stalled during direct playback and its configured socket timed out on an independent query. A human listener and reliable Linux speaker output were not verified. |
| Normal console, no screen | Read-only inspection rejected opening a terminal. The semantic-only client opened, closed and reopened it as a new incarnation, rejected an old ID and lacked keyboard authority. Public output reported row 1, column 11. The private output marker had no public cursor. A stale Braille display generation and an independently mismatched signing root were rejected. |
| Package tests and assurance | Desktop passed 18 tests on each host. The VMM tool passed 3 on each host. Windows also passed the terminal-probe, boot-frame, graphics and compositor default suites. Optional independently signed graphics and compositor cases were skipped by their default suites. Manifest formatting, lock validation and repository assurance passed. |
| Existing QEMU boot regression | `mrml usb image-vmx-desktop-persistent target/desktop-vmm-check/development.img` followed by `mrml usb test-vmx-desktop-persistent` with that image, Arch OVMF CODE/VARS and QEMU passed the TCG control and nested KVM boot. The 1024 × 768 output verifier reported `desktop-guest-raster-ready`. This exercises the separate existing boot diagnostic. |

This path is a single signed desktop microVM containing a bounded shell fixture. The runner uses a host-side kernel task inbox and a guest port bridge. The separately scheduled installed CLISHELL service, production desktop startup, multi-user scopes, physical Braille hardware, trusted-prompt operation and disabled-user acceptance require further integration or testing. The code does not establish acoustic measurements or physical display evidence.

### Native reader development evidence, 2026-12-01

The host-only change started at signed main `76af459d678b2576fac570f4c2f337970a1e91df` and reused the same signed guest. The packaged Windows SDK client on a private desktop received 24 focus events and 11 structure events from WHP, as well as ValueChanged and Notification events. The check validates the affected controls and payloads independently of OS event counts. Attempts to select a workspace and to set terminal history through UIA were rejected. It read the native history text range, saw exactly “Shell ready” and “Private output” as live notifications, and rejected the retired element after opening its replacement. No built-in voice was enabled. The external client exercised UI Automation, not a particular reader's speech rules.

In Arch WSL2, a private D-Bus session with GTK and KVM registered the application in the AT-SPI registry. An independent D-Bus client verified the application PID and walked the workspace, reading the IDs, names and roles of the six initial guest controls. In inspection mode the GTK button accepted AT-SPI DoAction locally. A second tree query verified that CLISHELL remained closed. Both WHP and KVM repeated the existing `--screen --voice --check` demo with window pixel readback and Braille routing. The KVM launcher also passed `--voice --check` with local eSpeak playback. A separate eSpeak-to-PulseAudio playback also completed against WSLg's configured RDP sink. These results cover engine and sink completion; acoustic output was not measured. No Orca executable was available. Narrator, NVDA, a human listener and blind-user usability acceptance remain unverified. No personal assistive settings were changed.

### Reader editing workflow, 2026-12-02

The host changes started from main `f995b60464c8bdc64173fb8c414d98a5f7cbdd56` and reused the signed desktop envelope above. On WHP, the Windows SDK client received “Shell ready” for the corrected command and “Private output” for a private echo. It read the same public history through the document. The two pre-edit GDI samples on the private desktop were BGR [207, 193, 174] and [48, 36, 25]. UIAutomationCore.dll reported version 7.2.26100.1. Narrator 10.0.26100.10075 was present. An isolated interactive user session was unavailable. NVDA was not found.

On Arch KVM, BRLTTY 6.9.1-3 consumed the GTK 3.24.52 terminal through AT-SPI 2.62.2. Its driver reported terminal focus, “Shell ready,” then “Shell ready” followed by “Private output.” It fetched both rows again on refocus. The test rejects the private canary or draft sentinel anywhere in BRLTTY's diagnostic stream. The installed tools included eSpeak NG 1.52.0, Broadway, bubblewrap, dbus-run-session and prlimit. Orca and Speech Dispatcher were unavailable. These runs cover client behavior on private displays. Acoustic speech, physical Braille, Narrator, NVDA, Orca and blind-user acceptance remain unverified.

Complexity impact is medium. TCB impact is low and confined to the opt-in hosted development monitor. The bounded event and device records introduce a parser boundary. The design reuses existing IPC, capabilities, isolation, graphics, signature and compositor objects. It introduces no persistent state or authority model. Local platform window and voice libraries are external host dependencies. Session failure is isolated to the disposable guest.

Patent review: NOT_TRIGGERED. This slice reuses conventional tiling, public semantic records, six-dot letter cells, fixed-buffer scanout and existing platform speech interfaces. [Review log](../patents/REVIEW_LOG.md)
