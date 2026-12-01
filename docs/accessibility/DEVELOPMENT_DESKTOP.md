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

Try opening CLISHELL, typing `status` and pressing Enter. The reader announces “Shell ready.” The `help` command gives the built-ins. Ordinary echo arguments and unknown command text remain private to the local visual session. The public history represents these submissions with “Private output.” Private input is never sent to speech, Braille, the event stream or the text tree.

## Text and Braille

Pass `--inspect-only` for a local session with semantic inspection only. Pass `--agent` to also grant ordinary semantic focus and activation. Both modes exclude screen capture, keyboard and Braille routing rights. The platform boundary independently validates the task's endpoint capability. Flags select fixture grants at startup. Scope is this disposable workspace, including only visible tiles. This tool exposes no remote listener.

In the console, `tree` prints the parent, explicit reading order, slot and incarnation, role, name, focus, selection and public value. For example, `activate 4.0` opens the terminal. `focus 7.1` addresses its first incarnation. Closing and relaunching the terminal invalidates the old incarnation. Use the ID returned by the current tree. `history` shows up to six output rows, their sequence numbers and the guest-reported public output cursor. The editing buffer and private cursor stay in the guest.

Local seat commands include `next`, `previous`, `enter`, `open`, `workspace 2`, `type status`, `backspace` and `quit`. The window displays the virtual device as a separate strip of six-dot cells below the guest image. Select between 1 and 80 virtual cells with `--cells N`; the default is 40. `cells` returns the current display generation, text window and Unicode rendering of the six-dot cell patterns. `pan next` and `pan prev` review labels and terminal history without changing desktop focus. `route CELL` routes a one-based cell in the current display. `route CELL GENERATION` rejects a press captured before a pan or refresh. Padding has no target.

## Device and event contracts

This MRML-specific development transport carries scalar commands on intercepted port 0x506 and replies on 0x507. It has no physical device mapping. The controller delivers each command through a distinct kernel task IPC endpoint, checks the envelope's sender, endpoint, sequence and absence of delegated capabilities, then completes the stopped guest's two word reads. The second word is the expected desktop revision. A valid action advances it exactly once. An unexpected VM exit, reserved bits, stale revision, oversized reply or invalid padding fails the operation.

| Operation | Scope and bounded result |
| --- | --- |
| 1, snapshot | Semantic inspection. The 40-byte versioned record contains at most nine ordered object slots, focus, workspace state, terminal incarnation, six closed-vocabulary output rows and public cursor. |
| 5, reader events | Semantic inspection. A 20-byte committed batch names the revision, snapshot-dirty flag, at most one focus announcement and six output announcements. Unchanged lines are silent. A new reader resynchronizes from the current snapshot. |
| 6 / 7, focus / activate | Ordinary semantic interaction endpoint. The controller resolves the exact visible ID and incarnation. The guest rechecks the live revision and visibility. |
| 3, key | Separate local keyboard endpoint. The existing decoded USB seat keymap applies ordinary focus policy. |
| 4, Braille routing | Separate local routing endpoint. The device validates the display generation, mapped cell and desktop revision. The guest focuses only. |
| 2, render | The signed guest draws a private 400 × 216 opaque BGRA image with the Graphics API CPU backend and returns a four-byte completion fence. The stopped vCPU cannot change the snapshot during capture. |

The monitor derives the fixed video backing from the independently verified VM image's unique, page-aligned, exact-size readable/writable non-executable region tagged `MRMLVD01`. The guest supplies no pointer, stride, dimensions or transfer length. The compositor rechecks the live Total route, current display identity and exact output CONTROL capability before projecting into private host scanout. GDI or SDL presents this copy in a window. The host has no access to another guest through this interface.

Braille uses uncontracted lower-case English letters, space and the punctuation in the public vocabulary. Panning preserves the logical target. Speech uses the same admitted events and public values. Normal playback runs outside the keyboard loop with a bounded local queue. New focus replaces obsolete pending focus speech. There is no microphone, cloud voice, raw HID, trusted prompt or global desktop access.

## Verification and limits

```text
mrml test org.mrml.service.desktop --target windows --release
mrml test org.mrml.tool.desktop-vmm --target windows --release
mrml-desktop-vmm desktop.signed desktop.public --screen --voice --check
```

Pass `--check-images EXISTING_DIRECTORY` with `--check --screen` to save the two public fixture images, including the Braille strip. The tool requires new filenames and captures only its own presentation buffer.

Repeat with `--target linux` on KVM. The window check posts a synthetic Enter to its own platform event queue, consumes it through ordinary keyboard handling, and compares a window-target pixel with the compositor before and after opening CLISHELL. It checks public and private output events, changed Braille cells and a routing press that moves focus to Close terminal. Windows reads a pixel from the Win32 client DC. Linux reads the SDL software renderer and presents it on WSLg. With `--voice`, the check waits for each actual local voice operation. With `--check` alone it exercises compositor memory and semantic events without opening a window or producing speech.

This path is a single signed desktop microVM containing a bounded shell fixture. The runner uses a host-side kernel task inbox and a guest port bridge. The separately scheduled installed CLISHELL service, production desktop startup, multi-user scopes, UI Automation/AT-SPI providers, real Braille hardware, trusted-prompt operation and disabled-user acceptance require further integration or testing. The code does not establish acoustic measurements or physical display evidence.

Complexity impact is medium. TCB impact is low and confined to the opt-in hosted development monitor. The bounded event and device records introduce a parser boundary. The design reuses existing IPC, capabilities, isolation, graphics, signature and compositor objects. It introduces no persistent state or authority model. Local platform window and voice libraries are external host dependencies. Session failure is isolated to the disposable guest.

Patent review: NOT_TRIGGERED. This slice reuses conventional tiling, public semantic records, six-dot letter cells, fixed-buffer scanout and existing platform speech interfaces. [Review log](../patents/REVIEW_LOG.md)
