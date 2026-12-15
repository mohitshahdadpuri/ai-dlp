# AI DLP POC — scan and gate AI chat prompts

A Chrome/Edge extension that scans what you type into an AI chatbot and **stops
sensitive content leaving the browser**:

- **Typing** is scanned continuously (1s after you pause), so a verdict is
  usually already in hand before you press send.
- **Enter / Send** is swallowed, held until every scan is in, then replayed if
  clean. If sensitive data is found, the matched spans are stripped and the
  prompt is **not sent**.
- **Files** are taken out of the page before the site's uploader ever sees them,
  scanned, and only handed back if clean.

## Load it (Chrome or Edge)

1. Start the stub service: `cd ../ai-dlp-server && node server.js`
2. `chrome://extensions` (or `edge://extensions`) → **Developer mode** →
   **Load unpacked** → select this folder.
3. Open a supported tool. The page console should print
   `[AI-DLP] gate active on ChatGPT (chatgpt.com)`.

> After any change: reload the extension **and** refresh the tab. An open tab
> keeps running the old content script.

## Layout

Two separate deployables, plus the local scan engine. Nothing is shared between
the extension and the server at runtime — they only agree on the HTTP contract,
so they can live on different machines.

```
ai-dlp-server/           ← the Node API. Runs on a host, `npm start`.
  server.js                the whole API: /api/file (name check only), /api/policies, /api/history, /api/admin/*, /health
  package.json             express + multer
  logs/                    created at run time — history.json, policy-overrides.json, custom-policies.json

ai-dlp-capture/          ← this folder; load unpacked in Chrome (chrome://extensions → Load unpacked)
  manifest.json            MV3 manifest; declares the content scripts and the toolbar popup
  background.js            service worker — THE ONLY code that touches the network
  content.js               detection, buffering, both gates, redaction, enforcement
  policy.js                policy engine — allow/warn/redact/replace/block, history, role state
  adapters.js              per-site selectors — the only place site-specific knowledge lives
  discovery.js             finds the message box and Send button when every adapter selector misses
  panel.js                 the floating console — action history + applied policies
  native.js                the LOCAL scan engine — native messaging to the local Rust host
  offscreen.html/.js       hidden helper; mints object URLs so the worker can save a file
  popup.html / popup.js    toolbar popup — scan engine, DLP server, audit key, local host, role
  package.json             devDependencies (jsdom for the UI tests, webpack for the build)
  test/                    `npm test` runs the unit suites, `npm run test:ui` the console DOM tests;
                           inspect-page.js is pasted into a site's console to discover its selectors

aidlp-sanitizer/         ← the local Rust host (AIDLPAssist.exe) that scans prompts and files on the PC
```

The extension and the server are wired together by the **DLP server** field in
the toolbar popup, which points the extension at wherever
`ai-dlp-server/server.js` is listening. It is stored per-browser, so one build
serves every environment. `Test connection` probes `/health` without saving.
The server checks upload names only, so it always reports that it has no virus
scanner.

`DEFAULT_API_BASE_URL` in `background.js` is only the value a fresh
install uses until someone changes it. A malformed stored value falls back to
it rather than making every scan throw.

Any host that ends up in use must be covered by `host_permissions`, or the
fetch fails silently and looks exactly like a scan error. The manifest grants
`<all_urls>` precisely so a user-supplied host works — `capture-test.js`
asserts that, because narrowing it would break the popup's server field.

> **The server field is not access-controlled.** Anyone who can open the popup
> can point the extension at a host they run — one that approves everything.
> That is a DLP bypass, not a configuration convenience. For a real deployment,
> pin the origin with an enterprise policy (`storage.managed`) and drop the
> field, or narrow `host_permissions` to the hosts you actually operate.

## Running it

```bash
# 1. the API
cd ai-dlp-server && npm install && npm start  # listens on :3000 by default

# 2. the extension
#    chrome://extensions → Developer mode → Load unpacked → select ai-dlp-capture/

# 3. the tests (optional)
cd ai-dlp-capture && npm install && npm test && npm run test:ui
```

Environment variables the server reads:

| Variable | Effect |
| --- | --- |
| `PORT` / `HOST` | where to listen (defaults `3000` / `0.0.0.0`) |
| `AIDLP_BLOCKED_EXT` | comma-separated override for the extension blocklist |
| `AIDLP_ADMIN_USER` / `AIDLP_ADMIN_PASS` | **required** admin console sign-in; the server fails closed (admin routes answer 503) until set |
| `AIDLP_SESSION_SECRET` | **required** separate random secret that signs admin sessions (`openssl rand -hex 32`) |
| `AIDLP_ADMIN_TOKEN` | optional automation token, accepted only in the `x-aidlp-admin-token` header |
| `AIDLP_INGEST_TOKEN` | **required for the shared audit log**: key the extension sends (popup → Audit key) to add history events; comma-separate to rotate. `POST /api/history` answers 503 until set, and each browser keeps its history locally |

Load order matters: `policy.js` must come before `content.js`, which refuses to
run without it rather than falling back to hardcoded behaviour.

## The policy engine

`content.js` detects and enforces; the **backend decides**. `GET /api/policies`
returns the authoritative set, each policy naming the detectors it governs:

| Field | Example |
| --- | --- |
| `name` | Payment card numbers |
| `description` | Cards must never be shared with an external AI service |
| `category` | Financial |
| `status` | active / inactive |
| `action` | block |
| `detectors` | CreditCard, Amex, Visa, … |

`detectors` is what ties a finding back to the policy that governed it, which is
how the history can name the rule that acted.

| Action | Effect |
| --- | --- |
| `allow` | Send as-is. Recorded, nothing else |
| `warn` | Send as-is, but tell the user |
| `redact` | Strip the matched spans out |
| `block` | Do not send. The text is left alone for the user to fix |

An **inactive** policy is not enforced. The shipped set marks *Loose numeric and
code patterns* (SWIFT / IIN / Postal) inactive on purpose: the SWIFT rule is
`[a-zA-Z]{4}[a-zA-Z]{2}[0-9a-zA-Z]{2}` — any eight-letter word — so enabling it
would redact ordinary prose. Fix the patterns before activating them.

**If the policy API is unreachable the built-in defaults in `policy.js` still
apply.** An outage degrades to "enforcing something sensible" rather than
"enforcing nothing", and the console says plainly that it is running on
fallbacks. Tests cover both halves of that.

## The floating console

A small dock, always `[ logo ][ …icons… ][ ⣿ grip ]`:

```
  ┌──────┬────┐
  │  ◺   │ ⣿  │     collapsed — click the logo
  └──────┴────┘
  ┌──────┬────┬────┬────┐
  │  ◺   │ 🕘 │ 🛡 │ ⣿  │     expanded — two icons
  └──────┴────┴────┴────┘
  ┌────────────────────────┐
  │ Action history          │  ← back arrow returns to the icons
  └────────────────────────┘
```

- **🕘 Action history** — every security action, newest first. Each row shows the
  **type** (`scan` / `detection` / `redaction` / `block`), the application and
  trigger, a relative **timestamp**, the **result status**, what was found
  (`1× PAN`) and the **policy** that acted. Click a row for the full detail:
  absolute timestamp, trigger, policy, whether it was sent, and every finding.
- **🛡 Applied policies** — the policies in force, grouped by category, each
  showing its action, name and description. Click one for its description,
  category, status, action, ID and the detectors it covers. Read-only for the
  **employee** role; the **admin** role also gets a switch on each policy to
  enable or disable it. A Refresh button and the policy version and fetch time
  sit in the footer.

Both panels open in the **centre of the viewport**, animating out of the icon
that was clicked. They are not modal — a click anywhere else still reaches the
page and closes the console.

## Roles

The toolbar icon opens a small popup with two roles:

| Role | Can do |
| --- | --- |
| `employee` (default) | View applied policies and action history |
| `admin` | Also enable/disable any policy, saved to the server for everyone |

Toggling a policy sends `PATCH /api/policies/:id` with `{ "status": "active" | "inactive" }`.
The switch updates optimistically and **rolls back if the save fails** — a toggle
that looks like it worked but didn't is worse than one that visibly refuses.
Server-side, edits persist to `logs/policy-overrides.json` as a diff against the
shipped baseline, and `version` bumps on every accepted write.

> **The role is a UI preference, not an access control.** It lives in extension
> storage where any user can edit it. The server is what enforces access: every
> policy write and the audit log require an admin session (sign in with
> `AIDLP_ADMIN_USER` / `AIDLP_ADMIN_PASS`) sent as the `x-aidlp-admin-token`
> header or the console's session cookie. Until those and
> `AIDLP_SESSION_SECRET` are set, admin routes answer 503.

## Building a shareable dist

```bash
cd ai-dlp-capture
npm install
npm test && npm run test:ui   # the build does not run the tests, so run them first
npm run build                 # minifies into ai-dlp-capture/dist/
npm run package               # the same, then zips it
```

`dist/` contains exactly the files `manifest.json` references and
nothing else — load it unpacked, or ship the zip.

The four content scripts stay as four separate files rather than one bundle.
They are plain IIFEs that talk through globals and the manifest loads them in a
fixed order (`policy` → `adapters` → `panel` → `content`); `content.js` refuses
to run if `policy.js` has not loaded. Merging them would collapse that order.

Run the suites **before** building, against the source. `capture-test.js` asserts against source patterns and `api-base-test.js`
reaches module-private functions by name, so neither can validate a minified
bundle. `panel-ui-test.js` is behavioural and does pass against the built output
— worth running that way after a Terser upgrade.

Source maps are emitted only by `build:dev`. A shipped `.map` undoes the
minification completely, so the production build has none and `npm run package`
excludes them anyway.

> **Minification is not protection.** An extension ships its source to the
> user's browser; anyone who installs it can unzip and beautify the result in a
> couple of minutes. This makes the code smaller and less pleasant to skim, and
> nothing more. `API_BASE_URL` and any admin token stay plainly readable in the
> output — anything that must stay secret belongs on the server.

## What a disabled policy actually does

Detection always runs; the **policy decides what happens to what it finds**.
Turning a policy off in the console stops it acting — it does not stop it
looking, and the hit is still recorded.

| Policy state | Prompt text |
| --- | --- |
| active, `block` / `redact` | value removed, returned in `removedValues` |
| active, `replace` | value swapped for `[LABEL_hash]`, returned in `replacements` |
| active, `warn` | flagged in `warnings`, **left in the text** |
| active, `allow` | reported in `allowedByPolicy`, left alone |
| `inactive` | reported in `allowedByPolicy`, left alone |

The local host's `scan_text` reply reports all three buckets separately, so an
audit can tell *nothing matched* apart from *something matched and a disabled
policy let it through* — the second is a deliberate operator decision and needs
to be visible.

A detector that belongs to **no** policy fails closed and is still redacted. An
unmapped detector is a configuration gap, and leaking the value it matched is
worse than an over-redaction someone will notice and report.

File blocking by type is governed by `pol-malware`. With that policy off, a
blocked type is accepted.

## File uploads to the server

The server does not scan file contents (the earlier ClamAV path was removed).
`/api/file` checks the original file name against a blocklist of binaries,
installers and Windows script hosts (case-insensitively) and rejects a match
while `pol-malware` blocks. Source files — `.js`, `.py`, `.sh`, `.sql` — are
allowed through on purpose, since handing an assistant a script to read is the
whole point of the tool. Override the set with `AIDLP_BLOCKED_EXT`. The bytes
are never written to disk.

Every other upload is answered with `scanned: false`, and the extension treats
that as an **unscannable file**, so the `files.onUnscannable` setting decides —
`scanned: false` means "not checked", never "clean". For content scanning, set
the file engine to the local host (below), which returns a cleaned copy and
never sends the file off the machine.

`GET /health` always reports `scanner: { available: false, reason:
"no-content-scan" }` and the blocked-type list.

## Prompt text is scanned on this machine

Prompt text is scanned by the **local Rust host** (`AIDLPAssist.exe`, over
native messaging) and is **never sent to the DLP server**. The server has no
prompt-scanning endpoint (the old `/api/text` was removed).

- The host's `scan_text` message answers with `danger`, `removedValues`,
  `replacements`, per-match `matches`, `warnings`, `allowedByPolicy` and
  `sanitizedText`, plus an `llm` block with the status of the local AI check
  (`ok`, `disabled`, `timeout` or `down`).
- The page sends the engine the policy set it will evaluate the verdict with
  (`AIDLP_POLICY.enginePolicies()`): the server's `/api/policies` list when it
  is reachable, the built-in defaults for anything it does not cover. Policies
  still come from the server; only the *prompt* stays local.
- Detectors come from the host's own `patterns.json` (the same file it uses for
  files). Each entry's `"detector"` field is the name policies refer to. They
  include API keys, tokens, JWTs, private key blocks and passwords
  (`ApiKey`, `JWT`, `PrivateKey`, `Password`), which the shipped
  `pol-secrets-keys` policy blocks.
- **The AI check fails closed.** When the host reports `timeout` or `down` for
  its AI tier (for example a missing GLiNER or MiniLM model, a model that did
  not answer in time, or Ollama not running with the `llm` engine) and an
  active AI policy would block, redact or replace, the prompt is held and the
  console shows `AI check unavailable`. With every AI policy off or warn-only,
  a dead model costs nothing.
- Text has **its own host connection**, separate from file jobs, so a prompt is
  never queued behind a long PDF.
- **No fallback to the server.** A missing or broken host is a failed scan, and
  `failOpen` decides (off by default, so the prompt is held) — quietly
  posting the prompt to a server would undo the point of the change. A scan
  that times out in the page follows the same setting. The host must be registered (below) for prompts to be
  scanned at all.
- The host logs counts only (`chars=… removed=… warned=…`), never the prompt or
  a matched value. `node test/host-text-e2e.js` checks that against a real build.

The DLP server is still used for policies, history (categories and counts) and,
if selected below, file scanning.

## Two file-scan engines

Files can be scanned in one of two places, chosen from the toolbar popup under
**Scan files with**. (Prompt text is not affected by this setting — see above.)

| | **DLP server (API)** | **Local host (Rust exe)** |
| --- | --- | --- |
| Where the bytes go | uploaded to the server | never leave the machine |
| What comes back | a name check only: blocked type, or `scanned: false` | a **redacted copy** plus a count |
| Transport | `POST /api/file` | Chrome native messaging |
| Needs | a reachable server | `AIDLPAssist.exe` registered as a host |
| Central audit trail | yes | no — findings are local |

That difference is the point. The server only answers *"is this file type
allowed?"*; the local host answers *"here is the same file with the sensitive values taken
out"*. So the local engine can do something the API cannot: let the upload go
ahead with the cleaned copy in place of the original.

**What happens when the local host finds something** is the
`files.onSensitive` policy, set in the popup:

- `sanitize` (default) — the attachment is swapped for the cleaned copy and the
  status pill says so. This is an edit to what the user is about to send, so it
  is always recorded, never silent.

  **Which** record depends on the redaction mode, because the four modes are not
  the same act. `remove` deletes the value, so it logs as a **redaction**
  ("2 value(s) removed from invoice.pdf"). `mask`, `label` and `hash` leave a
  substitute in place, so they log as a **replacement** ("masked in",
  "labelled in", "replaced with a pseudonym in"). Calling a masked file
  "redacted" claims the data was taken out of a file that still carries a
  masked copy of it.
- `block` — the upload is refused.
- `warn` — the original goes up, and the user is told what was in it.

**Size limits are per engine.** The server receives the whole upload in memory
and accepts up to 20 MB. The extension's own cap for the server path,
`MAX_FILE_BYTES`, is the same 20 MB, so a larger file is not uploaded; it is
handled as unscannable (`too large for the DLP server`). The server answers 413
`too-large` if a larger upload reaches it anyway. The local host writes straight to a temp file and advertises its own cap (500 MB
by default, `maxSizeMb` in `aidlp-host.json`); the worker mirrors that figure
into storage so the gate knows it before reading a byte. Applying the server's
limit to the local engine is what used to turn an ordinary document into
`unscanned (too-large)` from a host that would have taken it happily. Until the
host has answered once the gate falls back to the server's cap — guessing
upwards only buys a long hold that then fails.

File bytes travel to the worker over a **port**, a slice at a time, and the
cleaned copy comes back the same way. Neither side builds the whole file as one
base64 string, so nothing here has a ceiling that is really just a message-size
limit in disguise. A short read is an error, not a verdict: scanning a truncated
file would answer a question about bytes that are not the ones being uploaded.

**Three things are deliberately *not* treated as clean**, because
`ok: true, danger: false` is permission to upload:

- the host is not installed, or the extension id is not in its manifest
- the host refused the format (a scanned PDF, an image, a legacy `.doc`)
- the host copied the file through untouched, which is what the unsafe
  *"pass unsupported files through"* option asks it to do

All three come back as a **failed scan**, so the `onUnscannable` policy decides
— the same path a dead server takes. And when the local engine is the one
selected, a broken host never falls back to the API: posting the bytes to a
server is the exact outcome that setting exists to prevent.

### Registering the host

The exe is both the CLI and the native host — it detects the Chrome launch and
switches into the stdio loop — so there is no wrapper to install:

```powershell
# from the repo root, after: cargo build --release
.\aidlp-sanitizer\install\install-windows.ps1 -ExtensionId <THIS_EXTENSION_ID>
```

Get the id from the popup's **Copy extension id** button (or
`chrome://extensions`). Unpacked extensions get a fresh id per profile, so it
is not a constant. If the standalone `aidlp-sanitizer/extension` is also
installed, pass **both** ids in one run — `-ExtensionId <A>,<B>` — because a
second run replaces the manifest rather than adding to it.

The installer also copies `patterns.json` and `aidlp-host.json` next to the exe.
Without the first the host fails every job; the second turns on its log, which is
the only place a crash is recorded. Restart the browser completely afterwards:
native-messaging registrations are read at startup.

**If the host dies**, the verdict says so and points at `aidlp-host.log`. One
bad file no longer takes the process down — each message runs inside
`catch_unwind` on the host side — but a panic is still logged there with its
location, and a host that exits mid-scan reports a failed scan rather than
leaving the gate holding the upload.

The popup also carries a standalone **Sanitize a file** panel — pick any file,
get a redacted copy in your downloads. It runs in the service worker, so
closing the popup does not abort it.

**Both tabs handle the unhappy paths explicitly**, because a security console
that silently shows nothing is worse than one that says why:

| Situation | What is shown |
| --- | --- |
| No actions yet | "No actions yet" with a line explaining what will appear |
| History API down | The session's own actions, above an amber "Earlier history unavailable" bar |
| No applicable policies | "No policies apply" |
| Policy API down | "Policies unavailable" plus a note that built-in defaults are being enforced |

History is the session's own record **merged with the backend's**, newest first.
Each entry carries a `clientId` so the backend's echo of an entry the session
already has is shown once rather than twice.

**Clicking the page closes it**, as does `Escape` — it should never be something
you have to dismiss deliberately. The inside/outside test goes through
`composedPath()`, because an event raised inside a shadow root is retargeted to
the host: a plain `e.target` check would report our own panel as "outside" and
close it the moment anyone opened a dropdown. The listener is registered at load
rather than on mount, so it runs ahead of `content.js`'s capture-phase handlers,
which call `stopImmediatePropagation()` on send-button clicks.

**Only the dotted grip drags.** Because the drag handle and the click targets are
separate elements, there is no need to guess whether a pointer-down was a click
or the start of a drag — a problem the earlier single-button version had to
paper over with a movement threshold. A test asserts `makeDraggable` is wired to
the grip and nothing else.

**It grows away from the nearest corner, on both axes.** A fixed element
shrink-wraps its content, so it expands away from whichever edge it is pinned
by. Pinned by `left`/`top`, opening the panel pushes it right and down — off the
screen entirely from the default bottom-right spot. `applyPosition()` therefore
pins by `right` on the right half and by `bottom` on the lower half, and flips
the flex direction to `column-reverse` when top-anchored so the dock stays put
and the panel opens into the free space below it. The `transform-origin` and the
slide direction follow. Drag it to any corner and the direction adapts.

Two supporting details: everything anchors off the **dock's** rect, never the
wrapper's — the wrapper changes size when the panel opens, so anchoring to it
would make the dock jump. And `fitPanel()` caps the panel's height to the space
actually beside the dock, so a dock near the middle of the screen can't produce
a panel that runs off the edge. A `resize` listener re-anchors, since a shrunken
window can otherwise strand it out of view.

**Animation.** The icon cells are always in the DOM, zero-width and
`pointer-events: none` while collapsed, so opening is a width/opacity transition
rather than a pop-in — there is no start value to animate from if they are
rendered into existence. The reveal class lands on the next frame for the same
reason. The panel scales up from the anchored corner. All of it is skipped under
`prefers-reduced-motion`: the motion here is decoration, not information.

The shield mark stays in the dock in every state, and a ring around it spins
while scanning and turns red on a block — so status is readable without
opening anything. Position is remembered across page loads.

**The red dot means "new since you last looked".** Opening the history clears
it, and the count is backed by a `lastSeen` timestamp in storage so it survives
a reload rather than resetting on every page. Only `block`, `redact` and `warn`
raise it — a clean prompt sailing through is not news. An indicator that never
clears is one people stop reading.

Two implementation details that matter:

- It renders inside a **shadow root**, so the host page's CSS can't reach in and
  ours can't leak out. These sites restyle aggressively.
- The logo and icons are **inline SVG, never `<img>`**. An `<img>` pointing at a
  `chrome-extension://` or `data:` URL is subject to the *host page's* CSP, and
  M365 ships a strict one — the logo would silently blank. Inline SVG fetches
  nothing, so there is nothing to block. A test enforces this.

> **The history deliberately stores category names and counts, never the matched
> values.** A DLP tool that keeps a browser-local log of every card number it
> detected has become the leak it was built to prevent. A test asserts this.

> **The console never edits policy locally.** An admin can enable and disable
> policies from the panel, but every change is a `PATCH` to the server — there is
> no browser-local override, so a user cannot quietly relax enforcement for
> themselves. A test asserts there is no local write path.

## Supported tools

| Tool | Hosts | Composer | Verified |
| --- | --- | --- | --- |
| ChatGPT | chatgpt.com, chat.openai.com | ProseMirror `main div[contenteditable]` (`#prompt-textarea` on older UIs) | ✅ live, Nov 2026 |
| Claude | claude.ai, claude.com | TipTap `[aria-label*="prompt to Claude"]` | ✅ live, Nov 2026 |
| Gemini | gemini.google.com | Quill `.ql-editor` in `<rich-textarea>` | ✅ live, Nov 2026 |
| Grok | grok.com | TipTap `[aria-label*="Grok"]` | ✅ live, Nov 2026 |

`test/adapters-test.js` holds each adapter to a fixture of that tool's markup,
and checks the manifest lists exactly these hosts.

**Not built in:** Microsoft Copilot (its editor puts redacted text back, so
only blocking works), DeepSeek (never checked) and Grok inside x.com (the page
is full of post boxes). To cover one anyway, add its host to the policy's
`sites` list; the worker registers the content script and a generic adapter
gates it. If its box or Send button is not found, run `test/inspect-page.js`
in the site's console and add the selectors it prints to that `sites` entry.

## How the gates work

**Submit.** `Enter` and clicks on the send button are cancelled in the capture
phase (`preventDefault` + `stopImmediatePropagation` on `document`), so the page
never sees them. All of `pointerdown`/`mousedown`/`click` are gated — the send
fires on `click`, so blocking only `pointerdown` lets the prompt escape. When
cleared, the submit is replayed by clicking the site's real send button (falling
back to a synthetic Enter).

**Rolling scan.** Because typing is scanned on idle, a submit usually finds a
cached verdict for exactly that text (30s TTL) and releases with no second round
trip. That's what keeps send feeling instant rather than laggy.

**Upload.** Files never reach the site until cleared:

| Path | Held by | Handed back by |
| --- | --- | --- |
| + / attach (`change`) | `stopImmediatePropagation` + `input.value = ''` — `change` isn't cancelable | `input.files = DataTransfer.files`, re-dispatch `change` |
| drag & drop | `preventDefault` + `stopImmediatePropagation` | re-dispatch `DragEvent('drop')` |
| paste screenshot | `preventDefault` + `stopImmediatePropagation` | re-dispatch `ClipboardEvent('paste')` |

Dropping also needs the site's *"drop a file here"* overlay unwound — it's hidden
from the site's own drop handler, which we cancel, so `dismissDragOverlay()`
completes the sequence with an **empty** `DataTransfer`.

**Redaction** strips by *value*, not by pasting back the server's sanitised text,
so anything typed while the scan was in flight survives. Deletion escalates
through three levels, verifying after each, because `execCommand` alone is not
enough:

1. `execCommand` over a range we build — preferred, keeps the editor's state and
   undo in step.
2. `execCommand` after the browser's own `selectAll` — model-backed editors
   sometimes only sync their internal selection from that, and ignore a range we
   constructed.
3. **A synthetic paste** of the cleaned text over a select-all. An editor that
   ignores every other programmatic edit still has to implement paste properly,
   so this is the channel that reaches M365 Copilot's Fluent editor (Copilot
   is no longer a built-in site; see Supported tools)
   (`<span id="m365-chat-editor-target-element">`, model-backed — it re-renders
   over `execCommand` and `textContent` writes synchronously).
4. The prototype's **native value setter** — React swallows a plain
   `el.value = x` because it tracks the last value it set; going through
   `HTMLTextAreaElement.prototype`'s setter defeats that.
5. A blunt `textContent` write (never `innerHTML` — M365 enforces Trusted Types,
   which would reject it).

**If all five fail**, redaction reports failure rather than claiming success: the
prompt stays blocked so nothing leaks, and the user is told to clear the box. The
console warning carries the element it was holding (`tag`, `id`, `class`,
`textLength`), which is what identifies a wrong-element match — a `textLength`
well below what's on screen means a wrapper was matched instead of the editor.

## Settings (top of `content.js`)

| Constant | Default | Meaning |
| --- | --- | --- |
| `INPUT_DEBOUNCE_MS` | 1000 | Idle time before the rolling scan |
| `SUBMIT_GATE_TIMEOUT_MS` | 22000 | How long a prompt may be held. Only a host that is still loading its models comes close |
| `PASTE_GATE_TIMEOUT_MS` | 22000 | How long a large paste may be held |
| `UPLOAD_GATE_TIMEOUT_MS` | 30000 | Idle budget for a file: read + upload + check |
| `UPLOAD_GATE_TIMEOUT_NATIVE_MS` | 120000 | The local engine rewrites the file rather than scoring it |
| `MAX_FILE_BYTES` | 20 MB | What the extension sends on the **DLP server** path (the server accepts the same 20 MB). The local host advertises its own cap (500 MB by default, assumed until it reports one) |
| `TRANSFER_CHUNK` | 4 MB | Slice size for the file-scan port, both directions |
| `VERDICT_TTL_MS` | 30000 | How long a typing verdict is reused |
| `SHOW_STATUS_UI` | `true` | The spinner / blocked pill |
| `DEBUG` | `false` | Counter badge **and prompt text in the console** — keep off |

**When a scan cannot finish.** There are no fail-open constants any more; the
policy decides.

- **Prompts fail closed.** A prompt whose scan fails or times out (host not
  registered, host error, `SUBMIT_GATE_TIMEOUT_MS` reached) follows the
  `failOpen` policy setting, which is `false` by default, so the prompt is held
  and not sent (`Not sent — could not scan (…)`). A held paste follows the same
  setting. A prompt is also held when the AI check is unavailable (see above).
- **Uploads follow `files.onUnscannable`**, which is still `allow` by default.
  A file that could not be scanned (server path, refused format, host missing,
  timeout, too large) is uploaded unscanned and marked `Uploaded without a scan
  (…)`. Set it to `block` for strict enforcement.
- **Images are the exception:** an image that cannot be fully scanned is always
  blocked (see Protected image uploads).

## Test checklist (per tool)

- Type a clean prompt → pill flashes, message sends.
- Type `my PAN is ABCPD1234E` → **nothing sends**; the PAN vanishes; pill goes red.
- Press Enter again → the cleaned prompt sends.
- Attach a clean file → brief pause, then it appears.
- Attach an `.exe` → it never appears; console logs `UPLOAD BLOCKED`.
- Drag & drop a flagged file → nothing attaches **and the drop overlay closes**.
- Type `password=S3cr3tPass` → **not sent**; the API keys, tokens & private keys
  policy blocks it.
- Stop the server, type `my PAN is ABCPD1234E` → the PAN is **still** removed
  (prompts are scanned locally; the server is only needed for policies and history).
- Unregister the host (or rename the exe), press Enter → the scan fails and
  `failOpen` decides (held by default); DevTools shows **no** request carrying the prompt.
- Shift+Enter → newline, never gated.

## Known limitations

- **The replay depends on the site's send button.** If a vendor renames it, the
  gate still *blocks* correctly but the replay degrades to a synthetic Enter.
  Re-test after any UI redesign.
- **`input[type=file]` only.** The File System Access API produces no `change`
  event and can't be patched from an isolated world; cloud pickers
  (Drive/OneDrive) never put the bytes in the browser at all.
- **Files over the size limit** are not scanned: 20 MB on the server path, the
  host's `maxSizeMb` (500 MB by default) on the local engine. They follow
  `files.onUnscannable`.
- **Closed shadow roots** can't be searched. Events still cross them, so gating
  works, but the probe may not find the composer.
- **A blocked prompt needs a second Enter**, deliberately, so the user sees what
  was removed before it's sent.


## Protected image uploads

Images selected, dropped, or pasted on supported sites require the native host's
`image_ocr_v1` capability, including when the file engine is set to API. In API
mode the normalized, sanitized image then goes through the server's file-name
check; the server does not scan its contents. If the server refuses the name or
cannot be reached, the image is blocked.
Install the updated host with `install/install-windows.ps1`; it copies the three
bundled OCR model files alongside the executable. Restart the browser afterward.

Static PNG and JPEG inputs up to 20 MiB and 20 million pixels are supported
(maximum 10,000 pixels on either axis). The host normalizes EXIF orientation,
composites transparency onto white, and returns an opaque PNG without original
metadata. Sensitive text regions are covered with solid black pixels and padding.
The uploaded filename becomes `<stem>-sanitized.png`, even for clean images.
Policy `block` findings refuse the image; redact/replace findings mask pixels;
warn/ignore policies retain the corresponding pixels. File-level `onSensitive=block`
also blocks sensitive images; `warn` cannot bypass required pixel redaction.

Unsupported/animated images, images with no detected readable text, recognition
below 0.85 confidence, missing models, incomplete required LLM scans, malformed
results, and timeouts are blocked. General `onUnscannable=allow` does not override
image protection. Mixed batches are blocked together if an image cannot be scanned.
The upload gate has a two-minute deadline; an active native image job has a
90-second deadline. Duplicate filenames in image batches are rejected to prevent
ambiguous replacement. A photo without text therefore requires another workflow.

OCR text is processed by the configured regex and LLM policies. If the configured
LLM is remote (including Tailscale), recognized text is sent to that peer; image
pixels remain local until the approved output reaches the upload endpoint.
Disabling the LLM explicitly selects regex-only coverage. OCR can miss text even
at high confidence; this is not a guarantee that every kind of visual PII is found.
Faces, handwriting, barcodes, scanned PDFs, and images embedded in archives or
Office documents are outside this standalone-image release.

Validation: `npm test` covers gate and native transport regressions. The browser
suite adds `IMG-native`, `IMG-api`, and a blocking expectation for `NAT-08`.

## Phase 3: local visual discovery

The popup's **Visual composer discovery** setting enables an optional fallback.
Adapters, remembered DOM selectors and Phase 2 scoring run first. Only when the
probe still has no confident composer does `visual-discovery.js` request a
screenshot. This is discovery, not OCR or a PII scan. The image upload OCR gate
remains independent.

- `vision-worker.js` uses a separate Ollama endpoint restricted to literal
  `127.0.0.1` or `[::1]` over HTTP. Redirects are refused. It never inherits the
  native text scanner's endpoint, including a remote (e.g. Tailscale) address.
- Before capturing a tab, `/api/show` must advertise `vision` and the selected
  model must locate a synthetic editor with at least 0.65 intersection-over-union.
  A successful calibration is cached for ten minutes. `gemma3:4b` is the default;
  the deployed model must still pass this check. The popup can test it without
  capturing a chat.
- **Measured (Nov 2026): `gemma3:4b` does not pass.** Using this worker's own
  prompt, format and calibration image against `gemma3:4b` on Ollama 0.40.16, it
  scored IoU 0.43 and 0.57 on the calibration image and 0.00 on three synthetic
  1280x720 chat pages (two attempts each), returning nearly the same box,
  about (0.25, 0.65), whatever the layout. The calibration gate therefore keeps
  visual discovery switched off with that model, which is the intended safe
  outcome. A model trained for grounding (one that outputs boxes) is needed
  before this fallback does anything.
- Only the active, top-level tab is eligible. The worker checks tab identity and
  URL before and after capture and inference; content checks DOM changes, URL,
  scroll, viewport and zoom. Capture is globally limited to once per second.
  Page animation or a moving viewport conservatively invalidates the answer.
- Normalized coordinates are mapped to CSS viewport coordinates, including open
  shadow roots. The result must uniquely identify a visible editable element,
  overlap its real rectangle, and pass hard search/password/rename exclusions.
  Vision never chooses, focuses or clicks a Send button.
- Unique stable selector chains are cached per origin and exact route, with
  structural/size validation and a 30-day expiry. A selector mismatch falls back
  to discovery. Without a stable selector, the result lasts only in that document.
  There is at most one inference attempt per route per document; reload to retry.
- Screenshots and model responses are transient. Neither is placed in history,
  extension storage, diagnostics or the text-scanner pipeline. A local Ollama
  installation is required; the extension does not download or install a model.
  Inaccessible frames, closed shadow roots and pinch-zoomed viewports remain
  unsupported and report an unknown composer.

## Phase 4: experimental outgoing request backstop

Enable **Experimental request backstop** in the popup and reload open tabs.
It is off by default pending live-vendor payload validation. Registered MAIN-world
scripts run at `document_start`; the isolated bridge asks the service worker to
scan an immutable snapshot using the existing native text scanner. Policy comes
from extension storage and a fresh policy-server response, never page arguments.
A policy-server outage, scan failure, timeout or incomplete required LLM scan
blocks the request. Redact/replace findings also block; the user edits and retries.
Page-level "keep original" approvals do not bypass this separate gate.

The initial adapter contract is deliberately narrow:

| Site | Protected request paths | Supported bodies |
| --- | --- | --- |
| ChatGPT / chat.openai.com | `/backend-api/conversation…`, `/backend-api/f/conversation…` | JSON `next`, `variant`, `continue`; text-only `messages[].content.parts[]` |
| Claude / claude.com | `/api/organizations/{id}/chat_conversations/{id}/completion` and `/retry_completion` | JSON with a string `prompt` |
| Same-site upload entry points | ChatGPT `/backend-api/files…`; Claude organization `/upload…`, `/files…` | Blocked: no verified upload protocol or byte-bound approval yet |

All strings, numeric values and object keys in a supported body are scanned,
including metadata. New attachments, binary parts and nonempty file/image/audio
references are rejected; a clean file ID is never treated as a clean file.
Unknown schemas on protected routes and query-bearing protected requests fail
closed. Other endpoints retain native behavior. These path/body fixtures are
covered by local tests, not verified against authenticated live vendor accounts.

- Fetch snapshots the body before inspection, preserves the request options,
  bounds body reads, and checks aborts before sending. Only JSON bodies up to
  256 KiB are accepted on protected routes.
- Async XHR defers its original send, suppresses sends after abort/reopen, and
  emits error/loadend on rejection. Protected sync XHR is rejected.
- Protected beacons return false because their synchronous API cannot wait for
  scanning. Protected WebSocket sends are rejected: no actual vendor message
  protocol is verified, so no generic frame is considered safe.
- The bridge permits at most eight pending requests; the worker permits four per
  tab/frame. Verdicts have a 12-second deadline. History contains categories and
  counts only; an allowed verdict is not recorded as proof of a successful send.

This is a cooperative backstop, not a browser-wide security boundary. A page can
modify MAIN-world hooks or forge page-visible bridge messages. Worker traffic,
cached native APIs, service workers, other endpoints, WebRTC/raw audio, encrypted
payloads and direct cloud-storage uploads are outside its coverage. Voice text
is checked only when it appears in a supported JSON body. Edits are covered only
when they use a supported send schema; an unrecognized edit endpoint is not
implicitly protected. ID-only regeneration schemas outside the ChatGPT contract
are rejected on protected routes.

Next work requires captured, sanitized live protocol fixtures: add explicit edit
and regenerate adapters; bind exact attachment bytes/digests and policy versions
to worker-issued approvals at the actual upload boundary; and add a bounded FIFO
WebSocket queue only for a verified message protocol. Do not claim those paths
are protected by this implementation. Enterprise network enforcement is a
separate layer if protection against hostile page scripts is required.

### Validation

`npm test` runs the existing image, capture, discovery and native-transport
regressions plus `test/guard-test.js`. `npm run build` packages every new entry.
The installed-extension receiver tests live in `../testing/browser-e2e/guard-run.js`:

```powershell
npm run build
cd ../testing/browser-e2e
npm ci
node guard-run.js --dist --pace 10
```

The browser suite uses a fresh Chrome profile, dynamic loopback ports and local
HTTPS receivers with vendor DNS mapped to loopback. It inspects actual received
bodies/frames and runs Chrome screenshot capture, coordinate mapping and cache
reuse against a synthetic local vision service. The native verdict is a fixture;
this does **not** validate a live LLM or authenticated vendor endpoint. It does
not change native-host registrations, shared policies, Claude's checkout or
Tailscale configuration. Real Gemma calibration was measured separately and fails
(see Phase 3 above).
