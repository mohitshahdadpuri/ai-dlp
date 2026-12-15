# AI DLP POC — scan and gate AI chat prompts

> **Demo video:** [youtu.be/5m0rXuvKaO0](https://youtu.be/5m0rXuvKaO0)
>
> **Live demo:** admin console and policy server at
> **https://aidlp-console.vercel.app**. Ready-to-install builds (extension zip,
> native host MSI and portable `AIDLPAssist.exe` bundle) are in the
> [**v1.0.0 release**](https://github.com/mohitshahdadpuri/ai-dlp/releases/tag/v1.0.0).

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

1. Start the policy server: `cd ai-dlp-server && node server.js`
2. `chrome://extensions` (or `edge://extensions`) → **Developer mode** →
   **Load unpacked** → select the `ai-dlp-capture` folder.
3. Install the local host (`aidlp-sanitizer`, see its README). Prompts and
   files are scanned by it on the PC; without it, prompts are held, not sent.
4. Open a supported tool. The page console should print
   `[AI-DLP] gate active on ChatGPT (chatgpt.com)`.

> After any change: reload the extension **and** refresh the tab. An open tab
> keeps running the old content script.

## Layout

Three parts. The extension and the server share nothing at runtime — they only
agree on the HTTP contract, so they can live on different machines. The local
host talks to the extension over Chrome native messaging and never to the
server.

```
ai-dlp-capture/          ← the Chrome/Edge extension; load unpacked (chrome://extensions → Load unpacked)
  manifest.json            MV3 manifest; declares the content scripts and the toolbar popup
  background.js            service worker — THE ONLY code that touches the network
  content.js               detection, buffering, both gates, redaction, enforcement
  policy.js                policy engine — allow/warn/redact/replace/block, history, role state
  adapters.js              per-site selectors — the only place site-specific knowledge lives
  discovery.js             finds the message box and Send button when every adapter selector misses
  panel.js                 the floating console — action history + applied policies
  native.js                the local scan engine — native messaging to the Rust host
  popup.html / popup.js    toolbar popup — scan engine, DLP server, audit key, local host, role
  test/                    `npm test` (unit suites) and `npm run test:ui` (console DOM tests)
  README.md                the full extension guide

ai-dlp-server/           ← the Node policy and audit server, `npm start`. Also serves the admin console
  server.js                /api/file (name check only), /api/policies, /api/history, /api/admin/*, /health
  README.md                endpoints, sign-in, audit key, hosting

aidlp-sanitizer/         ← the local Rust host, AIDLPAssist.exe: scans prompts and files on the PC
  patterns.json            the detectors (cards, IDs, contact details, API keys, passwords, …)
  aidlp-host.json          host settings, including the detector engine (`tiered` by default)
  install/                 Windows installer, MSI and portable builds
  README.md                the host guide

testing/                 ← manual test cases (TEST-CASES.md), verify.js and the browser end-to-end suite
eval/                    ← detection-accuracy evaluation sets and results
demo/                    ← demo prompts with made-up data
docs/                    ← product assessment and the tiered detection plan
```

CI (`.github/workflows/ci.yml`) runs the host, server and extension test suites
on every pull request and on demand from the Actions tab.

The extension and the server are wired together by the **DLP server** field in
the toolbar popup, which points the extension at wherever
`ai-dlp-server/server.js` is listening. It is stored per-browser, so one build
serves every environment. `Test connection` probes `/health` without saving.
The server checks upload names only, so it always reports that it has no virus
scanner.

`DEFAULT_API_BASE_URL` in `ai-dlp-capture/background.js` is only the value a fresh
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

# 3. the local host (Windows): see aidlp-sanitizer/README.md to build and register it

# 4. the tests (optional)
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
| `AIDLP_INGEST_TOKEN` | **required for the shared audit log**: key the extension sends (popup → Audit key) to add history events; comma-separate to rotate. `POST /api/history` answers 503 until set |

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

## Detectors

Prompt text and file contents are scanned on the device by the native host, so
its detectors live in `aidlp-sanitizer/patterns.json` beside the exe. See
`aidlp-sanitizer/README.md`. The server has no detectors of its own: it only
stores policies and the audit log.

- **Pattern detectors** cover cards (Luhn-checked, also when a CVV or expiry
  follows the number), Indian IDs (PAN, Aadhaar, GSTIN, …), bank details,
  contact details, device and network identifiers, and secrets: API keys and
  bearer tokens (`ApiKey`), `JWT`, PEM private key blocks (`PrivateKey`) and
  passwords in `password=…` pairs or connection strings (`Password`). The
  shipped `pol-secrets-keys` policy blocks all four, and only the secret is
  removed, so `password=` stays in the prompt. Context keywords match whole
  words only.
- **The local AI check** finds names, addresses, dates of birth and other
  context-dependent data. The shipped engine is `tiered`: on-device GLiNER plus
  a MiniLM context score, with no Ollama needed. The Windows installer ships
  both models. `llm` (a local Ollama model) is an alternative engine.

The AI check fails closed: when it reports `timeout` or `down` (for example a
missing model) and an active AI policy would block, redact or replace, the
prompt is held and the console shows `AI check unavailable`.

## redact vs replace

`redact` deletes the value. `replace` swaps it for a stable stand-in so the
sentence still reads:

```
contact neha.jsin@ksd.co about PAN ABCPE1234F
  redact  -> contact  about PAN
  replace -> contact [EMAIL_331ABF] about PAN [PAN_9C41D0]
```

The token is `sha256(salt + value)` truncated to six hex characters, so the
same value always yields the same token — an address mentioned three times
stays recognisably one address, and the model can still reason about it. A
random token per occurrence would destroy that.

**Set `AIDLP_HASH_SALT` for the native host.** Without it a six-hex digest of
an email address is reversible by anyone with a candidate list: they hash the
list and compare. The salt makes the mapping specific to your deployment.
Unsalted tokens are obfuscation, not anonymisation.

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

## User override — keeping a masked original

The admin decides, per policy, whether a **user** may keep a value the policy
masked or blocked. The user decides per value, on a review card that appears
when the gate holds a prompt (or when the typing scan edits it).

| `override` | What the user can do |
| --- | --- |
| `never` | Nothing — the policy is final. The card shows "Required by policy" |
| `justify` | Keep the original after typing a reason |
| `allow` | Keep the original with one click |

Shipped defaults: cards, IBAN, Aadhaar, passport and voter ID are `never`; PAN,
GSTIN, contact details, device IDs and most LLM types are `justify`; IFSC, IP,
vehicle, person names and organisations are `allow`. A backend policy's
`override` field wins; a detector nobody configured is `never`. Admins change it
from a policy's detail view in the console (`PATCH /api/policies/:id` with
`{ "override": … }`).

- **Keeping** puts the original back where it was (a removed value is rebuilt
  from the pre-edit text; a placeholder is swapped back), and the next Enter
  sends it. If the user has edited the prompt since, the value is not put back,
  but retyping it is no longer masked.
- **Approvals last for one send** and live in memory only. Once the prompt goes,
  the next one starts from the policy again.
- **A value two detectors matched gets the stricter setting**, so a `never`
  policy cannot be bypassed through a looser detector that matched the same text.
- **Audit:** the send is recorded as type `override` ("Sent with user
  override"), each kept category is marked `overridden` with the user's reasons.
  The value itself is never recorded — the server's history whitelist drops it.
- This is client-side enforcement, like the rest of the extension: it prevents
  accidents and records decisions, it does not stop a determined insider.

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

The native host reports all three buckets separately, so an audit can tell
*nothing matched* apart from *something matched and a disabled policy let it
through* — the second is a deliberate operator decision and needs to be visible.

A detector that belongs to **no** policy fails closed and is still redacted. An
unmapped detector is a configuration gap, and leaking the value it matched is
worse than an over-redaction someone will notice and report.

File blocking by type is governed by `pol-malware`. With that policy off, a
blocked type is accepted.

## File uploads to the server

The server does not scan file contents (the earlier ClamAV path was removed). `/api/file` checks the original file
name against a blocklist of binaries, installers and Windows script hosts
(case-insensitively) and rejects a match while `pol-malware` blocks. Source
files (`.js`, `.py`, `.sh`, `.sql`) are allowed through on purpose. Override
the set with `AIDLP_BLOCKED_EXT`. The bytes are never written to disk.

Every other upload is answered with `scanned: false`, and the extension treats
that as an **unscannable file**, so the `files.onUnscannable` setting decides. For
content scanning, set the extension's file engine to the local host, which
returns a cleaned copy and never sends the file off the machine.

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

| Tool | Composer | Verified |
| --- | --- | --- |
| ChatGPT | ProseMirror; `#prompt-textarea` is gone in the "Work" UI, matched by `main div[contenteditable]` | ✅ live, Nov 2026 |
| Claude | TipTap `div[aria-label="Write your prompt to Claude"]` | ✅ live, Nov 2026 |
| Gemini | Quill `.ql-editor` in `<rich-textarea>` | ✅ live, Nov 2026 |
| Grok (grok.com) | TipTap `div[aria-label="Message Grok"]` | ✅ live, Nov 2026 (signed in and out) |

ChatGPT, Claude, Gemini and Grok were each checked live for typing, Enter
before the idle scan, the Send button, file upload and long paste, and these
are the only tools built in. `ai-dlp-capture/test/adapters-test.js` holds each
adapter to a fixture of that markup.

Microsoft Copilot (redaction does not stick in its editor; see below),
DeepSeek (never checked) and Grok inside x.com are not built in. An admin can
still cover one by adding its host to the policy's `sites` list, which gates it
with generic selectors; run `test/inspect-page.js` in the site's console if the
box or Send button is not found.

### When the selectors miss

Vendors rename their markup often. When every selector for a tool misses,
`discovery.js` finds the message box and Send button the way a person would,
and the gate keeps protecting the page:

- **Message box:** the visible text box that scores highest on a prompt-like
  label ("message", "prompt", "ask"… or the tool's name), size, being low on
  the page, and having a Send button beside it. It must have at least one of
  those identifying signals and clearly beat any runner-up, or the answer is
  "not found": a search box or rename field is never taken for the composer.
- **Send button:** stricter, because the gate cancels the press. Only a button
  inside the message box's own area labelled send/submit (or the submit button
  of its form) counts. "Attach", "Send feedback" or "Stop" never do.
- **Memory:** what was found is kept per host in `chrome.storage.local`
  (`aidlp_discovered`) and tried first next time. The page console prints the
  selector it remembered; copy it into `adapters.js` to make it permanent.
- **Hot fix from the console:** a policy `sites` entry can now carry
  `composer` / `sendButton` selectors for a built-in tool as well (e.g.
  `{ "host": "claude.ai", "composer": ["…"] }`). They go in front of the
  shipped list, with no extension release needed.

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
| `UPLOAD_GATE_TIMEOUT_NATIVE_MS` | 120000 | The same for the local engine, which rewrites the file |
| `MAX_FILE_BYTES` | 20 MB | What the extension sends on the server path (the server accepts the same 20 MB) |
| `VERDICT_TTL_MS` | 30000 | How long a typing verdict is reused |
| `SHOW_STATUS_UI` | `true` | The spinner / blocked pill |
| `DEBUG` | `false` | Counter badge **and prompt text in the console** — keep off |

**When a scan cannot finish.** There are no fail-open constants any more; the
policy decides.

- **Prompts fail closed.** A prompt whose scan fails or times out (host not
  registered, host error, `SUBMIT_GATE_TIMEOUT_MS` reached) follows the
  `failOpen` policy setting, which is `false` by default, so the prompt is held
  and not sent. A held paste follows the same setting. A prompt is also held
  when the AI check is unavailable (see Detectors).
- **Uploads follow `files.onUnscannable`**, which is still `allow` by default.
  A file that could not be scanned (server path, refused format, host missing,
  timeout, too large) is uploaded unscanned and marked `Uploaded without a scan
  (…)`. Set it to `block` for strict enforcement.
- **Images are the exception:** an image that cannot be fully scanned is always
  blocked (see `ai-dlp-capture/README.md`, Protected image uploads).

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
- Unregister the host (or rename the exe), press Enter → the scan fails and the
  prompt is **held**, not sent; DevTools shows **no** request carrying the prompt.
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
