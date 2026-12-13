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

1. Start the stub service: `cd ../ai-dlp-server && node server.js`
2. `chrome://extensions` (or `edge://extensions`) → **Developer mode** →
   **Load unpacked** → select this folder.
3. Open a supported tool. The page console should print
   `[AI-DLP] gate active on ChatGPT (chatgpt.com)`.

> After any change: reload the extension **and** refresh the tab. An open tab
> keeps running the old content script.

## Layout

Two separate deployables, plus one throwaway spike. The deployables share
nothing at runtime — they only agree on the HTTP contract, so they can live on
different machines.

```
server/                  ← the Node API. Runs on a host, `npm start`.
  server.js                the whole API: /api/text, /api/file, /api/policies, /api/history, /health
  package.json             express + multer
  package-lock.json
  patterns.json            detector regexes — edit here, restart the API
  SETUP-CLAMAV.md          installing the virus scanner (start here for Windows)
  logs/                    created at run time — history.json, policy-overrides.json
  uploads/                 created at run time — scanned files that passed

extension/               ← load unpacked in Chrome (chrome://extensions → Load unpacked)
  manifest.json            MV3 manifest; declares the content scripts and the toolbar popup
  background.js            service worker — THE ONLY code that touches the network
  content.js               detection, buffering, both gates, redaction, enforcement
  policy.js                policy engine — allow/warn/redact/block, history, role state
  adapters.js              per-site selectors — the only place site-specific knowledge lives
  discovery.js             finds the message box and Send button when every adapter selector misses
  panel.js                 the floating console — action history + applied policies
  popup.html / popup.js    toolbar popup — role, admin token, DLP server URL
  icons/                   icon16/32/48/128.png — generated, see tools/
  tools/make-icons.py      regenerates the icons from one definition
  package.json             devDependency only (jsdom, for the UI tests)
  test/
    capture-test.js        144 assertions — `npm test`
    panel-ui-test.js       console DOM tests in jsdom — `npm i && npm run test:ui`
    inspect-page.js        paste into a site's console to discover its real selectors

ai-dlp-spike-day0/       ← Phase 3 Day-0 spike. NOT a deployable, nothing imports it.
  extension/               a second, separate MV3 extension — load unpacked to run the probe
    manifest.json            no static content_scripts; everything is registered at runtime
    background.js            dynamic MAIN-world registration, verdict service, findings store
    bridge.js                ISOLATED world — MessageChannel seam to chrome.runtime
    shim-core.js             pure logic: site/endpoint matching, body shape, path rewrite
    net-shim.js              MAIN world — wraps fetch / XHR / sendBeacon / WebSocket
    report.html / report.js  findings view and mode switch (the toolbar popup)
  harness/
    server.js                zero-dependency two-origin server — :8081 app, :8082 storage
    app.html                 reproduces the request shapes without a ChatGPT account
  test/
    shim-core-test.js        48 assertions — `npm test`
    registration-test.js     38 assertions — the worker and the registration call
  README.md                  the runbook, the eight questions, and the findings so far
```

`ai-dlp-spike-day0/` answers one question — whether Phase 3 enforcement moves
from DOM events to the network layer — and is then thrown away. It is a
**separate extension**: loading it does not affect `ai-dlp-capture/`, and the
two can be loaded at once. Start at its README, not at its code.

**Which file goes where, at a glance:**

| Goes in `server/` | Goes in `extension/` |
| --- | --- |
| `server.js` | `manifest.json`, `background.js`, `content.js` |
| `package.json`, `package-lock.json` | `policy.js`, `adapters.js`, `panel.js` |
| | `popup.html`, `popup.js`, `test/` |

The two are wired together by the **DLP server** field in the toolbar popup,
which points the extension at wherever `server/server.js` is listening. It is
stored per-browser, so one build serves every environment. `Test connection`
probes `/health` without saving, and reports separately when a server answers
but has no virus scanner.

`DEFAULT_API_BASE_URL` in `extension/background.js` is only the value a fresh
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
cd server && npm install && npm start        # listens on :3000 by default

# 2. the extension
#    chrome://extensions → Developer mode → Load unpacked → select extension/

# 3. the tests (optional)
cd extension && npm install && npm test && npm run test:ui
```

Environment variables the server reads:

| Variable | Effect |
| --- | --- |
| `PORT` / `HOST` | where to listen (defaults `3000` / `0.0.0.0`) |
| `CLAMSCAN_PATH` | explicit path to `clamscan`; otherwise auto-detected, then PATH |
| `AIDLP_BLOCKED_EXT` | comma-separated override for the extension blocklist |
| `AIDLP_ADMIN_USER` / `AIDLP_ADMIN_PASS` | **required** admin console sign-in; the server fails closed (admin routes answer 503) until set |
| `AIDLP_SESSION_SECRET` | **required** separate random secret that signs admin sessions (`openssl rand -hex 32`) |
| `AIDLP_ADMIN_TOKEN` | optional automation token, accepted only in the `x-aidlp-admin-token` header |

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

Patterns live in `server/patterns.json`, not in code:

```json
"EMAIL": { "regex": "\\b([\\w\\.\\-]{1,20}@...)\\b", "flags": "", "placeholder": "EMAIL" }
```

`regex` is a JavaScript regular expression source without the enclosing slashes.
`placeholder` is the label used by the `replace` action. Edit and restart.

A missing or unparseable file is **fatal** — an API that starts cleanly,
detects nothing and calls every prompt safe is a worse outcome than one that
refuses to start. A single bad regex only costs you that detector.

These are ordinary regexes from a config file, so a careless nested quantifier
can hang the scan on a crafted input. Treat `patterns.json` as trusted operator
config, not user input.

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

**Set `AIDLP_HASH_SALT`.** Without it a six-hex digest of an email address is
reversible by anyone with a candidate list: they hash the list and compare. The
salt makes the mapping specific to your deployment. Unsalted tokens are
obfuscation, not anonymisation. The server warns at startup when it is unset.

The server logs the full `value -> token` mapping, so an incident can be traced
from a placeholder back to what it stood for.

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
cd extension
npm install
npm run build          # runs both test suites, then minifies into extension/dist/
npm run package        # the same, then zips it
```

`extension/dist/` contains exactly the files `manifest.json` references and
nothing else — load it unpacked, or ship the zip.

The four content scripts stay as four separate files rather than one bundle.
They are plain IIFEs that talk through globals and the manifest loads them in a
fixed order (`policy` → `adapters` → `panel` → `content`); `content.js` refuses
to run if `policy.js` has not loaded. Merging them would collapse that order.

`npm run build` runs all three suites **before** minifying, and that ordering
matters. `capture-test.js` asserts against source patterns and `api-base-test.js`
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

`server/webpack.server.config.js` exists for the one case where you want to
hand the API over as a single file, but you probably shouldn't: server code
never leaves your host, so there is nothing to shrink, and you lose readable
stack traces. `express` and `multer` stay external either way.

## What a disabled policy actually does

Detection always runs; the **policy decides what happens to what it finds**.
Turning a policy off in the console stops it acting — it does not stop it
looking, and the hit is still recorded.

| Policy state | Text | Files |
| --- | --- | --- |
| active, `block` / `redact` | value removed, returned in `removedValues` | upload rejected 400 |
| active, `replace` | value swapped for `[LABEL_hash]`, returned in `replacements` | — |
| active, `warn` | flagged in `warnings`, **left in the text** | — |
| active, `allow` | reported in `allowedByPolicy`, left alone | upload accepted |
| `inactive` | reported in `allowedByPolicy`, left alone | upload accepted |

`/api/text` reports all three buckets separately, so an audit can tell *nothing
matched* apart from *something matched and a disabled policy let it through* —
the second is a deliberate operator decision and needs to be visible. The text
log records it as `Allowed by policy: EMAIL (pol-contact)`.

A detector that belongs to **no** policy fails closed and is still redacted. An
unmapped detector is a configuration gap, and leaking the value it matched is
worse than an over-redaction someone will notice and report.

File blocking — both the extension blocklist and the antivirus verdict — is
governed by `pol-malware`. With that policy off, a dangerous file is accepted
but still discarded rather than kept in `uploads/`.

## Virus scanning

Install ClamAV with the **clamd daemon** — see `server/SETUP-CLAMAV.md`. The
server prefers `clamdscan` and falls back to `clamscan` only if no daemon
client exists, printing a warning when it does. That fallback is a to-do, not a
configuration: `clamscan` reloads the full signature set on every invocation
(tens of seconds per upload), so a user sits on the upload gate for the better
part of a minute per file.

| `AIDLP_SCAN_MODE` | Behaviour |
| --- | --- |
| `auto` (default) | prefer `clamdscan`, fall back to `clamscan` |
| `clamd` | `clamdscan` only — no silent downgrade to the slow path |
| `clamscan` | force the one-shot scanner |
| `off` | skip AV entirely; reports `scanning-disabled`, not "not installed" |

`GET /health` reports which client resolved and whether it is usable.

## File scanning without ClamAV

`/api/file` degrades rather than failing when no scanner is installed: it
answers `scanned: false, reason: "clamscan-not-installed"` instead of crashing,
and the extension surfaces that as an **unscannable file** so the
`onUnscannable` policy decides — `scanned: false` means "not checked", never
"clean".

The extension blocklist is the only real defence in that state, so it covers
binaries, installers and Windows script hosts (case-insensitively, on the
original filename). Source files — `.js`, `.py`, `.sh`, `.sql` — are allowed
through on purpose, since handing an assistant a script to read is the whole
point of the tool. Override the set with `AIDLP_BLOCKED_EXT`.

`GET /health` reports whether the scanner actually resolved, so you don't have
to upload a file and read the logs to find out.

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
| Grok | TipTap `div[aria-label="Message Grok"]` | ✅ live, Nov 2026 (signed in and out) |
| Copilot (M365) | `textarea#userInput` | ⚠️ detects and blocks, **but redaction does not stick** — see below |

ChatGPT, Claude, Gemini and Grok were each checked live for typing, Enter
before the idle scan, the Send button, file upload and long paste. The rest
are starting points needing confirmation — run `test/inspect-page.js` in the
site's console and fix the adapter from what it prints.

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
   so this is the channel that reaches M365 Copilot's Fluent editor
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
| `SUBMIT_GATE_TIMEOUT_MS` | 10000 | How long a prompt may be held |
| `UPLOAD_GATE_TIMEOUT_MS` | 30000 | Longer: read + upload + virus scan |
| `ALLOW_SEND_ON_SCAN_FAILURE` | `true` | Scanner down → send anyway. `false` = fail closed |
| `ALLOW_UPLOAD_ON_SCAN_FAILURE` | `true` | Same for files |
| `VERDICT_TTL_MS` | 30000 | How long a typing verdict is reused |
| `SHOW_STATUS_UI` | `true` | The spinner / blocked pill |
| `DEBUG` | `false` | Counter badge **and prompt text in the console** — keep off |

**The two fail-open defaults are the weak point.** If the stub is unreachable,
prompts and files go through unscanned after the timeout. That's deliberate for a
POC — a broken scanner shouldn't make ChatGPT unusable — but a real deployment
almost certainly wants `false`.

## Test checklist (per tool)

- Type a clean prompt → pill flashes, message sends.
- Type `my PAN is ABCPD1234E` → **nothing sends**; the PAN vanishes; pill goes red.
- Press Enter again → the cleaned prompt sends.
- Attach a clean file → brief pause, then it appears.
- Attach an `.exe` → it never appears; console logs `UPLOAD BLOCKED`.
- Drag & drop a flagged file → nothing attaches **and the drop overlay closes**.
- Stop the server, press Enter → held ~10s, then sent (fail-open).
- Shift+Enter → newline, never gated.

## Known limitations

- **The replay depends on the site's send button.** If a vendor renames it, the
  gate still *blocks* correctly but the replay degrades to a synthetic Enter.
  Re-test after any UI redesign.
- **`input[type=file]` only.** The File System Access API produces no `change`
  event and can't be patched from an isolated world; cloud pickers
  (Drive/OneDrive) never put the bytes in the browser at all.
- **Files > 10 MB** are not scanned (messaging size limit) and follow
  `ALLOW_UPLOAD_ON_SCAN_FAILURE`.
- **Closed shadow roots** can't be searched. Events still cross them, so gating
  works, but the probe may not find the composer.
- **ClamAV cold start is ~15s per file** — it reloads a 107 MB signature database
  per invocation, which eats most of the 30s upload budget. Run `clamd` if this
  becomes a problem.
- **A blocked prompt needs a second Enter**, deliberately, so the user sees what
  was removed before it's sent.
