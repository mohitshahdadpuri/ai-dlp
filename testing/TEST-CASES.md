# AI DLP — end-to-end dev test cases

Covers the `ai-dlp-capture` extension, the local
native host `AIDLPAssist.exe` (`com.aidlp.regex_ocr`), the `ai-dlp-server` API
and ClamAV. Every **Expected** result was checked against the real host and
server by `testing/verify.js`, except the browser-only behaviour
(pills, console, popup), which comes from the code and still needs your eyes.

Mark each case ✅ / ❌ as you go. When one fails, run `node testing/verify.js`
first: if that passes, the problem is in the extension, not the back end.

---

## 0. Before you start

### 0.1 What must be running

| Component | How to check | Start it if it is not |
| --- | --- | --- |
| ClamAV daemon | `"%LOCALAPPDATA%\ClamAV\clamd.log"` ends with `Self checking every 600 seconds` | `"%LOCALAPPDATA%\ClamAV\clamd.exe" --config-file="%LOCALAPPDATA%\ClamAV\clamd.conf"` (start it **before** the server) |
| DLP server | http://127.0.0.1:3000/health → `"status":"OK"`, `"scanner":{"available":true,"kind":"clamd"}` | `cd ai-dlp-server && node server.js` |
| Native host | Chrome starts it on demand. Registry key `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.aidlp.regex_ocr` points at `aidlp-sanitizer\target\release\com.aidlp.regex_ocr.json` | `aidlp-sanitizer\install\install-windows.ps1 -ExtensionId cmhgjnhpgnphoaocgmaknbbjmcehbjme,bbaobfolcplfehhmbkhnpfabkaojdobg` |

### 0.2 One-time browser setup

1. `chrome://extensions` → Developer mode → **Load unpacked** → `ai-dlp-capture`.
   The id must be `cmhgjnhpgnphoaocgmaknbbjmcehbjme` (pinned by the manifest key).
2. **Close every Chrome window** and reopen, so Chrome reads the host registration.
3. Toolbar → **AI DLP** popup → **DLP server**: change it to `http://localhost:3000`.
   A fresh install points at the hosted demo server `https://aidlp-console.vercel.app`, not this machine.
4. Open https://chatgpt.com and sign in. DevTools (F12) → Console stays open for
   every case below.

### 0.3 Test data

Generate the files once: `python testing/make-fixtures.py` → `testing/fixtures/`.
All values are test values or made up.

| Detector | Value to type | Server policy | Action |
| --- | --- | --- | --- |
| PAN | `ABCPE1234F` | pol-tax-id | redact |
| Email | `priya.sharma@example.com` | pol-contact | redact |
| Mobile | `98765-43210` | pol-contact | redact |
| Visa card | `4111 1111 1111 1111` | pol-payment-card | **block** |
| Aadhaar | `2345 6789 0124` | pol-national-id | **block** |
| IBAN | `GB82WEST12345698765432` | pol-bank-account | **block** |
| IFSC | `HDFC0001234` | pol-bank-routing | warn |
| IPv4 | `10.20.30.40` | pol-infra | warn |

What the actions mean for a prompt: **redact** takes the value out of the text
and holds the send once; **block** holds the send and leaves the text alone for
you to fix; **warn** sends the text unchanged and tells you.

---

## 1. Automated checks (run first, ~1 min)

| ID | Command | Expected |
| --- | --- | --- |
| AUTO-01 | `node testing/verify.js` | `36 passed, 0 failed`. It checks the server, the host's prompt scanning, file sanitizing in all four modes, and ClamAV, using the same messages the extension sends |
| AUTO-02 | `node ai-dlp-capture/test/host-text-e2e.js` | `all checks passed`, ending with "the host log contains neither the prompt nor any matched value" |
| AUTO-03 | `cd ai-dlp-capture && npm run test:ui` | `56 passed, 0 failed` |
| AUTO-04 | `cd ai-dlp-capture && node test/native-host-test.js && node test/native-text-test.js` | 41 + 25 passed, 0 failed |
| AUTO-05 | `cd ai-dlp-capture && npm test` | **Known to fail right now**: 2 failures in `capture-test.js` (see §13, K-3). Anything beyond those 2 is new |
| AUTO-06 | `cd testing/browser-e2e && npm install` (once), then `node run.js --pace 10` | Opens Chrome in a visible window with a throwaway profile and runs 43 browser cases against a local chat harness at `https://aidlp-harness.test:8443`. The harness is added as a policy site; prompts go through the real host, files through the real host and server. A "Now testing" card shows each case's expected result and current step; the side panel lists PASS/FAIL. Expected: 43 passed, 0 failed. Options: `--pace <s>` (minimum seconds per case), `--type-delay <ms>`, `--fast`, `--close`, `--window WxH` |

---

## 2. Popup and connectivity

| ID | Steps | Expected |
| --- | --- | --- |
| POP-01 | Popup → **DLP server** field → **Test connection** | `Connected`. With clamd stopped it says `Connected — but no virus scanner` |
| POP-02 | Type `not a url` in the server field and leave it | `Not a valid http(s) URL`; the old value stays in force |
| POP-03 | Set `http://localhost:3999` → Test connection | `Cannot reach it: …`. Set it back to `http://localhost:3000` |
| POP-04 | **Local host** section → **Recheck host** | Status `connected`; detail line `com.aidlp.regex_ocr answered — modes: mask, label, hash, remove`, and `max 500 MB` |
| POP-05 | **Copy extension id** | `Copied cmhgjnhpgnphoaocgmaknbbjmcehbjme — register it with install-windows.ps1` |
| POP-06 | Open the popup on chatgpt.com, then on a non-AI page (e.g. example.com) | `protected` on ChatGPT, `not protected` on the other site |
| POP-07 | **Reset to default** on the server field | Shows `Reset to default` and the field goes back to `https://aidlp-console.vercel.app`. **Set it back to localhost:3000 before continuing** |

---

## 3. Prompt gate on ChatGPT

Console line on page load: `[AI-DLP] gate active on ChatGPT (chatgpt.com)`.
The floating dock (shield logo plus grip) appears near the bottom-right corner.

| ID | Steps | Expected |
| --- | --- | --- |
| PRM-01 | Type `Summarise the rivers of India in 3 bullets` → Enter | Pill shows `Checking prompt…` briefly; the message sends; nothing is recorded as a finding |
| PRM-02 | Type `my PAN is ABCPE1234F please check` and **pause for 2 s** without pressing Enter | The rolling scan removes `ABCPE1234F` from the box; pill `… — your prompt was edited`. Nothing is sent |
| PRM-03 | Type `my PAN is ABCPE1234F please check` and press **Enter straight away** | Not sent. The PAN disappears; pill `Not sent — … Press Enter to send the cleaned prompt.`; shield ring turns red |
| PRM-04 | Continue PRM-03 → press Enter again | The cleaned prompt `my PAN is  please check` sends |
| PRM-05 | Type `mail priya.sharma@example.com or call 98765-43210` → Enter → Enter | First Enter removes both values and holds; second Enter sends the cleaned text |
| PRM-06 | Type `card 4111 1111 1111 1111 exp 12/29` → Enter | Not sent: `Not sent — 1× CreditCard blocked…`. Documented: the text is left as typed and stays blocked until you delete the number. **Currently** the number is sometimes removed from the box for you, and the second Enter sends `card  exp 12/29` (K-9). The card number must never reach the chat |
| PRM-07 | Repeat PRM-06 with `aadhaar 2345 6789 0124` and with `wire to GB82WEST12345698765432` | Both blocked the same way (pol-national-id, pol-bank-account) |
| PRM-08 | Type `server 10.20.30.40 is down` → Enter | **Sends unchanged**; pill `Sent — 1× IPv4` (warn) |
| PRM-09 | Type `branch code HDFC0001234` → Enter | Sends unchanged with a warn pill (IFSC) |
| PRM-10 | Type `PAN ABCPE1234F from host 10.20.30.40` → Enter → Enter | PAN removed and send held; the IP stays; second Enter sends `PAN  from host 10.20.30.40` |
| PRM-11 | Type `PAN ABCPE1234F card 4111 1111 1111 1111` → Enter | Block wins: not sent. Pressing Enter again stays blocked until the card number is deleted |
| PRM-12 | Click the **send button** with the mouse instead of Enter (use the PRM-03 text) | Same as PRM-03: the click is swallowed, the PAN removed and the prompt held; a second click sends the cleaned text. (Before the K-8 fix the same click sent it straight away) |
| PRM-13 | Paste (Ctrl+V) `my PAN is ABCPE1234F` from Notepad | The PAN is removed after the paste, even if you do not type anything else |
| PRM-14 | Type a line → **Shift+Enter** → type a second line | A newline only; nothing is gated or sent |
| PRM-15 | DevTools → Network, filter `3000` → do PRM-03 | **No** request to the server carries the prompt text. Only `/api/history` is posted, and it holds counts and categories, never `ABCPE1234F` |

---

## 4. File uploads — engine: DLP server (API)

Popup → **Scan files with** → **DLP server (API)**. Attach files with ChatGPT's
**+** / paperclip button unless the case says otherwise.

| ID | Steps | Expected |
| --- | --- | --- |
| API-01 | Attach `clean-notes.txt` | Short pause, then the file appears in the composer. The server log prints `scanned=true, danger=false, reason=clean` |
| API-02 | Attach `customer-pii.txt` | **Uploaded as-is.** The server engine checks for viruses only and does not redact PII. That is the main difference from §5 |
| API-03 | Attach `installer.exe` | Never appears. Pill `Upload blocked: installer.exe — file type not allowed (Malicious file upload)`. The extension stops it by name before anything is uploaded |
| API-04 | Attach `cleanup.ps1` | Blocked the same way |
| API-05 | Attach `app-script.js` | Accepted: source files are allowed on purpose |
| API-06 | **Drag and drop** `installer.exe` onto the chat | Nothing attaches **and ChatGPT's "drop files here" overlay closes** |
| API-07 | EICAR: `python testing/make-fixtures.py --eicar` → attach `fixtures/eicar.txt` | Windows Defender will probably remove the file as it is written. If it survives, the upload is blocked with `Upload blocked: eicar.txt — not sent`. `verify.js` API-07 covers the server side without a file: HTTP 400, reason `blocked-by-os-av` |
| API-08 | Attach `large-25mb.txt` | **Known issue K-1**: the server answers HTTP 500 instead of a clear "too large" error, the extension counts the scan as failed, and with the default fail-open setting the file goes in with `Uploaded without a scan (…)` |
| API-09 | Paste a screenshot (Win+Shift+S, then Ctrl+V in the composer) | Held, scanned by the server and handed back. An image is AV-clean, so it attaches |

---

## 5. File uploads — engine: Local host (Rust exe)

Popup → **Scan files with** → **Local host (Rust exe)**. Defaults: Redaction
mode **mask**, "When an upload contains sensitive data" **upload the sanitized copy**.

| ID | Steps | Expected (host result verified by verify.js NAT-xx) |
| --- | --- | --- |
| NAT-01 | Attach `clean-notes.txt` | Attaches unchanged: `supported, 0 redactions` |
| NAT-02 | Attach `customer-pii.txt` | A **sanitized copy** attaches in its place (8 redactions); pill `Uploaded a sanitized copy — …`. Open the chip or download it: values are `****`, the PAN is gone |
| NAT-03 | Attach `customer-pii.csv`, then `customer-pii.json` | Sanitized copies (8 and 3 redactions) |
| NAT-04 | Attach `customer-pii.docx` | Sanitized copy (8 redactions). Run POP-SAN-01 on the same file and open the copy in Word to confirm |
| NAT-05 | Attach `customer-pii.xlsx` | Sanitized copy (3 redactions: PAN, email, card) |
| NAT-06 | Attach `customer-pii.pdf` | Sanitized copy (8 redactions). Host note: `PDF text-layer redaction verified by re-scan` |
| NAT-07 | Attach `mixed-archive.zip` | Sanitized zip; the text entry is masked and `images/logo.png` is listed as **left as-is**. You are told which entry was not inspected |
| NAT-08 | Attach `screenshot.png` | The host **refuses** it (`Cannot safely sanitize '.png'`). It is not treated as clean: it becomes an unscannable file, and with the default `onUnscannable: allow` it goes in with `Uploaded without a scan (…)` |
| NAT-09 | Attach `legacy-report.doc` | Refused the same way as NAT-08 |
| NAT-10 | Attach `large-25mb.txt` | Sanitized (1 redaction: the PAN on the last line). The host cap is 500 MB, so the 20 MB server limit does not apply here |
| NAT-11 | Redaction mode → **label**, attach `customer-pii.txt` | Values become labels: `PAN: [PAN]` |
| NAT-12 | Mode → **hash** | `PAN: [PAN:608dbbb2aa0e9152]`. The same value always gets the same hash |
| NAT-13 | Mode → **remove** | `PAN: ` (value deleted); history records a **redaction**, not a replacement |
| NAT-14 | Mode back to **mask**. "When an upload contains sensitive data" → **block the upload**, attach `customer-pii.txt` | Not attached; `Upload blocked: sensitive data in customer-pii.txt` |
| NAT-15 | Same setting → **upload the original and warn me** | The **original** attaches; pill `Uploaded with …` names what was in it |
| NAT-16 | Set back to **upload the sanitized copy**. Tick **Pass unsupported files through unchanged**, attach `screenshot.png` | It attaches, but is treated as **unscanned**, not clean. Untick the box afterwards |
| NAT-17 | Tick **Refuse a whole archive if any entry cannot be scanned**, attach `mixed-archive.zip` | The whole zip is refused because of `logo.png`. Untick afterwards |
| NAT-18 | DevTools → Network during NAT-02 | **No** request to `:3000/api/file`. The bytes never leave the machine |

### 5.1 Popup "Sanitize a file" panel

| ID | Steps | Expected |
| --- | --- | --- |
| POP-SAN-01 | Popup → Sanitize a file → pick `customer-pii.docx` → **Sanitize & save** | `Queued — running in the background`; `sanitized-customer-pii.docx` lands in Downloads and opens in Word with masked values |
| POP-SAN-02 | Start POP-SAN-01 with `large-25mb.txt` and close the popup at once | The job keeps running (it lives in the service worker); `sanitized-large-25mb.txt` still arrives |
| POP-SAN-03 | **Clear finished** | Finished jobs disappear from the list |

---

## 6. Floating console (dock)

| ID | Steps | Expected |
| --- | --- | --- |
| CON-01 | Click the shield logo | Expands to show 🕘 history and 🛡 policies icons |
| CON-02 | 🕘 Action history after §3 | Newest first. Each row: type (`redaction` / `block` / …), ChatGPT, trigger, time, status, `1× PAN`, policy name. **No row shows a matched value** |
| CON-03 | Click a history row | Detail: absolute time, trigger, policy, sent yes/no, every finding |
| CON-04 | 🛡 Applied policies | 10 policies grouped by category (Financial, Identity, Personal data, Infrastructure, Files, Under review); "Loose numeric and code patterns" shows inactive. Footer shows version `3` and the fetch time |
| CON-05 | Click a policy | Description, category, status, action, id, detectors |
| CON-06 | Red dot | Appears after a block, redact or warn; clears when you open history; stays cleared after a page reload. A clean prompt does not raise it |
| CON-07 | Click anywhere on the page, or press Escape | The panel closes |
| CON-08 | Drag by the **dotted grip** to the top-left corner, then open history | The panel opens down and to the right, inside the window. Dragging the logo itself does nothing |
| CON-09 | Reload the page | The dock comes back where you left it |
| CON-10 | Resize the window narrow | The dock re-anchors and stays visible |
| CON-11 | Start the server with `AIDLP_ADMIN_USER=admin AIDLP_ADMIN_PASS=<pass> AIDLP_SESSION_SECRET=<random>`. Open `http://127.0.0.1:3000/admin/#/audit`: the console shows the sign-in screen (`#/login?next=%2Faudit`). Sign in → the audit log opens, the sidebar shows **Signed in as admin** and **Sign out**. From a shell: `curl -X POST -H 'Content-Type: application/json' -d '{"username":"admin","password":"<pass>"}' http://127.0.0.1:3000/api/admin/login`, then `curl -H 'x-aidlp-admin-token: <token>' 'http://127.0.0.1:3000/api/history?includeClean=1'`. Without the header the server answers 401; with the raw password as the header, 401; `POST /api/admin/logout` with the header, then the same token answers 401 | Entries for your actions, with categories and counts only. Search the output for `ABCPE1234F`: **not present**. Sign out in the console returns to the sign-in screen |

---

## 7. Roles and policy administration

> Policy changes are saved on the server **for everyone**. Restore each one at
> the end of its case.

| ID | Steps | Expected |
| --- | --- | --- |
| ROLE-01 | Popup → Role **Employee** → open 🛡 policies | Read-only: no switches |
| ROLE-02 | Role **Admin** → 🛡 policies | Each policy has an on/off switch |
| ROLE-03 | Admin: switch **Tax identifiers** off → back on ChatGPT type `my PAN is ABCPE1234F` → Enter | **Sends unchanged** (the host still finds the PAN but reports it under `allowedByPolicy`). `curl /api/policies` shows `pol-tax-id` `inactive` and the version bumped to 4; `ai-dlp-server/logs/policy-overrides.json` is created |
| ROLE-04 | Switch **Tax identifiers** back on → repeat ROLE-03 | PAN redacted again |
| ROLE-05 | Admin: switch **Malicious file upload** off → API engine → attach `installer.exe` | Accepted (the policy no longer blocks); the server logs that it was allowed. Switch it back on |
| ROLE-06 | Stop the server → Admin toggles any policy | The switch flips, then **rolls back** with an error. Restart the server |
| ROLE-07 | With the server running with admin credentials (CON-11), `curl -X PATCH -H "Content-Type: application/json" -d "{\"status\":\"inactive\"}" http://127.0.0.1:3000/api/policies/pol-tax-id`. Then restart without `AIDLP_SESSION_SECRET` and repeat, and try `POST /api/admin/login` | First: HTTP 401 `Admin sign-in required` (`adminTokenRequired: true`); adding `-H "x-aidlp-admin-token: <session token>"` succeeds, set the status back to `active` the same way. The popup's admin sign-in sends that header, so its toggles work once signed in. Without the session secret: login and the PATCH answer **503** (fail closed, no default password). Six wrong passwords in a row from one IP: the sixth answers **429** with `Retry-After` |

---

## 8. Failure modes (fail-open defaults)

| ID | Steps | Expected |
| --- | --- | --- |
| FAIL-01 | Stop the DLP server → reload ChatGPT → type `my PAN is ABCPE1234F` → Enter | **PAN is still removed**: prompts are scanned locally. 🛡 policies says `Policies unavailable` and that built-in defaults are enforced; history shows the amber `Earlier history unavailable` bar |
| FAIL-02 | Server still down, engine API, attach `clean-notes.txt` | After the wait: `Uploaded without a scan (…)` (fail-open) |
| FAIL-03 | Server still down, engine Local host, attach `customer-pii.txt` | Still sanitized: the local engine does not need the server |
| FAIL-04 | Restart the server. Popup → **Native messaging host name** → `com.aidlp.missing` → type `my PAN is ABCPE1234F` → Enter | The scan fails and fail-open sends it: `Sent without a completed scan (scan-failed)`. DevTools Network shows **no** request carrying the prompt. **Set the name back to `com.aidlp.regex_ocr`** |
| FAIL-05 | Same broken host name, engine Local host, attach `customer-pii.txt` | Upload is unscanned (fail-open), and the file is **not** silently sent to the server instead |
| FAIL-06 | Stop clamd (close its window or end `clamd.exe` in Task Manager) → engine API → attach `clean-notes.txt` | Server logs `ClamAV exited with 2 — treating as unscanned`; the upload goes in `Uploaded without a scan (clamscan-error)`. Start clamd again |
| FAIL-07 | Rename `aidlp-sanitizer\target\release\patterns.json` to `.bak` → close all Chrome windows → reopen → PRM-03 | The host fails the scan (look in `aidlp-host.log`); fail-open decides. **Rename it back** and restart Chrome |

---

## 9. Privacy checks

| ID | Steps | Expected |
| --- | --- | --- |
| PRIV-01 | After §3 and §5, open `aidlp-sanitizer\target\release\aidlp-host.log` | Lines like `chars=… removed=… warned=…` and `sanitized id=… redactions=…`. **No** prompt text and no `ABCPE1234F` / `priya.sharma@example.com` |
| PRIV-02 | `ai-dlp-server/logs/history.json` | Categories and counts only |
| PRIV-03 | DevTools → Application → Extension storage (`aidlp_history`) | Categories and counts only, no matched values |
| PRIV-04 | PRM-15 and NAT-18 together | Prompt text and local-engine file bytes never appear in network traffic |

---

## 10. Other sites (adapters not yet verified)

Run PRM-01, PRM-03/04, PRM-08 and API-03 on each site. Record what works.
If the composer is not found, paste `ai-dlp-capture/test/inspect-page.js` into
the site's console and note what it prints.

| ID | Site | Notes |
| --- | --- | --- |
| SITE-01 | claude.ai | ProseMirror composer |
| SITE-02 | gemini.google.com | Quill editor |
| SITE-03 | copilot.microsoft.com / m365.cloud.microsoft | Detects and blocks, but redaction is known not to stick in the M365 editor. Expect `Sensitive data could not be removed automatically — please clear the box` |
| SITE-04 | chat.deepseek.com | textarea |
| SITE-05 | grok.com | textarea |

---

## 11. Optional: standalone sanitizer extension

`chrome://extensions` → Load unpacked → `aidlp-sanitizer/extension` (id
`bbaobfolcplfehhmbkhnpfabkaojdobg`, already allowed by the host manifest).

| ID | Steps | Expected |
| --- | --- | --- |
| SAN-01 | Its popup → pick `customer-pii.txt` → sanitize | `sanitized-customer-pii.txt` saved with masked values |
| SAN-02 | Same with `screenshot.png` | Refused with the "Cannot safely sanitize" message, not a silent copy |

(`aidlp-file-scanner` needs its own host, `com.aidlp.dlp.scanner`, which is not
registered on this machine. Set it up from `SETUP.md` §7 before testing it.)

---

## 12. Cleanup after a run

- Popup: server `http://localhost:3000`, host name `com.aidlp.regex_ocr`, engine
  and options back to what you want, role Employee.
- `curl http://127.0.0.1:3000/api/policies`: everything `active` except
  `pol-loose-numeric`. If not, delete `ai-dlp-server/logs/policy-overrides.json`
  and restart the server (version goes back to 3).
- Delete `testing/fixtures/eicar.txt` if Defender left it.

---

## 13. Known issues found while preparing these cases

| # | Issue | Where |
| --- | --- | --- |
| K-1 | An upload over the server's 20 MB limit returns a bare HTTP 500 (the multer limit error is not handled). The extension then fails open and uploads the file unscanned. It should be a 413 with a clear reason, and arguably fail closed | `ai-dlp-server/server.js` upload limits (line ~337) and `/api/file` |
| K-2 | The extension's server-path cap `MAX_FILE_BYTES` is 1000 MB, but the server accepts 20 MB, so files from 20 MB to 1000 MB are uploaded only to be refused. The README still says 10 MB | `ai-dlp-capture/content.js:50` |
| K-3 | `npm test` fails: `capture-test.js` has 2 failures expecting the old 10 MB cap; `api-base-test.js` has 2 expecting the old default server URL; `replace-action-test.js` crashes because it looks for `../server` (now `ai-dlp-server`). All three predate this branch's changes | `ai-dlp-capture/test/` |
| K-4 | The README says the popup gains an admin-token field when the server needs one; this branch's popup has none (the worker only reads `aidlp_admin_token` from storage) | `ai-dlp-capture/popup.html` / `popup.js` |
| K-5 | The Aadhaar test value starts with a digit in 2–9 and passes the Verhoeff checksum. Use the shipped patterns file to exercise checksum validation | `aidlp-sanitizer/target/release/patterns.json` |
| K-6 | `SETUP-CLAMAV.md`, referenced by the server's startup message and the README, does not exist | `ai-dlp-server/` |
| K-7 | clamd and the server run only while their console windows are open; nothing starts them after a reboot | local setup |
| K-8 | **Fixed.** ~~Clicking Send with a redactable value sends the cleaned prompt straight away~~, with no second press to review it (Enter correctly holds). One press fires pointerdown, mousedown and click; the gate drops the extras only while a scan is still running. The local host answers in milliseconds, so the gate has finished before `click` arrives, and `click` opens a new gate on the cleaned text and sends it. No value leaked; the review step was skipped. Fixed by gating once per physical press (`pressGatedAt` in `onSendPointer`); covered by `capture-test.js` "late click" cases and browser run PRM-12b | `ai-dlp-capture/content.js` `onSendPointer` / `gateSubmit` (~line 424) |
| K-9 | **`block` can edit the prompt like `redact`.** After every scan the worker sends `REDACT_TEXT` with the host's `removedValues`, and those include block values. So a blocked card number is sometimes deleted from the box, and the second Enter then sends the rest ("card  exp 12/29"). The README says block leaves the text for the user to fix. It is timing-dependent: browser run PRM-06b failed once in three runs. No value leaks (PRM-06a, PRM-11 pass) | `ai-dlp-capture/background.js:514` |
