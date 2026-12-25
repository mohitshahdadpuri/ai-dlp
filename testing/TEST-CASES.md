# AI DLP — end-to-end dev test cases

Covers the `ai-dlp-capture` extension, the local
native host `AIDLPAssist.exe` (`com.aidlp.regex_ocr`), the `ai-dlp-server` API.
Every **Expected** result was checked against the real host and
server by `testing/verify.js`, except the browser-only behaviour
(pills, console, popup), which comes from the code and still needs your eyes.

Mark each case ✅ / ❌ as you go. When one fails, run `node testing/verify.js`
first: if that passes, the problem is in the extension, not the back end.

---

## 0. Before you start

### 0.1 What must be running

| Component | How to check | Start it if it is not |
| --- | --- | --- |
| DLP server | http://127.0.0.1:3000/health → `"status":"OK"` and `"scanner":{"available":false,...}` (the server checks file names only) | Set `AIDLP_INGEST_TOKEN` (the audit key, any long random value) and the admin variables from CON-11, then `cd ai-dlp-server && node server.js` |
| Native host | Chrome starts it on demand. Registry key `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.aidlp.regex_ocr` points at `aidlp-sanitizer\target\release\com.aidlp.regex_ocr.json` | `aidlp-sanitizer\install\install-windows.ps1 -ExtensionId cmhgjnhpgnphoaocgmaknbbjmcehbjme,bbaobfolcplfehhmbkhnpfabkaojdobg` |
| Local AI models | The shipped engine is `tiered`: `models\gliner\` (GLiNER) and `.fastembed_cache\` (MiniLM) must sit beside `AIDLPAssist.exe`. The Windows installer ships both. If either is missing, prompts are **held** with `AI check unavailable` | Build with the installer scripts, or copy the models next to the exe (see `aidlp-sanitizer/README.md`) |

### 0.2 One-time browser setup

1. `chrome://extensions` → Developer mode → **Load unpacked** → `ai-dlp-capture`.
   The id must be `cmhgjnhpgnphoaocgmaknbbjmcehbjme` (pinned by the manifest key).
2. **Close every Chrome window** and reopen, so Chrome reads the host registration.
3. Toolbar → **AI DLP** popup → **DLP server**: change it to `http://localhost:3000`.
   A fresh install points at the hosted demo server `https://aidlp-console.vercel.app`, not this machine.
   In the same popup, enter the server's `AIDLP_INGEST_TOKEN` as the **Audit key**.
   Without it the server refuses history events and each browser keeps its
   history locally.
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
| Password | `password=S3cr3tPass` | pol-secrets-keys | **block** |
| AWS access key id | `AKIAZ7Q3X9W2K4M8P6R1` | pol-secrets-keys | **block** |

What the actions mean for a prompt: **redact** takes the value out of the text
and holds the send once; **block** holds the send and leaves the text alone for
you to fix; **warn** sends the text unchanged and tells you.

---

## 1. Automated checks (run first, ~1 min)

| ID | Command | Expected |
| --- | --- | --- |
| AUTO-01 | `node testing/verify.js` | `0 failed`. It checks the server, the host's prompt scanning, file sanitizing in all four modes and the server's file-name check, using the same messages the extension sends |
| AUTO-02 | `node ai-dlp-capture/test/host-text-e2e.js` | `all checks passed`, ending with "the host log contains neither the prompt nor any matched value" |
| AUTO-03 | `cd ai-dlp-capture && npm run test:ui` | `90 passed, 0 failed` |
| AUTO-04 | `cd ai-dlp-capture && node test/native-host-test.js && node test/native-text-test.js` | Each ends with `all checks passed` |
| AUTO-05 | `cd ai-dlp-capture && npm test` | Every suite passes, including `llm-fail-closed-test.js`. CI runs the same suites, plus the server and Rust host tests, on every pull request that changes code |
| AUTO-06 | `cd testing/browser-e2e && npm install` (once), then `node run.js --pace 10` | Opens Chrome in a visible window with a throwaway profile and runs every browser case against a local chat harness at `https://aidlp-harness.test:8443`. The harness is added as a policy site; prompts go through the real host, files through the real host and server. A "Now testing" card shows each case's expected result and current step; the side panel lists PASS/FAIL. Prompt cases use a regex-only host plus one Ollama host for the `PRM-LLM` cases; they do not exercise the shipped `tiered` engine (see §3.1 for that). Expected: the closing summary shows `0 failed`. Its case IDs are its own: see §14 for how they map to this file. Options: `--pace <s>` (minimum seconds per case), `--type-delay <ms>`, `--fast`, `--close`, `--window WxH` |

---

## 2. Popup and connectivity

| ID | Steps | Expected |
| --- | --- | --- |
| POP-01 | Popup → **DLP server** field → **Test connection** | `Connected — but no virus scanner`. The server checks upload names only; file contents are scanned by the local host |
| POP-02 | Type `not a url` in the server field and leave it | `Not a valid http(s) URL`; the old value stays in force |
| POP-03 | Set `http://localhost:3999` → Test connection | `Cannot reach it: Failed to fetch` (or `Cannot reach it: timed out` if the port hangs). The field keeps the new value, so prompts are still scanned on the PC and policies behave as in FAIL-01. Set it back to `http://localhost:3000` |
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
| PRM-06 | Type `card 4111 1111 1111 1111 exp 12/29` → Enter | Not sent: `Not sent — 1× CreditCard blocked…`. The text is left exactly as typed (block holds, it does not edit) and stays blocked until you delete the number; a second Enter is blocked again. The card number must never reach the chat |
| PRM-07 | Repeat PRM-06 with `aadhaar 2345 6789 0124` and with `wire to GB82WEST12345698765432` | Both blocked the same way (pol-national-id, pol-bank-account) |
| PRM-08 | Type `server 10.20.30.40 is down` → Enter | **Sends unchanged**; pill `Sent — 1× IPv4` (warn) |
| PRM-09 | Type `branch code HDFC0001234` → Enter | Sends unchanged with a warn pill (IFSC) |
| PRM-10 | Type `PAN ABCPE1234F from host 10.20.30.40` → Enter → Enter | PAN removed and send held; the IP stays; second Enter sends `PAN  from host 10.20.30.40` |
| PRM-11 | Type `PAN ABCPE1234F card 4111 1111 1111 1111` → Enter | Block wins: not sent. Pressing Enter again stays blocked until the card number is deleted |
| PRM-12 | Click the **send button** with the mouse instead of Enter (use the PRM-03 text) | Same as PRM-03: the click is swallowed, the PAN removed and the prompt held; a second click sends the cleaned text. (Before the K-8 fix the same click sent it straight away) |
| PRM-13 | Paste (Ctrl+V) `my PAN is ABCPE1234F` from Notepad | The PAN is removed after the paste, even if you do not type anything else |
| PRM-14 | Type a line → **Shift+Enter** → type a second line | A newline only; nothing is gated or sent |
| PRM-15 | DevTools → Network, filter `3000` → do PRM-03 | **No** request to the server carries the prompt text. Only `/api/history` is posted (with the `x-aidlp-ingest-token` header), and it holds counts and categories, never `ABCPE1234F` |

### 3.1 Secrets and detection accuracy

| ID | Steps | Expected |
| --- | --- | --- |
| SEC-01 | Type `password=S3cr3tPass` → Enter | Not sent: blocked by **API keys, tokens & private keys** (`Password`). Only the value is the finding; `password=` is not |
| SEC-02 | Type `my aws key is AKIAZ7Q3X9W2K4M8P6R1` → Enter | Not sent: blocked (`ApiKey`) |
| SEC-03 | Type `postgres://admin:S3cr3tPass@db.internal:5432/prod` → Enter | Not sent: the password inside the connection string is found (`Password`) |
| SEC-04 | Paste a JWT, for example the sample token from jwt.io (`eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.…`) → Enter | Not sent: blocked (`JWT`) |
| SEC-05 | Type each of `Password: Required`, `api_key = API_KEY`, `password: process.env.DB_PASSWORD`, `-----BEGIN PUBLIC KEY-----` → Enter | Each **sends**: plain words, masks, variable names and public keys are not secrets |
| ACC-01 | Type `card 4111 1111 1111 1111 123` (card number followed by a CVV) → Enter | Not sent: the card is still found (`CreditCard`), even though the CVV follows it |
| ACC-02 | Type `card 4111 1111 1111 1112 12/27` → Enter | No card finding: the number fails the Luhn check, and so does every shorter span |
| ACC-03 | Engine `tiered`. Paste one unbroken string of several thousand characters (for example a long base64 blob), then ` my PAN is ABCPE1234F` → Enter | The PAN is removed as in PRM-03. The over-long word is skipped by the AI check; the prompt is **not** held as `AI check unavailable` |
| ACC-04 | Engine `tiered`. Remove `models\gliner` from beside the exe (rename it), restart Chrome, type `please email Ravi Kumar` → Enter | Not sent: `AI check unavailable`. The host log has a missing-model warning. **Rename the folder back** and restart Chrome |
| ACC-05 | Type `two passports, ref A1234567` → Enter, then `passport A1234567` → Enter | First prompt: no `Passport` finding, because the required keyword `passport` only counts as a whole word and `passports` is not one. Second prompt: not sent, blocked by **National identity numbers** (`Passport`) |
| SEC-06 | Paste a made-up private key: `-----BEGIN RSA PRIVATE KEY-----`, a newline, `MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn0ygWyF8PbnGy0AHB7`, a newline, `-----END RSA PRIVATE KEY-----` → Enter | Not sent: blocked by **API keys, tokens & private keys** (`PrivateKey`) |
| SEC-07 | Type `Authorization: Bearer Zm9vYmFyOjEyMzQ1Njc4OTBhYmNkZWZnaA` → Enter | Not sent: blocked (`ApiKey`). Only the token is the finding, not the word `Bearer` |
| FAIL-08 | Engine `tiered`. Paste more than 20,000 characters of ordinary words (not one unbroken string), then ` please email Ravi Kumar` → Enter | Not sent: `AI check unavailable`. A prompt over `detector.ner.maxInputChars` (20,000) is not run through the AI check and counts as a timeout, so it is held |
| FAIL-09 | Engine `tiered`. Rename `.fastembed_cache` beside the exe, restart Chrome, type `please email Ravi Kumar` → Enter | Not sent: `AI check unavailable`, as in ACC-04. A missing MiniLM model fails the check too. **Rename it back** and restart Chrome |

Already covered by unit tests, so no manual case is needed: an AI check slower than `detector.ner.timeoutMs` reports a timeout and is held (`aidlp-sanitizer/src/detector.rs`, `ai-dlp-capture/test/llm-fail-closed-test.js`), and `failOpen: true` lets a failed scan send (`llm-fail-closed-test.js`).

---

## 4. File uploads — engine: DLP server (API)

Popup → **Scan files with** → **DLP server (API)**. Attach files with ChatGPT's
**+** / paperclip button unless the case says otherwise.

| ID | Steps | Expected |
| --- | --- | --- |
| API-01 | Attach `clean-notes.txt` | Treated as an unscannable file: the server checks the name only and answers `scanned: false`, so the `onUnscannable` setting decides (default: `Uploaded without a scan (no-content-scan)`) |
| API-02 | Attach `customer-pii.txt` | **Uploaded as-is**, the same as API-01. The server engine does not read file contents. That is the main difference from §5 |
| API-03 | Attach `installer.exe` | Never appears. Pill `Upload blocked: installer.exe — file type not allowed (Malicious file upload)`. The extension stops it by name before anything is uploaded |
| API-04 | Attach `cleanup.ps1` | Blocked the same way |
| API-05 | Attach `app-script.js` | Accepted: source files are allowed on purpose |
| API-06 | **Drag and drop** `installer.exe` onto the chat | Nothing attaches **and ChatGPT's "drop files here" overlay closes** |
| API-08 | Attach `large-25mb.txt` | Not uploaded to the server: the extension stops at the server's 20 MB first, and the file is handled as unscannable. With the default `onUnscannable: allow` it goes in with `Uploaded without a scan (too large for the DLP server (25.0 MB > 20.0 MB))`. `curl -F file=@large-25mb.txt http://127.0.0.1:3000/api/file` answers **413** with `reason: too-large` |
| API-09 | Paste a screenshot (Win+Shift+S, then Ctrl+V in the composer) | Held, name-checked by the server and handed back as unscanned, so `onUnscannable` decides |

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
| NAT-07 | Attach `mixed-archive.zip` | Sanitized zip; the text entry is masked. The pill reads `Uploaded a sanitized copy — …` and ends with `left as-is: images/logo.png`, so you are told which entry was not inspected. History shows a `Skipped file` warning |
| NAT-08 | Attach `screenshot.png` (it has no readable text) | **Blocked**: `Upload blocked: could not scan (…)`. On supported sites every PNG or JPEG goes through image protection (OCR, then a masked `<name>-sanitized.png`), and an image with no readable text is blocked whatever `onUnscannable` says. See §5.2 |
| NAT-09 | Attach `legacy-report.doc` | The host **refuses** it (`Cannot safely sanitize '.doc'`). It is not treated as clean: it becomes an unscannable file, and with the default `onUnscannable: allow` it goes in with `Uploaded without a scan (…)` |
| NAT-10 | Attach `large-25mb.txt` | Sanitized (1 redaction: the PAN on the last line). The host cap is 500 MB, so the 20 MB server limit does not apply here |
| NAT-11 | Redaction mode → **label**, attach `customer-pii.txt` | Values become labels: `PAN: [PAN]` |
| NAT-12 | Mode → **hash** | `PAN: [PAN:608dbbb2aa0e9152]`. The same value always gets the same hash |
| NAT-13 | Mode → **remove** | `PAN: ` (value deleted); history records a **redaction**, not a replacement |
| NAT-14 | Mode back to **mask**. "When an upload contains sensitive data" → **block the upload**, attach `customer-pii.txt` | Not attached; `Upload blocked: sensitive data in customer-pii.txt` |
| NAT-15 | Same setting → **upload the original and warn me** | The **original** attaches; pill `Uploaded with …` names what was in it |
| NAT-16 | Set back to **upload the sanitized copy**. Tick **Pass unsupported files through unchanged**, attach `legacy-report.doc` | It attaches, but as **unscanned**, not clean: `Uploaded without a scan (unscanned (…))`. Images do not use this setting (NAT-08). Untick the box afterwards |
| NAT-17 | Tick **Refuse a whole archive if any entry cannot be scanned**, attach `mixed-archive.zip` | The whole zip is refused because of `logo.png`. Untick afterwards |
| NAT-18 | DevTools → Network during NAT-02 | **No** request to `:3000/api/file`. The bytes never leave the machine |

### 5.2 Image uploads (image protection)

Needs a host whose **Recheck host** detail lists `image_ocr_v1`. Works with either file engine.

| ID | Steps | Expected |
| --- | --- | --- |
| IMG-01 | Take a screenshot of the text `priya.sharma@example.com` (Win+Shift+S), save it as `ocr-pii.png`, attach it | Only `ocr-pii-sanitized.png` attaches; the email address is covered by solid black pixels. Pill `Uploaded a sanitized copy — …` |
| IMG-02 | Attach a photo with no text in it | Blocked: `Upload blocked: could not scan (…)` |
| IMG-03 | Popup → **Native messaging host name** → `com.aidlp.missing`, attach `ocr-pii.png` | Blocked, even though `onUnscannable` is `allow`. **Set the host name back** |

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
| CON-02 | 🕘 Action history after §3 | Newest first. Each row: type (one of `block`, `redaction`, `replacement`, `detection` for a warn, `override` when you kept an original, or `allow`), ChatGPT, trigger, time, status, `1× PAN`, policy name. **No row shows a matched value** |
| CON-03 | Click a history row | Detail: absolute time, trigger, policy, sent yes/no, and every finding as `count× category` with its action. No matched value appears, including for `override` and `replacement` rows |
| CON-04 | 🛡 Applied policies | 20 policies grouped by category (Financial, Identity, Personal data, Infrastructure, Files, Medical / PHI, Engineering & Security, Corporate IP, Legal & Compliance, Under review); "Loose numeric and code patterns" shows inactive. Footer shows the fetch time and the same `version` that `curl http://127.0.0.1:3000/api/policies` returns (`4` on a fresh server; each policy change adds one) |
| CON-05 | Click a policy | Description, category, status, action, id, detectors |
| CON-06 | Red dot | Appears after a block, redact or warn; clears when you open history; stays cleared after a page reload. A clean prompt does not raise it |
| CON-07 | Click anywhere on the page, or press Escape | The panel closes |
| CON-08 | Drag by the **dotted grip** to the top-left corner, then open history | The panel opens down and to the right, inside the window. Dragging the logo itself does nothing |
| CON-09 | Reload the page | The dock comes back where you left it |
| CON-10 | Resize the window narrow | The dock re-anchors and stays visible |
| CON-11 | Start the server with `AIDLP_ADMIN_USER=admin AIDLP_ADMIN_PASS=<pass> AIDLP_SESSION_SECRET=<random>`. Open `http://127.0.0.1:3000/admin/#/audit`: the console shows the sign-in screen (`#/login?next=%2Faudit`). Sign in → the audit log opens, the sidebar shows **Signed in as admin** and **Sign out**. From a shell: `curl -X POST -H 'Content-Type: application/json' -d '{"username":"admin","password":"<pass>"}' http://127.0.0.1:3000/api/admin/login`, then `curl -H 'x-aidlp-admin-token: <token>' 'http://127.0.0.1:3000/api/history?includeClean=1'`. Without the header the server answers 401; with the raw password as the header, 401; `POST /api/admin/logout` with the header, then the same token answers 401 | Entries for your actions, with categories and counts only. Search the output for `ABCPE1234F`: **not present**. Sign out in the console returns to the sign-in screen |

### 6.1 Keeping an original (override)

| ID | Steps | Expected |
| --- | --- | --- |
| OVR-01 | Type `my PAN is ABCPE1234F` → Enter. On the review card, choose to keep the original PAN | The card asks for a reason (Tax identifiers is `justify`). After you type one, the next Enter sends the PAN unchanged once. History shows an `override` row with the reason and no value |
| OVR-02 | Type `card 4111 1111 1111 1111` → Enter | The review card offers no way to keep it: Payment card numbers is `never` (`Required by policy`) |
| OVR-03 | Repeat OVR-01, then type the same PAN in a new prompt → Enter | Removed again: a kept original counts for one send only |
| OVR-04 | Type `Draft a leave email to my manager Ravi Kumar` and wait for the review card. Select all and delete, without sending | The card closes within a second. It also closes if you type or paste another prompt over the old one, or open another page of the site. It stays open while you only edit the same prompt |
| OVR-05 | Repeat OVR-04 but keep the original name first, then delete the prompt. Type `salary review for Ravi Kumar` → Enter | The name is replaced again and the prompt is held: what you kept counted for the deleted prompt only |

---

## 7. Roles and policy administration

> Policy changes are saved on the server **for everyone**. Restore each one at
> the end of its case.

| ID | Steps | Expected |
| --- | --- | --- |
| ROLE-01 | Popup → Role **Employee** → open 🛡 policies | Read-only: no switches |
| ROLE-02 | Role **Admin** → 🛡 policies | Each policy has an on/off switch |
| ROLE-03 | Admin: switch **Tax identifiers** off → back on ChatGPT type `my PAN is ABCPE1234F` → Enter | **Sends unchanged** (the host still finds the PAN but reports it under `allowedByPolicy`). `curl /api/policies` shows `pol-tax-id` `inactive` and the version bumped by one (4 to 5 on a fresh server); `ai-dlp-server/logs/policy-overrides.json` is created |
| ROLE-04 | Switch **Tax identifiers** back on → repeat ROLE-03 | PAN redacted again |
| ROLE-05 | Admin: switch **Malicious file upload** off → API engine → attach `installer.exe` | Accepted (the policy no longer blocks); the server logs that it was allowed. Switch it back on |
| ROLE-06 | Stop the server → Admin toggles any policy | The switch flips, then **rolls back** with an error. Restart the server |
| ROLE-07 | With the server running with admin credentials (CON-11), `curl -X PATCH -H "Content-Type: application/json" -d "{\"status\":\"inactive\"}" http://127.0.0.1:3000/api/policies/pol-tax-id`. Then restart without `AIDLP_SESSION_SECRET` and repeat, and try `POST /api/admin/login` | First: HTTP 401 `Admin sign-in required` (`adminTokenRequired: true`); adding `-H "x-aidlp-admin-token: <session token>"` succeeds, set the status back to `active` the same way. The popup's admin sign-in sends that header, so its toggles work once signed in. Without the session secret: login and the PATCH answer **503** (fail closed, no default password). Six wrong passwords in a row from one IP: the sixth answers **429** with `Retry-After` |

---

## 8. Failure modes

Prompts fail closed: a failed or timed-out scan follows the `failOpen` policy
setting, which is off by default, so the prompt is held. Uploads follow
`files.onUnscannable`, which is `allow` by default, so a file that could not
be scanned still goes in, marked as unscanned.

| ID | Steps | Expected |
| --- | --- | --- |
| FAIL-01 | Stop the DLP server → reload ChatGPT → type `my PAN is ABCPE1234F` → Enter | **PAN is still removed**: prompts are scanned locally. 🛡 policies says `Policies unavailable` and that built-in defaults are enforced; history shows the amber `Earlier history unavailable` bar |
| FAIL-02 | Server still down, engine API, attach `clean-notes.txt` | After the wait: `Uploaded without a scan (…)` (`onUnscannable: allow`) |
| FAIL-03 | Server still down, engine Local host, attach `customer-pii.txt` | Still sanitized: the local engine does not need the server |
| FAIL-04 | Restart the server. Popup → **Native messaging host name** → `com.aidlp.missing` → type `my PAN is ABCPE1234F` → Enter | The scan fails and the prompt is **held**: `Not sent — could not scan (…)`. Nothing reaches the chat, and DevTools Network shows **no** request carrying the prompt. **Set the name back to `com.aidlp.regex_ocr`** |
| FAIL-05 | Same broken host name, engine Local host, attach `customer-pii.txt` | Upload is unscanned (`onUnscannable: allow`), and the file is **not** silently sent to the server instead |
| FAIL-06 | Same broken host name, paste (Ctrl+V) `my PAN is ABCPE1234F` | The paste is not added: `Paste not added — it could not be scanned`. **Set the host name back** |
| FAIL-07 | Rename `aidlp-sanitizer\target\release\patterns.json` to `.bak` → close all Chrome windows → reopen → PRM-03 | The host fails the scan (look in `aidlp-host.log`), and the prompt is held. **Rename it back** and restart Chrome |

## 8.1 Audit key and policy privacy

| ID | Steps | Expected |
| --- | --- | --- |
| AUD-01 | Restart the server **without** `AIDLP_INGEST_TOKEN`, then `curl -X POST -H "Content-Type: application/json" -d "{\"type\":\"scan\"}" http://127.0.0.1:3000/api/history` | HTTP **503**, `Audit ingest is not configured on this server (set AIDLP_INGEST_TOKEN).` |
| AUD-02 | Restart **with** `AIDLP_INGEST_TOKEN`. Repeat the curl without a header, then with `-H "x-aidlp-ingest-token: <wrong value>"` | HTTP **401**, `Ingest token required`, both times |
| AUD-03 | Popup → clear the **Audit key** → do PRM-03 | The action shows in the dock's history (kept locally) but not in the admin console's audit log |
| AUD-04 | Enter the right **Audit key** → do PRM-03 again | The new action appears in the admin console's audit log, with categories and counts only |
| AUD-05 | `curl http://127.0.0.1:3000/api/policies` (no admin session) | Each policy has only `id`, `name`, `description`, `category`, `status`, `action`, `override`, `detectors` and, for AI rules, `custom`, `placeholder`, `llmPrompt`, `llmExamples`. No `updatedBy`, `defaults` or `versionUpdatedAt` |
| AUD-06 | Restart with `AIDLP_INGEST_TOKEN=<key1>,<key2>`. POST as in AUD-02 with each key; then `curl -H "x-aidlp-ingest-token: <key1>" http://127.0.0.1:3000/api/history` and the same with `-X DELETE` | Both keys are accepted for POST (key rotation). GET and DELETE with an audit key answer **401**: the key can add events but never read or clear them. Also covered by `ai-dlp-server` `npm test` |

---

## 9. Privacy checks

| ID | Steps | Expected |
| --- | --- | --- |
| PRIV-01 | After §3 and §5, open `aidlp-sanitizer\target\release\aidlp-host.log` | Lines like `chars=… removed=… warned=…` and `sanitized id=… redactions=…`. **No** prompt text and no `ABCPE1234F` / `priya.sharma@example.com` |
| PRIV-02 | `ai-dlp-server/logs/history.json` | Categories and counts only |
| PRIV-03 | DevTools → Application → Extension storage (`aidlp_history`) | Categories and counts only, no matched values |
| PRIV-04 | PRM-15 and NAT-18 together | Prompt text and local-engine file bytes never appear in network traffic |

---

## 10. Other supported sites

Run PRM-01, PRM-03/04, PRM-08 and API-03 on each site. A site **passes** when PRM-01 sends, PRM-03 holds with the PAN removed and PRM-04 sends the cleaned text, PRM-08 sends with a warn pill, and API-03 is blocked. Copilot (SITE-05) passes on PRM-08 and API-03 plus a blocked card number (PRM-06), because its editor can put redacted text back. Record anything else as a finding.
If the composer is not found, paste `ai-dlp-capture/test/inspect-page.js` into
the site's console and note what it prints.

| ID | Site | Notes |
| --- | --- | --- |
| SITE-01 | claude.ai | TipTap/ProseMirror composer |
| SITE-02 | gemini.google.com | Quill editor |
| SITE-03 | grok.com | TipTap composer |
| SITE-04 | chat.deepseek.com (not built in) | With no policy `sites` entry: the extension does nothing on the page. After adding `chat.deepseek.com` to the policy's sites list and reloading: the gate holds Enter and Send |
| SITE-05 | copilot.microsoft.com and Grok inside x.com (not built in) | Same as SITE-04: nothing happens until the host is added to the policy's sites list. On Copilot, redacted text may be put back by its editor, so only blocking is dependable |

The built-in sites are exactly ChatGPT (chatgpt.com, chat.openai.com), Claude
(claude.ai, claude.com), Gemini (gemini.google.com) and Grok (grok.com).

| ID | Steps | Expected |
| --- | --- | --- |
| SITE-06 | Open https://chat.openai.com and https://claude.com (each redirects to the main app) and run PRM-03 | The gate is active, as on chatgpt.com and claude.ai |
| SITE-07 | Admin console → the policy's sites list → add `{"host": "claude.ai", "composer": ["div[contenteditable=true]"], "sendButton": ["button[aria-label*=Send]"]}` → reload claude.ai → PRM-03 | The gate still works, using your selectors ahead of the built-in ones. Remove the entry afterwards |

---

## 11. Optional: standalone sanitizer extension

`chrome://extensions` → Load unpacked → `aidlp-sanitizer/extension` (id
`bbaobfolcplfehhmbkhnpfabkaojdobg`, already allowed by the host manifest).

| ID | Steps | Expected |
| --- | --- | --- |
| SAN-01 | Its popup → pick `customer-pii.txt` → sanitize | `sanitized-customer-pii.txt` saved with masked values |
| SAN-02 | Same with `screenshot.png` | Refused with the "Cannot safely sanitize" message, not a silent copy |

---

## 12. Cleanup after a run

- Popup: server `http://localhost:3000`, host name `com.aidlp.regex_ocr`, engine
  and options back to what you want, role Employee.
- `curl http://127.0.0.1:3000/api/policies`: everything `active` except
  `pol-loose-numeric`. If not, delete `ai-dlp-server/logs/policy-overrides.json`
  and restart the server (version goes back to 4).
- Delete `testing/fixtures/eicar.txt` if Defender left it.

---

## 13. Known issues found while preparing these cases

| # | Issue | Where |
| --- | --- | --- |
| K-1 | **Fixed.** ~~An upload over the server's 20 MB limit returns a bare HTTP 500~~. It now answers 413 with `reason: too-large` and is never reported as clean; covered by `ai-dlp-server` `npm test` | `ai-dlp-server/server.js` `uploadSingle` |
| K-2 | **Fixed.** ~~The extension's server-path cap `MAX_FILE_BYTES` is 1000 MB~~. It is now 20 MB, the same as the server; covered by `capture-test.js` "cap:" cases | `ai-dlp-capture/content.js` `MAX_FILE_BYTES` |
| K-3 | **Fixed.** ~~`api-base-test.js` expects the old default server URL and fails on `importScripts`~~. `npm test` now passes and runs in CI. `replace-action-test.js` was removed along with `/api/text` | `ai-dlp-capture/test/` |
| K-5 | The Aadhaar test value starts with a digit in 2–9 and passes the Verhoeff checksum. Use the shipped patterns file to exercise checksum validation | `aidlp-sanitizer/target/release/patterns.json` |
| K-7 | The server runs only while its console window is open; nothing starts it after a reboot | local setup |
| K-8 | **Fixed.** ~~Clicking Send with a redactable value sends the cleaned prompt straight away~~, with no second press to review it (Enter correctly holds). One press fires pointerdown, mousedown and click; the gate drops the extras only while a scan is still running. The local host answers in milliseconds, so the gate has finished before `click` arrives, and `click` opens a new gate on the cleaned text and sends it. No value leaked; the review step was skipped. Fixed by gating once per physical press (`pressGatedAt` in `onSendPointer`); covered by `capture-test.js` "late click" cases and browser run PRM-12b | `ai-dlp-capture/content.js` `onSendPointer` / `gateSubmit` (~line 424) |
| K-9 | **Fixed.** ~~**`block` can edit the prompt like `redact`.**~~ The page no longer strips values whose policy is `block`; covered by `capture-test.js` "K-9" cases. Original report: after every scan the worker sends `REDACT_TEXT` with the host's `removedValues`, and those include block values. So a blocked card number is sometimes deleted from the box, and the second Enter then sends the rest ("card  exp 12/29"). The README says block leaves the text for the user to fix. It is timing-dependent: browser run PRM-06b failed once in three runs. No value leaks (PRM-06a, PRM-11 pass) | `ai-dlp-capture/background.js:514` |

---

## 14. Case IDs in the automated suites

The automated suites number some cases on their own, so the same ID can mean
different things. Go by this table.

| ID in this file | `testing/verify.js` | `testing/browser-e2e/run.js` |
| --- | --- | --- |
| NAT-07 (archive with an image) | NAT-08 | not covered |
| NAT-08 (image with no readable text) | not covered | NAT-08 |
| IMG-01 (image masked) | not covered | IMG-native, IMG-api |
| IMG-03 (host missing, image blocked) | not covered | IMG-MISSING |
