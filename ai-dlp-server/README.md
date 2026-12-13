# AI DLP POC — API server

Stub PII/AV endpoint the `ai-dlp-capture` extension talks to.

```bash
npm install
cp .env.example .env    # then fill in the admin credentials (see below)
AIDLP_ADMIN_USER=admin AIDLP_ADMIN_PASS='<long password>' \
  AIDLP_SESSION_SECRET="$(openssl rand -hex 32)" node server.js   # http://localhost:3000
PORT=3101 node server.js  # second instance, e.g. to test alongside a running one
```

The server does not read `.env` itself; export the variables or let your host
(Vercel, systemd, IIS) set them. `.env.example` lists every one.

| Endpoint | Does |
| --- | --- |
| `POST /api/text` | **Admin; disabled on Vercel (404).** No longer called by the extension: prompt text is scanned on the endpoint by the local host (`scan_text`), so it never reaches this server. Kept as an admin diagnostic and for `test/replace-action-test.js`; do not point new clients at it |
| `POST /api/file` | Saves the upload, virus-scans it, deletes + rejects it if flagged |
| `GET /health` | Liveness. No auth |
| `POST /api/admin/login` | `{ username, password }` → sets an `HttpOnly; SameSite=Strict` session cookie (`Secure` over HTTPS) and returns `{ token, user, expiresAt, adminTokenRequired: true }`. 401 on bad credentials, 429 + `Retry-After` after 5 failures per IP in 15 min, 503 until the admin env vars are set |
| `GET /api/admin/verify` | `{ authenticated, user, expiresAt, configured, adminTokenRequired }` for the cookie or `x-aidlp-admin-token` |
| `POST /api/admin/logout` | Revokes the session server-side (its `jti` is denylisted until expiry) and clears the cookie |
| `POST /api/history` | Endpoints report an action (categories, counts, override reasons; never values). No auth |
| `GET /api/history` | **Admin.** Audit log, newest first. Filters: `outcome` (`block|redact|replace|warn|override|allow`), `tool`, `policyId`, `range` (`1h|24h|7d|30d`) or `since`/`until` (epoch ms), `includeClean=1`. Paging: `limit` (≤500) + `cursor` from `nextCursor`. Returns `facets` (counts per outcome and tool) |
| `GET /api/history/export.csv` | **Admin.** Same filters, as a CSV attachment (formula-safe) |
| `GET /api/stats?window=24h` | **Admin.** Event, finding and override counts for `1h|24h|7d|30d` |
| `DELETE /api/history` | **Admin.** Clears the audit log |
| `GET /api/policies` | Policy set + `version`, `versionUpdatedAt`. Each policy adds `kind` (`pattern|ai|custom`), `modified`, `defaults` (built-ins) and `updatedAt`/`updatedBy`/`updatedInVersion` once changed |
| `POST /api/policies/:id/reset` | **Admin.** Restores a built-in policy's shipped status, action and override |
| `POST /api/policies/validate` | **Admin.** Dry run of `/api/policies/upload`: the rules it would import (`willUpdate` for existing ones) and per-entry `errors`; saves nothing |

## Deploy a demo on Vercel

Set the Vercel Root Directory to `ai-dlp-server`. Leave the
Framework Preset, Build Command, and Output Directory on project defaults
so `vercel.json` can configure the build. Before the first deploy, set these
in **Project Settings → Environment Variables** (Production and Preview):

| Variable | Value |
| --- | --- |
| `AIDLP_ADMIN_USER` | the admin username |
| `AIDLP_ADMIN_PASS` | a long, unique password |
| `AIDLP_SESSION_SECRET` | a separate random value, e.g. `openssl rand -hex 32` |

Without all three the console's sign-in and every admin API answer 503 (fail
closed); the endpoint routes keep working. `/api/text` is disabled on Vercel.

After deploying, open the deployment URL to reach `/admin/`. Check
`/health` for API and scanner status.

Vercel uses temporary per-instance storage for uploads, history, and policy
changes. Admin sessions are signed with `AIDLP_SESSION_SECRET` and expire after
12 hours, so they work across instances. Sign-out revokes the session on the
instance that handled it and clears the cookie; the revocation list and the
login rate limiter are per instance, so on a multi-instance deploy rotate
`AIDLP_SESSION_SECRET` to end every session at once. This setup is for demos with sample data. For
durable DLP records and ClamAV scanning, run Express on a host with persistent
storage and a configured scanner.

## Admin console

Open **`http://localhost:3000/admin/`** (the extension's "Open Admin Console" goes there too; `/dashboard` redirects). It is plain static files in `public/admin/`: HTML, CSS and native ES modules with no build step, served with a strict CSP and self-hosted fonts (no third-party requests).

| Screen | What it does |
| --- | --- |
| Overview `#/overview` | Active policies, AI rules, findings and overrides for 24h/7d/30d, enforcement mix, most detected categories, needs-attention items, recent activity |
| Policies `#/policies` | Filter and search; enable/pause; change action and user override; reset built-ins to default; delete custom rules |
| New / edit rule `#/policies/new` | Custom Ollama rule with validation and a live before → after preview |
| Import `#/import` | Drop or paste a pack; checked by the server before anything is saved |
| Audit log `#/audit` | Filter by outcome, AI tool and time; override reasons; CSV export; clear |

### Screenshots

Sample data; regenerate with `npm run screenshots` (writes `docs/screenshots/`; the committed files were then reduced to 256 colours to keep the repo small).

| | |
| --- | --- |
| **Overview** ![Overview](docs/screenshots/overview.png) | **Policies** ![Policies with a custom rule selected](docs/screenshots/policies.png) |
| **New rule** ![Rule editor with live preview](docs/screenshots/policy-editor.png) | **Import** ![Import with validation results](docs/screenshots/import.png) |
| **Audit log** ![Audit log](docs/screenshots/audit-log.png) | |
| **Phone** ![Overview at phone width](docs/screenshots/overview-phone.png) | |

### Sign-in

The console opens on a sign-in screen (`#/login`) until `GET /api/admin/verify`
reports a session, then returns to the screen that was asked for
(`#/login?next=<route>`). The session is an `HttpOnly; SameSite=Strict` cookie
(`Secure` over HTTPS / on Vercel / behind `x-forwarded-proto: https`); the page
never holds the token. State-changing requests that rely on the cookie must
carry a same-origin `Origin` or `Referer` (CSRF check). Any 401 sends the
console back to sign-in, and the sidebar shows the signed-in user and a
**Sign out** button that revokes the session on the server.

The extension popup signs in through the same `/api/admin/login` and sends the
returned token as `x-aidlp-admin-token`. An optional `AIDLP_ADMIN_TOKEN` is
accepted in that header for scripts; the admin password itself is never
accepted as a token. Admin routes send no `Access-Control-Allow-Origin`;
only `GET /api/policies`, `POST /api/history`, `POST /api/file` and
`GET /health` allow any origin. Changes are recorded against the signed-in user.
History is capped at `AIDLP_HISTORY_MAX` entries (default 10000) and written at
most once a second, plus on shutdown.

```bash
npm test                # unit + API tests (node:test, boots the server on a free port)
npm run test:e2e        # browser tests (Playwright + Chromium; set PLAYWRIGHT_BROWSERS_PATH if Chromium lives elsewhere)
npm ci --omit=dev       # production install, without the test tooling
```

## Virus scanning (ClamAV)

`/api/file` shells out to `clamscan`, located in this order:

1. `CLAMSCAN_PATH`, if set — wins over everything.
2. Auto-detect: `%LOCALAPPDATA%\ClamAV\clamscan.exe`, then
   `C:\Program Files\ClamAV\clamscan.exe`, then the `(x86)` variant.
3. Bare `clamscan`, i.e. a normal `PATH` lookup (POSIX).

The startup banner reports which one it found, so you don't have to upload a file
to find out:

```
Virus scanning: C:\Users\<you>\AppData\Local\ClamAV\clamscan.exe (auto-detected)
```

Auto-detection exists because env vars are read **at process start**: a
user-scope variable (or a `PATH` edit) only reaches processes launched *after* it
was set, and restarting `node` inside an already-open terminal is not enough —
that terminal still holds the old environment block. Open a new terminal, or pass
it inline: `CLAMSCAN_PATH=... node server.js`.

### Installing ClamAV without admin rights

The official portable zip needs no installer and no elevation:

1. Grab `clamav-<version>.win.x64.zip` from
   [github.com/Cisco-Talos/clamav/releases](https://github.com/Cisco-Talos/clamav/releases).
2. Extract the inner `clamav-<version>.win.x64/` folder to `%LOCALAPPDATA%\ClamAV`.
3. The zip ships **no virus signatures** — fetch them yourself. Create
   `%LOCALAPPDATA%\ClamAV\freshclam.conf` (ASCII, **no BOM** — a UTF-8 BOM makes
   freshclam fail with `Unknown option`):

   ```
   DatabaseDirectory "C:\Users\<you>\AppData\Local\ClamAV\database"
   CVDCertsDirectory "C:\Users\<you>\AppData\Local\ClamAV\certs"
   DatabaseMirror database.clamav.net
   CompressLocalDatabase no
   ```

4. `mkdir %LOCALAPPDATA%\ClamAV\database`, then
   `freshclam.exe --config-file=%LOCALAPPDATA%\ClamAV\freshclam.conf`
   (~110 MB: `main.cvd`, `daily.cvd`, `bytecode.cvd`).

This build's default database directory is install-relative
(`<install>\database`), so `clamscan` needs no `--database` flag. Re-run
`freshclam` periodically to refresh signatures.

### Scanner-unavailable policy

`scanFile()` never throws and never hangs — a missing binary, a spawn failure, a
non-0/1 exit code or a >30s scan all resolve to `{ scanned: false }`. The
response includes `scan`, so `scanned: false` reads as **"not checked"**, not
"clean".

`FAIL_CLOSED_WHEN_SCANNER_MISSING` (top of `server.js`) decides what happens
then. It defaults to `false` — **fail open**, so the POC still demos on a box
without ClamAV. Real DLP should flip this to `true`.

Independently of ClamAV, any upload whose path ends in `exe` is rejected — that's
the POC's demo hook, not a real policy.

### Testing detection

EICAR is the standard test file, but **Windows Defender blocks it before ClamAV
can open it**: ClamAV logs `Can't open file …: 225` (Win32
`ERROR_VIRUS_INFECTED`) and exits 2. The server recognises 225/226 and rejects
the upload with HTTP 400 + `scan.reason: "blocked-by-os-av"`, so an EICAR
upload does prove the rejection path, just not ClamAV's own detection.

To exercise ClamAV itself, use a custom signature on a harmless file:

```powershell
# md5:filesize:name  →  drop into <install>\database\*.hdb
"$((Get-FileHash test.bin -Algorithm MD5).Hash.ToLower()):$((Get-Item test.bin).Length):POC.TestSignature" |
  Set-Content "$env:LOCALAPPDATA\ClamAV\database\poc-test.hdb" -Encoding ascii
```

`clamscan` then exits 1 with `POC.TestSignature.UNOFFICIAL FOUND`, and
`/api/file` returns HTTP 400 + `scan.reason: "virus-found"`. Delete the `.hdb`
when you're done.
