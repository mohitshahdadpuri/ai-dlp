# Browser E2E: LLM-integrated AI DLP on `main`

This headful suite loads the `ai-dlp-capture` extension from the current
checkout into a throwaway Chrome profile and drives a local HTTPS chat harness.
It exercises the submit gate, the native prompt scanner, the console history,
file scanning, policy changes, failure handling, and prompt privacy. The LLM
case sends a free-text person name through the configured Ollama endpoint and
checks the replacement, LLM status, and source tag end to end.

## Prerequisites

- Windows with Google Chrome installed.
- Node.js and Python 3.
- The AI DLP server running from this worktree (the example below uses port
  `3001`).
- A release build of `AIDLPAssist.exe` from this `main` checkout.

No virus scanner is needed. The server-engine file cases (`API-01..05`) only
use the server's file-name check; the server does not read file contents.

To run `AUD-04`, start the server with `AIDLP_INGEST_TOKEN` and set
`AIDLP_E2E_AUDIT_KEY` to the same value (or run `run.js` with
`AIDLP_INGEST_TOKEN` set); the run puts it in the extension as the popup's
**Audit key**. `AIDLP_ADMIN_PASS` must also be set, for `AUD-04` and `PRIV-02`.

`setup-native-hosts.ps1` stages two temporary native hosts and registers them
for the pinned extension ID. The LLM-enabled host is used for `PRM-LLM-01`; the
regex-only host runs the other prompt cases to keep their assertions
deterministic. `cleanup-native-hosts.ps1` removes only those registrations.

The prompt scanner reads `aidlp-host.json` beside its executable. The model
must serve the configured model name (the default is `gemma3:4b`). A model
timeout or unreachable Tailscale peer is reported by the LLM-specific case.

## Run

Start the `main` server in a separate PowerShell window so the E2E run uses the
server from this worktree without disturbing any service already using port
3000:

```powershell
cd ai-dlp-server
npm ci
$env:PORT = '3001'
$env:AIDLP_ADMIN_USER = 'admin'
$env:AIDLP_ADMIN_PASS = '<e2e password>'
$env:AIDLP_SESSION_SECRET = '<random 64 hex chars>'
node server.js
```

Run `run.js` with the same `AIDLP_ADMIN_PASS` in its environment: the policy
toggles (POL-01/02) and admin checks sign in through `/api/admin/login`.

The server only accepts audit events from browsers that send its ingest key
(`AIDLP_INGEST_TOKEN` on the server, **Audit key** in the extension popup).
With an audit key set (above), the run's events reach the server's audit log:
`AUD-04` checks that they arrive and `PRIV-02` checks they hold no matched
values. Without one, the log stays empty and `PRIV-02` passes trivially.

Then run from the repository root:

```powershell
python testing/make-fixtures.py
cd testing/browser-e2e
npm ci
$env:AIDLP_E2E_SERVER = 'http://localhost:3001'
$env:AIDLP_E2E_HOST_NAME = 'com.aidlp.e2e'
$env:AIDLP_E2E_REGEX_HOST_NAME = 'com.aidlp.e2e.regex'
$env:AIDLP_E2E_HOST_LOG = "$PWD\native-host\regex-only\regex-host.log"
$env:AIDLP_E2E_LLM_HOST_LOG = "$PWD\native-host\llm\aidlp-host.log"
./setup-native-hosts.ps1 -Ollama real        # or: -Ollama mock
node run.js --ollama real --pace 10 --close   # must match what setup staged
./cleanup-native-hosts.ps1
```

`--pace 10` leaves each case result visible for at least ten seconds. Remove
`--close` to leave Chrome open at the end. The two log variables let the final
privacy case inspect both registered hosts.

To rerun just the setup and live LLM path:

```powershell
node run.js --ollama real --only ENV-01,POP-04,POP-01,ENV-02,PRM-LLM-01,PRM-LLM-02,PRM-LLM-03 --pace 10 --close
```

### Real or mock Ollama

The LLM cases (`PRM-LLM-01..03`) run against either model, chosen in two
places that must agree:

| | `setup-native-hosts.ps1 -Ollama` | `run.js --ollama` |
| --- | --- | --- |
| `real` (default) | points the LLM host at local Ollama, `http://127.0.0.1:11434/api/chat` (override with `-LlmEndpoint`) | checks the peer is up and serves the model, loads it with `keep_alive` (`--keep-alive`, default `30m`) and times two warm calls before any case runs |
| `mock` | points it at `http://127.0.0.1:11435/api/chat` (`-MockPort` to change) | starts `aidlp-sanitizer/tools/mock_ollama.py` on that port and stops it when the run ends |

Setup records the choice in `native-host/ollama.json`; `run.js` refuses to run
if `--ollama` names the other mode, so a result is never reported for a model
that was not used. To switch, run `cleanup-native-hosts.ps1` and set up again.

The warm-up matters for `real`: a cold `gemma3:4b` takes far longer to load
than the host's 4 s LLM timeout. Without it the first LLM case would get a
`timeout` status, and the extension holds such a prompt as `AI check
unavailable`, so the case would fail for a reason unrelated to the extension. The mock only
"finds" its canned values (see `mock_ollama.py`), so it proves the plumbing,
not the model.

The suite temporarily disables the tax-ID policy for one case and restores it
in `finally`. It removes only recently created fixture uploads when it exits.


For concurrent test sessions, set `AIDLP_E2E_PORT` to an unused harness port
(default 8443), use a separate `AIDLP_E2E_SERVER`, and register a unique native
host name. `AIDLP_E2E_IMAGE_TEXT` overrides the image fixture text; a sentence
containing a person name exercises LLM findings instead of only regex matching.
Set both host-name variables to the isolated LLM-enabled host for that run.

## Phase 3/4 regression (isolated)

`node guard-run.js --dist --pace 10` loads the packaged extension in a fresh
Chrome profile. Build `../../ai-dlp-capture` first. This suite maps vendor DNS to
local HTTPS receivers and verifies actual outgoing bytes. It uses deterministic
native-scanner and local-vision fixtures, not a real model or vendor account.
It does not use the native-host registry or shared DLP/Tailscale services.
The last case verifies Chrome capture and selector reuse and takes about 47s;
other cases remain visible for at least the selected pace (seconds).
