# AIDLPRegexOCR — sanitizer + browser extension

This adds a **redaction (sanitize)** stage to your existing DLP detector and a
Chrome/Edge extension that sends a file to the exe, gets a cleaned copy back, and
saves it — all over native messaging, with transfers running in the background so
closing the popup never aborts them.

Only `main.rs` was changed on the Rust side. Everything else here is new
(extension + install files).

## Folder structure

```
aidlp-sanitizer/
├── main.rs                       # your file, with the sanitize + serve code added
├── extension/
│   ├── manifest.json             # MV3; permissions: nativeMessaging, offscreen, downloads, storage
│   ├── background.js             # service worker: holds the port, runs the round-trip
│   ├── offscreen.html            # hidden helper document
│   ├── offscreen.js              # blob -> object URL (workers can't createObjectURL)
│   ├── popup.html                # file picker + mode + jobs panel
│   ├── popup.css
│   └── popup.js
├── host-manifest/
│   └── com.aidlp.regex_ocr.json  # native-messaging manifest template (__EXE_PATH__/__EXTENSION_ID__)
├── install/
│   ├── product.wxs               # WiX v3 source -> AIDLP-Host-<ver>.msi
│   ├── build-msi.ps1             # static-CRT build + payload harvest + WiX
│   ├── setup.iss                 # Inno Setup script -> AIDLP-Host-Setup-<ver>.exe
│   ├── build-installer.ps1       # cargo build --release + ISCC, in that order
│   ├── host-setup.ps1            # writes the manifest and verifies the host
│   ├── check-package.ps1         # checks a bundle or install has every model and the AI check runs
│   ├── install-windows.ps1       # dev shortcut: registers the build tree in place
│   └── install-unix.sh
└── README.md
```

## What was added to main.rs

1. A new `sanitize` subcommand:

   ```
   AIDLPRegexOCR sanitize <INPUT> <OUTPUT> \
       --mode {mask|label|hash|remove} \
       [--mask-char '*'] [--patterns-file patterns.json] \
       [--only LABEL ...] [--include-keywords] \
       [--on-unsupported {fail|copy|skip}] \
       [--output-format {text|json}]
   ```

   - **mask** → `****` (same visible length), **label** → `[EMAIL]`,
     **hash** → `[EMAIL:<64 lowercase hex>]` (stable salted SHA-256 pseudonym),
     **remove** → deletes it.
   - Detection reuses your `PatternSet` (regex + optional keyword lists). It
     re-runs the regexes to get exact spans (your stored matches don't carry
     byte offsets), then rewrites non-overlapping spans.

2. An auto-detected **native-messaging `serve` mode**. When Chrome launches the
   exe it passes the extension origin as an argument; `main()` detects that
   (before clap parses) and runs the stdio host loop, which calls the sanitizer
   **in-process** — so the one exe is both your CLI and the browser host, with no
   wrapper script.

### What it can and can't sanitize

| Family | Support |
|---|---|
| Text (txt, csv, json, xml, html, md, yaml, sql, ini, pem, crt, key, eml, …) | Full — exact span rewrite |
| Office OOXML/ODF (docx, xlsx, pptx, docm, xlsm, pptm, odt, ods, odp) | Text-node level — rewrites XML parts inside the zip |
| pdf, images, legacy .doc/.xls, archives, .msg/.pst | **Fail-closed** by default (never returns an uncleaned file); override with `--on-unsupported copy` (UNSAFE) |

Two notes on Office and PDF redaction:
- **Office run-merging.** OOXML parts are streamed through `quick-xml` with
  paragraph/shared-string run merging and XML entity decoding (including numeric
  character references like `&#x41;`): DOCX `w:p` (`w:t`, `w:delText`,
  `w:instrText`, `w:fldSimple` across body, headers, footers, footnotes,
  endnotes, and comments), PPTX `a:p` (`a:t`, `a:fld`, `a:br` line breaks across
  slides, notes, and comments), and XLSX `xl/sharedStrings.xml` (`si`/`t`,
  skipping phonetic `<rPh>` runs). Malformed XML fails closed.
- **Scanned-PDF OCR (pure Rust `hayro`).** CLI `--pdf-ocr` uses in-process
  `hayro` page rasterization (no `pdftoppm` or `pdfium` binary required). In
  `sanitize`, native text PDFs keep fast text-layer redaction; scanned /
  image-only PDFs fail closed by default until opted in with `AIDLP_PDF_OCR=1`
  or `"pdfOcr": { "enabled": true }` in `aidlp-host.json`. When enabled, pages
  are bounded (`MAX_PDF_PAGES = 50`, `MAX_PDF_BYTES = 50 MiB`,
  `MAX_PIXELS = 20 MP`), OCR'd via the shared PP-OCRv5 singleton (minimum
  confidence `0.85`), black-box masked, and written back as a flattened
  image-only PDF with metadata stripped.
  *(Known limitation: hybrid PDFs with mostly text plus a single scanned image
  page do not yet trigger per-page OCR detection.)*
- **`hash` mode uses salted SHA-256** (`[LABEL:<64 lowercase hex>]`,
  computing lowercase hex `sha256(salt + "\0" + value)`). It reuses the same
  salt source as prompt `replace` tokens: `AIDLP_HASH_SALT`, else `"hashSalt"`
  in `aidlp-host.json`, else a random salt generated once and persisted in
  `%LOCALAPPDATA%\AIDLP\hash-salt` (`~/.local/share/AIDLP/hash-salt` on Unix).
  Repeated values correlate deterministically under the same salt without
  leaking the raw value. Never log or commit a salt.

## Build

```powershell
cargo build --release          # target\release\AIDLPAssist.exe
cargo test --release
```

### Building on Windows

With the Cargo build-dir layout, `ort-sys` rc.12's `copy-dylibs` can copy
DLLs into the profile's `build` directory. From the crate root, create the
destination directories before running `cargo build --all-targets` or
`cargo test` in the default profile.

```powershell
$targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }; 'build\deps', 'build\examples', 'deps', 'examples' | ForEach-Object { New-Item -ItemType Directory -Force -Path (Join-Path $targetDir "debug\$_") | Out-Null }
```

Use `release` in place of `debug` with `--release`. The packaging scripts
in `install\` create these directories for their builds.

## Extension IDs are fixed

Both extensions carry a `key` in their `manifest.json`, so their IDs are
constants rather than something a profile invents:

| Extension | ID |
| --- | --- |
| `ai-dlp-capture` | `cmhgjnhpgnphoaocgmaknbbjmcehbjme` |
| `aidlp-sanitizer/extension` | `bbaobfolcplfehhmbkhnpfabkaojdobg` |

Chrome derives the ID from the public key: the first 16 bytes of SHA-256 over
the DER `SubjectPublicKeyInfo`, each hex nibble mapped `0-f` to `a-p`. Without a
`key`, an unpacked extension gets one invented per profile, which is why the ID
used to change from machine to machine and why the host had to be told it.

Both installers now default to these two IDs, so there is nothing to look up.

```bash
node tools/pin-extension-id.js --verify        # what is pinned, and to what
node tools/pin-extension-id.js <manifest>      # pin one that is not
```

The `key` in each manifest is the **public** half and belongs in git. The
matching `.pem` files in `keys/` are the **private** halves — they are what
sign a `.crx`, they are gitignored, and losing one means never shipping an
update under that ID again. Move them somewhere backed up.

Re-pinning is refused by the tool rather than done quietly: a new key is a new
ID, and every host registration and installed copy of the old one stops working.

## Install (Windows)

Three ways in, for three different jobs.

### Deploying it: the MSI

One file, no prerequisites, machine-wide. This is the one for GPO and Intune.

```powershell
cd install
.\build-msi.ps1                         # static-CRT build, then WiX
.\build-msi.ps1 -Version 0.2.0
```

Needs [WiX v3](https://github.com/wixtoolset/wix3/releases) on the build
machine and nothing on the target. The result is `dist/AIDLP-Host-<ver>.msi`.

```powershell
msiexec /i AIDLP-Host-0.1.0.msi                            # one dialog: the ids
msiexec /i AIDLP-Host-0.1.0.msi /qn EXTENSIONID=<id>       # silent
msiexec /x AIDLP-Host-0.1.0.msi /qn                        # uninstall
```

Three things are deliberate here:

* **Static CRT.** An MSI cannot install a prerequisite, so a binary needing the
  Visual C++ redistributable would force a chained bootstrapper `.exe` and stop
  this being a single `.msi`. `build-msi.ps1` sets `-C target-feature=
  +crt-static` for the target only — with an explicit `--target`, so the flag
  does not also hit build scripts and proc macros, which do not link statically.
* **Machine-wide, HKLM.** Chrome reads native-messaging registrations from HKLM
  as well as HKCU. Program Files plus HKLM is what GPO and Intune expect.
* **The payload is harvested, not listed.** `build-msi.ps1` packages whatever
  DLLs the build actually put beside the exe, so a native library that `ort` or
  `fastembed` decides to emit is carried without anyone maintaining a list. A
  clean static build harvests nothing, and it says so.

The three OCR model files (21 MB) always ship, in `models\` beside the exe. The
host scans image uploads with them, and blocks every image without them.

### Per user, no admin: the portable bundle

```powershell
cd install
.\build-portable.ps1                    # release build, then dist\AIDLPAssist-native-host-win-x64.zip
.\build-portable.ps1 -LlmEndpoint http://<host>:11434/api/chat
```

The zip holds the exe, OCR models, patterns, the LLM prompt, the VC++ runtime
and `install.cmd` / `uninstall.cmd`. Unzip it somewhere permanent and run
`install.cmd`: it registers the host for the current user in Chrome and Edge
and proves it answers. `warmup.cmd` keeps the configured Ollama model loaded
(see `tools/ollama-warmup.ps1`).

### Shipping it by hand: the packaged installer

Builds a double-clickable `AIDLP-Host-Setup-<ver>.exe` that copies the binary out
of the build tree, writes the registry entries, and checks the host actually
answers before it says it is done.

```powershell
cd install
.\build-installer.ps1                 # cargo build --release, then ISCC
.\build-installer.ps1 -SkipBuild      # binary is already current
```

Needs [Inno Setup 6](https://jrsoftware.org/isdl.php) on the build machine —
nothing on the target machine. The result lands in `aidlp-sanitizer/dist/`.

The script finds `ISCC.exe` under Program Files, under
`%LOCALAPPDATA%\Programs\Inno Setup 6` (where `winget install
JRSoftware.InnoSetup` puts a per-user install), or on `PATH`; `-Iscc <path>`
overrides all three.

Before handing a build to a PC, check it: point `install\check-package.ps1` at
the portable folder or at an installed copy (`"$env:LOCALAPPDATA\AI DLP\Host"`).
It lists every file the configured engine needs (OCR models, GLiNER, the MiniLM
snapshot), then starts the exe and runs one prompt scan, and fails unless the AI
check reports `ok`.

```powershell
.\check-package.ps1 -Path ..\dist\AIDLPAssist-native-host-win-x64
.\check-package.ps1 -Path "$env:LOCALAPPDATA\AI DLP\Host"
```

The default build bundles both model tiers, so fill them first, once per build
machine (see [Local GLiNER detection](#local-gliner-detection) for the GLiNER files). `cargo test` does
**not** create the MiniLM cache: the Tier 2 tests run offline. Fill it with
Hugging Face Hub, from `aidlp-sanitizer`:

```powershell
python -m pip install huggingface_hub
python -c "from huggingface_hub import snapshot_download; snapshot_download('Qdrant/all-MiniLM-L6-v2-onnx', cache_dir=r'.fastembed_cache')"
```

The scripts read `.fastembed_cache` in the crate, or `FASTEMBED_CACHE_DIR` if
it is set.

This one installs **per-user** (no UAC, HKCU) and is the right choice for a
workstation set up by hand. The MSI above is the right choice for a fleet.

The installer asks for the **extension ID(s)** on its own wizard page and for
which browsers to register (Chrome, Edge, or both). It installs per-user under
`%LOCALAPPDATA%\AI DLP\Host`, so there is **no UAC prompt** — native
messaging is an HKCU registration and the browser runs as the user, so
administrator would buy nothing. Uninstall through Add/Remove Programs takes
the registry keys, the manifest and the log back out.

Re-running it **merges** extension ids instead of replacing them, and the
wizard pre-fills with whatever is already registered. That is the one thing the
old script gets wrong (see below).

For a scripted rollout, skip the wizard and call the same logic directly:

```powershell
& "$env:LOCALAPPDATA\AI DLP\Host\host-setup.ps1" `
    -InstallDir "$env:LOCALAPPDATA\AI DLP\Host" `
    -ExtensionId <ID_A>,<ID_B> -Merge
```

It exits `0` when the host answered a real `config` round-trip over the pipe,
and `2` when it is registered but did not reply — which is the failure that
otherwise only shows up later, inside the extension.

### Developing on it: register the build tree in place

`install-windows.ps1` points the registry at `target
elease\AIDLPAssist.exe`
where it already sits, so a rebuild takes effect without reinstalling. Use this
one while working on the host; use the packaged installer for anyone else.

1. Build (above). Make sure your **`patterns.json` sits next to the exe**
   (`target\release\patterns.json`) — serve mode resolves it relative to the exe.
   `install-windows.ps1` copies the OCR models image uploads need into
   `target\release\models`.
2. Load the extension: `chrome://extensions` → Developer mode → **Load unpacked**
   → select `extension/`. Copy the **extension ID**.
3. Register the host:

   ```powershell
   cd install
   .\install-windows.ps1 -ExtensionId <YOUR_EXTENSION_ID>
   # Edge:  .\install-windows.ps1 -ExtensionId <ID> -Browser Edge
   # custom exe name/location:  -ExePath "E:\...\your-binary.exe"
   ```

   **Two extensions use this host** and both have to be in the same manifest —
   `extension/` here, and `ai-dlp-capture` when its popup is set to the local
   scan engine. A second run with a different id *replaces* the manifest rather
   than adding to it, so pass both at once:

   ```powershell
   .\install-windows.ps1 -ExtensionId <SANITIZER_ID>,<AI_DLP_CAPTURE_ID>
   ```

   `ai-dlp-capture`'s popup has a **Copy extension id** button for this.

4. **Fully restart** the browser (close every window), then click the extension,
   pick a file, choose a mode, and Sanitize. The cleaned file downloads as
   `sanitized-<name>`.

## Protocol (extension ⇄ host)

Framing is Chrome native messaging: `[4-byte LE length][UTF-8 JSON]`. One file
per round; the worker serializes jobs on the shared pipe.

```
-> {"type":"config"}
<- {"type":"config","maxSizeBytes":N,"modes":[...]}
-> {"type":"upload_begin","id","name","size","mode","includeKeywords"}
<- {"type":"upload_ready","id"}
-> {"type":"upload_chunk","id","data":<base64>}         (repeat, 4 MB raw each)
-> {"type":"upload_end","id"}
   (host sanitizes in-process, then:)
<- {"type":"result_begin","id","name","size","redactions","note",
     "supported","copied"}
<- {"type":"result_chunk","id","seq","data":<base64>}   (repeat, 480 KB raw each)
<- {"type":"result_end","id"}
<- {"type":"error","id","message"}                      (on any failure)
```

The 480 KB result chunk keeps each host→extension message under Chrome's 1 MB
limit (base64 inflates ~1.33×). The cap is read from `FX_MAX_SIZE_MB`
(default 500).

### Prompt text: `scan_text`

The extension scans **prompt text** here too, so it never leaves the machine
(it used to go to the DLP server's `/api/text`). One message out, one back,
matched by `id`; the extension uses a separate connection for it so a prompt
never waits behind a file job.

```
-> {"type":"config"}
<- {"type":"config", ..., "capabilities":["sanitize","scan_text"], "maxTextBytes":N}
-> {"type":"scan_text","id","text","tool","event",
    "policies":[{"id","name","status","action","detectors":[...]}]}
<- {"type":"scan_text","id","danger","removedValues","replacements",
    "matches":[{"pattern","value","start","end","policyId","policyName",
                "action","replacement"?}],
    "warnings","allowedByPolicy","matchedPatterns"?,"sanitizedText"}
```

- The rules come from a port of the server's old `redactText()` (the server's
  `/api/text` has since been removed), in `src/text_scan.rs`: policy decides remove / replace / warn / ignore, a
  detector no policy governs fails closed and is removed, overlapping hits merge
  and removal beats replacement. `start`/`end` are UTF-16 indices (what
  JavaScript uses).
- Detectors are this folder's `patterns.json` regex entries; `"filePath"`
  keyword lists are skipped (they score whole documents, they have no span).
  Each entry's `"detector"` is the name policies use (`PAN`, `CreditCard`,
  `EMAIL`, …); older files without it are mapped by label. Compiled once per
  process and rebuilt when the file changes. Entries with `"optIn": true`
  (currently `CRYPTO` and `UUID`) stay off unless an active policy explicitly
  enables them with `block`, `redact`, `replace`, or `warn`.
- Secret detectors (`ApiKey`, `JWT`, `PrivateKey`, `Password`) cover common
  provider key formats, JWTs, PEM private key blocks, `password=...` style
  pairs and passwords inside connection strings. A pattern with a
  `(?P<value>...)` group reports only that group, so `password=` stays and only
  the secret is removed; the `"secret"` validator drops words, masks such as
  `********` and env-variable names.
- `replace` tokens are `[LABEL_xxxxxx]` from `sha256(salt + "\0" + value)`. The
  salt is `AIDLP_HASH_SALT`, else `"hashSalt"` in `aidlp-host.json`, else one
  generated once and kept in `%LOCALAPPDATA%\AIDLP\hash-salt` — stable, so a
  value keeps its token across prompts and browser restarts.
- The log records counts only — never the prompt or a matched value.
- Prompts over 16 MB are refused with an error for that `id`.

`node ai-dlp-capture/test/host-text-e2e.js [path\to\exe]` drives a built exe
over the real framing and checks all of the above, including the log.

### Local LLM detection (scan_text)

Regex covers checksum-shaped IDs; names, street addresses, organisations,
dates of birth and account details written in prose need a model. The host
asks a small model served by **Ollama on the same machine**
(`POST http://127.0.0.1:11434/api/chat`, `stream: false`, `temperature: 0`,
`format` = the entity schema) and adds what it finds as hits of seven virtual
detectors: `PersonName`, `Address`, `Organization`, `DateOfBirth`,
`BankAccount`, `MedicalInfo`, `OtherPII`. They go through the same policy,
merge and redaction path as regex hits, so they need policies like any other
detector (unmapped ones fail closed); `PersonName` replaces to
`[PERSONNAME_xxxxxx]`. Code: `src/llm.rs` (client, config, back-off) and
`scan_with_llm()` / `find_spans()` in `src/text_scan.rs`.

- **The model's offsets are never used.** It returns `{type, value}` only; the
  host finds every occurrence of the value in the prompt (exact first, then
  case- and whitespace-insensitive, never cutting a word in half) and drops a
  value that is not there, so the model cannot invent text.
- **A prompt is never held for the model.** On timeout, connection refused or
  an unparseable answer the reply carries the regex findings alone, and the
  host skips the model for `retryAfterMs` (10 s) so the next scans are not
  slowed down either. The connect budget is 80 ms for a localhost endpoint
  (Windows retries a refused localhost connect for ~2 s instead of failing
  at once) and 500 ms for a remote one.
- **Fallback endpoints.** `llm.fallbacks` lists more Ollama endpoints (for
  example a second machine over Tailscale). Each scan tries the
  primary first and then each fallback in order; the first answer wins, and
  the host log notes `served by fallback after: <reason>`. While a fallback
  is serving, a failed endpoint is skipped for `failoverHoldMs` (30 s).
- Reply additions: `"source": "regex" | "llm"` on each match (and on
  `warnings` / `allowedByPolicy` entries), and
  `"llm": {"model", "latencyMs", "status"}` with status `ok`, `timeout`,
  `down` or `disabled`.
- The log gains `llm=<status> llmMs= llmHits= llmDropped=` — counts only.

Configure it in the `"llm"` object of `aidlp-host.json` (documented in its
`_comment`) or with `AIDLP_LLM_ENABLED`, `AIDLP_LLM_ENDPOINT`,
`AIDLP_LLM_MODEL`, `AIDLP_LLM_TIMEOUT_MS`, `AIDLP_LLM_PROMPT`,
`AIDLP_LLM_FALLBACK_ENDPOINTS` (comma-separated). The system
prompt is read from `promptPath` (default `prompts/pii-extract.txt` next to
the exe) on every call; until that file exists a short built-in prompt is
used. The real prompt and schema are kept in the repo's top-level `prompts/`.

Without a model (`tools/` needs Python 3 only):

```
python tools/mock_ollama.py                  # fake /api/chat on :11434
python tools/scan_text.py "Send Ravi Kumar's file to 14 Marine Drive, Mumbai, PAN ABCDE1234F"
python tools/mock_ollama.py --delay 6        # exercise the timeout path
```

`python tools/eval_host.py` runs the labelled set in the repo's top-level
`eval/prompts.jsonl` through the host end to end (set `AIDLP_LLM_ENDPOINT` to
point at a real Ollama); `tools/scan_text.py` and `eval_host.py` send the
extension's own default policies, read from `ai-dlp-capture/policy.js`.

`supported` and `copied` on `result_begin` exist because `redactions: 0` is
ambiguous on its own: it reads the same for a clean file and for one that was
never inspected — a format the host cannot rewrite, passed through by
`--on-unsupported copy`. A caller that treats the second as clean has silently
turned the check off, so both flags are sent explicitly. Older builds omit
them; `ai-dlp-capture/native.js` falls back to parsing `note`.

## Logging and crash behaviour

**A panic no longer kills the host.** The document parsers this leans on — PDF,
OOXML, zip — panic on malformed or truncated input rather than returning an
error, and the release profile used to build with `panic = "abort"`, so one bad
file took the whole process down. The extension saw `Native host has exited`,
every queued job died with it, and the user saw the exe crash.

Each protocol message now runs inside `catch_unwind`, so a panic becomes
`{"type":"error","id":...}` for that one file and the host keeps serving. The
release profile must therefore **not** set `panic = "abort"` — unwinding is what
makes the containment work.

**Logging goes to a file**, because stdout is the protocol (a stray byte on it
desynchronises the framing) and stderr is invisible when Chrome is the parent.
Configure it in `aidlp-host.json` **next to the exe** — the installers copy it
there — since Chrome gives the host its own environment and setting env vars for
it on Windows is impractical:

```json
{
  "log": { "enabled": true, "level": "info",
           "path": "aidlp-host.log", "maxBytes": 5242880 },
  "maxSizeMb": 500
}
```

| Setting | Meaning |
| --- | --- |
| `log.level` | `off` / `error` / `warn` / `info` / `debug` / `trace`. `info` records every file and every refusal; `debug` adds each protocol message |
| `log.path` | relative to the exe, or absolute. If that directory is read-only (a Program Files install) the host falls back to the temp directory rather than losing the log |
| `log.maxBytes` | rotated to `<path>.1` at this size; `0` disables rotation |
| `maxSizeMb` | largest file accepted. The extension reads this over the protocol and applies the same limit before it reads a file |

Environment variables win where they are set: `AIDLP_LOG` (level),
`AIDLP_LOG_FILE`, `AIDLP_LOG_MAX_BYTES`, `FX_MAX_SIZE_MB`.

`off` also means a crash leaves no trace — prefer `error` if you only want the
bad news. A typical run:

```
2026-09-22 11:04:02.118 INFO  [21840] host started — pid 21840, cap 500 MB, exe E:\...\AIDLPAssist.exe
2026-09-22 11:04:02.119 INFO  [21840] logging to E:\...\aidlp-host.log
2026-09-22 11:04:09.551 INFO  [21840] upload_begin id="job-1" name="invoice.pdf" size=2334 mode=mask ...
2026-09-22 11:04:09.720 INFO  [21840] sanitized id="job-1" name="invoice.pdf" redactions=6 supported=true copied=false
2026-09-22 11:04:09.731 INFO  [21840] streamed result id="job-1" bytes=2402 chunks=1
```

## Not verified in a browser

No Chrome or Rust toolchain was available where this was written, so the JS is
written to the MV3 APIs but untested. Three behaviours to confirm on your machine
(all standard, but worth checking with a large file):

1. `connectNative` in the service worker staying alive across a full transfer via
   port traffic.
2. `chrome.downloads.download` accepting a blob URL created in the offscreen
   document (the documented `BLOBS` use case).
3. IndexedDB round-tripping a large File/Blob between popup → worker → offscreen.

If anything misbehaves, paste the error and I'll adjust.

### Local GLiNER detection

Set `detector.engine` to `"ner"` to use regex, checksums and local GLiNER.
Set it to `"regex"` to run Tier 0 alone. A config with no `detector.engine`
(or an unknown value) uses `"tiered"`.
`AIDLP_DETECTOR_ENGINE` overrides the configured engine.

Use the [GLiNER Multi PII v1 export](https://huggingface.co/onnx-community/gliner_multi_pii-v1/tree/2e0397a7e8a250d76c37122232b3cbde42c8d629)
(Apache-2.0). Ship `onnx/model_uint8.onnx` (349 MB, U8U8) as the single model
file for all x86 CPUs. Place it directly in `models/gliner` beside the
executable, alongside `tokenizer.json` and `gliner_config.json`. The
serialized tokenizer contains the SentencePiece data needed by the Rust host.

The multilingual thresholds are tuned for `model_uint8.onnx`, which the
loader always tries first. The loader also accepts `model_quantized.onnx`,
`model_int8.onnx`, then `model.onnx` as fallbacks. The Multi PII v1
`model_quantized.onnx` and `model_int8.onnx` files (U8S8) use the uint8
thresholds and require VNNI for accurate inference. The host warns when it
selects one of these files on an x86 CPU without VNNI.

Set `detector.ner.modelDir` for a different path, or set
`AIDLP_NER_MODEL_DIR` to override it. Relative paths resolve from the
executable's directory. The host uses model-specific defaults for mDeBERTa
v3 base exports and a uniform threshold of 0.5 for the v2.1 profile. Set
`detector.ner.threshold` explicitly to use a uniform override with either
profile. `detector.ner.maxChars` defaults to 4000 per chunk.

For person names, the multilingual profile accepts scores from 0.17. The model
scores names in short prompts such as "Draft a leave email to my manager Ravi
Kumar" at about 0.1 to 0.27. Between 0.17 and 0.27 the host ignores a span
that contains a digit or ends in an English job title or role ("Data Analyst",
"my boss"). From 0.27 up it keeps every span. An explicit
`detector.ner.threshold` turns this rule off. The cost is a few more false
alarms, mostly on brands that look like names ("Morgan Stanley").
`eval/run_names.py` measures both.

The host fails closed when NER cannot answer. A missing or broken model
reports `down`, not `disabled`. A prompt that NER does not finish within
`detector.ner.timeoutMs` (default 5000) reports `timeout`. A prompt longer than
`detector.ner.maxInputChars` characters (default 20000) is not run through NER
and also reports `timeout`. The extension blocks a prompt with either status
whenever an active AI policy would have acted on it. The host loads the models
on a background thread when it starts, and the extension starts it when a chat
page opens. A prompt sent before the load finishes waits for it: `timeoutMs`
counts from then on. A load that takes over 12 seconds also reports `timeout`.

For Windows packages, provide the same files in the crate's `models/gliner`
directory. `install/build-msi.ps1`, `install/build-portable.ps1` and
`install/build-installer.ps1` ship them by default and stop with an error when
they are missing. Pass `-WithoutNerModels` for a regex-only package, and set
`detector.engine` to `regex` in its `aidlp-host.json`.

### Tiered contextual detection

To enable Tier 2, use the following `detector` block in `aidlp-host.json`.

```json
{
  "detector": {
    "engine": "tiered",
    "ner": { "modelDir": "models/gliner", "maxChars": 4000, "timeoutMs": 5000, "maxInputChars": 20000 },
    "context": { "enabled": true, "threshold": 0.40, "action": "warn", "escalateToLlm": false }
  }
}
```

Tier 2 uses the same AllMiniLML6V2 model as `scan --classify`. Set
`FASTEMBED_CACHE_DIR` (preferred) or `HF_HOME` to the cache root. The host
also checks `HF_HOME/hub` and defaults to checking `.fastembed_cache` beside
the executable and in the working directory. The cache layout is:

```text
models--Qdrant--all-MiniLM-L6-v2-onnx/
├── refs/main
└── snapshots/<rev>/
    ├── model.onnx
    ├── tokenizer.json
    ├── config.json
    ├── special_tokens_map.json
    └── tokenizer_config.json
```

A complete single snapshot also works without `refs/main`. Create the cache
with Hugging Face Hub, replacing `<DIR>` with the desired cache root.

```sh
python -c "from huggingface_hub import snapshot_download; snapshot_download('Qdrant/all-MiniLM-L6-v2-onnx', cache_dir=r'<DIR>')"
```

```powershell
$env:FASTEMBED_CACHE_DIR = 'C:\models\minilm-cache'
```

The tiered host reads these files locally. If the cache is missing or cannot
be loaded, the AI check counts as failed and, with the default `failOpen: false`,
the prompt is held as `AI check unavailable` (as for a missing GLiNER model).

Tier 2 reports categories and scores in `context.findings` and puts warnings in
the existing `warnings` array. An explicit active category policy with an ID or name can block the content.
An inactive or allow policy suppresses the warning. Redaction and replacement use spans from the entity
detectors. Set `context.enabled` to false to turn off contextual analysis.

Set both `context.escalateToLlm` and `llm.enabled` to true to send flagged
sentences to the configured Ollama endpoint with the prompt timeout. Set
`llm.endpoint` and `llm.fallbacks` for a shared office or Tailscale inference
server. Escalation defaults to off.

The host also accepts `detector.ner_model_dir` and `detector.llm_escalation` as
aliases. The nested settings take precedence when both forms are present.
