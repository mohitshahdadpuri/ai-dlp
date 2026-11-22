# AI DLP File Scanner — extension

A Chrome extension that sends a local file to your Rust scanner and shows what
it found, with the report downloadable as JSON, CSV or a printable page.

Unlike the DLP extension in the other project, this one does not need the Node
API server. It talks to the exe through **Chrome native messaging**.

```
panel.html  ──chunked bytes──▶  dlp-host.js  ──spawn──▶  oar-ocr-app.exe
   (tab)     ◀──── report ─────   (Node)      ◀─ JSON ──   scan --output json
```

## First, what "the scanned file" is

The exe does not modify your file. Nothing comes back that is a scanned
*version* of the input — it emits a report of what it found. So the panel
offers four downloads, and it's worth knowing which is which:

| Download | What it is |
| --- | --- |
| **JSON** | The full report: every match, its source, the regex that fired, OCR transcript, category, scanner warnings. Machine-readable. |
| **CSV** | One row per finding. For a spreadsheet or a ticket. |
| **Printable page** | Self-contained HTML report to save or print as PDF. For sending to someone. |
| **Redacted copy** | The original file with every found value replaced by `[REDACTED]`. |

The redacted copy is **plain text only**, and it's greyed out for anything
else. Two reasons: the exe's JSON reports `matched_text` but no byte offsets,
so redaction is a substring replacement rather than a span edit; and rewriting
a PDF, Word file or image around the found values is a different job entirely
from reporting on them. If you need redacted PDFs, that belongs in `main.rs` —
have it emit start/end offsets, then rebuild the document.

All four downloads contain the sensitive values that were found. Treat them
like the original.

---

## Install

### 1. Set the scanner path

Edit `host/scanner.config.json`:

```json
{
  "scannerPath": "C:\\path\\to\\ai-dlp\\aidlp-sanitizer\\target\\release\\oar-ocr-app.exe",
  "scannerDir":  "C:\\path\\to\\ai-dlp\\aidlp-sanitizer"
}
```

`scannerDir` must be the folder holding `models/` and `patterns.json` — the exe
resolves both relative to its working directory. Double backslashes, since it's
JSON.

### 2. Register the native host

```powershell
cd host
powershell -ExecutionPolicy Bypass -File install.ps1
```

This writes one `HKCU` registry value per browser pointing at
`com.aidlp.dlp.scanner.json`. No admin rights needed. `uninstall.ps1` reverses
it.

### 3. Load the extension

`chrome://extensions` → Developer mode → **Load unpacked** → pick the
`extension` folder.

The ID must be `dadnbcdnbifogohbphgebhaicnhfgkjb`, because that's what the host
manifest allows. It will be — `manifest.json` ships a public `key` that pins
the ID, so it survives reloads and reinstalls. That's the single most common
native messaging failure and it's already handled.

### 4. Open it

Click the toolbar icon. The panel opens in a tab and the top bar should read
**Scanner ready**. If it doesn't, see below.

---

## Using it

Drop files on the target, or click to pick them. Multiple files queue up and
scan one at a time.

Three options above the queue:

- **Guess the document category** — runs `--classify`. First use downloads the
  ~80 MB MiniLM model, so it's slow once and cached after.
- **Category confidence** — `--confidence-threshold`. Below it, you still see
  the best guess, marked as below threshold.
- **Minimum OCR confidence** — `--min-confidence`. Drop it to ~0.3 if a scanned
  page comes back with nothing.

Each result shows the verdict, the category, a count per type of finding, and a
table of every hit with where it came from. Anything found via OCR is marked
*read from an image*. For images and scanned PDFs there's a collapsible OCR
transcript — the first thing to check when a finding looks wrong, since it
shows what the OCR actually read rather than what's on the page.

**Scanner warnings are surfaced deliberately.** If a pattern failed to compile,
the panel says so in an amber box, because a rule that didn't compile finds
nothing and a "clean" verdict then means very little.

---

## When it doesn't connect

**"Scanner host not reachable — Specified native messaging host not found."**
The registry value is missing or the host name doesn't match. Re-run
`install.ps1`, then check:

```powershell
Get-ItemProperty 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.aidlp.dlp.scanner'
```

**"Access to the specified native messaging host is forbidden."**
The extension ID doesn't match `allowed_origins`. Check the ID on
`chrome://extensions` against the value in `com.aidlp.dlp.scanner.json`.

**"Native host has exited."**
Usually Node. Chrome launches `dlp-host.bat` with a minimal environment, so
`node` may not be on PATH even though it is in your shell. Set the full path in
`dlp-host.bat`:

```bat
set DLP_NODE=C:\Program Files\nodejs\node.exe
```

Test the host by hand first — it should print a length prefix then JSON:

```powershell
node host\dlp-host.js
```

(It waits on stdin; Ctrl+C to quit. Any error appears immediately on stderr.)

**"Error when communicating with the native messaging host."**
Something wrote to stdout that wasn't a framed message. Check nothing was added
to `dlp-host.bat` — no `echo`, and keep `@echo off`.

**Panel says "Scanner needs attention".**
The host connected but can't find the exe, `patterns.json`, or `models/`. The
paths it tried are listed right there. Note the third one: `run_scan` builds
the OCR pipeline before it looks at the file type, so a missing `models/` fails
a plain `.txt` scan too.

---

## How the pieces work

**`extension/manifest.json`** — MV3. Permissions are `nativeMessaging`,
`downloads`, `storage`. No host permissions, no content scripts: this extension
touches no web page.

**`extension/background.js`** — opens the panel, reusing the tab. That's all.
The native port lives on the panel page, not in the worker, so MV3's idle
timeout can't kill a scan in progress.

**`extension/panel.js`** — connects the port, chunks files, renders, saves.
Chunking isn't optional: Chrome caps extension→host messages at **1 MB**, so
files go over in 192 KB pieces (~256 KB base64). Host→extension is capped at
64 MB, which the report never approaches.

**`host/dlp-host.js`** — reassembles chunks into a temp file, runs the exe,
parses the result, deletes the temp file. Four things it handles that will
otherwise cost you an afternoon:

1. **The temp file keeps the original extension.** `classify_file` is
   extension-based with no magic-byte sniffing, so a temp file named `.tmp`
   comes back `Unsupported` and nothing is read.
2. **`--quiet` is deliberately not passed.** The classification result is only
   ever printed as a `Classification: …` line on **stderr**, and `--quiet`
   suppresses it. Quiet mode would mean no category in the report. The JSON on
   stdout is unaffected either way.
3. **Scans are queued one at a time.** `ocr_scanned_pdf` writes page images to
   a fixed `oar_ocr_pdf_page-*` prefix, so two concurrent scanned-PDF scans
   read and delete each other's pages. Drop the queue once that uses
   `uuid_simple()` like the rest of `main.rs`.
4. **Exit code is not the verdict.** The exe returns 0 whether or not it found
   anything, unlike clamscan where 1 means "found". The verdict comes from the
   parsed JSON.

---

## Limits worth knowing

**Every scan is a fresh process** that loads the ONNX models before it looks at
the file type — seconds of fixed cost even for a 2 KB `.txt`. The fix is in
`main.rs`: build the OCR pipeline lazily, inside the branches that need it.

**Large files are slow twice over** — once base64'd through the port in 192 KB
messages, then again through OCR. A multi-page scanned PDF can run past a
minute; the host's timeout is 180s.

**Scanned PDFs need `pdftoppm`** (poppler-utils) on PATH, or the OCR path warns
and returns nothing.

**Archives are shallow.** Entry names, plus the contents of text-like entries
under 5 MB. A PDF inside a ZIP is not extracted and OCR'd.

**Nothing is logged.** Reports live in the page and vanish when you close the
tab. If you want an audit trail, set `dbPath` in `scanner.config.json` and the
host passes `--db-path`, writing every scan to `FileCategoryDetails`.

**This is a manual inspection tool.** It doesn't watch uploads or block
anything — for that, keep the other extension with the `/api/file` gate. The
two can coexist; they share `patterns.json` and the same exe.
