# Test kit for `main.rs`

Sample files and copy-paste commands to exercise every path in the scanner:
plain text, text PDF, scanned PDF (OCR), image OCR, archives, unsupported and
binary files, keyword rules, the embedding classifier, SQLite persistence and
batch mode.

All values in these files are **fake test data**.

---

## 0. Before you start

**Build:**

```bash
cargo build --release
```

The binary is `oar-ocr-app` (the name `clap` prints in `--help`). Commands
below assume it is on your PATH; otherwise use
`./target/release/oar-ocr-app`.

**Models are required even for text-only scans.** `run_scan` builds the OCR
pipeline *before* it looks at the file type, so a `.txt` scan still fails if
the models are missing. You need all three under `models/` (or pass
`--det-model` / `--rec-model` / `--dict`):

```
models/pp-ocrv5_mobile_det.onnx
models/pp-ocrv5_mobile_rec.onnx
models/ppocrv5_dict.txt
```

**Optional external tools** (each has a fallback, but the scanned-PDF test
needs the first one):

| Tool | Needed for |
| --- | --- |
| `pdftoppm` (poppler-utils) | scanned-PDF OCR — **required for test 4** |
| `antiword` | `.doc` text extraction |
| `unrar`, `7z` | RAR / 7z listings |
| `msgconvert`, `readpst` | `.msg`, `.pst` / `.ost` |

**Run from this directory.** `patterns.json` refers to `keywords-finance.txt`
by relative path, and the batch CSV lists relative file paths.

---

## 1. What's in here

| File | Exercises |
| --- | --- |
| `patterns.json` | 15 regex rules + 1 keyword-list rule |
| `keywords-finance.txt` | the keyword-list rule (fires at 4 of 12 words) |
| `sample-sensitive.txt` | plain-text path — **19 regex hits**, 15 labels |
| `sample-clean.txt` | plain-text path, **zero hits** (the RegexSet fast path) |
| `sample-hr.txt` | classifier — should come back **HR** |
| `sample-invoice.pdf` | PDF text layer + keyword rule + **Finance** classification |
| `sample-scanned.pdf` | image-only PDF → `pdftoppm` render → OCR |
| `sample-payslip.png` | standalone image OCR |
| `sample-archive.zip` | archive path — entry names + text entry contents |
| `sample-audio.mp3` | `BinarySkip` — skipped cleanly, no error |
| `sample-unknown.xyz` | `Unsupported` — recorded with a `ScanError` |
| `batch-input.csv` | batch mode, including a deliberately missing file |
| `seed-db.sql` | creates `FileMetaData` so `--db-path` has an ID to resolve |
| `make_samples.py` | regenerates the PDFs and the PNG if you want to tweak them |

---

## 2. The commands

### Test 1 — plain text, the basic case

```bash
oar-ocr-app scan sample-sensitive.txt --patterns-file patterns.json
```

Expect 19 lines, one per hit, with line numbers:

```
=== Plain text | sample-sensitive.txt ===
[line 9]   PAN  →  "ABCPK1234X"
[line 10]  Aadhar  →  "4321 8765 2109"
...
```

Labels you should see: PAN, GSTIN, Aadhar (×3), EMAIL, Mobile (×2), Passport,
IPv4 (×2), Vehicle, IMEI, Visa, Mastercard, Amex, International A/C, AWS_KEY,
PrivateKeyBlock.

> **Aadhar fires three times** — once on the real Aadhaar number and twice on
> the leading 12 digits of the card numbers. That's the rule set overlapping,
> not a bug in the scanner, and it's a good illustration of why the JSON output
> carries the producing `regex` string alongside every hit.

### Test 2 — the clean file (fast path)

```bash
oar-ocr-app scan sample-clean.txt --patterns-file patterns.json
```

```
No sensitive patterns detected.
```

Phase 1 of `match_full_text` screens the whole document in one DFA pass and
returns immediately; phase 2 never runs.

### Test 3 — verbose and JSON output

```bash
oar-ocr-app scan sample-sensitive.txt --patterns-file patterns.json --output verbose
oar-ocr-app scan sample-sensitive.txt --patterns-file patterns.json --output json
```

JSON is the one to look at — it carries `is_image_match` and the `regex` that
produced each hit.

### Test 4 — filter to specific labels

```bash
oar-ocr-app scan sample-sensitive.txt --patterns-file patterns.json \
  --only PAN --only GSTIN --only Aadhar
```

Only those three rules are compiled. Passing a label that doesn't exist in
`patterns.json` produces "No patterns loaded" and exits — useful for checking
you spelled it right.

### Test 5 — PDF with a text layer, plus the keyword rule

```bash
oar-ocr-app scan sample-invoice.pdf --patterns-file patterns.json
```

Expect PAN, GSTIN, two EMAILs, Mobile, International A/C — **and** a
`FinanceKeywords` hit whose source reads
`keyword list 'keywords-finance.txt' (11 of 12 keywords matched)`.

No OCR runs here: `extract_pdf_text` finds ~615 meaningful characters, well
over the 50-character threshold, so the file is treated as a text PDF.

### Test 6 — scanned PDF (the OCR path)

```bash
oar-ocr-app scan sample-scanned.pdf --patterns-file patterns.json --output verbose
```

This PDF has **no text layer at all** (0 meaningful characters), so the scanner
prints `Scanned PDF — switching to OCR…`, shells out to `pdftoppm` to render
the page at 200 dpi, and OCRs it. Verbose output shows the OCR regions with
confidences and sources like `PDF page 1`.

Expect PAN, Aadhar, Mobile and Vehicle — though OCR is imperfect, so a hit or
two may drop out. Lower the bar if nothing comes back:

```bash
oar-ocr-app scan sample-scanned.pdf --patterns-file patterns.json \
  --min-confidence 0.3 --output verbose
```

If you see `Warning: pdftoppm not found`, install poppler-utils
(`apt install poppler-utils`, or the Windows poppler build on PATH).

### Test 7 — standalone image OCR

```bash
oar-ocr-app scan sample-payslip.png --patterns-file patterns.json --output json
```

Every hit here should have `"is_image_match": true` and a source of
`OCR region N` or `full OCR text`.

You can also run OCR on its own, with no pattern matching:

```bash
oar-ocr-app ocr sample-payslip.png --output verbose
oar-ocr-app dir . --pattern "*.png" --output text
```

### Test 8 — archive

```bash
oar-ocr-app scan sample-archive.zip --patterns-file patterns.json
```

Picks up the PAN and the email from inside `notes.txt`, plus both entry names.
Entry names are always scanned even when the contents aren't — filenames leak.

### Test 9 — the two "nothing to do" cases

```bash
oar-ocr-app scan sample-audio.mp3   --patterns-file patterns.json
oar-ocr-app scan sample-unknown.xyz --patterns-file patterns.json
```

The `.mp3` is skipped as binary media with no error. The `.xyz` comes back as
`Unsupported (xyz)` and, if you add `--db-path`, is recorded with
`ScanError = "Unsupported file type: .xyz"`.

### Test 10 — the embedding classifier

First run downloads the ~80 MB all-MiniLM-L6-v2 model, so give it a minute and
a network connection. After that it's cached.

```bash
oar-ocr-app scan sample-invoice.pdf --patterns-file patterns.json --classify
oar-ocr-app scan sample-hr.txt      --patterns-file patterns.json --classify
oar-ocr-app scan sample-clean.txt   --patterns-file patterns.json --classify
```

Expect roughly:

| File | Category | Notes |
| --- | --- | --- |
| `sample-invoice.pdf` | Finance | should clear the default 0.50 threshold |
| `sample-hr.txt` | HR | written to be squarely on-prototype |
| `sample-clean.txt` | General, or below threshold | generic prose has no strong signal |

Try the threshold both ways to see the behaviour change:

```bash
oar-ocr-app scan sample-hr.txt --patterns-file patterns.json \
  --classify --confidence-threshold 0.30    # almost anything classifies

oar-ocr-app scan sample-hr.txt --patterns-file patterns.json \
  --classify --confidence-threshold 0.80    # "below threshold — Unclassified"
```

Note that below the threshold you still get the best guess and its score on
stderr — the result isn't discarded, it's marked advisory.

### Test 11 — SQLite

```bash
sqlite3 test.db < seed-db.sql

oar-ocr-app scan sample-sensitive.txt --patterns-file patterns.json \
  --db-path test.db --classify
```

Then inspect:

```bash
sqlite3 -header -column test.db \
  "SELECT ID, FileMetaDataID, FileType, HasMatches, MatchCount,
          ClassifiedCategory, ROUND(ClassificationConfidence,3) AS conf,
          ScanError
   FROM FileCategoryDetails ORDER BY ID DESC LIMIT 5;"

sqlite3 test.db "SELECT FilePath, UploadPriority FROM FileMetaData;"

sqlite3 test.db "SELECT Matches FROM FileCategoryDetails ORDER BY ID DESC LIMIT 1;" \
  | python3 -m json.tool
```

What to check:

- `FileMetaDataID` is populated — because `seed-db.sql` inserted a row whose
  `FilePath` is the **exact string** you passed on the command line. Run the
  scan as `./sample-sensitive.txt` instead and the lookup fails and the column
  goes NULL; the scan still succeeds.
- `UploadPriority` flipped to `1` for that file — this only happens when there
  was at least one match and no scan error. Repeat with `sample-clean.txt` and
  it stays `0`.
- `AllCategoryScores` holds every category's score *and* the specific line that
  drove it, so you can see why Finance beat HR:

```bash
sqlite3 test.db "SELECT AllCategoryScores FROM FileCategoryDetails
                 WHERE AllCategoryScores IS NOT NULL
                 ORDER BY ID DESC LIMIT 1;" | python3 -m json.tool
```

### Test 12 — batch mode

```bash
oar-ocr-app batch-scan batch-input.csv results.csv --patterns-file patterns.json
column -s, -t results.csv | less -S
```

Ten input rows, ten output rows, one per file — including `not_found` for
`does-not-exist.txt`. All hits for a file are packed into semicolon-separated
lists in the last three columns.

Turn the OCR paths off to see the speed difference on the same input:

```bash
oar-ocr-app batch-scan batch-input.csv results-noocr.csv \
  --patterns-file patterns.json \
  --image-ocr false --pdf-ocr false --docx-image-ocr false --xlsx-image-ocr false
```

`sample-scanned.pdf` and `sample-payslip.png` will come back with zero matches —
their content is only reachable through OCR.

> Batch mode has **no `--classify` and no `--db-path`**. If batch is your
> production path, the classification columns can never be populated.

### Test 13 — CPU throttling

```bash
time oar-ocr-app scan sample-scanned.pdf --patterns-file patterns.json --threads 1 --ocr-sleep-ms 300
time oar-ocr-app scan sample-scanned.pdf --patterns-file patterns.json --threads 0
```

`--threads 0` lets ONNX Runtime use all cores. Add `--low-priority` to drop the
process below normal priority.

### Test 14 — quiet mode

```bash
oar-ocr-app scan sample-invoice.pdf --patterns-file patterns.json --quiet --output json
```

Mostly silent — but note that the timestamped `Docx file — scanning` /
`Text file — Scanned` progress lines still print, because those `eprintln!`s
aren't gated on `--quiet`. (The PDF branch really does say "Docx file"; that's
a copy-paste bug in `scan_file`, not you misreading the output.)

---

## 3. Regenerating the samples

```bash
python3 make_samples.py        # needs reportlab + pillow
```

Edit the line lists at the top of the script to change the content. To make a
new scanned-PDF case, keep it image-only — if it picks up a text layer, the
scanner won't route it to OCR.

---

## 4. Gotchas that will bite you

1. **The server's regexes do not port to Rust as-is.** `server.js` uses
   backreferences (`\1` in the Aadhaar and every card pattern) and lookbehind
   (`(?<=\s)` in Mobile and IPv6). The Rust `regex` crate supports **neither**.
   The patterns in this kit are rewritten equivalents. If you paste the JS ones
   into `patterns.json`, each bad one prints
   `Warning: skipping pattern 'X': ...` and is silently dropped — so a scan can
   look clean simply because half the rules never compiled. Check stderr.
2. **`RegexSet::new(...).expect(...)` can panic.** Individual pattern failures
   are handled gracefully, but a failure building the combined set aborts.
3. **Keyword `filePath` is resolved relative to your working directory**, not to
   `patterns.json`. Absolute paths are safer in production.
4. **The `FileMetaData` lookup is a literal string compare.** `sample.txt`,
   `./sample.txt` and `/full/path/sample.txt` are three different keys.
5. **`--only` filters by label, and an unknown label is fatal**, not a warning.
6. **Models are loaded even when nothing needs OCR** — a missing `.onnx` fails
   a plain-text scan.
7. **`SWIFT`, `IIN` and `Postal` are omitted from this `patterns.json` on
   purpose.** As written in `server.js` they match any eight-letter word and
   common digit runs, so they flood the output. `policy.js` disables them for
   the same reason.
