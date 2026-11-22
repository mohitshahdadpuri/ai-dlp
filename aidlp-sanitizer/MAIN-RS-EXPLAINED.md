# What `main.rs` does — a walkthrough

`main.rs` is the **Rust command-line scanner** that sits underneath the DLP
work in this project. The Chrome extension (`content.js`, `background.js`,
`adapters.js`) gates what leaves the browser; this binary is the other half —
it takes a **file on disk**, pulls text out of it (reading it, or OCR'ing it if
there is no text layer), looks for sensitive values, optionally guesses what
kind of document it is, and records the result.

One sentence: **give it a file, it tells you whether that file contains
sensitive data, what kind of document it is, and writes that verdict to a CSV
or a SQLite database.**

It is ~2,600 lines and a single file, but it is built as a straight pipeline
with clear sections. This document walks the pipeline, then covers each part in
detail, then lists the rough edges worth knowing about.

---

## 1. The pipeline in one picture

```
file path
   │
   ▼
classify_file()          →  what kind of file is this? (extension-based)
   │
   ▼
extract text             →  PDF / DOCX / XLSX / DOC / TXT / archive / email
   │                        …or OCR if the file is an image or a scanned PDF
   ▼
match_full_text()        →  regex screen + extraction  (patterns.json)
   │
   ▼
match_keywords()         →  keyword-list rules  (N-of-M word lists)
   │
   ▼
classify_document()      →  optional: Finance / Legal / HR / Medical / IT / PII
   │                        via sentence embeddings + cosine similarity
   ▼
output                   →  stdout (text / verbose / JSON), CSV row, or SQLite
```

The important design decision: **text is extracted exactly once.** `scan_file`
returns `(ScanResult, extracted_text)`, and the same string feeds the regex
pass, the keyword pass, and the embedding classifier. There is no second read
of the file for classification.

---

## 2. The four subcommands

The CLI is defined with `clap` (`Cli`, `Commands`, and the four `*Args`
structs). Binary name: `oar-ocr-app`.

| Command | What it does |
| --- | --- |
| `ocr` | Plain OCR on one or more image files. No pattern matching. |
| `dir` | Same, but globs a directory (`--pattern`, default `*.{jpg,jpeg,png,bmp,tiff,webp}`). |
| `scan` | **The main one.** One file → detect type → extract/OCR → match → optionally classify → optionally write to SQLite. |
| `batch-scan` | Read file paths from an input CSV, write one output CSV row per file. |

`main()` itself is tiny: parse args, set up `tracing` logging unless `--quiet`,
then dispatch to `run_ocr`, `collect_images` + `run_ocr`, `run_scan`, or
`run_batch_scan`.

### Flags worth knowing (`scan`)

| Flag | Default | Meaning |
| --- | --- | --- |
| `--patterns-file` | `patterns.json` | Where the regex + keyword rules come from |
| `--only LABEL` | (all) | Repeatable; restrict to specific pattern labels |
| `--min-confidence` | `0.5` | Drop OCR regions below this confidence |
| `--output` | `text` | `text`, `verbose`, or `json` |
| `--db-path` | (none) | If set, insert the result into SQLite |
| `--is-uploaded` | `false` | Sets `IsUploaded=1` on the inserted row |
| `--threads` | `2` | Caps ONNX/OpenMP/Rayon threads (0 = all cores) |
| `--ocr-sleep-ms` | `0` | Sleep between OCR pages/images to flatten CPU spikes |
| `--low-priority` | `false` | Drops the process to below-normal priority |
| `--classify` | `false` | Run the embedding classifier |
| `--confidence-threshold` | `0.50` | Minimum cosine similarity to accept a category |

`batch-scan` has its own set, including four OCR on/off switches
(`--image-ocr`, `--docx-image-ocr`, `--xlsx-image-ocr`, `--pdf-ocr`, all
defaulting to true) that get bundled into an `OcrFlags` struct and passed down
into `scan_file`. The `scan` subcommand always uses `OcrFlags::all_enabled()`.

---

## 3. File type detection — `classify_file`

Pure extension matching into the `FileKind` enum. No magic-byte sniffing.

| `FileKind` | Extensions | Handling |
| --- | --- | --- |
| `Image` | jpg, jpeg, png, bmp, tiff, tif, webp, gif | OCR |
| `Pdf` | pdf | Text extraction, falls back to OCR if the text layer is empty |
| `Docx` | docx | XML paragraph text + OCR of embedded images |
| `Doc` | doc | `antiword`, else raw ASCII scrape |
| `Xlsx` | xlsx, xls, ods | All cells of all sheets + OCR of embedded images |
| `PlainText` | txt, csv, log, json, xml, html, md, yaml, toml, sql, ini, config, **pem, crt, key**, eml | Read as UTF-8 |
| `Archive` | zip, rar, 7z, apk, ipa | Entry names + contents of text-like entries |
| `Email` | msg, pst, ost | External CLI tools, else ASCII scrape |
| `BinarySkip` | mp3, mp4 | Skipped cleanly, no error |
| `Unsupported(ext)` | anything else | Recorded in the DB with a `ScanError`, nothing scanned |

Note that certificate and key files are treated as plain text, which is
deliberate — they are base64 and their contents are exactly the kind of thing a
DLP scan wants to catch.

---

## 4. Text extraction

Each extractor is small and defensive; most failures degrade to an empty string
plus a warning rather than aborting the scan.

- **`extract_pdf_text`** — uses the `pdf_extract` crate. Returns
  `(text, is_scanned)`, where `is_scanned` is a simple heuristic: fewer than
  **50 non-whitespace characters** means there is no real text layer, so the
  file is treated as a scan and routed to OCR.
- **`extract_docx_text`** — `docx_rs`, walking
  `document.children → Paragraph → Run → Text`. Paragraphs become lines.
  *Only body paragraphs* — headers, footers, footnotes, text boxes and table
  cells outside that path are not picked up.
- **`extract_xlsx_text`** — `calamine` (`open_workbook_auto`, so it also covers
  `.xls` and `.ods`). Every sheet, every row, cells joined by spaces.
- **`extract_doc_text`** — tries the `antiword` CLI first; if it's missing or
  returns nothing, falls back to `extract_printable_strings`-style scraping:
  pull every run of ≥ 4 printable ASCII bytes out of the binary. Noisy, but it
  catches most visible text.
- **`extract_archive_text`** — for zip/apk/ipa, opens with the `zip` crate and
  always adds **every entry name** to the text (filenames leak information), plus
  the contents of entries that look textual (`is_text_entry`) and are under 5 MB.
  For rar/7z it shells out to `unrar l` / `7z l` and scans the **listing output
  only** — entry names, not contents.
- **`extract_email_text`** — `.msg` via `msgconvert`, `.pst`/`.ost` via
  `readpst` into a temp directory that is read back and then deleted. If the
  tools aren't installed, it returns a placeholder string saying so (which is
  itself then regex-scanned, harmlessly). `.eml` never reaches here — it is
  classified as plain text.

---

## 5. The OCR path

OCR is PaddleOCR v5 ONNX models driven through the `oar_ocr` crate. Three model
files are needed, with defaults under `models/`:

- `pp-ocrv5_mobile_det.onnx` — text **detection** (where the text is)
- `pp-ocrv5_mobile_rec.onnx` — text **recognition** (what it says)
- `ppocrv5_dict.txt` — character dictionary

Optional orientation classifiers can be added via `--orient-model` and
`--line-orient-model` on the `ocr`/`dir` commands.

Three places OCR gets used:

1. **Standalone images** — load, `predict`, keep regions above
   `--min-confidence`, each labelled `OCR region N`.
2. **Scanned PDFs** (`ocr_scanned_pdf`) — shells out to **`pdftoppm`**
   (poppler-utils) to render pages to PNG at 200 dpi into the temp dir, globs
   them back, OCRs each page, tags regions with `PDF page N`, and deletes the
   temp images. If `pdftoppm` is missing it warns and tries to OCR the PDF file
   directly, which will generally produce nothing.
3. **Embedded images in DOCX/XLSX** (`extract_images_from_zip` +
   `ocr_image_bytes`) — DOCX and XLSX are ZIP files, so it pulls anything under
   `word/media/` or `xl/media/`, writes each to a temp file (the OCR loader
   wants a path), OCRs it, then deletes it. Regions are tagged
   `embedded image '<name>' region N`.

Every OCR hit carries `is_image_match: true` through to the output, so a
consumer can tell "this PAN number was in a picture" from "this PAN number was
in the text".

---

## 6. Pattern matching

### Where the rules come from

`patterns.json` is an array, and each entry is one of two shapes:

```json
[
  { "label": "PAN", "pattern": "\\b([A-Z]{3}[CPHFATBLJG][A-Z]\\d{4}[A-Z])\\b" },

  { "label": "KeywordTest",
    "filePath": "C:\\path\\keywordTest.txt",
    "CaseSensitive": "true",
    "MinimumWordMatchCount": 5 }
]
```

`load_pattern_entries_from_json` parses these into `PatternEntry::Regex` or
`PatternEntry::Keyword`, and `PatternSet::from_json` compiles them.
Individually broken entries (bad regex, missing keyword file, empty keyword
file) print a warning and are skipped — they don't kill the run. Missing both
`pattern` and `filePath` is a hard error.

### Regex: the two-phase trick

`PatternSet` holds both a `RegexSet` and the individual `Regex` objects, and
`match_full_text` exploits that:

- **Phase 1** — `set.matches(text)` runs *all* patterns over the whole document
  in a single DFA pass and returns which ones fire anywhere. If none fire (the
  common case), return immediately.
- **Phase 2** — only the patterns that fired are re-run with `find_iter` to get
  the actual spans and matched text.

Line numbers come from `build_newline_index` + `line_number_at` (binary search
over newline byte offsets), and the newline index is only built lazily, on the
first real hit. The net effect is that a clean document costs roughly one pass
over the text, not one pass per pattern per line.

`match_ocr_regions` matches each OCR region separately (so the `source` says
which region), then also matches the **joined** text of all regions to catch
values that got split across region boundaries, de-duplicating on
(label, matched text).

### Keyword lists

`match_keywords` handles the second rule type: a file of one keyword per line,
and a threshold. The pattern fires only when **at least `MinimumWordMatchCount`
distinct keywords** from that file appear somewhere in the document. Keywords
are lower-cased at load time when the rule is case-insensitive, so matching is a
plain `contains` check. The resulting `PatternMatch` records
`"N of M keywords matched"` in its `source` field.

Keyword matching runs once over the **full extracted text**, after `scan_file`
returns, and `append_matches` merges the hits into the existing `ScanResult` —
so every downstream consumer (DB, CSV, printers) treats them exactly like regex
hits with no extra plumbing.

---

## 7. The embedding classifier (`--classify`)

This is the most interesting section, and it is self-contained at the top of
the file.

**The idea.** Each category is described by a handful of prototype sentences
(`CATEGORY_PROTOTYPES` — seven categories: Finance, Legal, HR, Medical, IT,
PII, General). Embed those sentences, average them per category to get a
**centroid**, then embed the document and pick the category whose centroid is
closest by cosine similarity.

**The mechanics.**

1. `get_embedding_model()` lazily loads **all-MiniLM-L6-v2** via `fastembed`
   (~80 MB, CPU-only, downloaded on first use and cached). Stored in a
   `OnceLock<Arc<Mutex<TextEmbedding>>>`, so it loads once per process.
2. `get_or_build_centroids()` embeds the prototypes once (~0.2s) and caches the
   result in another `OnceLock`.
3. `classify_document()` does the actual work:
   - Builds a **512-character chunk** from the first 20 meaningful lines and
     embeds it. This chunk drives the overall score.
   - Separately splits the document into up to **200 line-level segments**
     (trimmed to 200 chars each) and embeds those too.
   - For each category: score = cosine similarity of the chunk to the centroid;
     *evidence* = the single segment most similar to that centroid.
   - Sorts descending, takes the top category.
4. If the top score clears `--confidence-threshold`, `classified = true`.
   Otherwise a result is still returned with `classified = false` and the best
   guess retained — the caller treats it as advisory.

The per-category "matching line" is the thoughtful bit: without it, every
category would be justified by the same 512-char chunk, which tells you nothing
about *why* Finance beat HR. With it, a wrong or low-confidence classification
stays diagnosable later, from the stored JSON, without re-running the scan.

Threshold guidance from the code's own comments: ~0.45 broad, ~0.55 moderate,
~0.65 strict.

---

## 8. Output

### stdout

`print_scan_result` dispatches on `--output`. `scan_result_parts` flattens any
`ScanResult` variant into `(path, file_type, regions, matches)` so all three
printers share one accessor.

- `text` — a header line plus one line per hit.
- `verbose` — box-drawn header, the full OCR region dump with confidences, then
  a match table.
- `json` — `{ mode, file, matched, sensitive_matches[], ocr_regions[]? }`.

### Batch CSV

`run_batch_scan` reads paths with `read_input_csv`, which accepts either a
proper CSV with a `filepath` header column **or** a bare list of paths one per
line (it detects the header and adapts). It builds the pattern set and the OCR
pipeline **once** for the whole batch, then writes:

```
row,filepath,file_type,has_matches,match_count,matched_labels,matched_texts,matched_sources
```

Guaranteed **one row per file** — all hits are packed into semicolon-separated
lists in the last three columns. Missing files get a `not_found` row; scan
failures get an `error` row with the message in `matched_labels`. `csv_field`
handles quoting.

### SQLite (`--db-path`, `scan` only)

`open_db` opens the DB, sets WAL + `synchronous=NORMAL`, creates
`FileCategoryDetails` if absent, and then does a small **migration**: it blindly
tries `ALTER TABLE ADD COLUMN` for the three classification columns and ignores
the error if they already exist (SQLite has no `IF NOT EXISTS` for that).

Table shape:

| Column | Notes |
| --- | --- |
| `FileMetaDataID` | FK looked up from `FileMetaData.FilePath`; NULL if no match |
| `FilePath`, `FileType` | |
| `HasMatches`, `MatchCount` | |
| `Matches` | JSON array: label, matched_text, source, is_image_match, regex, WordCloud |
| `IsUploaded`, `ScannedAt`, `ScanError` | |
| `ClassifiedCategory` | **only set when confidence cleared the threshold** |
| `ClassificationConfidence` | always stored when classification ran |
| `AllCategoryScores` | JSON: per-category `{score, text}` plus `sample_text` |

Then the side effect that matters operationally: if the scan produced **at least
one match** and the `FileMetaData` row was found, `update_upload_priority` sets
`FileMetaData.UploadPriority = 1` — flagging that file for upload. No matches,
or an unsupported file type, leaves it untouched. A failure there warns but
never fails the scan.

---

## 9. CPU throttling

Because this is meant to run on user endpoints alongside real work:

- `apply_thread_limit` sets `OMP_NUM_THREADS`, `ORT_NUM_THREADS` and
  `RAYON_NUM_THREADS` **before** the OCR pipeline is built, since ONNX Runtime
  reads them at session creation. Default 2.
- `apply_low_priority` drops process priority — `wmic ... setpriority "below
  normal"` on Windows, `renice +10` elsewhere. Shelling out avoids pulling in
  platform crates.
- `--ocr-sleep-ms` inserts a sleep between OCR pages/images so inference doesn't
  present as one long CPU pin.

---

## 10. External tools it depends on

None are required to build; each is a graceful-degradation path at runtime.

| Tool | Needed for | Without it |
| --- | --- | --- |
| `pdftoppm` (poppler-utils) | Scanned PDF OCR | Warns; scanned PDFs yield nothing |
| `antiword` | `.doc` text | Falls back to ASCII scraping |
| `unrar` / `7z` | RAR / 7z listings | Placeholder note in the text |
| `msgconvert` | `.msg` email | Falls back to ASCII scraping |
| `readpst` (libpst) | `.pst` / `.ost` | Placeholder note in the text |

---

## 11. Function reference

| Function | Role |
| --- | --- |
| `main` | Parse CLI, init logging, dispatch |
| `run_scan` | Single-file orchestration: patterns → throttle → OCR build → scan → keywords → classify → DB |
| `scan_file` | The big `match` on `FileKind`; returns `(ScanResult, extracted_text)` |
| `run_batch_scan` | CSV in, CSV out, one row per file |
| `run_ocr` / `collect_images` | The `ocr` and `dir` subcommands |
| `classify_file` | Extension → `FileKind` |
| `extract_*_text` | Per-format text extraction |
| `extract_images_from_zip`, `ocr_image_bytes` | Embedded-image OCR |
| `ocr_scanned_pdf` | Render + OCR a scanned PDF |
| `PatternSet::from_json`, `load_pattern_entries_from_json`, `load_keywords_from_file` | Rule loading |
| `match_full_text`, `match_ocr_regions`, `match_keywords` | Matching |
| `build_newline_index`, `line_number_at` | Line numbers for hits |
| `classify_document`, `build_category_centroids`, `cosine_similarity`, `centroid` | Embedding classification |
| `open_db`, `get_file_metadata_id`, `insert_file_category`, `update_upload_priority`, `build_matches_json` | SQLite |
| `append_matches`, `collect_hits`, `all_matches_flat`, `scan_result_parts` | `ScanResult` accessors |
| `print_scan_text/verbose/json`, `print_text/verbose/json` | Output |
| `apply_thread_limit`, `apply_low_priority` | CPU control |

---

## 12. Rough edges worth knowing about

None of these are fatal, but they'd be the first things to look at.

1. **`scan_result_file_type` leaks memory.** The `Unsupported` arm uses
   `Box::leak(format!(...))` to manufacture a `&'static str`. Every unsupported
   file in a batch leaks a small allocation permanently. Returning `String`, or
   a fixed `"Unsupported"` with the extension carried separately, would fix it.
2. **Copy-pasted log lines.** The `Pdf` arm of `scan_file` prints
   `"Docx file — scanning"`. The XLSX arm prints `"RegEx Match Dome"`. Cosmetic,
   but confusing in logs.
3. **Progress `eprintln!`s ignore `--quiet`.** The timestamped
   scanning/scanned/matched lines in the PDF, DOCX, XLSX and plain-text arms are
   unconditional, unlike everything around them. They also duplicate what
   `tracing` is set up to do.
4. **`--classify` only exists on `scan`.** `batch-scan` never classifies and
   never writes to SQLite, so the batch path can't populate the classification
   columns. If batch is the production path, that's a gap.
5. **`ScanResult::CsvRow` looks vestigial.** Every accessor recurses through it,
   but nothing constructs it — a leftover from a per-row output design.
6. **Model lock churn in `classify_document`.** `model.lock().unwrap()` is taken
   separately for the chunk and the segments, and `.unwrap()` on a poisoned
   mutex would panic. Fine single-threaded; worth tightening if this ever runs
   concurrently.
7. **Keyword matching lower-cases the whole document** on every call
   (`text.to_lowercase()`), even when every rule is case-sensitive.
8. **The scanned-PDF heuristic is crude.** Under 50 non-whitespace characters →
   "scanned". A mostly-image PDF with a short real text layer will be treated as
   text-only and its images never OCR'd.
9. **`ocr_scanned_pdf` uses a fixed temp prefix** (`oar_ocr_pdf_page`), so two
   concurrent scans would collide on page images. Elsewhere the code uses
   `uuid_simple()` for exactly this reason.
10. **`RegexSet::new(...).expect(...)`** in `PatternSet::from_json` will panic
    rather than error out, even though individual pattern failures are handled
    gracefully just above it.
11. **`WordCloud` is always JSON `null`** in both the DB and JSON output — a
    placeholder for a consumer's schema.
