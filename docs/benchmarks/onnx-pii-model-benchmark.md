# Compact ONNX PII Model Benchmark (PR-3 Triage)

This report records the Linux ONNX Runtime triage benchmark comparing two compact Apache-2.0 PII models against the current default `gliner_multi_pii-v1` detector on `eval/prompts.jsonl` (269 prompts: 135 `tune`, 134 `holdout`; 90 clean prompts, 29 `PersonName`, 41 `Address`).

> **Verdict:** **Keep `onnx-community/gliner_multi_pii-v1` (`onnx/model_uint8.onnx`) as the default Rust NER model for now.** `unintellect/kavach-v1` posted a strong Linux result (faster, lower RSS, higher `PersonName` and `Address` recall at equal 1.1% clean-prompt FP), **but** cannot load in current `aidlp-sanitizer/src/ner.rs`, ships INT8 (U8S8) weights that require non-VNNI AVX2 verification on Windows, and does not detect `MedicalInfo`. Re-evaluate promotion after Windows non-VNNI AVX2 verification and the ONNX Runtime `2.0.0-rc.15` bump in PR-4.

---

## 1. Benchmark Environment

- **OS / Architecture:** Linux x86_64
- **CPU:** Intel(R) Xeon(R) Processor, 8 vCPUs (`onnxruntime` intra-op threads capped at `4`, matching `aidlp-sanitizer/src/ner.rs`)
- **CPU Vector Flags (VNNI):** `avx`, `avx2`, `avx512_vnni`, `avx_vnni` (**note:** this host **has** VNNI; it does **not** reproduce non-VNNI AVX2 U8S8 saturation risks seen on older x86/Ryzen laptops)
- **Memory:** 15 GiB RAM
- **Python packages (isolated temp venv outside repo):** `onnxruntime 1.32.0`, `tokenizers 0.22.2` (`>=0.20,<0.23` required because `tokenizers 1.0.1` changed `Tokenizer.encode`), `numpy 2.5.5`, `huggingface_hub 1.33.0`, `onnx 1.24.0`
- **Harness:** [`eval/bench_onnx_pii.py`](../../eval/bench_onnx_pii.py) (each model runs in a fresh subprocess so `peak_rss_mib` measures isolated `VmHWM`; 1 untimed warmup inference precedes timing)
- **Scoring:** Exact match on NFC-normalized, casefolded, whitespace-collapsed values matching `eval/run_eval.py`. Clean-prompt FP % measures NER-only detections on the 90 clean prompts (`46` tune, `44` holdout). Partial recall counts exact hits plus misses where gold/prediction overlap via containment or token overlap ≥ 0.5.

---

## 2. Models Benchmarked & License Notes

*(Kept here rather than root `THIRD_PARTY_NOTICES.md`, which is introduced separately in PR-1. No model weights are committed to this repository; neither candidate is bundled.)*

| Role | Hugging Face Repo & Pinned Revision | ONNX Artifact | SHA-256 (prefix) | License | Upstream Base / Attribution |
|---|---|---|---|---|---|
| Baseline | `onnx-community/gliner_multi_pii-v1` @ `2e0397a7e8a250d76c37122232b3cbde42c8d629` | `onnx/model_uint8.onnx` | `7188f9b2aab6d1d6` | Apache-2.0 | `urchade/gliner_multi_pii-v1` (Apache-2.0); `microsoft/mdeberta-v3-base` (MIT) |
| Candidate A | `unintellect/kavach-v1` @ `e4ed2da4e2b212fe242145a6202417404f09d81b` | `onnx/model_int8.onnx` | `6896de28f39bf334` | Apache-2.0 | `ai4bharat/IndicBERTv2-MLM-only` (MIT); preserves `NOTICE` (Copyright 2026 Unintellect / AI4Bharat) |
| Candidate B | `knowledgator/gliner-pii-edge-v1.0` @ `ac1f99e7bb9fd595cc04bec15e608072971a3c0b` | `onnx/model_quint8.onnx` | `988acb03456b26e2` | Apache-2.0 | `jhu-clsp/ettin-encoder-32m` (token-level GLiNER, English) |

**Explicitly excluded:** `iiiorg/piiranha-v1-detect-personal-information` (`CC-BY-NC-ND-4.0`, non-commercial/no-derivatives).

---

## 3. Architecture & Quantization Audit

Neither candidate can load directly in the current Rust host because `aidlp-sanitizer/src/ner.rs` (lines 523–555) requires `gliner_config.json`, exact 6-input span-level GLiNER signatures (`input_ids`, `attention_mask`, `words_mask`, `text_lengths`, `span_idx`, `span_mask`), and a 4D span logits tensor `[1, count, max_width, num_labels]`.

| Property | Baseline (`gliner_multi_pii-v1`) | Candidate A (`kavach-v1`) | Candidate B (`gliner-pii-edge-v1.0`) |
|---|---|---|---|
| Model Architecture | Span-level GLiNER (`markerV0`, `mdeberta-v3-base`) | `BertForTokenClassification` (`IndicBERTv2`, 71 BIO labels) | Token-level GLiNER (`span_mode: "token_level"`, `ettin-encoder-32m`) |
| `gliner_config.json` | Present | Absent (uses `onnx/config.json` with `id2label`) | Present (`max_len: 2048`, `span_mode: "token_level"`) |
| ONNX Inputs | 6: `input_ids`, `attention_mask`, `words_mask`, `text_lengths`, `span_idx`, `span_mask` | 2: `input_ids`, `attention_mask` | 4: `input_ids`, `attention_mask`, `words_mask`, `text_lengths` |
| ONNX Output (`logits`) | `[B, num_words, max_width, num_labels]` | `[B, seq_len, 71]` | Runtime `[B, num_words, num_labels, 3]` *(symbolic graph metadata lists `['position', 'batch_size', 'sequence_length', 3]`)* |
| Quantization Ops | `DynamicQuantizeLinear: 56`, `MatMulInteger: 81`, `DynamicQuantizeLSTM: 1` | `DynamicQuantizeLinear: 49`, `MatMulInteger: 37` | `DynamicQuantizeLinear: 45`, `MatMulInteger: 45`, `DynamicQuantizeLSTM: 1` |
| Initializer Dtypes | `FLOAT: 243`, **`UINT8: 164`**, `INT8: 4` (**U8U8**) | `FLOAT: 151`, `UINT8: 10`, **`INT8: 98`** (**U8S8**) | `FLOAT: 75`, **`UINT8: 92`**, `INT8: 4` (**U8U8**) |
| Loads in `ner.rs:524-529`? | Yes | **No** (missing 4 GLiNER inputs + `gliner_config.json` + 3D BIO output) | **No** (missing `span_idx`/`span_mask`; token-level `[start, end, inside]` output) |

### Rust Decoder Work Required If Promoted

- **If promoting `kavach-v1` (Candidate A):**
  1. Add a token-classification loader branch (or isolated module `src/ner_tok.rs`) that detects `onnx/config.json` + 2-input graph (`input_ids`, `attention_mask`) and 3D float32 logits `[1, seq_len, num_labels]`.
  2. Implement UTF-8-safe BIO aggregation using `tokenizers` character offsets (`enc.get_offsets()`), skipping `special_tokens_mask`, stripping boundary punctuation, and chunking cleanly at `max_position_embeddings = 512` with overlap/stride so entities at chunk boundaries are not split.
  3. Map the 35 entity classes explicitly to AIDLP canonical types (`PERSON` → `PersonName`, `ADDRESS` → `Address`, `ORGANIZATION` → `Organization`, `DATE_OF_BIRTH` → `DateOfBirth`, `BANK_ACCOUNT` → `BankAccount`, `SECRET` → `CredentialsAndSecrets`, `DRIVING_LICENSE`/`RATION_CARD`/`NATIONAL_ID` → `OtherPII`), omitting noisy non-NER labels (`DATE`, `AMOUNT`, `AGE`, `URL`, `REFERENCE_ID`) and deferring checksummed IDs (`AADHAAR`, `PAN`, `TAX_ID`, `IFSC`, `UPI_ID`, `PAYMENT_CARD`, etc.) to Tier 0 regex validators.
  4. Reuse `ner.rs::merge_addresses` postal suffix extension to recover trailing PIN/ZIP codes dropped by Kavach.
  5. Wrap execution in existing `BoundedDetector` deadline/input caps and **verify U8S8 vs U8U8 accuracy on non-VNNI AVX2 Windows CPUs** (re-quantizing to U8U8 if U8S8 saturates, matching the warning in `aidlp-sanitizer/src/ner.rs`).
- **If promoting `gliner-pii-edge-v1.0` (Candidate B):**
  1. Add a 4-input GLiNER loader detecting `span_mode: "token_level"` in `gliner_config.json` and 4D output `[B, num_words, num_labels, 3]`.
  2. Implement start/end/inside sigmoid decoding (`starts[s, c] >= thr`, `ends[e, c] >= thr`, all `inside[s..=e, c] >= thr`) instead of `span_idx`/`span_mask` span logits.
  3. Not recommended given accuracy/FP results below.

---

## 4. Observed Linux Benchmark Results

Sizes are decimal MB (`10^6` bytes); peak RSS is binary MiB (`VmHWM`). Baseline uses the exact `MULTILINGUAL_PII_LABELS` thresholds and post-filters from `aidlp-sanitizer/src/ner.rs` (`person: 0.17` with `CONFIDENT_PERSON=0.27` + `plausible_weak_name`, `address: 0.19` + `merge_addresses`, `date: 0.17` + `birth_date_context`, etc.). Candidate A is shown at threshold `0.50`; Candidate B at its README default `0.30`.

| Model | ONNX (MB) | Bundle (MB) | Load (ms) | Peak RSS (MiB) | Split | p50 (ms) | p95 (ms) | PersonName P / R (part.) | Address P / R (part.) | Clean FP % |
|---|---:|---:|---:|---:|---|---:|---:|---|---|---:|
| `baseline` | 349.12 | 365.45 | 1576.2 | 923.5 | tune | 35.3 | 50.6 | 85.7% / 92.3% (92.3%) | 64.3% / 40.9% (54.5%) | 0.0% (0/46) |
| `baseline` | 349.12 | 365.45 | 1576.2 | 923.5 | holdout | 35.5 | 55.9 | 75.0% / 75.0% (81.2%) | 61.5% / 42.1% (52.6%) | 2.3% (1/44) |
| `baseline` | 349.12 | 365.45 | 1576.2 | 923.5 | all | 35.4 | 53.0 | 80.0% / 82.8% (86.2%) | 63.0% / 41.5% (53.7%) | 1.1% (1/90) |
| `kavach-v1` (thr `0.50`) | 278.39 | 286.15 | 795.7 | 573.3 | tune | 5.2 | 9.4 | 92.9% / 100.0% (100.0%) | 60.0% / 68.2% (95.5%) | 0.0% (0/46) |
| `kavach-v1` (thr `0.50`) | 278.39 | 286.15 | 795.7 | 573.3 | holdout | 5.2 | 10.6 | 87.5% / 87.5% (100.0%) | 66.7% / 73.7% (100.0%) | 2.3% (1/44) |
| `kavach-v1` (thr `0.50`) | 278.39 | 286.15 | 795.7 | 573.3 | all | 5.2 | 9.7 | 90.0% / 93.1% (100.0%) | 63.0% / 70.7% (97.6%) | 1.1% (1/90) |
| `gliner-pii-edge-v1.0` (thr `0.30`) | 45.82 | 49.41 | 337.9 | 157.3 | tune | 8.2 | 14.1 | 24.4% / 84.6% (92.3%) | 23.3% / 31.8% (86.4%) | 84.8% (39/46) |
| `gliner-pii-edge-v1.0` (thr `0.30`) | 45.82 | 49.41 | 337.9 | 157.3 | holdout | 8.1 | 15.7 | 25.0% / 81.2% (87.5%) | 31.8% / 36.8% (73.7%) | 90.9% (40/44) |
| `gliner-pii-edge-v1.0` (thr `0.30`) | 45.82 | 49.41 | 337.9 | 157.3 | all | 8.1 | 14.3 | 24.7% / 82.8% (89.7%) | 26.9% / 34.1% (80.5%) | 87.8% (79/90) |

### Threshold Sensitivity (`all` split, 269 prompts)

**`kavach-v1`:**

| Threshold | PersonName P / R (part.) | Address P / R (part.) | Clean FP % |
|---:|---|---|---:|
| 0.50 | 90.0% / 93.1% (100.0%) | 63.0% / 70.7% (97.6%) | 1.1% (1/90) |
| 0.65 | 90.0% / 93.1% (100.0%) | 61.4% / 65.9% (92.7%) | 1.1% (1/90) |
| 0.75 | 90.0% / 93.1% (100.0%) | 62.8% / 65.9% (92.7%) | 1.1% (1/90) |
| 0.80 | 90.0% / 93.1% (100.0%) | 62.8% / 65.9% (92.7%) | 1.1% (1/90) |
| 0.85 | 90.0% / 93.1% (100.0%) | 66.7% / 63.4% (87.8%) | 1.1% (1/90) |

**`gliner-pii-edge-v1.0`:**

| Threshold | PersonName P / R (part.) | Address P / R (part.) | Clean FP % |
|---:|---|---|---:|
| 0.30 | 24.7% / 82.8% (89.7%) | 26.9% / 34.1% (80.5%) | 87.8% (79/90) |
| 0.50 | 58.5% / 82.8% (89.7%) | 57.1% / 29.3% (46.3%) | 27.8% (25/90) |
| 0.65 | 95.0% / 65.5% (69.0%) | — / 0.0% (0.0%) | 3.3% (3/90) |
| 0.75 | 90.0% / 31.0% (34.5%) | — / 0.0% (0.0%) | 0.0% (0/90) |
| 0.80 | 100.0% / 10.3% (10.3%) | — / 0.0% (0.0%) | 0.0% (0/90) |

*(At `0.65`, the lowest threshold clearing the `<= 5%` clean-prompt FP gate, `gliner-pii-edge-v1.0` misses 100% of `Address` spans.)*

---

## 5. Partial-Win & Failure-Mode Analysis

- **`kavach-v1` (Candidate A) — promising Linux triage, blocked on U8S8 + Windows + `MedicalInfo`:**
  - **Headline wins on VNNI Linux:** 20.3% smaller ONNX file (278.39 vs 349.12 MB), 37.9% lower peak RSS (573.3 vs 923.5 MiB), 2.0× faster load (795.7 vs 1576.2 ms), **6.8× lower p50 latency** (5.2 vs 35.4 ms), higher `PersonName` recall (93.1% vs 82.8% exact; **100.0% vs 86.2% partial**), and higher `Address` recall (70.7% vs 41.5% exact; **97.6% vs 53.7% partial**) at identical 1.1% clean-prompt FP (`near-miss-port`: flagged `8080` as `SECRET`).
  - **Threshold stability:** `PersonName` and clean-prompt FP stayed flat across `0.50`–`0.85`; only `Address` traded recall for precision slightly.
  - **Why exact Address recall is 70.7% while partial recall is 97.6%:** Nearly all non-exact `kavach-v1` address hits simply drop the trailing postal/PIN code (e.g., `c-6, shastri colony, ajmer` instead of `c-6, shastri colony, ajmer 305001`, or `वार्ड ४, गांधी चौक, सीकर` without `332001`), and `pii-10` excludes the honorific `Dr` from `Dr Meera Nair`. Reusing `ner.rs::merge_addresses` postal suffix extension would likely convert most of those partials into exact hits.
  - **Key gaps to check before promotion:**
    1. **U8S8 non-VNNI AVX2 risk:** `onnx/model_int8.onnx` uses **INT8 weights (`98 INT8`, `10 UINT8`)**. Consumer x86 CPUs without `avx512vnni`/`avxvnni` can suffer accuracy degradation on U8S8 `MatMulInteger`.
    2. **No `MedicalInfo` coverage:** Per the `kavach-v1` model card, it does not detect health conditions (unlike `gliner_multi_pii-v1`).
    3. **Architecture change:** Requires a new Rust token-classification loader and BIO decoder (~150–250 LOC) with stride-safe chunking.
- **`gliner-pii-edge-v1.0` (Candidate B) — rejected as multilingual default:**
  - **Resource wins only:** 86.9% smaller ONNX file (45.82 MB), 83.0% lower peak RSS (157.3 MiB), 4.7× faster load (337.9 ms), and 4.4× faster p50 latency (8.1 ms).
  - **Unacceptable quality/FP trade-off:** Fails the `<= 5%` clean-prompt FP gate heavily at `0.30` (**87.8%**, flagging tech words/brands like `JavaScript`, `Reliance Industries`, `month`, `Hindi`) and `0.50` (**27.8%**). Raising threshold to `0.65` passes FP (`3.3%`) but drops `Address` recall to **0.0%**.
  - **Devanagari splitting artifact:** The whitespace/word regex `\w+(?:[-_]\w+)*|\S` splits Devanagari combining vowel signs (matras such as `ा`), causing boundary bleeds like `ा 22 mg road, bengaluru` (`pii-05`) and `ा नाम amit verma` (`pii-15`). (Note: `aidlp-sanitizer/src/ner.rs` uses the same word regex and shares this risk for Indic scripts.)
- **`baseline` (`gliner_multi_pii-v1`) — clean baseline:**
  - Clean-prompt FP: 1.1% (1/90; `m4-gstin-invalid-3` flagged `GSTIN` as `PersonName`).
  - Partial misses include truncated multi-part addresses (`room 12, narmada hostel` missing `rnt marg, indore 452001`; `32 station road` missing `gokul nagar, patna 800001`) and leading label words (`patient kiran joshi`, `courier h.no. 45...`).

---

## 6. Reproducing & Verifying on Windows (Non-VNNI AVX2)

> **Important:** Do **not** promote `kavach-v1` based on Linux VNNI numbers alone. Run the commands below on a Windows x86_64 test machine **without** `avx512vnni`/`avxvnni` before deciding whether to build a Rust BIO decoder or re-quantize `kavach-v1` to U8U8.

### PowerShell Verification Commands

Replace `<repo-root>`, `<bench-venv>`, and `<models-dir>` with local paths outside the repository:

```powershell
# 1. Record CPU model and confirm AVX2/VNNI support (no hardcoded machine names)
Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors

# 2. Create an isolated benchmark venv outside the repository
python -m venv <bench-venv>
<bench-venv>\Scripts\pip install onnxruntime "tokenizers>=0.20,<0.23" numpy huggingface_hub

# 3. Run the Python ONNX triage harness (downloads pinned revisions into <models-dir>)
Set-Location <repo-root>
<bench-venv>\Scripts\python eval\bench_onnx_pii.py `
    --models-dir <models-dir> `
    --download `
    --json-out <models-dir>\bench-win-avx2.json

# 4. Also compare kavach-v1 threshold stability on non-VNNI AVX2
foreach ($t in 0.50, 0.65, 0.75) {
    Write-Host "=== kavach-v1 threshold $t ==="
    <bench-venv>\Scripts\python eval\bench_onnx_pii.py `
        --models kavach-v1 `
        --models-dir <models-dir> `
        --kavach-threshold $t
}

# 5. Confirm current default Rust host parity on baseline model_uint8.onnx
$env:AIDLP_NER_MODEL_DIR = '<models-dir>\baseline'
$env:FASTEMBED_CACHE_DIR = '<minilm-cache>'
Set-Location <repo-root>\aidlp-sanitizer
cargo test --release --locked --target x86_64-pc-windows-msvc -- --ignored real_gliner_model
python ..\eval\run_eval.py --engine tiered --split holdout `
    --exe target\x86_64-pc-windows-msvc\release\AIDLPAssist.exe --json
```

If `kavach-v1` degrades noticeably on non-VNNI AVX2 Windows relative to the Linux table above, re-quantize `unintellect/kavach-v1` FP32 weights using dynamic **U8U8** (`QuantType.QUInt8`) and re-run step 4 before writing the Rust BIO decoder.

---

## 7. Next Steps / Promotion Criteria

1. Keep `onnx-community/gliner_multi_pii-v1` (`model_uint8.onnx`) as default in `aidlp-sanitizer`.
2. Re-run `eval/bench_onnx_pii.py` on Windows non-VNNI AVX2 (and inspect `PeakWorkingSet64` inside the native host).
3. After PR-4 bumps `ort` from `2.0.0-rc.12` to `2.0.0-rc.15`, re-verify final promotion numbers against the upgraded ONNX Runtime release (and evaluate `eval/external/*.jsonl` from PR-2 plus `eval/run_names.py` and `MedicalInfo` coverage impact).
4. Consider fixing Devanagari combining-mark splitting in `ner.rs::words` (`[\p{L}\p{M}\p{N}_]+`) in a dedicated follow-up PR with tune/holdout verification.
