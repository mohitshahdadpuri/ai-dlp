# Tiered detection evaluation

Run from the repo root with a built native host. The default executable is
`aidlp-sanitizer/target/release/AIDLPAssist` (with `.exe` on Windows).
Pass `--exe` to select a different build.

```sh
python eval/run_eval.py --engine regex --split all
python eval/run_eval.py --engine ner --split tune --show-errors
python eval/run_eval.py --engine tiered --split holdout --json
python eval/run_eval.py --engine llm --models gemma3:1b gemma3:4b
```

The evaluator uses `aidlp-sanitizer/tools/eval_host.py` to send native
`scan_text` requests. That script also accepts the same flags directly.
Set `AIDLP_NER_MODEL_DIR` for GLiNER.
The LLM engine uses the host's Ollama configuration and environment
(e.g. `AIDLP_LLM_ENDPOINT`). The other engines disable LLM escalation.
For pre-M4 hosts, `--engine regex --baseline-regex` selects Tier 0 by disabling
the LLM in the legacy engine. Scoring uses the shipped patterns and replace
policies to expose returned entity values. Tier 2 still emits category warnings.

## Person names in short prompts

`run_names.py` checks how often the host finds a person name in a short chat
prompt, and how often it reports one where there is none. It builds its
synthetic prompts itself and needs the same models as `run_eval.py`.

```sh
python eval/run_names.py --show-errors
python eval/run_names.py --split tune --exe path/to/AIDLPAssist.exe
```

Use `tune` to choose thresholds and report `holdout` separately. The splits
share no names, lead-ins, sentences or clean prompts. The `qa` group is the
108-prompt set from QA finding R-9. Results with `model_uint8.onnx` and the
tiered engine, when the `person` threshold went from 0.27 to 0.17 with the
role and digit rule:

| Split | Names found, before | after | False alarms, before | after |
|---|---:|---:|---:|---:|
| tune | 205/328 (62.5%) | 297/328 (90.5%) | 3/73 (4.1%) | 7/73 (9.6%) |
| of which `qa` | 65/108 (60.2%) | 103/108 (95.4%) | | |
| holdout | 126/220 (57.3%) | 195/220 (88.6%) | 6/73 (8.2%) | 9/73 (12.3%) |

The clean prompts are chosen to be hard (job titles, brands, places), so the
false alarm rate on everyday prompts should be lower.

## Local MiniLM cache

Set `FASTEMBED_CACHE_DIR` (preferred) or `HF_HOME` to the directory
containing `models--Qdrant--all-MiniLM-L6-v2-onnx`. The host also checks
`HF_HOME/hub`. The model directory contains `refs/main` and
`snapshots/<rev>/` with `model.onnx`, `tokenizer.json`, `config.json`,
`special_tokens_map.json`, and `tokenizer_config.json`. A complete single
snapshot also works without `refs/main`.

```sh
python -c "from huggingface_hub import snapshot_download; snapshot_download('Qdrant/all-MiniLM-L6-v2-onnx', cache_dir=r'<DIR>')"
```

```powershell
$env:FASTEMBED_CACHE_DIR = 'C:\models\minilm-cache'
```

## Corpus

The 269 prompts include all 55 legacy rows. Run `python eval/gen_prompts.py`
to regenerate the synthetic additions and the deterministic, category-stratified
splits. Valid and invalid mutations of each generated identifier share a split.
The splits reuse some prompt templates with different values. Use tune for
model and threshold choices, then report holdout separately.

The `checksum` field marks verified Aadhaar (Verhoeff), GSTIN (base 36),
cards and IMEI (Luhn). PAN uses the host's entity-type character convention.
IFSC, UPI, +91 mobile, voter ID and passport positives use format and, where
applicable, context. They are synthetic and do not assert issuance. Legacy
labels are kept for continuity, including the historical invalid samples in
`pii-03`, which are excluded from the checksum-specific metrics.

## Metrics

- Entity matching is exact on the type and the entire normalized value. Values
  use NFC, case folding and whitespace collapse. Card brand detectors map to
  `CreditCard`. Duplicate pairs in a prompt count once. A truncated address
  counts as a missed entity and an extra finding.
- Personal data metrics micro-average PersonName, Address, DateOfBirth, Mobile,
  EMAIL, Indian identifiers, OtherPII, BankAccount, International A/C, IIN,
  Vehicle and Postal. Full type lists are in `run_eval.py`.
- A clean prompt has no expected entity or context category. Any host finding
  flags it. Valid checksum recall requires a matching type and value. An
  invalid checksum is flagged when its full normalized value is returned
  under any label. Partial findings still count against the clean-prompt rate.
- Tier 2 scores category sets per prompt, independent of span scores. Its clean
  denominator includes every prompt with no expected context category.
- Latencies are native-messaging round trips with one untimed warmup per run.
  p50 is the median and p95 uses the nearest rank. Undefined rates appear as
  `null` in JSON and as a dash in the table. Model statuses are reported for
  each row.
