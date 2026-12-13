# Tiered Detection — Engineering Dev Plan

- **Status:** Owner-approved architecture (13 Dec 2026). This file is the build plan.
- **Repo / crate:** `mohitshahdadpuri/ai-dlp` → `aidlp-sanitizer/` (Rust native-messaging host `AIDLPAssist.exe`)
- **Baseline:** `main` @ `c99ce97`. Today prompts go through the regex detectors in `patterns.json` plus a local Ollama `gemma3:4b` judge (`src/llm.rs`). That judge uses about 2.9 GB resident RAM, takes 7.2 s to cold-start, and falls back to regex after a 4 s timeout. Image scans (`image_scan.rs`) wait for the model.

## Goal

Replace the hard dependency on a local LLM with a tiered pipeline that runs on an 8 GB / 4-core CPU-only Windows SMB PC. Each tier is cheaper and more certain than the one above it:

| Tier | What | Always on? | Action |
|---|---|---|---|
| 0 | Deterministic: regex + checksum validators + context keywords | Yes | Policy (redact / replace / block / warn) |
| 1 | In-process GLiNER INT8 ONNX NER (`src/ner.rs`) | Yes (when model files are present) | Policy, same as today's LLM entities |
| 2 | Sentence-level MiniLM contextual classifier (existing `fastembed`) | Yes | **Warn-only** by default |
| 3 | Optional LLM (`src/llm.rs`, unchanged): local Ollama or a shared office / Tailscale box | Opt-in | Policy; triggered on Tier 2 escalation or `engine: "llm"` |

The policy and redaction code in `text_scan.rs` (`scan_with_llm`, `Hit`, merging, removal-beats-replacement, UTF-16 offsets, placeholders) **does not change**. Every model tier returns the same `LlmResult { status, entities: Vec<LlmEntity { kind, value }> }`. Values are re-located in the source text and filtered by `plausible_llm_value` exactly as today.

## Configuration (`aidlp-host.json`)

```json
"detector": {
  "engine": "tiered",            // "tiered" | "ner" | "llm"
  "ner":     { "modelDir": "models/gliner", "threshold": 0.5, "maxChars": 4000 },
  "context": { "enabled": true, "threshold": 0.62, "action": "warn", "escalateToLlm": false }
}
```

- **Missing `detector` block:** behave exactly as today (`engine = "llm"`, governed by the existing `llm.enabled`). Old installs keep their current behaviour.
- **`tiered`:** Tier 0 + Tier 1 + Tier 2. Tier 3 only when `llm.enabled` and `context.escalateToLlm` are both true and Tier 2 fires.
- **`ner`:** Tier 0 + Tier 1 only.
- **`llm`:** Tier 0 + Tier 3 (today's behaviour).
- Unknown engine values log a warning and fall back to the default. Env override: `AIDLP_DETECTOR_ENGINE`.
- The `llm` object keeps its current meaning and env overrides (`AIDLP_LLM_*`).

## Tier 0 — Deterministic (M1)

**Files:** `aidlp-sanitizer/patterns.json`, `aidlp-sanitizer/src/text_scan.rs` (or a new `src/validate.rs` module used by it)

1. **`validate` field** on a pattern entry (optional, backward compatible). A match that fails its validator is dropped before policy:
   - `"verhoeff"` → Aadhaar (12 digits after stripping separators, first digit 2–9, Verhoeff check digit).
   - `"luhn"` → all card patterns (13–19 digits) and IMEI (15 digits).
   - `"gstin"` → state code `01`–`38` (plus `97`/`99` special codes, documented), embedded PAN passes the PAN check, 14th char `Z`, and the mod-36 check digit.
   - `"pan"` → 4th char ∈ `{P,C,H,F,A,T,B,L,J,G}` (entity type).
   - An unknown `validate` name logs and is ignored (the pattern still works), so a newer `patterns.json` never breaks an older host.
2. **Context keywords** (optional `context` object on an entry): `{ "keywords": ["aadhaar","uid"], "window": 40, "require": false }`.
   - `require: true` → weak patterns (bare 6-digit postal code, IIN, passport, voter ID) only fire when a keyword is within `window` chars. This cuts the biggest false-positive sources.
   - `require: false` → keywords are recorded as evidence only (logged, never values).
   - Keyword matching is case-insensitive and Unicode-safe, and includes Hindi keywords where we have them (e.g. `आधार`).
3. **Tests** (`text_scan.rs` `#[cfg(test)]`):
   - valid IDs (public test vectors)
   - corrupted check digits (every position)
   - near misses (wrong state code, bad PAN 4th char, Luhn-off-by-one)
   - separators (space, dash, slash, dot)
   - the keyword window edge
   - old `patterns.json` with no new fields

## Detector abstraction (M1)

**Files:** new `src/detector.rs`, plus `src/main.rs`, `src/image_scan.rs`

```rust
pub enum Engine { Tiered, Ner, Llm }
pub struct DetectorConfig { engine: Engine, ner: NerConfig, context: ContextConfig }
pub trait EntityDetector: Send + Sync {
    fn name(&self) -> &str;
    fn detect(&self, text: &str, custom: &[CustomLlmDetector]) -> LlmResult;      // prompt path, may time out
    fn detect_patient(&self, text: &str) -> LlmResult;                              // image/doc path, no back-off
}
```

- `impl EntityDetector for llm::LlmDetector` is a thin wrapper that calls the existing `detect_with_custom` / `detect_patient`. `llm.rs` is not edited.
- `main.rs`:
  - Replace `llm_detector()` call sites (~line 4389) with `entity_detector()`, a `OnceLock<Box<dyn EntityDetector>>` built from `DetectorConfig::from_sources(host_config().get("detector"), env)`.
  - Status strings in the reply (`ok`/`disabled`/`timeout`/`down`) are unchanged; a new `engine` field is additive.
- `image_scan.rs:187`: call `crate::entity_detector().detect_patient(..)`. With `engine = tiered`, image text no longer waits on a cold LLM.
- A `TieredDetector` composes the tiers and merges entities (dedupe on `(kind, value)`). Status is `ok` if any tier answered. Latency is the sum.

## Tier 1 — In-process GLiNER NER (M2)

**Files:** new `src/ner.rs`, plus `Cargo.toml`, `install/build-msi.ps1`, `install/product.wxs`, `install/build-portable.ps1`

- **Model:** GLiNER small/medium multi-v2.1 (or the `urchade/gliner_multi_pii-v1` PII fine-tune), exported to ONNX and quantized to **INT8** (about 170–200 MB), with `tokenizer.json`. Labels are passed at run time: `person`, `address`, `organization`, `date of birth`, `medical condition`, `bank account number`, `password/credential` plus admin custom detector names. They map to the existing `LLM_DETECTORS` kinds.
- **`ort` compatibility:** the crate pins `ort = "=2.0.0-rc.12"` because `fastembed 5` and `oar-ocr` share it.
  - **Preferred: direct `ort` + `tokenizers`.** About 300 lines covering span-mode GLiNER pre/post-processing: the word-split prompt `<<ENT>> label … <<SEP>> words`, span logits → sigmoid → threshold, and greedy non-overlapping decode. It reuses the single `ort` version and the ONNX Runtime DLL we already ship. `tokenizers` is already in the tree via `fastembed`.
  - **Alternative: `gline-rs`.** Use it only if its released `ort` requirement resolves to exactly `=2.0.0-rc.12`. A second `ort` version means two runtimes and a broken link step, so it is rejected. Check with `cargo tree -i ort` before adopting it.
- **Graceful fallback:**
  - If `modelDir` or its files are missing, or the session fails to load, `NerDetector` reports `LlmStatus::Disabled` with a logged reason. It loads once, lazily, and the host never panics. Tier 0 still runs.
  - `maxChars` chunks long prompts on sentence boundaries.
  - The session is built with `intra_threads = min(4, cores)`.
- **Tests:**
  - pre/post-processing pure functions (span decode, label mapping, overlap removal)
  - missing-model → `Disabled`
  - an `#[ignore]` integration test that runs when `AIDLP_NER_MODEL_DIR` is set
- **Packaging:** `build-msi.ps1 -IncludeNerModels` (mirrors `-IncludeOcrModels`) copies `models/gliner/` into the MSI and portable bundle. Without it, the host runs Tier 0 + Tier 2.

## Tier 2 — Sentence-level contextual, warn-only (M3)

**Files:** new `src/context.rs` (reuses `get_embedding_model()` / centroid code moved out of `main.rs`)

- Reuse `fastembed` `AllMiniLML6V2` (already shipped for document classification).
  - Split the prompt into sentences (max 32, each up to 512 chars).
  - Embed them in one batch and score each against prototype centroids for `FinancialData`, `CorporateStrategy`, `LegalAndContractual`, `SecurityAndVulnerability`, `SourceCode`.
- Output is a **category flag**, not a span. It is reported to the extension as a `warn` finding (policy-mappable later). Default `action: "warn"`, so it never strips or blocks on its own.
- `SourceCode` gets a cheap lexical pre-check (braces, keywords, indentation ratio) to save an embed call.
- **Escalation:** when a sentence scores ≥ `threshold` and `escalateToLlm` is on, send only the flagged sentences to Tier 3 within the existing `llm.timeoutMs`.
- **Tests:**
  - sentence splitter
  - threshold and decision logic over injected scores (a trait for the embedder, so tests do not need model files)
  - escalation triggers only when enabled

## Tier 3 — Optional LLM (M3 wiring)

- `src/llm.rs` is unchanged. It is used when `engine = "llm"` or on Tier 2 escalation.
- Its documented deployment target becomes a **shared office / Tailscale inference box** (`llm.endpoint` + `llm.fallbacks`), not every endpoint PC.

## Eval & benchmark (M4)

- `eval/prompts.jsonl`: grow from 55 to **250** labelled prompts:
  - Indian IDs with valid and invalid checksums
  - OCR-noise variants
  - Hindi / Hinglish
  - contextual categories
  - 60+ clean prompts for the false-positive rate
- `eval/run_eval.py --engine tiered|ner|llm` drives the host through `aidlp-sanitizer/tools/eval_host.py`, which also gets `--engine` and sets `AIDLP_DETECTOR_ENGINE`. It reports per-type precision and recall, clean false-positive rate, and p50/p95 latency.
- Benchmark on a real **8 GB / 4-core CPU-only Windows** PC: resident RAM, cold start, and p95 latency per engine.

## Milestones

| M | Scope | Key files | Pass/fail gate |
|---|---|---|---|
| **M1** | Tier 0 validators + context keywords; `DetectorConfig`; `EntityDetector` trait + LLM wrapper wired into `main.rs`/`image_scan.rs`; `--engine` eval flags | `patterns.json`, `text_scan.rs`, `detector.rs`, `main.rs`, `image_scan.rs`, `eval/run_eval.py`, `tools/eval_host.py` | `cargo test` green, `cargo clippy` no new warnings; old `aidlp-host.json` behaves identically; corrupted-checksum IDs are not flagged |
| **M2** | Tier 1 `ner.rs` + `-IncludeNerModels` | `ner.rs`, `Cargo.toml`, `install/*` | single `ort` in `cargo tree`; missing model → Disabled with no panic; NER recall on PersonName/Address ≥ 0.85 on the eval set; MSI builds both with and without the flag |
| **M3** | Tier 2 sentence warn-only + Tier 3 escalation | `context.rs`, `detector.rs` | contextual recall ≥ 0.70 at clean false positives ≤ 5%; never blocks by default |
| **M4** | 250-prompt eval + Windows benchmark | `eval/*` | tiered engine: resident RAM ≤ 800 MB, cold start ≤ 2 s, p95 ≤ 300 ms on 8 GB / 4-core; overall F1 within 5 pts of `gemma3:4b` on structured PII |

## Risks

- **GLiNER on Indian names and addresses:** recall may lag on transliterated names. Mitigation: the PII fine-tune, Tier 0 context keywords, and keeping Tier 3 available.
- **Model size (~200 MB) in the MSI:** shipped behind `-IncludeNerModels` or as a separate download.
- **`ort` rc pin drift:** any new crate must resolve to `=2.0.0-rc.12`; checked in CI with `cargo tree -d`.
- **Windows-only paths:** the crate builds on Linux for tests. Windows MSI build and runtime must be verified on Windows (no GitHub Actions workflow exists yet; adding one is a follow-up).
- **OCR noise:** checksums reject OCR-garbled IDs (a correct false negative for *valid* data, but it can miss a real ID with one bad digit). Image text keeps the plain regex as a "possible" warn signal.
