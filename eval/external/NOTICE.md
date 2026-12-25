# External Evaluation Dataset Notices

This file records third-party dataset attributions, licenses, pinned revisions,
and modification statements for the offline evaluation slices under
`eval/external/`. These files are used solely for offline evaluation and are
never packaged into the `AIDLPAssist` native host binary, MSI, portable bundle,
or browser extension.

Root `THIRD_PARTY_NOTICES.md` is managed separately; merge these entries there
if consolidating notices after release.

---

## 1. `nvidia/Nemotron-PII` (`nemotron_pii.jsonl`)

- **Source:** https://huggingface.co/datasets/nvidia/Nemotron-PII
- **Pinned revision:** `b70ffaf5ff39e079776134c5bf4381f00a9fd1ed`
- **Owner:** NVIDIA Corporation
- **License:** Creative Commons Attribution 4.0 International (`CC-BY-4.0`) —
  https://creativecommons.org/licenses/by/4.0/legalcode
- **Citation:**
  Amy Steier, Andre Manoel, Alexa Haushalter, and Maarten Van Segbroeck (2025),
  *Nemotron-PII: Synthesized Data for Privacy-Preserving AI*, NVIDIA.
  https://huggingface.co/datasets/nvidia/Nemotron-PII
- **Statement of changes (CC-BY-4.0 requirement):**
  A deterministic 180-row subset was sampled from the `test` split (seed
  `20261226`, rows `<= 720` chars) via `eval/tools/build_external_slices.py`.
  Text was NFC-normalized, adjacent `first_name`/`last_name` spans separated
  only by whitespace were merged into `PersonName`, upstream labels were mapped
  to AI DLP canonical types (dropping unmapped non-target attributes such as
  `date`, `time`, `occupation`, `url`, `city`, `state`, `county`, `country`,
  and `coordinate`), and rows were converted to JSONL with deterministic
  `tune`/`holdout` splits.

---

## 2. `gretelai/synthetic_pii_finance_multilingual` (`gretel_finance_multilingual.jsonl`)

- **Source:** https://huggingface.co/datasets/gretelai/synthetic_pii_finance_multilingual
- **Pinned revision:** `7b844d16738527a04264f50214cb426a4cea0897`
- **Owner:** Gretel Labs, Inc.
- **License:** Apache License 2.0 (`Apache-2.0`) —
  https://www.apache.org/licenses/LICENSE-2.0
- **Citation:**
  Alex Watson, Yev Meyer, Maarten Van Segbroeck, Matthew Grossman, Sami Torbey,
  Piotr Mlocek, and Johnny Greco (2024),
  *Synthetic-PII-Financial-Documents-North-America / synthetic_pii_finance_multilingual*,
  Gretel. https://huggingface.co/datasets/gretelai/synthetic_pii_finance_multilingual
- **Modifications:**
  A deterministic 160-row multilingual subset (balanced across `de`, `en`,
  `es`, `fr`, `it`, `nl`, `sv`) was sampled from the `test` split (seed
  `20261226`). Long documents were trimmed at sentence/newline boundaries to
  `<= 1000` characters, keeping only spans fully inside the retained prefix.
  Adjacent name spans were merged, labels were mapped to AI DLP canonical types,
  and a `scored_types` filter plus `tune`/`holdout` splits were added.

---

## 3. `ai4bharat/naamapadam` (`naamapadam_indic.jsonl`)

- **Source:** https://huggingface.co/datasets/ai4bharat/naamapadam
- **Pinned revision:** `9d4f21ac57d11ed4f9ea64854fdc9f5618e61acc`
- **Maintainers:** AI4Bharat (IIT Madras)
- **License:** Creative Commons Zero v1.0 Universal (`CC0-1.0`, public domain
  dedication) — https://creativecommons.org/publicdomain/zero/1.0/
  *(Note: the dataset card README states CC0-1.0 for the curated packaging and
  explicitly notes that AI4Bharat does not own the underlying public news text
  from Samanantar. An unused legacy `naamapadam.py` builder script in the
  upstream repo contains a stale CC-BY-NC boilerplate string; the dataset card
  and license badge declare `cc0-1.0`.)*
- **Modifications:**
  A deterministic 180-row subset (36 rows per language across `bn`, `hi`, `kn`,
  `ml`, `mr`) was sampled **exclusively** from the volunteer-annotated
  `<lang>_test.json` files (never the auto-projected `train`/`val` splits).
  Tokens were detokenized with punctuation spacing, malformed BIO sequences
  were discarded, `PER`/`ORG`/`LOC` tags were mapped to
  `PersonName`/`Organization`/`Address`, and `scored_types` plus
  `tune`/`holdout` splits were added.
- **Privacy note:** Because Naamapadam derives from public news articles
  (Samanantar), rows contain real public people's names, organizations, and
  places. Do not confuse these with synthetic personas or treat them as private
  endpoint data.

---

## Explicitly Excluded Datasets

- **`ai4privacy` (`pii-masking-300k`, `open-pii-masking-500k`)** — excluded due
  to restrictive commercial terms (free only for teams `<= 3` staff; paid
  license otherwise) and Llama Community License restrictions.
- Any `CC-BY-SA`, `CC-BY-NC-ND`, `AGPL`, `GPL`, or `LGPL` dataset.
