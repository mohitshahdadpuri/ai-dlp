# External Offline PII Evaluation Slices

These compact, deterministic JSONL slices expand AI DLP's evaluation beyond the
locked M4 baseline (`eval/prompts.jsonl`, 269 synthetic rows). They are strictly
**offline eval artifacts** — never bundled into the native host binary, MSI,
portable archive, Inno Setup installer, or Chrome extension.

Dataset licenses, citations, and modification statements live in
[`NOTICE.md`](NOTICE.md).

## Slice Summary

Total committed size: **481,124 bytes (469.8 KiB)** across 520 rows
(generated with seed `20261226`).

| File | Source Dataset (pinned rev) | License | Rows | Bytes | Clean rows | Splits (`tune` / `holdout`) | Languages | SHA-256 |
|---|---|---|---:|---:|---:|---|---|---|
| `nemotron_pii.jsonl` | `nvidia/Nemotron-PII` @ `b70ffaf` | `CC-BY-4.0` | 180 | 150,376 | 25 | 89 / 91 | `en` (180) | `4191ebb1bd1f2cf13d81e0851dc4e6264883a5fa1ae00f68b1fb74bf14f0af74` |
| `gretel_finance_multilingual.jsonl` | `gretelai/synthetic_pii_finance_multilingual` @ `7b844d1` | `Apache-2.0` | 160 | 211,921 | 28 | 77 / 83 | `de` (23), `en` (23), `es` (23), `fr` (23), `it` (23), `nl` (23), `sv` (22) | `957f030bfb01d3b99f5c2154ce028f837105f50504b1e27dc17ac3d8c772cbca` |
| `naamapadam_indic.jsonl` | `ai4bharat/naamapadam` @ `9d4f21a` (`test` split only) | `CC0-1.0` | 180 | 118,827 | 25 | 85 / 95 | `bn` (36), `hi` (36), `kn` (36), `ml` (36), `mr` (36) | `af20d1ad66702ce1f82b5c219aac8f7e492bcede722f5420d2445800f07c3a42` |

## Reproducing the Slices

`eval/tools/build_external_slices.py` uses only the Python standard library and
verifies each dataset's pinned Hugging Face commit SHA before sampling. For
`ai4bharat/naamapadam`, it reads only `<lang>_test.json` via HTTP Range
requests so the noisy auto-projected `train`/`val` splits are never downloaded
or sampled.

```sh
python3 eval/tools/build_external_slices.py --seed 20261226
python3 aidlp-sanitizer/tools/check_eval_inputs.py
```

CI and `eval/run_eval.py` never make network calls.

## Running Evaluation

Baseline `eval/prompts.jsonl` remains **unchanged** and gated at clean-prompt
FP `<= 5%`. On external slices, clean-row FP is **reported (not gated)** so
upstream annotation gaps do not masquerade as detector regressions.

```sh
python3 eval/run_eval.py --engine regex --exe aidlp-sanitizer/target/debug/AIDLPAssist
python3 eval/run_eval.py --engine regex --exe aidlp-sanitizer/target/debug/AIDLPAssist --dataset eval/external/nemotron_pii.jsonl
python3 eval/run_eval.py --engine regex --exe aidlp-sanitizer/target/debug/AIDLPAssist --dataset eval/external/gretel_finance_multilingual.jsonl
python3 eval/run_eval.py --engine regex --exe aidlp-sanitizer/target/debug/AIDLPAssist --dataset eval/external/naamapadam_indic.jsonl
```

### `scored_types` Filtering

`eval/run_eval.py` supports a per-row `scored_types` array (and a CLI
`--scored-types` override). When present, it filters **gold entities, host
findings, and clean-row checks** to that set so unannotated entity types and
Tier 2 context warnings do not inflate false positives.

- **`gretel_finance_multilingual.jsonl`:** filtered to Gretel's 14 mapped
  canonical types (`Address`, `BankAccount`, `CredentialsAndSecrets`,
  `CreditCard`, `DateOfBirth`, `EMAIL`, `IPv4`, `IPv6`, `International A/C`,
  `Mobile`, `Organization`, `OtherPII`, `Passport`, `PersonName`).
- **`naamapadam_indic.jsonl`:** filtered to `["PersonName", "Organization", "Address"]`.
- **`nemotron_pii.jsonl`:** no `scored_types` filter is applied by default.

## Label Mapping

All gold `type` labels belong to the union of shipped `aidlp-sanitizer/patterns.json`
detectors and `LLM_DETECTORS` in `aidlp-sanitizer/src/text_scan.rs` (enforced by
`aidlp-sanitizer/tools/check_eval_inputs.py`).

| AI DLP Label | `Nemotron-PII` | `Gretel` | `Naamapadam` |
|---|---|---|---|
| `PersonName` | `first_name`, `last_name`, `name` (adjacent whitespace-separated names merged) | `name`, `first_name`, `last_name` (merged) | `PER` |
| `Organization` | `company_name`, `organization` | `company` | `ORG` |
| `Address` | `street_address` | `street_address` | `LOC` *(see caveat below)* |
| `Postal` | `postcode` | — | — |
| `DateOfBirth` | `date_of_birth` | `date_of_birth` | — |
| `EMAIL` | `email` | `email` | — |
| `Mobile` | `phone_number` | `phone_number` | — |
| `CreditCard` | `credit_debit_card` | `credit_card_number` | — |
| `BankAccount` | `account_number`, `bank_routing_number` | `bban`, `bank_routing_number` | — |
| `International A/C` | `iban`, `swift_bic` | `iban`, `swift_bic_code` | — |
| `Passport` | `passport_number` | `passport_number` | — |
| `IPv4` / `IPv6` / `MAC` | `ipv4` / `ipv6` / `mac_address` | `ipv4` / `ipv6` / — | — |
| `CredentialsAndSecrets` | `password`, `pin`, `api_key`, `cvv` | `api_key`, `password`, `account_pin`, `credit_card_security_code` | — |
| `MedicalInfo` | `medical_condition`, `medication`, `health_condition` | — | — |
| `OtherPII` | `ssn`, `national_id`, `tax_id`, `certificate_license_number`, `medical_record_number`, `health_plan_beneficiary_number`, `employee_id`, `customer_id`, `user_name`, `drivers_license` | `ssn`, `employee_id`, `customer_id`, `driver_license_number`, `user_name` | — |

Dropped upstream labels include non-target or coarse attributes such as `date`,
`time`, `date_time`, `occupation`, `education_level`, `employment_status`,
`language`, `gender`, `race_ethnicity`, `religious_belief`, `political_view`,
`url`, `age`, `coordinate`, `local_latlng`, `city`, `state`, `county`,
`country`, `http_cookie`, `vehicle_identifier`, `biometric_identifier`, and
`fax_number`.

## Important Caveats

1. **Real people's names in Naamapadam:** `ai4bharat/naamapadam` is derived from
   public news articles (Samanantar) and contains **real public people's names**,
   organizations, and place names. Only the volunteer-annotated `test` split is
   sampled (never the noisy auto-projected `train`/`val` splits).
2. **CoNLL `LOC` vs `Address`:** In Naamapadam, `LOC` spans include countries,
   states, and cities (e.g., a country name), which is broader than AI DLP's
   street-address definition. Expect lower recall/precision on `Address` unless
   evaluating NER location coverage specifically.
3. **Synthetic annotation quirks in Gretel:** Upstream Gretel rows are
   LLM-generated and occasionally contain missing annotations in "clean" rows
   (e.g., a synthetic IBAN inside an MT940 message with `pii_spans: []`) or
   noisy labels (e.g., salutations labeled as `name`). Clean-row FP is therefore
   informational only.
4. **Unmapped attributes in Nemotron-PII:** The 25 zero-entity rows in
   `nemotron_pii.jsonl` have no mapped AI DLP entity labels, but still contain
   unmapped upstream attributes such as dates, timestamps, coordinates, or
   vehicle identifiers.
5. **Realistic prompt lengths in Gretel:** Documents longer than 1000
   characters are trimmed on a newline or sentence boundary to `<= 1000`
   characters, retaining only spans fully inside the kept prefix.
6. **Excluded dataset (`ai4privacy`):** `ai4privacy/pii-masking-300k` and
   `open-pii-masking-500k` are intentionally excluded due to commercial licensing
   restrictions (free only for organizations with `<= 3` staff) and Llama
   Community License terms.
