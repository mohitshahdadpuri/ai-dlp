# PII Evaluation Results

[M4 benchmark](../docs/TIERED_DETECTION_M4_BENCHMARK.md) compares the native regex, NER and tiered engines on the tune and holdout splits.

## Candidate results

| Model | Precision | Recall | Clean false-positive rate | p50 | p95 | Resident size |
|---|---:|---:|---:|---:|---:|---:|
| gemma3:1b | 68.42% | 54.17% | 100.00% | 895.66 ms | 1332.87 ms | 879 MB |
| gemma3:4b | 97.78% | 91.67% | 0.00% | 866.80 ms | 1413.97 ms | 2.9 GB |
| qwen2.5:3b | 97.78% | 91.67% | 0.00% | 543.67 ms | 890.34 ms | 2.2 GB |

## Selection

Gemma 3 4B and Qwen 2.5 3B produced identical accuracy on this dataset. Qwen was faster, but Gemma is preferred whenever it stays within 10 percentage points of the best candidate; here it matches it exactly.

**Selected model: `gemma3:4b`**

## Method

- 30 prompts: 20 with labelled PII and 10 clean prompts
- Ollama `/api/chat`
- The exact prompt and JSON schema committed in `prompts/`
- `temperature: 0`
- Entity matching is exact on `(type, value)`
- One or more false positives on a clean prompt count against that prompt

## Runtime evidence

- Ollama 0.40.16
- Served from a second machine over Tailscale
- Ollama API verified at `http://127.0.0.1:11434`
- `OLLAMA_HOST=0.0.0.0:11434`
- Structured API test successfully returned Gemma 1B JSON

## Host end-to-end (native host + gemma3:4b)

`aidlp-sanitizer/tools/eval_host.py`: the same 30
prompts sent through the native host's `scan_text` (host prompt, model, the
host's value-to-span search, regex), against a remote Ollama over Tailscale
(DERP relay, ~80-110 ms RTT), model warm.

| Metric | Result |
|---|---:|
| LLM precision (exact type, value) | 97.8% |
| LLM recall | 91.7% |
| Labelled values left in the sanitized prompt | 3 of 48 |
| Clean prompts with anything masked | 0 of 10 |
| Host latency p50 / p95 / max | 734 / 1072 / 1081 ms |

The 3 values left are `ICICI Bank` and `PwC` (Organization, which is
warn-only by policy, so never masked) and `Dr Meera Nair` (the model
returns no entity for it).

Found on the way: Git on Windows checks `prompts/pii-extract.txt` out with
CRLF, and gemma3:4b answers differently to the CRLF copy (it dropped
"metformin 500 mg twice daily"; recall 89.6%). The host now normalises the
prompt to LF, which gives the numbers above.

Cold start: the first call after Ollama loads gemma3:4b took 7.2 s, over the
host's 4 s budget. Warm the model before a demo (one request is enough; the
host keeps it loaded with `keep_alive: 30m`).

## Near-miss cases (ports, versions, public URLs)

Five cases added to `prompts.jsonl` after the browser E2E saw
gemma3:4b replace "port 5432" as `InternalInfrastructure`: two internal hosts
with a port beside them (`infra-port-01/02`) and three prompts with nothing
sensitive (`near-miss-port`, `near-miss-public-url`, `near-miss-version`).
55 prompts in all, gemma3:4b on a remote Ollama, `run_eval.py --show-errors`:

| Prompt | Precision | Recall | Clean false-positive rate |
|---|---:|---:|---:|
| committed `pii-extract.txt` | 87.18% | 83.95% | 21.05% |
| + port/version/public-URL rule, port example | 86.08% | 83.95% | 15.79% |
| + a worked negative example instead | 85.90% | 82.72% | 15.79% |

The model returned a port as a finding on **every** near-miss case under all
three prompts (`port 8080`, `port 1433` as InternalInfrastructure; `2222` as
CredentialsAndSecrets), so prompt wording does not fix this for a 4B model and
the committed prompt was kept. The fix is deterministic instead: the native
host now rejects an `InternalInfrastructure` value that does not look like a
host, IP, URL, path, bucket or ARN (`plausible_llm_value` in `text_scan.rs`),
which stops `port 5432` / `port 8080` / `port 1433`. Still open: `2222` as a
credential (a short number can be a real PIN, so the host does not second-guess
credentials), and whole task sentences tagged `SourceCode`.
