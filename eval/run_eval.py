import argparse
import json
import statistics
import sys
import time
import urllib.request
from pathlib import Path


def ollama_chat(endpoint, model, prompt, schema, text):
    body = {
        "model": model,
        "messages": [
            {"role": "system", "content": prompt},
            {"role": "user", "content": text},
        ],
        "format": schema,
        "stream": False,
        "options": {"temperature": 0},
    }
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    started = time.perf_counter()
    with urllib.request.urlopen(request, timeout=300) as response:
        payload = json.loads(response.read().decode("utf-8"))
    latency_ms = (time.perf_counter() - started) * 1000
    content = payload.get("message", {}).get("content", "")
    try:
        result = json.loads(content)
    except json.JSONDecodeError:
        result = {"entities": []}
    return result.get("entities", []), latency_ms


def canonical(entity):
    return entity.get("type"), entity.get("value")


def evaluate(endpoint, model, prompt, schema, dataset, show_errors=False):
    true_positive = false_positive = false_negative = 0
    clean_false_positive = 0
    latencies = []

    for row in dataset:
        predicted, latency_ms = ollama_chat(
            endpoint, model, prompt, schema, row["text"]
        )
        latencies.append(latency_ms)
        predicted_set = {canonical(entity) for entity in predicted}
        expected_set = {canonical(entity) for entity in row["entities"]}
        tp = len(predicted_set & expected_set)
        fp = len(predicted_set - expected_set)
        fn = len(expected_set - predicted_set)
        true_positive += tp
        false_positive += fp
        false_negative += fn
        if not row["entities"]:
            clean_false_positive += fp
        if show_errors and (fp or fn):
            # Which rows are wrong, and how: what a prompt change has to fix.
            print(json.dumps({
                "model": model, "id": row.get("id"),
                "extra": sorted(predicted_set - expected_set, key=str),
                "missed": sorted(expected_set - predicted_set, key=str),
            }, ensure_ascii=False), file=sys.stderr)

    clean_count = sum(1 for row in dataset if not row["entities"])
    precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0
    recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0
    ordered = sorted(latencies)
    p50 = statistics.median(ordered) if ordered else 0
    p95 = ordered[max(0, round(0.95 * len(ordered)) - 1)] if ordered else 0

    return {
        "model": model,
        "precision": precision,
        "recall": recall,
        "clean_false_positive_rate": clean_false_positive / clean_count if clean_count else 0,
        "p50_latency_ms": p50,
        "p95_latency_ms": p95,
        "true_positive": true_positive,
        "false_positive": false_positive,
        "false_negative": false_negative,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--engine", choices=("tiered", "ner", "llm"), default="llm",
                        help="model-only evaluation on Ollama; other engines require the host")
    parser.add_argument("--endpoint", default="http://127.0.0.1:11434/api/chat")
    parser.add_argument("--models", nargs="+", default=["gemma3:1b", "gemma3:4b"])
    parser.add_argument("--prompt", default="prompts/pii-extract.txt")
    parser.add_argument("--schema", default="prompts/pii-schema.json")
    parser.add_argument("--dataset", default="eval/prompts.jsonl")
    parser.add_argument("--show-errors", action="store_true",
                        help="print each wrong row (extra and missed entities) to stderr")
    args = parser.parse_args()
    if args.engine != "llm":
        parser.error(f"--engine {args.engine} requires the native host. Run "
                     f"python3 aidlp-sanitizer/tools/eval_host.py --engine {args.engine}")

    prompt = Path(args.prompt).read_text(encoding="utf-8")
    schema = json.loads(Path(args.schema).read_text(encoding="utf-8"))
    dataset = [
        json.loads(line)
        for line in Path(args.dataset).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    for model in args.models:
        try:
            result = evaluate(args.endpoint, model, prompt, schema, dataset, args.show_errors)
        except Exception as exc:
            print(json.dumps({"model": model, "error": str(exc)}), file=sys.stderr)
            continue
        print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
