"""Score native-host scan results against the labelled M4 corpus."""
import argparse
import json
import math
import statistics
import sys
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "aidlp-sanitizer" / "tools"))
from eval_host import DEFAULT_EXE, scan_rows

CARD_ALIASES = {"Amex", "Discover", "InstaPayment", "JCB", "Maestro", "Mastercard",
                "UnionPay", "Visa"}
PERSONAL = {"PersonName", "Address", "DateOfBirth", "Mobile", "EMAIL", "PAN", "Aadhar",
            "GSTIN", "IFSC", "UPI", "CreditCard", "IMEI", "VoterID", "Passport",
            "OtherPII", "BankAccount", "International A/C", "IIN", "Vehicle", "Postal"}
CONTEXT = {"FinancialData", "CorporateStrategy", "LegalAndContractual",
           "SecurityAndVulnerability", "SourceCode"}


def normalized(value):
    return " ".join(unicodedata.normalize("NFC", value).casefold().split())


def canonical_type(kind):
    return "CreditCard" if kind in CARD_ALIASES else kind


def canonical(kind, value):
    return canonical_type(kind), normalized(value)


def ratio(n, d):
    return n / d if d else None


def rate(hits, total):
    return dict(hits=hits, total=total, rate=ratio(hits, total))


def metrics(tp, fp, fn):
    return dict(tp=tp, fp=fp, fn=fn, precision=ratio(tp, tp + fp), recall=ratio(tp, tp + fn))


def score_sets(counts, want, got, key):
    for index, items in enumerate((want & got, got - want, want - got)):
        for item in items:
            counts[key(item)][index] += 1


def score(rows, scans, show_errors, scored_types_override=None):
    entities = defaultdict(lambda: [0, 0, 0])
    context = {kind: [0, 0, 0] for kind in CONTEXT}
    clean = clean_fp = context_clean = context_clean_fp = 0
    valid = valid_hits = invalid = invalid_hits = 0
    times = []
    statuses = Counter()
    context_statuses = Counter()
    used_scored_types = set()
    any_scored_filter = False
    is_external = any(bool(r.get("source_dataset")) for r in rows)
    cli_allowed = ({canonical_type(t) for t in scored_types_override}
                   if scored_types_override is not None else None)
    for row, (reply, latency) in zip(rows, scans, strict=True):
        times.append(latency)
        statuses[reply["llm"]["status"]] += 1
        report = reply.get("context", {})
        context_statuses[report.get("status", "absent")] += 1
        row_scored = row.get("scored_types")
        if cli_allowed is not None:
            allowed = cli_allowed
        elif row_scored is not None:
            allowed = {canonical_type(t) for t in row_scored}
        else:
            allowed = None
        if allowed is not None:
            any_scored_filter = True
            used_scored_types.update(allowed)
        gold = {canonical(e["type"], e["value"]) for e in row["entities"]}
        found = {canonical(m["pattern"], m["value"]) for m in reply["matches"] if "value" in m}
        expected_context = set(row.get("context_categories", []))
        actual_context = {finding["pattern"] for finding in report.get("findings", [])}
        if allowed is not None:
            gold = {item for item in gold if item[0] in allowed}
            found = {item for item in found if item[0] in allowed}
            expected_context = {item for item in expected_context if item in allowed}
            actual_context = {item for item in actual_context if item in allowed}

        score_sets(entities, gold, found, lambda item: item[0])
        score_sets(context, expected_context, actual_context, lambda item: item)
        if not gold and not expected_context:
            clean += 1
            if allowed is not None:
                clean_fp += bool(found or actual_context)
            else:
                clean_fp += bool(reply["matches"] or reply["warnings"] or actual_context)
        if not expected_context:
            context_clean += 1
            context_clean_fp += bool(actual_context)
        if case := row.get("checksum"):
            kind, value = canonical(case["type"], case["value"])
            if allowed is None or kind in allowed:
                if case["valid"]:
                    valid += 1
                    valid_hits += (kind, value) in found
                else:
                    invalid += 1
                    # A value returned under another label still flags the bad checksum.
                    invalid_hits += any(candidate == value for _, candidate in found)
        if show_errors and (gold != found or expected_context != actual_context):
            print(json.dumps(dict(id=row["id"], missed=sorted(gold - found),
                                  extra=sorted(found - gold),
                                  context_missed=sorted(expected_context - actual_context),
                                  context_extra=sorted(actual_context - expected_context)),
                             ensure_ascii=False), file=sys.stderr)

    def aggregate(counts, types):
        return metrics(*(sum(counts[kind][i] for kind in types) for i in range(3)))

    context_enabled = context_statuses.keys() != {"absent"}
    return dict(
        prompts=len(rows),
        external=is_external,
        clean_fp_gated=not is_external,
        scored_types=sorted(used_scored_types) if any_scored_filter else None,
        entity_types={kind: metrics(*counts) for kind, counts in sorted(entities.items())},
        address=metrics(*entities["Address"]),
        personal=aggregate(entities, PERSONAL),
        clean_false_positives=rate(clean_fp, clean),
        checksum_valid_recall=rate(valid_hits, valid),
        checksum_invalid_false_positives=rate(invalid_hits, invalid),
        context=dict(categories={kind: metrics(*counts) for kind, counts in sorted(context.items())},
                     overall=aggregate(context, CONTEXT),
                     clean_false_positives=rate(context_clean_fp, context_clean)) if context_enabled else None,
        latency_ms=dict(p50=statistics.median(times), p95=sorted(times)[math.ceil(.95 * len(times)) - 1]),
        model_statuses=dict(statuses), context_statuses=dict(context_statuses),
    )


def print_table(report):
    def percent(value):
        return "—" if value is None else f"{value:.2%}"

    def print_metrics(name, item):
        print(f"| {name} | {percent(item['precision'])} | {percent(item['recall'])} | "
              f"{item['tp']} | {item['fp']} | {item['fn']} |")

    def print_rate(name, item, suffix=""):
        print(f"- {name} {percent(item['rate'])} ({item['hits']}/{item['total']}){suffix}")

    latency = report["latency_ms"]
    tag = " [external]" if report.get("external") else ""
    print(f"\n{report['engine']} / {report['split']} · {report['prompts']} prompts{tag}")
    if report.get("scored_types"):
        print(f"Scored types ({len(report['scored_types'])}): {', '.join(report['scored_types'])}")
    print("\n| Type | Precision | Recall | TP | FP | FN |")
    print("|---|---:|---:|---:|---:|---:|")
    for kind, item in report["entity_types"].items():
        print_metrics(kind, item)
    print_metrics("Address recall gate", report["address"])
    print_metrics("Personal data", report["personal"])
    if context := report["context"]:
        for kind, item in context["categories"].items():
            print_metrics(f"Tier 2 {kind}", item)
        print_metrics("Tier 2 overall", context["overall"])
    print()
    clean_suffix = "" if report.get("clean_fp_gated", True) else " [reported, not gated]"
    print_rate("Clean prompts flagged", report["clean_false_positives"], clean_suffix)
    print_rate("Valid checksum recall", report["checksum_valid_recall"])
    print_rate("Invalid checksums flagged", report["checksum_invalid_false_positives"])
    if context:
        print_rate("Tier 2 clean prompts flagged", context["clean_false_positives"])
    print(f"- Latency p50 {latency['p50']:.1f} ms / p95 {latency['p95']:.1f} ms")
    print(f"- Model statuses {report['model_statuses']} / Tier 2 {report['context_statuses']}")


def main(default_engine="llm"):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("tiered", "ner", "llm", "regex"), default=default_engine)
    parser.add_argument("--split", choices=("tune", "holdout", "all"), default="all")
    parser.add_argument("--exe", type=Path, default=DEFAULT_EXE)
    parser.add_argument("--models", nargs="+", help="Ollama model overrides for the host's llm engine")
    parser.add_argument("--dataset", type=Path, default=ROOT / "eval" / "prompts.jsonl")
    parser.add_argument("--scored-types", nargs="+",
                        help="override per-row scored_types filter (limits gold, found, and clean checks)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of the table")
    parser.add_argument("--show-errors", action="store_true", help="emit mismatches to stderr")
    parser.add_argument("--baseline-regex", action="store_true",
                        help="use disabled llm mode for a host built before regex engine existed")
    args = parser.parse_args()
    if args.baseline_regex and args.engine != "regex":
        parser.error("--baseline-regex requires --engine regex")
    if args.models and args.engine != "llm":
        parser.error("--models requires --engine llm")
    rows = [json.loads(line) for line in args.dataset.read_text(encoding="utf-8").splitlines()
            if line.strip()]
    rows = [row for row in rows if args.split == "all" or row.get("split") == args.split]
    if not rows:
        parser.error(f"no rows for split {args.split}")
    results = []
    for model in args.models or [None]:
        scans = scan_rows(args.exe, args.engine, rows, baseline_regex=args.baseline_regex, model=model)
        report = score(rows, scans, args.show_errors, scored_types_override=args.scored_types)
        dataset_path = args.dataset.resolve()
        report.update(engine=args.engine, split=args.split, model=model,
                      dataset=str(dataset_path.relative_to(ROOT)) if dataset_path.is_relative_to(ROOT) else dataset_path.name)
        results.append(report)
        if not args.json:
            print_table(report)
    if args.json:
        print(json.dumps(results[0] if len(results) == 1 else results, indent=2))


if __name__ == "__main__":
    main()
