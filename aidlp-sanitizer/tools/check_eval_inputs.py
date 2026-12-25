"""Compile Python tools and verify that detector and eval inputs parse and use valid labels."""
import json
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

CRATE = Path(__file__).resolve().parents[1]
EVAL = CRATE.parent / "eval"
VALID_SPLITS = {"tune", "holdout"}
LLM_DETECTORS_BLOCK = re.compile(r"pub const LLM_DETECTORS:[^=]*=\s*\[(.*?)\];", re.S)
LLM_DETECTOR_NAME = re.compile(r'\(\s*"([^"]+)"\s*,\s*"[^"]+"\s*\)')


def load_valid_labels():
    patterns = json.loads((CRATE / "patterns.json").read_text(encoding="utf-8"))
    pattern_labels = {entry["detector"] for entry in patterns if entry.get("detector")}
    text_scan = (CRATE / "src" / "text_scan.rs").read_text(encoding="utf-8")
    match = LLM_DETECTORS_BLOCK.search(text_scan)
    if not match:
        raise SystemExit("could not locate LLM_DETECTORS in src/text_scan.rs")
    llm_labels = set(LLM_DETECTOR_NAME.findall(match.group(1)))
    if not llm_labels:
        raise SystemExit("no labels parsed from LLM_DETECTORS in src/text_scan.rs")
    return pattern_labels | llm_labels


def normalized(value):
    return " ".join(unicodedata.normalize("NFC", value).casefold().split())


def validate_dataset(dataset, valid_labels, *, external=False):
    seen_ids = set()
    rows = 0
    with dataset.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            where = f"{dataset}:{line_number}"
            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                raise SystemExit(f"{where}: {error.msg}") from error
            if not isinstance(row, dict):
                raise SystemExit(f"{where}: row must be a JSON object")
            rows += 1
            row_id = row.get("id")
            if not isinstance(row_id, str) or not row_id:
                raise SystemExit(f"{where}: missing or invalid id")
            if row_id in seen_ids:
                raise SystemExit(f"{where}: duplicate id {row_id!r}")
            seen_ids.add(row_id)
            text = row.get("text")
            if not isinstance(text, str) or not text:
                raise SystemExit(f"{where}: missing or invalid text")
            split = row.get("split")
            if split not in VALID_SPLITS:
                raise SystemExit(f"{where}: split {split!r} must be in {sorted(VALID_SPLITS)}")
            entities = row.get("entities")
            if not isinstance(entities, list):
                raise SystemExit(f"{where}: entities must be a list")
            norm_text = normalized(text) if external else None
            for entity in entities:
                if not isinstance(entity, dict):
                    raise SystemExit(f"{where}: entity must be an object")
                kind = entity.get("type")
                value = entity.get("value")
                if kind not in valid_labels:
                    raise SystemExit(f"{where}: unknown entity type {kind!r}")
                if not isinstance(value, str) or not value:
                    raise SystemExit(f"{where}: entity {kind!r} has empty/invalid value")
                if external and normalized(value) not in norm_text:
                    raise SystemExit(f"{where}: entity value {value!r} not found in text")
            for cat in row.get("context_categories", []):
                if cat not in valid_labels:
                    raise SystemExit(f"{where}: unknown context category {cat!r}")
            scored = row.get("scored_types")
            if scored is not None:
                if not isinstance(scored, list) or not scored:
                    raise SystemExit(f"{where}: scored_types must be a non-empty list")
                for kind in scored:
                    if kind not in valid_labels:
                        raise SystemExit(f"{where}: unknown scored_types label {kind!r}")
            if external and not row.get("source_dataset"):
                raise SystemExit(f"{where}: external row missing source_dataset")
    return rows


def main():
    scripts = (
        sorted((CRATE / "tools").glob("*.py"))
        + sorted(EVAL.glob("*.py"))
        + sorted((EVAL / "tools").glob("*.py"))
    )
    subprocess.run([sys.executable, "-m", "py_compile", *map(str, scripts)], check=True)
    valid_labels = load_valid_labels()

    baseline = EVAL / "prompts.jsonl"
    baseline_rows = validate_dataset(baseline, valid_labels, external=False)
    print(f"OK {baseline.relative_to(CRATE.parent)}: {baseline_rows} rows")

    external_dir = EVAL / "external"
    if external_dir.is_dir():
        for dataset in sorted(external_dir.glob("*.jsonl")):
            count = validate_dataset(dataset, valid_labels, external=True)
            print(f"OK {dataset.relative_to(CRATE.parent)}: {count} rows")
    print(f"Validated against {len(valid_labels)} shipped/NER/LLM labels.")


if __name__ == "__main__":
    main()
