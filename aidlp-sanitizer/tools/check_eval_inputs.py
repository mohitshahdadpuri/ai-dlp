"""Compile Python tools and verify that the detector and eval inputs parse."""
import json
import subprocess
import sys
from pathlib import Path

CRATE = Path(__file__).resolve().parents[1]
EVAL = CRATE.parent / "eval"


def main():
    scripts = sorted((CRATE / "tools").glob("*.py")) + sorted(EVAL.glob("*.py"))
    subprocess.run([sys.executable, "-m", "py_compile", *map(str, scripts)], check=True)
    json.loads((CRATE / "patterns.json").read_text(encoding="utf-8"))

    dataset = EVAL / "prompts.jsonl"
    with dataset.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            try:
                json.loads(line)
            except json.JSONDecodeError as error:
                raise SystemExit(f"{dataset}:{line_number}: {error.msg}") from error


if __name__ == "__main__":
    main()
