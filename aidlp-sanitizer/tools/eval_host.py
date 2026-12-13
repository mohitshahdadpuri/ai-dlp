"""Drive a native host over Chrome's length-prefixed JSON protocol."""
import os
import subprocess
import sys
import time
from pathlib import Path

import scan_text

ROOT = Path(__file__).resolve().parents[2]
BINARY = "AIDLPAssist.exe" if os.name == "nt" else "AIDLPAssist"
DEFAULT_EXE = ROOT / "aidlp-sanitizer" / "target" / "release" / BINARY


def scan_rows(exe, engine, rows, *, baseline_regex=False, model=None):
    env = os.environ.copy()
    env["AIDLP_DETECTOR_ENGINE"] = engine
    if baseline_regex:
        env["AIDLP_DETECTOR_ENGINE"] = "llm"
    if engine != "llm":
        # This also prevents Tier 3 escalation when enabled in host config.
        env["AIDLP_LLM_ENABLED"] = "false"
    if model:
        env["AIDLP_LLM_MODEL"] = model

    patterns = ROOT / "aidlp-sanitizer" / "patterns.json"
    policies = scan_text.policies(all_replace=True)
    with subprocess.Popen([str(Path(exe).resolve()), "chrome-extension://test/"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env) as proc:
        def scan(index, prompt):
            started = time.perf_counter()
            scan_text.send(proc, {"type": "scan_text", "id": index, "tool": "eval",
                                  "event": "eval", "text": prompt, "policies": policies,
                                  "patternsFile": str(patterns)})
            while True:
                reply = scan_text.recv(proc)
                if reply.get("id") == index:
                    break
            if reply.get("success") is not True:
                raise RuntimeError(f"Host rejected scan {index}: {reply}")
            if reply["engine"] != env["AIDLP_DETECTOR_ENGINE"]:
                raise RuntimeError(f"Unexpected host engine: {reply['engine']}")
            return reply, (time.perf_counter() - started) * 1000

        try:
            # Warm the model and validate health before collecting timed samples.
            warmup, _ = scan(0, "Review the office filing checklist before the quarterly meeting.")
            if engine != "regex":
                if warmup["llm"]["status"] != "ok":
                    raise RuntimeError(f"Model unavailable during warmup: {warmup['llm']}")
            if engine == "tiered" and warmup.get("context", {}).get("status") != "ok":
                raise RuntimeError(f"Tier 2 unavailable during warmup: {warmup.get('context')}")
            for index, row in enumerate(rows, 1):
                yield scan(index, row["text"])
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "eval"))
    from run_eval import main

    main(default_engine="tiered")
