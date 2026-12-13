"""Run the labelled eval set through the native host, end to end.

    python tools/eval_host.py                       # engine from aidlp-host.json / env
    python tools/eval_host.py --engine tiered       # use Tier 0 in M1
    AIDLP_LLM_ENDPOINT=http://127.0.0.1:11434/api/chat python tools/eval_host.py

eval/run_eval.py measures the model alone. This measures what a user gets:
the host's prompt, the model, the host's own value-to-span search (which
drops values not in the text), and regex, together. Every detector is set to
`replace` so every finding's value comes back in `matches`.

Reports:
  LLM precision / recall   exact (type, value) against the labels, LLM hits only
  leaked labelled values   labelled values still present in sanitizedText
                           (LLM or regex may have masked them; this is the DLP
                           number that matters)
  clean prompts flagged    clean prompts where anything was masked
  latency p50 / p95        host round trip per prompt
"""
import argparse
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scan_text  # noqa: E402  (send, recv, policies, DEFAULT_EXE)

import subprocess  # noqa: E402

EVAL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "eval", "prompts.jsonl")


def main():
    parser = argparse.ArgumentParser(description="Run the labelled eval through the native host.")
    parser.add_argument("--engine", choices=("tiered", "ner", "llm"),
                        help="override the host's configured engine")
    parser.add_argument("--exe", default=scan_text.DEFAULT_EXE,
                        help="path to the native host executable")
    args = parser.parse_args()
    with open(EVAL, encoding="utf-8") as dataset:
        rows = [json.loads(line) for line in dataset if line.strip()]

    env = os.environ.copy()
    if args.engine is not None:
        env["AIDLP_DETECTOR_ENGINE"] = args.engine
    proc = subprocess.Popen([os.path.abspath(args.exe), "chrome-extension://test/"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env=env)
    pols = scan_text.policies(all_replace=True)

    tp = fp = fn = 0
    leaked, clean_flagged, statuses, times = [], [], {}, []
    for i, row in enumerate(rows, 1):
        t0 = time.perf_counter()
        scan_text.send(proc, {"type": "scan_text", "id": i, "tool": "eval", "event": "eval",
                              "text": row["text"], "policies": pols})
        while True:
            reply = scan_text.recv(proc)
            if reply.get("id") == i:
                break
        times.append((time.perf_counter() - t0) * 1000)
        statuses[reply["llm"]["status"]] = statuses.get(reply["llm"]["status"], 0) + 1

        want = {(e["type"], e["value"]) for e in row["entities"]}
        got = {(m["pattern"], m["value"]) for m in reply["matches"] if m.get("source") == "llm"}
        tp += len(want & got)
        fp += len(got - want)
        fn += len(want - got)

        if not want and reply["matches"]:
            clean_flagged.append(row["id"])
        for _, value in want:
            if value in reply["sanitizedText"]:
                leaked.append((row["id"], value))

        mark = "ok " if want <= got and not (got - want) else "~  "
        print(f"{mark}{row['id']:<10} {times[-1]:6.0f} ms  llm={reply['llm']['status']:<7}"
              f" missed={sorted(want - got)} extra={sorted(got - want)}")

    proc.stdin.close()
    proc.wait(timeout=10)

    n_labelled = sum(len(r["entities"]) for r in rows)
    n_clean = sum(1 for r in rows if not r["entities"])
    q = statistics.quantiles(times, n=20)
    print("\n## Host end-to-end results")
    print(f"prompts            {len(rows)} ({n_clean} clean), llm statuses {statuses}")
    print(f"LLM precision      {tp / (tp + fp):.1%}" if tp + fp else "LLM precision      n/a")
    print(f"LLM recall         {tp / (tp + fn):.1%}" if tp + fn else "LLM recall         n/a")
    print(f"leaked values      {len(leaked)} of {n_labelled} labelled values still in sanitizedText"
          + (f": {leaked}" if leaked else ""))
    print(f"clean flagged      {len(clean_flagged)} of {n_clean}" + (f": {clean_flagged}" if clean_flagged else ""))
    print(f"latency            p50 {statistics.median(times):.0f} ms, p95 {q[18]:.0f} ms, max {max(times):.0f} ms")


if __name__ == "__main__":
    main()
