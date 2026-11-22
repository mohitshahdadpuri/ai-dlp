"""Send prompts to the native host's scan_text, as the extension does, and print the replies.

    python tools/scan_text.py "Send Ravi Kumar's file to 14 Marine Drive, Mumbai, PAN ABCDE1234F"
    python tools/scan_text.py --repeat 3 "..."      # same host process, several scans
    python tools/scan_text.py --exe path/to/AIDLPAssist.exe "..."

Starts the host in native-messaging mode (a chrome-extension:// origin as the
first argument), writes length-prefixed JSON on stdin, reads the replies from
stdout.

Policies are the extension's own offline defaults: CATEGORY_DEFAULTS read
from ai-dlp-capture/policy.js and turned into one synthetic policy per
detector, as enginePolicies() does when the policy server is unreachable. So
what this prints is what the extension would do, not a hand-picked set.
--all-replace instead sets every detector to `replace`, which puts every
finding's value in `matches` (warn findings carry no value).
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_EXE = os.path.join(HERE, "..", "target", "release", "AIDLPAssist.exe")
POLICY_JS = os.path.join(HERE, "..", "..", "ai-dlp-capture", "policy.js")


def extension_defaults():
    """CATEGORY_DEFAULTS from policy.js, as {detector: action}."""
    src = open(POLICY_JS, encoding="utf-8").read()
    block = re.search(r"const CATEGORY_DEFAULTS = \{(.*?)\n  \};", src, re.S).group(1)
    return dict(re.findall(r"'([^']+)':\s*'(\w+)'", block))


def policies(all_replace=False):
    return [{"id": None, "name": None, "status": "active",
             "action": "replace" if all_replace else action, "detectors": [detector]}
            for detector, action in extension_defaults().items()]


def send(proc, msg):
    data = json.dumps(msg).encode()
    proc.stdin.write(struct.pack("<I", len(data)) + data)
    proc.stdin.flush()


def recv(proc):
    head = proc.stdout.read(4)
    if len(head) < 4:
        raise SystemExit("host closed the pipe (see aidlp-host.log next to the exe)")
    return json.loads(proc.stdout.read(struct.unpack("<I", head)[0]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("text", nargs="+")
    ap.add_argument("--exe", default=DEFAULT_EXE)
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--all-replace", action="store_true")
    args = ap.parse_args()

    proc = subprocess.Popen([os.path.abspath(args.exe), "chrome-extension://test/"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    pols = policies(args.all_replace)
    n = 0
    for _ in range(args.repeat):
        for text in args.text:
            n += 1
            t0 = time.perf_counter()
            send(proc, {"type": "scan_text", "id": n, "tool": "cli", "event": "test",
                        "text": text, "policies": pols})
            while True:
                reply = recv(proc)
                if reply.get("id") == n:
                    break
            ms = (time.perf_counter() - t0) * 1000
            keep = {k: reply.get(k) for k in ("danger", "llm", "sanitizedText")}
            keep["matches"] = [{k: m.get(k) for k in ("pattern", "value", "start", "end", "action",
                                                      "replacement", "source")}
                               for m in reply.get("matches", [])]
            keep["warnings"] = reply.get("warnings")
            if reply.get("type") == "error":
                keep = reply
            print(f"--- scan {n}: {ms:.0f} ms round trip")
            print(json.dumps(keep, indent=2, ensure_ascii=False))
    proc.stdin.close()
    proc.wait(timeout=10)


if __name__ == "__main__":
    sys.exit(main())
