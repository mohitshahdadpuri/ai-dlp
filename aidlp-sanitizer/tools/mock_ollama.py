"""Fake Ollama /api/chat for building and testing the native host without a model.

    python tools/mock_ollama.py                 # 127.0.0.1:11434, answers at once
    python tools/mock_ollama.py --delay 6       # slower than the host's timeout
    python tools/mock_ollama.py --invent        # also returns a name not in the text

Answers in the shape Ollama gives with `format` set to the PII schema: the
model's answer is a JSON string in message.content. It "finds" the canned demo
values below that appear in the user message, so the done-when sentence
("Send Ravi Kumar's file to 14 Marine Drive, Mumbai, PAN ABCDE1234F") comes
back with a PersonName and an Address. Prints nothing about the prompt.
"""
import argparse
import json
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CANNED = [
    ("PersonName", "Ravi Kumar"),
    ("PersonName", "Priya Sharma"),
    ("PersonName", "Rohan Mehta"),
    ("Address", "14 Marine Drive, Mumbai"),
    ("Organization", "Acme Finance"),
    ("DateOfBirth", "12/03/1988"),
    ("BankAccount", "50100234567891"),
    ("MedicalInfo", "type 2 diabetes"),
    ("OtherPII", "EMP00987"),
    ("CredentialsAndSecrets", "VivaLaVida#2026!"),
    ("SourceCode", "SELECT cust_pan, credit_limit FROM prod_core.customer_risk_scores WHERE delinquency_flag = 1;"),
    ("InternalInfrastructure", "prd-pay-db01.corp.acme.local"),
    ("FinancialData", "USD 48.5 million"),
    ("CorporateStrategy", "Project Helios"),
    ("LegalAndContractual", "confidential settlement of USD 1.25M"),
    ("SecurityAndVulnerability", "unpatched SQLi in /api/v2/vault/checkout-token"),
]

NON_NAME_WORDS = {
    "the", "this", "that", "today", "tomorrow", "please", "admin", "user",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "january", "february", "march", "april", "may", "june", "july", "august",
    "september", "october", "november", "december",
}

PATTERN_RULES = [
    ("PersonName", re.compile(r"(?i:my name is|i am|i'm|call me|contact|send (?:this |the [a-z]+ )?to|for employee|for)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})")),
    ("CredentialsAndSecrets", re.compile(r"(?i:(?:password|passwd|pwd|secret|api[_ -]?key|token)\s*(?:is|=|:)\s*)([^\s,;]+)")),
    ("InternalInfrastructure", re.compile(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:local|internal|corp))\b")),
]

ARGS = None


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        reply = json.dumps({"models": [{"name": "gemma3:4b"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        messages = body.get("messages", [])
        system = next((m["content"] for m in messages if m.get("role") == "system"), "")
        user = next((m["content"] for m in messages if m.get("role") == "user"), "")
        pairs = list(CANNED)
        # Also learn any few-shot examples appended dynamically by custom admin policies.
        for m in re.finditer(r'\{\s*"entities"\s*:\s*\[(.*?)\]\s*\}', system, re.DOTALL):
            try:
                block = json.loads("{" + m.group(0)[1:-1] + "}")
                for ent in block.get("entities", []):
                    t = str(ent.get("type", "")).strip()
                    v = str(ent.get("value", "")).strip()
                    if t and v and (t, v) not in pairs:
                        pairs.append((t, v))
            except Exception:
                pass
        entities = []
        seen = set()
        for t, v in pairs:
            if v.lower() in user.lower() and (t, v) not in seen:
                seen.add((t, v))
                entities.append({"type": t, "value": v})
        for t, pat in PATTERN_RULES:
            for m in pat.finditer(user):
                v = m.group(1).strip()
                if len(v) < 2:
                    continue
                if t == "PersonName" and all(w.lower() in NON_NAME_WORDS for w in v.split()):
                    continue
                if t == "PersonName" and v.split()[0].lower() in NON_NAME_WORDS:
                    continue
                if (t, v) not in seen and not any(v.lower() == ev.lower() and et == t for et, ev in seen):
                    seen.add((t, v))
                    entities.append({"type": t, "value": v})
        if ARGS.invent:
            entities.append({"type": "PersonName", "value": "Invented Person"})
        time.sleep(ARGS.delay)
        reply = json.dumps({
            "model": body.get("model", "mock"),
            "message": {"role": "assistant", "content": json.dumps({"entities": entities})},
            "done": True,
        }).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass  # the host gave up waiting (the timeout test)
        print(f"answered {len(entities)} entities after {ARGS.delay}s", flush=True)

    def log_message(self, *a):
        pass  # never log request lines


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=11434)
    ap.add_argument("--delay", type=float, default=0.0)
    ap.add_argument("--invent", action="store_true")
    ARGS = ap.parse_args()
    print(f"mock Ollama on http://127.0.0.1:{ARGS.port}/api/chat (delay {ARGS.delay}s)", flush=True)
    ThreadingHTTPServer(("127.0.0.1", ARGS.port), Handler).serve_forever()
