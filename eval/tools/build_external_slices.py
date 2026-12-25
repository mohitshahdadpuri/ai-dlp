"""Build deterministic offline eval slices from pinned Hugging Face datasets.

Fetches real rows directly from Hugging Face (never fabricates rows) and writes
compact, git-clean JSONL files under eval/external/:

  - nemotron_pii.jsonl               (nvidia/Nemotron-PII, CC-BY-4.0)
  - gretel_finance_multilingual.jsonl (gretelai/synthetic_pii_finance_multilingual, Apache-2.0)
  - naamapadam_indic.jsonl           (ai4bharat/naamapadam test split only, CC0-1.0)

Uses only the Python standard library. Run manually when refreshing slices;
CI and eval/run_eval.py never make network calls.
"""
import argparse
import ast
import hashlib
import io
import json
import random
import re
import struct
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "eval" / "external"
DEFAULT_SEED = 20261226
USER_AGENT = "ai-dlp-eval-slice-builder/1.0"

PINNED_REVISIONS = {
    "nvidia/Nemotron-PII": "b70ffaf5ff39e079776134c5bf4381f00a9fd1ed",
    "gretelai/synthetic_pii_finance_multilingual": "7b844d16738527a04264f50214cb426a4cea0897",
    "ai4bharat/naamapadam": "9d4f21ac57d11ed4f9ea64854fdc9f5618e61acc",
}

NEMOTRON_LABEL_MAP = {
    "first_name": "PersonName",
    "last_name": "PersonName",
    "name": "PersonName",
    "company_name": "Organization",
    "organization": "Organization",
    "email": "EMAIL",
    "phone_number": "Mobile",
    "date_of_birth": "DateOfBirth",
    "street_address": "Address",
    "postcode": "Postal",
    "credit_debit_card": "CreditCard",
    "account_number": "BankAccount",
    "bank_routing_number": "BankAccount",
    "iban": "International A/C",
    "swift_bic": "International A/C",
    "password": "CredentialsAndSecrets",
    "pin": "CredentialsAndSecrets",
    "api_key": "CredentialsAndSecrets",
    "cvv": "CredentialsAndSecrets",
    "ipv4": "IPv4",
    "ipv6": "IPv6",
    "mac_address": "MAC",
    "passport_number": "Passport",
    "ssn": "OtherPII",
    "national_id": "OtherPII",
    "tax_id": "OtherPII",
    "certificate_license_number": "OtherPII",
    "medical_record_number": "OtherPII",
    "health_plan_beneficiary_number": "OtherPII",
    "employee_id": "OtherPII",
    "customer_id": "OtherPII",
    "user_name": "OtherPII",
    "drivers_license": "OtherPII",
    "medical_condition": "MedicalInfo",
    "medication": "MedicalInfo",
    "health_condition": "MedicalInfo",
}

GRETEL_LABEL_MAP = {
    "name": "PersonName",
    "first_name": "PersonName",
    "last_name": "PersonName",
    "company": "Organization",
    "street_address": "Address",
    "date_of_birth": "DateOfBirth",
    "email": "EMAIL",
    "phone_number": "Mobile",
    "credit_card_number": "CreditCard",
    "iban": "International A/C",
    "bban": "BankAccount",
    "bank_routing_number": "BankAccount",
    "swift_bic_code": "International A/C",
    "passport_number": "Passport",
    "ipv4": "IPv4",
    "ipv6": "IPv6",
    "api_key": "CredentialsAndSecrets",
    "password": "CredentialsAndSecrets",
    "account_pin": "CredentialsAndSecrets",
    "credit_card_security_code": "CredentialsAndSecrets",
    "ssn": "OtherPII",
    "employee_id": "OtherPII",
    "customer_id": "OtherPII",
    "driver_license_number": "OtherPII",
    "user_name": "OtherPII",
}

GRETEL_SCORED_TYPES = sorted(set(GRETEL_LABEL_MAP.values()))
GRETEL_LANG_NORMALIZE = {"France": "fr", "English": "en", "German": "de",
                         "Spanish": "es", "Italian": "it", "Dutch": "nl",
                         "Swedish": "sv"}

NAAMAPADAM_LANGS = ("hi", "mr", "bn", "kn", "ml")
NAAMAPADAM_LABEL_MAP = {"PER": "PersonName", "ORG": "Organization", "LOC": "Address"}
NAAMAPADAM_SCORED_TYPES = ["PersonName", "Organization", "Address"]

NO_SPACE_BEFORE = {".", ",", ";", ":", "!", "?", ")", "]", "}", "%", "।", "॥", "”", "’"}
NO_SPACE_AFTER = {"(", "[", "{", "“", "‘"}
RE_HSPACE = re.compile(r"^[ \t]+$")


def nfc(text):
    return unicodedata.normalize("NFC", text)


def normalized(value):
    return " ".join(nfc(value).casefold().split())


def http_get_bytes(url, headers=None, timeout=60, retries=5):
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    last_err = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read(), resp.status, dict(resp.headers.items())
        except urllib.error.HTTPError as err:
            last_err = err
            if err.code in (429, 500, 502, 503, 504):
                wait = min(30, 2 ** (attempt + 1))
                print(f"  HTTP {err.code} on {url[:90]}... retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            raise
        except (urllib.error.URLError, TimeoutError) as err:
            last_err = err
            wait = min(30, 2 ** (attempt + 1))
            print(f"  network error ({err}); retrying in {wait}s", file=sys.stderr)
            time.sleep(wait)
    raise RuntimeError(f"failed after {retries} attempts for {url}: {last_err}")


def fetch_json(url, timeout=60):
    raw, _, _ = http_get_bytes(url, timeout=timeout)
    return json.loads(raw.decode("utf-8"))


def verify_hf_revision(repo, pinned, allow_mismatch=False):
    meta = fetch_json(f"https://huggingface.co/api/datasets/{repo}")
    actual = meta.get("sha")
    if actual != pinned:
        msg = f"{repo} HEAD {actual} != pinned {pinned}"
        if not allow_mismatch:
            raise SystemExit(f"ERROR: {msg} (pass --allow-head-mismatch to proceed)")
        print(f"WARNING: {msg}", file=sys.stderr)
    return actual


def fetch_datasets_server_rows(repo, split, total, batch=100):
    rows = []
    for offset in range(0, total, batch):
        length = min(batch, total - offset)
        qs = urllib.parse.urlencode(dict(dataset=repo, config="default", split=split,
                                         offset=offset, length=length))
        data = fetch_json(f"https://datasets-server.huggingface.co/rows?{qs}")
        chunk = [item["row"] for item in data.get("rows", [])]
        if not chunk:
            break
        rows.extend(chunk)
        time.sleep(0.15)
    return rows


def extract_zip_member_via_range(url, member_name):
    """Fetch a single file from a remote zip using HTTP Range requests.

    Avoids downloading hundreds of MB of train splits for Naamapadam.
    Falls back to downloading the full zip if range requests are unsupported.
    """
    try:
        raw_head = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(raw_head, timeout=30) as resp:
            final_url = resp.geturl()
            size = int(resp.headers.get("Content-Length", "0"))
        if size <= 0:
            raise RuntimeError("missing content-length")
        tail_len = min(size, 65536)
        tail_start = size - tail_len
        tail, status, _ = http_get_bytes(final_url, headers={"Range": f"bytes={tail_start}-{size - 1}"})
        if status != 206:
            raise RuntimeError(f"server returned {status} instead of 206")
        eocd_pos = tail.rfind(b"PK\x05\x06")
        if eocd_pos < 0:
            raise RuntimeError("EOCD signature not found in zip tail")
        cd_size, cd_offset = struct.unpack_from("<II", tail, eocd_pos + 12)
        if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
            raise RuntimeError("zip64 not supported by range reader")
        cd_bytes, status, _ = http_get_bytes(
            final_url, headers={"Range": f"bytes={cd_offset}-{cd_offset + cd_size - 1}"}
        )
        if status != 206:
            raise RuntimeError(f"CD range returned {status}")
        pos = 0
        while pos + 46 <= len(cd_bytes):
            sig = cd_bytes[pos:pos + 4]
            if sig != b"PK\x01\x02":
                break
            comp_method, _crc, comp_size, _uncomp_size, fname_len, extra_len, comment_len = (
                struct.unpack_from("<H4xIIIHHH", cd_bytes, pos + 10)
            )
            local_offset = struct.unpack_from("<I", cd_bytes, pos + 42)[0]
            fname = cd_bytes[pos + 46:pos + 46 + fname_len].decode("utf-8")
            pos += 46 + fname_len + extra_len + comment_len
            if fname != member_name:
                continue
            local_hdr, status, _ = http_get_bytes(
                final_url, headers={"Range": f"bytes={local_offset}-{local_offset + 29}"}
            )
            if status != 206 or local_hdr[:4] != b"PK\x03\x04":
                raise RuntimeError("bad local file header")
            lf_name_len, lf_extra_len = struct.unpack_from("<HH", local_hdr, 26)
            data_start = local_offset + 30 + lf_name_len + lf_extra_len
            comp_data, status, _ = http_get_bytes(
                final_url, headers={"Range": f"bytes={data_start}-{data_start + comp_size - 1}"}
            )
            if status != 206:
                raise RuntimeError("compressed member range failed")
            if comp_method == 0:
                return comp_data
            if comp_method == 8:
                return zlib.decompress(comp_data, -zlib.MAX_WBITS)
            raise RuntimeError(f"unsupported zip compression method {comp_method}")
        raise FileNotFoundError(f"{member_name} not found in {url}")
    except Exception as err:
        print(f"  range fetch fallback for {member_name} ({err}); downloading zip", file=sys.stderr)
        blob, _, _ = http_get_bytes(url, timeout=180)
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            return zf.read(member_name)


def merge_person_spans(text, spans):
    """Merge adjacent first_name/last_name spans separated only by spaces."""
    ordered = sorted(spans, key=lambda s: (s["start"], s["end"]))
    merged = []
    for sp in ordered:
        label = sp.get("label")
        start = int(sp["start"])
        end = int(sp["end"])
        if merged and merged[-1]["label"] in ("first_name", "last_name", "name") \
                and label in ("first_name", "last_name"):
            gap = text[merged[-1]["end"]:start]
            if RE_HSPACE.match(gap):
                merged[-1] = dict(start=merged[-1]["start"], end=end, label="name")
                continue
        merged.append(dict(start=start, end=end, label=label))
    return merged


def map_spans(text, raw_spans, label_map, merge_names=False):
    spans = merge_person_spans(text, raw_spans) if merge_names else raw_spans
    entities = []
    seen = set()
    norm_text = normalized(text)
    for sp in spans:
        upstream = sp.get("label")
        canonical = label_map.get(upstream)
        if not canonical:
            continue
        start = int(sp["start"])
        end = int(sp["end"])
        if start < 0 or end > len(text) or start >= end:
            continue
        value = nfc(text[start:end]).strip()
        if not value:
            continue
        if normalized(value) not in norm_text:
            continue
        key = (canonical, normalized(value))
        if key in seen:
            continue
        seen.add(key)
        entities.append({"type": canonical, "value": value})
    return entities


def assign_splits(rows, key_fn, rng):
    """Deterministically assign 50/50 tune/holdout splits stratified by key_fn."""
    buckets = defaultdict(list)
    for row in rows:
        buckets[key_fn(row)].append(row)
    for key in sorted(buckets):
        bucket = buckets[key]
        rng.shuffle(bucket)
        half = len(bucket) // 2
        for idx, row in enumerate(bucket):
            row["split"] = "tune" if idx < half else "holdout"
    return rows


def truncate_on_boundary(text, raw_spans, max_chars):
    """Trim text cleanly at a sentence/newline boundary <= max_chars."""
    if len(text) <= max_chars:
        return text, raw_spans
    window = text[:max_chars]
    cut = max(window.rfind("\n\n"), window.rfind("\n"), window.rfind(". "))
    if cut < 120:
        cut = window.rfind(" ")
    if cut < 80:
        return None, None
    if text[cut:cut + 2] == ". ":
        cut += 1
    trimmed = text[:cut].rstrip()
    kept = [sp for sp in raw_spans if int(sp["end"]) <= len(trimmed)]
    return trimmed, kept


def build_nemotron(rng, target=180, fetch_count=1600):
    repo = "nvidia/Nemotron-PII"
    print(f"Fetching {fetch_count} rows from {repo} (test split)...")
    raw_rows = fetch_datasets_server_rows(repo, "test", fetch_count)
    candidates = []
    for row in raw_rows:
        raw_text = nfc(row.get("text", ""))
        if not raw_text.strip() or len(raw_text.strip()) > 720:
            continue
        lead_ws = len(raw_text) - len(raw_text.lstrip())
        text = raw_text.strip()
        try:
            raw_spans = ast.literal_eval(row["spans"]) if isinstance(row["spans"], str) else row["spans"]
        except (ValueError, SyntaxError):
            continue
        adj_spans = [dict(sp, start=int(sp["start"]) - lead_ws, end=int(sp["end"]) - lead_ws)
                     for sp in raw_spans]
        entities = map_spans(text, adj_spans, NEMOTRON_LABEL_MAP, merge_names=True)
        # Re-check every entity matches NFC-normalized text.
        norm_text = normalized(text)
        if any(normalized(e["value"]) not in norm_text for e in entities):
            continue
        candidates.append({
            "uid": row.get("uid", ""),
            "text": text,
            "entities": entities,
            "locale": row.get("locale", "us"),
            "doc_format": row.get("document_format", "unstructured"),
            "doc_type": row.get("document_type", ""),
            "raw_span_count": len(raw_spans),
        })

    # Prioritize clean rows (if any), then rare entity types and non-US locale for diversity.
    candidates.sort(key=lambda r: r["uid"])
    rng.shuffle(candidates)
    selected = []
    used_uids = set()

    clean_rows = [r for r in candidates if not r["entities"]]
    for r in clean_rows[:25]:
        selected.append(r)
        used_uids.add(r["uid"])

    rare_types = [
        "Passport", "International A/C", "IPv4", "IPv6", "MAC", "MedicalInfo",
        "Postal", "CredentialsAndSecrets", "CreditCard", "DateOfBirth", "Mobile",
        "EMAIL", "BankAccount", "Address", "Organization", "OtherPII", "PersonName",
    ]
    for kind in rare_types:
        cap = 10 if kind in ("PersonName", "Organization", "OtherPII") else 8
        taken = 0
        for r in candidates:
            if len(selected) >= target or taken >= cap:
                break
            if r["uid"] in used_uids:
                continue
            if any(e["type"] == kind for e in r["entities"]):
                selected.append(r)
                used_uids.add(r["uid"])
                taken += 1

    # Add remaining international rows first, then fill to target.
    for pool in (
        [r for r in candidates if r["uid"] not in used_uids and r["locale"] != "us"],
        [r for r in candidates if r["uid"] not in used_uids],
    ):
        for r in pool:
            if len(selected) >= target:
                break
            selected.append(r)
            used_uids.add(r["uid"])

    selected = selected[:target]
    selected.sort(key=lambda r: r["uid"])
    out = []
    for idx, r in enumerate(selected, 1):
        out.append({
            "id": f"nemotron-{idx:03d}",
            "text": r["text"],
            "entities": r["entities"],
            "context_categories": [],
            "category": f"nemotron-{r['locale']}-{r['doc_format']}",
            "source_dataset": repo,
            "source_revision": PINNED_REVISIONS[repo],
            "language": "en",
            "locale": r["locale"],
        })
    return assign_splits(out, lambda r: (r["locale"], bool(r["entities"])), rng)


def build_gretel(rng, target=160, fetch_count=2400):
    repo = "gretelai/synthetic_pii_finance_multilingual"
    print(f"Fetching {fetch_count} rows from {repo} (test split)...")
    raw_rows = fetch_datasets_server_rows(repo, "test", fetch_count)
    by_lang = defaultdict(list)
    for row in raw_rows:
        raw_text = nfc(row.get("generated_text", ""))
        if not raw_text.strip():
            continue
        lead_ws = len(raw_text) - len(raw_text.lstrip())
        stripped = raw_text.strip()
        try:
            raw_spans = json.loads(row["pii_spans"]) if isinstance(row["pii_spans"], str) else row["pii_spans"]
        except json.JSONDecodeError:
            continue
        adj_spans = [dict(sp, start=int(sp["start"]) - lead_ws, end=int(sp["end"]) - lead_ws)
                     for sp in raw_spans]
        natural_short = len(stripped) <= 1000
        text, kept_spans = truncate_on_boundary(stripped, adj_spans, 1000)
        if not text or len(text) < 40:
            continue
        entities = map_spans(text, kept_spans, GRETEL_LABEL_MAP, merge_names=True)
        # Treat as clean only when the kept text had zero raw PII spans too.
        is_clean = len(kept_spans) == 0
        lang_raw = row.get("language", "English")
        lang = GRETEL_LANG_NORMALIZE.get(lang_raw, lang_raw.lower())
        by_lang[lang].append({
            "src_index": int(row.get("index", 0)),
            "text": text,
            "entities": entities,
            "language": lang,
            "natural_short": natural_short,
            "is_clean": is_clean,
            "doc_type": row.get("document_type", ""),
        })

    # Balanced sampling across languages; prefer naturally short rows and include clean rows.
    langs = sorted(by_lang)
    per_lang = target // len(langs)
    extra = target % len(langs)
    selected = []
    for li, lang in enumerate(langs):
        quota = per_lang + (1 if li < extra else 0)
        pool = sorted(by_lang[lang], key=lambda r: r["src_index"])
        rng.shuffle(pool)
        clean_pool = [r for r in pool if r["is_clean"]]
        clean_pool.sort(key=lambda r: (not r["natural_short"], r["src_index"]))
        pos_pool = [r for r in pool if r["entities"]]
        pos_pool.sort(key=lambda r: (not r["natural_short"], r["src_index"]))
        lang_pick = []
        # Aim for ~3-4 clean rows per language where available.
        clean_cap = min(4, len(clean_pool), quota // 5)
        lang_pick.extend(clean_pool[:clean_cap])
        # Prioritize rarer entity types inside pos_pool.
        used_src = {r["src_index"] for r in lang_pick}
        for kind in ("CreditCard", "International A/C", "Passport", "IPv4", "IPv6",
                     "CredentialsAndSecrets", "BankAccount", "DateOfBirth", "Mobile",
                     "EMAIL", "Address", "OtherPII"):
            for r in pos_pool:
                if len(lang_pick) >= quota:
                    break
                if r["src_index"] in used_src:
                    continue
                if any(e["type"] == kind for e in r["entities"]):
                    lang_pick.append(r)
                    used_src.add(r["src_index"])
                    break
        for r in pos_pool:
            if len(lang_pick) >= quota:
                break
            if r["src_index"] not in used_src:
                lang_pick.append(r)
                used_src.add(r["src_index"])
        selected.extend(lang_pick)

    selected.sort(key=lambda r: (r["language"], r["src_index"]))
    out = []
    for idx, r in enumerate(selected, 1):
        out.append({
            "id": f"gretel-{idx:03d}",
            "text": r["text"],
            "entities": r["entities"],
            "context_categories": [],
            "category": f"gretel-{r['language']}-{'clean' if r['is_clean'] else 'pii'}",
            "source_dataset": repo,
            "source_revision": PINNED_REVISIONS[repo],
            "language": r["language"],
            "scored_types": GRETEL_SCORED_TYPES,
        })
    return assign_splits(out, lambda r: (r["language"], bool(r["entities"])), rng)


def detokenize_and_extract_bio(words, tags):
    """Join word tokens with punctuation spacing and extract BIO entities."""
    if len(words) != len(tags) or not words:
        return None, None
    parts = []
    word_spans = []
    cursor = 0
    for idx, word in enumerate(words):
        if idx > 0:
            prev = words[idx - 1]
            if word not in NO_SPACE_BEFORE and prev not in NO_SPACE_AFTER:
                parts.append(" ")
                cursor += 1
        start = cursor
        parts.append(word)
        cursor += len(word)
        word_spans.append((start, cursor))
    text = nfc("".join(parts))

    entities = []
    seen = set()
    cur_label = None
    cur_start = None
    cur_end = None

    def flush():
        nonlocal cur_label, cur_start, cur_end
        if cur_label is not None:
            canonical = NAAMAPADAM_LABEL_MAP.get(cur_label)
            if canonical:
                value = nfc("".join(parts[cur_start:cur_end])).strip()
                if value and normalized(value) in normalized(text):
                    key = (canonical, normalized(value))
                    if key not in seen:
                        seen.add(key)
                        entities.append({"type": canonical, "value": value})
        cur_label = cur_start = cur_end = None

    # Map words to slice indices in `parts`
    part_idx = 0
    word_part_indices = []
    for idx in range(len(words)):
        if idx > 0 and words[idx] not in NO_SPACE_BEFORE and words[idx - 1] not in NO_SPACE_AFTER:
            part_idx += 1
        word_part_indices.append(part_idx)
        part_idx += 1

    for idx, tag in enumerate(tags):
        wp = word_part_indices[idx]
        if tag == "O":
            flush()
        elif tag.startswith("B-"):
            flush()
            cur_label = tag[2:]
            cur_start = wp
            cur_end = wp + 1
        elif tag.startswith("I-"):
            label = tag[2:]
            if cur_label == label:
                cur_end = wp + 1
            else:
                # Malformed BIO continuation (I- without matching B-) -> reject row
                return None, None
        else:
            return None, None
    flush()
    return text, entities


def build_naamapadam(rng, target=180):
    repo = "ai4bharat/naamapadam"
    rev = PINNED_REVISIONS[repo]
    per_lang = target // len(NAAMAPADAM_LANGS)
    extra = target % len(NAAMAPADAM_LANGS)
    selected = []
    for li, lang in enumerate(NAAMAPADAM_LANGS):
        quota = per_lang + (1 if li < extra else 0)
        url = f"https://huggingface.co/datasets/{repo}/resolve/{rev}/data/{lang}_IndicNER_v1.0.zip"
        member = f"{lang}_test.json"
        print(f"Fetching human-annotated test split {member} from {repo}@{rev[:7]}...")
        raw = extract_zip_member_via_range(url, member)
        rows = []
        for line_no, line in enumerate(raw.decode("utf-8").splitlines(), 1):
            if not line.strip():
                continue
            item = json.loads(line)
            text, entities = detokenize_and_extract_bio(item.get("words", []), item.get("ner", []))
            if not text or len(text) < 25 or len(text) > 500:
                continue
            rows.append({
                "src_line": line_no,
                "text": text,
                "entities": entities,
                "language": lang,
            })
        rng.shuffle(rows)
        clean_rows = [r for r in rows if not r["entities"]]
        pos_rows = [r for r in rows if r["entities"]]
        pick = []
        # Include up to ~5 clean rows per language where available.
        clean_cap = min(5, len(clean_rows))
        pick.extend(clean_rows[:clean_cap])
        used = {r["src_line"] for r in pick}
        # Ensure all 3 NER entity types are well represented per language.
        for kind in ("PersonName", "Organization", "Address"):
            taken = 0
            for r in pos_rows:
                if len(pick) >= quota or taken >= 8:
                    break
                if r["src_line"] in used:
                    continue
                if any(e["type"] == kind for e in r["entities"]):
                    pick.append(r)
                    used.add(r["src_line"])
                    taken += 1
        for r in pos_rows:
            if len(pick) >= quota:
                break
            if r["src_line"] not in used:
                pick.append(r)
                used.add(r["src_line"])
        selected.extend(pick)

    selected.sort(key=lambda r: (r["language"], r["src_line"]))
    out = []
    for idx, r in enumerate(selected, 1):
        out.append({
            "id": f"naamapadam-{r['language']}-{idx:03d}",
            "text": r["text"],
            "entities": r["entities"],
            "context_categories": [],
            "category": f"naamapadam-{r['language']}-test",
            "source_dataset": repo,
            "source_revision": rev,
            "language": r["language"],
            "scored_types": NAAMAPADAM_SCORED_TYPES,
        })
    return assign_splits(out, lambda r: (r["language"], bool(r["entities"])), rng)


def write_jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "\n".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in rows) + "\n"
    data = payload.encode("utf-8")
    path.write_bytes(data)
    sha256 = hashlib.sha256(data).hexdigest()
    clean = sum(1 for r in rows if not r["entities"])
    splits = Counter(r["split"] for r in rows)
    types = Counter(e["type"] for r in rows for e in r["entities"])
    langs = Counter(r.get("language", "?") for r in rows)
    print(f"WROTE {path.relative_to(ROOT)}: {len(rows)} rows, {len(data):,} bytes, "
          f"clean={clean}, splits={dict(splits)}, sha256={sha256}")
    print(f"  languages: {dict(sorted(langs.items()))}")
    print(f"  entities:  {dict(sorted(types.items()))}")
    return len(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--out-dir", type=Path, default=OUT_DIR)
    parser.add_argument("--allow-head-mismatch", action="store_true",
                        help="proceed if datasets-server HEAD differs from pinned SHA")
    args = parser.parse_args()

    for repo, pinned in PINNED_REVISIONS.items():
        actual = verify_hf_revision(repo, pinned, allow_mismatch=args.allow_head_mismatch)
        print(f"Verified {repo} @ {actual}")

    # Independent RNG stream per dataset so changing one never shifts the others.
    nemotron = build_nemotron(random.Random(f"{args.seed}:nemotron"))
    gretel = build_gretel(random.Random(f"{args.seed}:gretel"))
    naamapadam = build_naamapadam(random.Random(f"{args.seed}:naamapadam"))

    total_bytes = 0
    total_bytes += write_jsonl(args.out_dir / "nemotron_pii.jsonl", nemotron)
    total_bytes += write_jsonl(args.out_dir / "gretel_finance_multilingual.jsonl", gretel)
    total_bytes += write_jsonl(args.out_dir / "naamapadam_indic.jsonl", naamapadam)
    print(f"TOTAL external slice size: {total_bytes:,} bytes ({total_bytes / 1024:.1f} KiB)")
    if total_bytes >= 500 * 1024:
        raise SystemExit(f"ERROR: total slice size {total_bytes} exceeds 500 KB budget")


if __name__ == "__main__":
    main()
