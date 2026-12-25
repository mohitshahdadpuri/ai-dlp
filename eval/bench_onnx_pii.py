#!/usr/bin/env python3
"""Dev-only ONNX Runtime triage benchmark for compact PII NER models.

Compares three ONNX PII architectures on ``eval/prompts.jsonl`` (tune, holdout,
and all splits) using isolated subprocesses so peak RSS is measured per model:

1. Baseline: ``onnx-community/gliner_multi_pii-v1`` (span-level 6-input GLiNER,
   upstream ``urchade/gliner_multi_pii-v1``, Apache-2.0; ``mdeberta-v3-base``, MIT)
2. Candidate A: ``unintellect/kavach-v1`` (``BertForTokenClassification``,
   Apache-2.0; base ``ai4bharat/IndicBERTv2-MLM-only``, MIT)
3. Candidate B: ``knowledgator/gliner-pii-edge-v1.0`` (token-level 4-input GLiNER
   on ``ettin-encoder-32m``, Apache-2.0)

Dependencies (install into a temporary venv outside the repository):
    pip install onnxruntime "tokenizers>=0.20,<0.23" numpy huggingface_hub

This script only imports stdlib at module load time so ``py_compile`` and
``--help`` work without installing ML packages.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import resource
import statistics
import subprocess
import sys
import tempfile
import time
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = ROOT / "eval" / "prompts.jsonl"
DEFAULT_MODELS_DIR = Path(tempfile.gettempdir()) / "aidlp-bench-models"

WORD_RE = re.compile(r"\w+(?:[-_]\w+)*|\S")
BIRTH_DATE_CUES = re.compile(
    r"(?i)\b(?:dob|date of birth|birth date|born|जन्मतिथि|जन्म की तारीख)\b"
)
POSTAL_SUFFIX = re.compile(
    r"^[,\s]+(?:(?:[A-Z\u0900-\u097F][\w'\-]*[ \t]+){1,4})?(?:[1-9][0-9]{5}|[0-9]{5})\b"
)

# Mirrors aidlp-sanitizer/src/ner.rs::plausible_weak_name
WEAK_NAME_ROLES = frozenset(
    {
        "accountant", "admin", "administrator", "agent", "analyst", "applicant",
        "assistant", "associate", "boss", "branch", "candidate", "client",
        "colleague", "consultant", "coordinator", "customer", "department",
        "designer", "developer", "director", "employee", "engineer", "executive",
        "friend", "head", "intern", "job", "landlord", "lawyer", "lead",
        "leader", "manager", "nurse", "office", "officer", "patient",
        "president", "professor", "receptionist", "recruiter", "representative",
        "secretary", "specialist", "staff", "student", "supervisor", "supplier",
        "support", "teacher", "team", "teammate", "technician", "tenant",
        "trainer", "vendor",
    }
)

# Mirrors aidlp-sanitizer/src/ner.rs::MULTILINGUAL_PII_LABELS and thresholds
BASELINE_LABELS: list[tuple[str, str, float]] = [
    ("person", "PersonName", 0.17),
    ("address", "Address", 0.19),
    ("organization", "Organization", 0.55),
    ("date of birth", "DateOfBirth", 0.19),
    ("bank account number", "BankAccount", 0.42),
    ("medical condition", "MedicalInfo", 0.45),
    ("identity card number", "OtherPII", 0.65),
    ("password", "CredentialsAndSecrets", 0.65),
    ("date", "DateOfBirth", 0.17),
]
CONFIDENT_PERSON = 0.27

# Candidate B recommended labels from its model card, mapped to AIDLP types
EDGE_LABELS: list[tuple[str, str]] = [
    ("name", "PersonName"),
    ("location address", "Address"),
    ("organization", "Organization"),
    ("dob", "DateOfBirth"),
    ("bank account", "BankAccount"),
    ("condition", "MedicalInfo"),
    ("passport number", "OtherPII"),
    ("password", "CredentialsAndSecrets"),
]

# Candidate A BIO label mapping to AIDLP canonical types.
# Non-PII/noisy labels (DATE, AMOUNT, AGE, URL, REFERENCE_ID, etc.) are omitted
# to mirror kavach-v1's documented default posture for Tier 1 NER.
KAVACH_NER_MAP: dict[str, str] = {
    "PERSON": "PersonName",
    "ADDRESS": "Address",
    "ORGANIZATION": "Organization",
    "DATE_OF_BIRTH": "DateOfBirth",
    "BANK_ACCOUNT": "BankAccount",
    "SECRET": "CredentialsAndSecrets",
    "DRIVING_LICENSE": "OtherPII",
    "RATION_CARD": "OtherPII",
    "NATIONAL_ID": "OtherPII",
}


@dataclass(frozen=True)
class ModelSpec:
    key: str
    repo_id: str
    revision: str
    onnx_rel: str
    tokenizer_rel: str
    config_rel: str
    extra_files: tuple[str, ...]
    architecture: str
    license_spdx: str


MODEL_SPECS: dict[str, ModelSpec] = {
    "baseline": ModelSpec(
        key="baseline",
        repo_id="onnx-community/gliner_multi_pii-v1",
        revision="2e0397a7e8a250d76c37122232b3cbde42c8d629",
        onnx_rel="onnx/model_uint8.onnx",
        tokenizer_rel="tokenizer.json",
        config_rel="gliner_config.json",
        extra_files=("config.json", "tokenizer_config.json", "special_tokens_map.json"),
        architecture="span-gliner-6in",
        license_spdx="Apache-2.0 (base mdeberta-v3-base: MIT)",
    ),
    "kavach-v1": ModelSpec(
        key="kavach-v1",
        repo_id="unintellect/kavach-v1",
        revision="e4ed2da4e2b212fe242145a6202417404f09d81b",
        onnx_rel="onnx/model_int8.onnx",
        tokenizer_rel="onnx/tokenizer.json",
        config_rel="onnx/config.json",
        extra_files=("NOTICE", "LICENSE"),
        architecture="bert-token-cls-2in",
        license_spdx="Apache-2.0 (base IndicBERTv2-MLM-only: MIT)",
    ),
    "gliner-pii-edge-v1.0": ModelSpec(
        key="gliner-pii-edge-v1.0",
        repo_id="knowledgator/gliner-pii-edge-v1.0",
        revision="ac1f99e7bb9fd595cc04bec15e608072971a3c0b",
        onnx_rel="onnx/model_quint8.onnx",
        tokenizer_rel="tokenizer.json",
        config_rel="gliner_config.json",
        extra_files=("tokenizer_config.json", "special_tokens_map.json"),
        architecture="token-gliner-4in",
        license_spdx="Apache-2.0",
    ),
}

# Only evaluate NER-tier types directly; Tier 0 regex owns checksummed IDs.
SCORED_ENTITY_TYPES = ("PersonName", "Address")
KAVACH_STRIP_CHARS = " \t\n,.;:()\"'"


def normalized(value: str) -> str:
    return " ".join(unicodedata.normalize("NFC", value).casefold().split())


def token_set(value: str) -> set[str]:
    return set(re.findall(r"\w+", normalized(value)))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def peak_rss_mib() -> float:
    """Return peak resident set size in MiB for the current process."""
    status = Path("/proc/self/status")
    if status.is_file():
        for line in status.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmHWM:"):
                kb = int(line.split()[1])
                return kb / 1024.0
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # macOS reports bytes; Linux reports KiB.
    if sys.platform == "darwin":
        return rss / (1024.0 * 1024.0)
    return rss / 1024.0


def ratio(num: int, den: int) -> float | None:
    return (num / den) if den else None


def download_model(spec: ModelSpec, models_dir: Path) -> Path:
    from huggingface_hub import hf_hub_download

    target_dir = models_dir / spec.key
    target_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = models_dir / "hf_cache"
    files = (spec.onnx_rel, spec.tokenizer_rel, spec.config_rel, *spec.extra_files)
    for rel in files:
        cached = hf_hub_download(
            repo_id=spec.repo_id,
            filename=rel,
            revision=spec.revision,
            cache_dir=str(cache_dir),
        )
        dest = target_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not dest.exists():
            os.symlink(cached, dest)
    return target_dir


def resolve_model_dir(spec: ModelSpec, models_dir: Path, allow_download: bool) -> Path:
    model_dir = models_dir / spec.key
    required = [model_dir / spec.onnx_rel, model_dir / spec.tokenizer_rel, model_dir / spec.config_rel]
    if all(path.is_file() for path in required):
        return model_dir
    if not allow_download:
        missing = [str(p.relative_to(model_dir)) for p in required if not p.is_file()]
        raise FileNotFoundError(
            f"Model '{spec.key}' missing files in {model_dir}: {', '.join(missing)}. "
            "Pass --download to fetch pinned revisions."
        )
    return download_model(spec, models_dir)


def file_sizes_mb(model_dir: Path, spec: ModelSpec) -> dict[str, float]:
    onnx_bytes = (model_dir / spec.onnx_rel).stat().st_size
    tok_bytes = (model_dir / spec.tokenizer_rel).stat().st_size
    cfg_bytes = (model_dir / spec.config_rel).stat().st_size
    total_bytes = onnx_bytes + tok_bytes + cfg_bytes
    return {
        "onnx_mb": round(onnx_bytes / 1_000_000, 2),
        "onnx_mib": round(onnx_bytes / (1024 * 1024), 2),
        "tokenizer_mb": round(tok_bytes / 1_000_000, 2),
        "bundle_mb": round(total_bytes / 1_000_000, 2),
        "bundle_mib": round(total_bytes / (1024 * 1024), 2),
    }


def make_session(onnx_path: Path, threads: int):
    import onnxruntime as ort

    opts = ort.SessionOptions()
    opts.intra_op_num_threads = threads
    return ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])


def load_tokenizer(path: Path):
    from tokenizers import Tokenizer

    tok = Tokenizer.from_file(str(path))
    if not hasattr(tok, "encode"):
        raise RuntimeError(
            "Incompatible tokenizers package detected (missing Tokenizer.encode). "
            "Install 'tokenizers>=0.20,<0.23'."
        )
    return tok


def word_mask(word_ids: list[int | None], prompt_len: int) -> list[int]:
    prev = None
    out: list[int] = []
    for wid in word_ids:
        if wid is not None and wid != prev and wid >= prompt_len:
            out.append(wid - prompt_len + 1)
        else:
            out.append(0)
        prev = wid
    return out


def plausible_weak_name(span_words: list[str]) -> bool:
    if any(any(ch.isdigit() for ch in w) for w in span_words):
        return False
    last = span_words[-1].lower() if span_words else ""
    return last not in WEAK_NAME_ROLES and last.rstrip("s") not in WEAK_NAME_ROLES


def has_birth_date_context(prefix: str) -> bool:
    window = prefix[-48:]
    segment = re.split(r"[;.!?\n।]", window)[-1]
    return bool(BIRTH_DATE_CUES.search(segment))


def merge_addresses(text: str, spans: list[tuple[str, int, int]]) -> list[dict[str, str]]:
    spans.sort(key=lambda item: item[1])
    merged: list[list[Any]] = []
    for kind, start, end in spans:
        if merged and kind == "Address" and merged[-1][0] == "Address":
            gap = text[merged[-1][2] : start]
            if all(ch == "," or ch.isspace() for ch in gap):
                merged[-1][2] = end
                continue
        merged.append([kind, start, end])
    out: list[dict[str, str]] = []
    for idx, (kind, start, end) in enumerate(merged):
        if kind == "Address":
            last_word = text[start:end].split()[-1] if text[start:end].split() else ""
            has_pin = len(last_word) in (5, 6) and last_word.isascii() and last_word.isdigit()
            if not has_pin:
                limit = merged[idx + 1][1] if idx + 1 < len(merged) else len(text)
                suffix = POSTAL_SUFFIX.match(text[end:limit])
                if suffix:
                    after = end + suffix.end()
                    rest = text[after:]
                    if not (rest and rest[0].isalnum()) and not (
                        len(rest) >= 2 and rest[0] in ".-" and rest[1].isdigit()
                    ):
                        end = after
        out.append({"type": kind, "value": text[start:end]})
    return out


class BaselineRunner:
    """Span-level 6-input GLiNER runner mirroring aidlp-sanitizer/src/ner.rs."""

    def __init__(self, model_dir: Path, spec: ModelSpec, threads: int, threshold_override: float | None):
        self.cfg = json.loads((model_dir / spec.config_rel).read_text(encoding="utf-8"))
        self.ent_token = self.cfg.get("ent_token", "<<ENT>>")
        self.sep_token = self.cfg.get("sep_token", "<<SEP>>")
        self.max_width = int(self.cfg.get("max_width", 12))
        self.max_len = int(self.cfg.get("max_len", 384))
        self.tok = load_tokenizer(model_dir / spec.tokenizer_rel)
        self.max_tokens = self.tok.truncation.get("max_length", 512) if self.tok.truncation else 512
        self.tok.no_truncation()
        self.tok.no_padding()
        self.sess = make_session(model_dir / spec.onnx_rel, threads)
        self.lengths_rank = len(next(i.shape for i in self.sess.get_inputs() if i.name == "text_lengths"))
        self.threshold_override = threshold_override
        self.prompt: list[str] = []
        for raw, _, _ in BASELINE_LABELS:
            self.prompt.extend([self.ent_token, raw])
        self.prompt.append(self.sep_token)

    def predict(self, text: str) -> list[dict[str, str]]:
        import numpy as np

        matches = list(WORD_RE.finditer(text))
        if not matches:
            return []
        entities: list[dict[str, str]] = []
        idx = 0
        while idx < len(matches):
            remaining = matches[idx:]
            count = min(len(remaining), self.max_len)
            enc = None
            while count >= 1:
                seq = self.prompt + [m.group(0) for m in remaining[:count]]
                candidate = self.tok.encode(seq, is_pretokenized=True, add_special_tokens=True)
                if len(candidate.ids) <= self.max_tokens:
                    enc = candidate
                    break
                count //= 2
            if enc is None:
                idx += 1
                continue
            window_matches = remaining[:count]
            width = self.max_width
            span_idx = []
            span_mask = []
            for s in range(count):
                for e in range(s, s + width):
                    span_idx.append((s, e))
                    span_mask.append(e < count)
            tl_arr = np.array([[count]], dtype=np.int64) if self.lengths_rank == 2 else np.array([count], dtype=np.int64)
            feed = {
                "input_ids": np.array([enc.ids], dtype=np.int64),
                "attention_mask": np.array([enc.attention_mask], dtype=np.int64),
                "words_mask": np.array([word_mask(enc.word_ids, len(self.prompt))], dtype=np.int64),
                "text_lengths": tl_arr,
                "span_idx": np.array([span_idx], dtype=np.int64),
                "span_mask": np.array([span_mask], dtype=np.bool_),
            }
            logits = self.sess.run(["logits"], feed)[0][0]
            scores = 1.0 / (1.0 + np.exp(-np.clip(logits, -50.0, 50.0)))
            candidates: list[tuple[float, int, int, int]] = []
            for s in range(count):
                for w in range(width):
                    e = s + w
                    if e >= count:
                        continue
                    for c, (raw, canonical_type, default_thr) in enumerate(BASELINE_LABELS):
                        thr = self.threshold_override if self.threshold_override is not None else default_thr
                        sc = float(scores[s, w, c])
                        if sc < thr:
                            continue
                        if (raw, canonical_type) == ("date", "DateOfBirth") and not has_birth_date_context(
                            text[: window_matches[s].start()]
                        ):
                            continue
                        if (
                            (raw, canonical_type) == ("person", "PersonName")
                            and self.threshold_override is None
                            and sc < CONFIDENT_PERSON
                            and not plausible_weak_name([m.group(0) for m in window_matches[s : e + 1]])
                        ):
                            continue
                        rank = sc + (0.02 * (e - s) if canonical_type == "Address" else 0.0)
                        candidates.append((rank, s, e, c))
            candidates.sort(key=lambda item: item[0], reverse=True)
            occupied = [False] * count
            selected: list[tuple[str, int, int]] = []
            for _, s, e, c in candidates:
                if not any(occupied[s : e + 1]):
                    for pos in range(s, e + 1):
                        occupied[pos] = True
                    selected.append((BASELINE_LABELS[c][1], window_matches[s].start(), window_matches[e].end()))
            entities.extend(merge_addresses(text[: window_matches[-1].end()], selected))
            idx += count
        return entities


class KavachRunner:
    """BertForTokenClassification BIO runner mirroring kavach-v1/pii_redact/onnx_backend.py."""

    def __init__(self, model_dir: Path, spec: ModelSpec, threads: int, threshold: float):
        cfg = json.loads((model_dir / spec.config_rel).read_text(encoding="utf-8"))
        self.id2label = {int(k): v for k, v in cfg["id2label"].items()}
        self.max_tokens = int(cfg.get("max_position_embeddings", 512))
        self.tok = load_tokenizer(model_dir / spec.tokenizer_rel)
        self.tok.no_padding()
        self.tok.enable_truncation(self.max_tokens)
        self.sess = make_session(model_dir / spec.onnx_rel, threads)
        self.threshold = threshold

    def predict(self, text: str) -> list[dict[str, str]]:
        import numpy as np

        enc = self.tok.encode(text)
        ids = np.array([enc.ids], dtype=np.int64)
        att = np.ones_like(ids)
        logits = self.sess.run(None, {"input_ids": ids, "attention_mask": att})[0][0]
        shifted = logits - logits.max(axis=-1, keepdims=True)
        probs = np.exp(shifted)
        probs /= probs.sum(axis=-1, keepdims=True)
        best = probs.argmax(axis=-1)

        found: list[dict[str, Any]] = []
        previous: str | None = None
        for k, (start, end) in enumerate(enc.offsets):
            if enc.special_tokens_mask[k]:
                continue
            label = self.id2label[int(best[k])]
            if label == "O":
                previous = None
                continue
            begin, kind = label.split("-", 1)
            score = float(probs[k, best[k]])
            if previous == kind and begin != "B" and found:
                found[-1]["end"] = end
                found[-1]["scores"].append(score)
            else:
                found.append({"kind": kind, "start": start, "end": end, "scores": [score]})
            previous = kind

        out: list[dict[str, str]] = []
        for item in found:
            mapped = KAVACH_NER_MAP.get(item["kind"])
            if not mapped:
                continue
            avg_score = sum(item["scores"]) / len(item["scores"])
            if avg_score < self.threshold:
                continue
            start, end = item["start"], item["end"]
            while start < end and text[start] in KAVACH_STRIP_CHARS:
                start += 1
            while end > start and text[end - 1] in KAVACH_STRIP_CHARS:
                end -= 1
            if end > start:
                out.append({"type": mapped, "value": text[start:end]})
        return out


class EdgeGlinerRunner:
    """Token-level 4-input GLiNER runner for gliner-pii-edge-v1.0.

    The ONNX graph outputs ``logits`` with runtime shape ``[B, W, C, 3]``
    where the last axis holds ``(start, end, inside)`` logits.
    """

    def __init__(self, model_dir: Path, spec: ModelSpec, threads: int, threshold: float):
        self.cfg = json.loads((model_dir / spec.config_rel).read_text(encoding="utf-8"))
        self.ent_token = self.cfg.get("ent_token", "<<ENT>>")
        self.sep_token = self.cfg.get("sep_token", "<<SEP>>")
        self.max_len = min(int(self.cfg.get("max_len", 512)), 512)
        self.tok = load_tokenizer(model_dir / spec.tokenizer_rel)
        self.max_tokens = self.tok.truncation.get("max_length", 512) if self.tok.truncation else 512
        self.tok.no_truncation()
        self.tok.no_padding()
        self.sess = make_session(model_dir / spec.onnx_rel, threads)
        self.threshold = threshold
        self.prompt: list[str] = []
        for raw, _ in EDGE_LABELS:
            self.prompt.extend([self.ent_token, raw])
        self.prompt.append(self.sep_token)

    def predict(self, text: str) -> list[dict[str, str]]:
        import numpy as np

        matches = list(WORD_RE.finditer(text))
        if not matches:
            return []
        entities: list[dict[str, str]] = []
        idx = 0
        while idx < len(matches):
            remaining = matches[idx:]
            count = min(len(remaining), self.max_len)
            enc = None
            while count >= 1:
                seq = self.prompt + [m.group(0) for m in remaining[:count]]
                candidate = self.tok.encode(seq, is_pretokenized=True, add_special_tokens=True)
                if len(candidate.ids) <= self.max_tokens:
                    enc = candidate
                    break
                count //= 2
            if enc is None:
                idx += 1
                continue
            window_matches = remaining[:count]
            feed = {
                "input_ids": np.array([enc.ids], dtype=np.int64),
                "attention_mask": np.array([enc.attention_mask], dtype=np.int64),
                "words_mask": np.array([word_mask(enc.word_ids, len(self.prompt))], dtype=np.int64),
                "text_lengths": np.array([[count]], dtype=np.int64),
            }
            logits = self.sess.run(["logits"], feed)[0]
            # Actual runtime shape is [B, num_words, num_labels, 3].
            probs = 1.0 / (1.0 + np.exp(-np.clip(logits[0], -50.0, 50.0)))
            starts = probs[:, :, 0]
            ends = probs[:, :, 1]
            inside = probs[:, :, 2]

            candidates: list[tuple[float, int, int, int]] = []
            num_labels = len(EDGE_LABELS)
            for c in range(num_labels):
                s_idx = [int(i) for i in np.where(starts[:, c] >= self.threshold)[0]]
                e_idx = [int(i) for i in np.where(ends[:, c] >= self.threshold)[0]]
                for s in s_idx:
                    for e in e_idx:
                        if e < s:
                            continue
                        if not bool(np.all(inside[s : e + 1, c] >= self.threshold)):
                            continue
                        score = float(min(starts[s, c], ends[e, c], inside[s : e + 1, c].min()))
                        candidates.append((score, s, e, c))

            candidates.sort(key=lambda item: item[0], reverse=True)
            occupied = [False] * count
            for _, s, e, c in candidates:
                if not any(occupied[s : e + 1]):
                    for pos in range(s, e + 1):
                        occupied[pos] = True
                    entities.append(
                        {
                            "type": EDGE_LABELS[c][1],
                            "value": text[window_matches[s].start() : window_matches[e].end()],
                        }
                    )
            idx += count
        return entities


def build_runner(spec: ModelSpec, model_dir: Path, threads: int, threshold: float | None):
    if spec.key == "baseline":
        return BaselineRunner(model_dir, spec, threads, threshold)
    if spec.key == "kavach-v1":
        return KavachRunner(model_dir, spec, threads, 0.50 if threshold is None else threshold)
    if spec.key == "gliner-pii-edge-v1.0":
        return EdgeGlinerRunner(model_dir, spec, threads, 0.30 if threshold is None else threshold)
    raise ValueError(f"Unknown model key: {spec.key}")


def is_partial_match(gold_val: str, pred_val: str) -> bool:
    g = normalized(gold_val)
    p = normalized(pred_val)
    if not g or not p:
        return False
    if g in p or p in g:
        return True
    gt = token_set(g)
    pt = token_set(p)
    if not gt or not pt:
        return False
    inter = len(gt & pt)
    return inter / len(gt | pt) >= 0.5 or inter / len(gt) >= 0.5


def score_split(
    rows: list[dict[str, Any]],
    preds: list[list[dict[str, str]]],
    latencies_ms: list[float],
) -> dict[str, Any]:
    exact = defaultdict(lambda: [0, 0, 0])  # tp, fp, fn
    partial_hits = Counter()
    partial_total = Counter()
    clean_total = 0
    clean_fp = 0
    clean_fp_examples: list[dict[str, Any]] = []
    partial_examples: list[dict[str, Any]] = []

    for row, pred, _ in zip(rows, preds, latencies_ms, strict=True):
        gold_all = {(e["type"], normalized(e["value"])) for e in row["entities"]}
        expected_context = set(row.get("context_categories", []))
        if not gold_all and not expected_context:
            clean_total += 1
            if pred:
                clean_fp += 1
                if len(clean_fp_examples) < 10:
                    clean_fp_examples.append({"id": row["id"], "text": row["text"], "pred": pred})

        for etype in SCORED_ENTITY_TYPES:
            gold_vals = {normalized(e["value"]) for e in row["entities"] if e["type"] == etype}
            pred_vals = {normalized(m["value"]) for m in pred if m["type"] == etype}
            tp = len(gold_vals & pred_vals)
            fp = len(pred_vals - gold_vals)
            fn = len(gold_vals - pred_vals)
            exact[etype][0] += tp
            exact[etype][1] += fp
            exact[etype][2] += fn

            # Partial-match recall (exact hits + overlapping misses)
            partial_total[etype] += len(gold_vals)
            for gv in gold_vals:
                if gv in pred_vals:
                    partial_hits[etype] += 1
                else:
                    match = next((pv for pv in pred_vals if is_partial_match(gv, pv)), None)
                    if match is not None:
                        partial_hits[etype] += 1
                        if len(partial_examples) < 12:
                            partial_examples.append(
                                {"id": row["id"], "type": etype, "gold": gv, "pred": match}
                            )

    type_metrics: dict[str, Any] = {}
    for etype in SCORED_ENTITY_TYPES:
        tp, fp, fn = exact[etype]
        type_metrics[etype] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, tp + fn),
            "partial_recall": ratio(partial_hits[etype], partial_total[etype]),
            "partial_hits": partial_hits[etype],
            "partial_total": partial_total[etype],
        }

    ordered = sorted(latencies_ms)
    p50 = statistics.median(ordered) if ordered else 0.0
    p95 = ordered[math.ceil(0.95 * len(ordered)) - 1] if ordered else 0.0
    return {
        "prompts": len(rows),
        "entity_types": type_metrics,
        "clean_fp_count": clean_fp,
        "clean_total": clean_total,
        "clean_fp_rate": ratio(clean_fp, clean_total),
        "latency_ms": {
            "p50": round(p50, 2),
            "p95": round(p95, 2),
            "mean": round(statistics.fmean(ordered), 2) if ordered else 0.0,
        },
        "clean_fp_examples": clean_fp_examples,
        "partial_examples": partial_examples,
    }


def run_single_model(args: argparse.Namespace) -> dict[str, Any]:
    spec = MODEL_SPECS[args.single_model]
    model_dir = resolve_model_dir(spec, args.models_dir, args.download)
    sizes = file_sizes_mb(model_dir, spec)
    onnx_sha256 = sha256_file(model_dir / spec.onnx_rel)

    rows = [
        json.loads(line)
        for line in args.dataset.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    threads = args.threads if args.threads > 0 else min(os.cpu_count() or 1, 4)
    load_start = time.perf_counter()
    runner = build_runner(spec, model_dir, threads, args.threshold)
    load_ms = (time.perf_counter() - load_start) * 1000.0

    # Untimed warmup pass matching eval/run_eval.py
    if rows:
        runner.predict(rows[0]["text"])

    preds: list[list[dict[str, str]]] = []
    latencies_ms: list[float] = []
    for row in rows:
        t0 = time.perf_counter()
        pred = runner.predict(row["text"])
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        preds.append(pred)

    rss_mib = peak_rss_mib()
    splits: dict[str, Any] = {}
    for split_name in ("tune", "holdout", "all"):
        idxs = [i for i, r in enumerate(rows) if split_name == "all" or r.get("split") == split_name]
        splits[split_name] = score_split(
            [rows[i] for i in idxs],
            [preds[i] for i in idxs],
            [latencies_ms[i] for i in idxs],
        )

    return {
        "model": spec.key,
        "repo_id": spec.repo_id,
        "revision": spec.revision,
        "onnx_file": spec.onnx_rel,
        "onnx_sha256": onnx_sha256,
        "architecture": spec.architecture,
        "license": spec.license_spdx,
        "threshold": args.threshold,
        "threads": threads,
        "sizes": sizes,
        "load_ms": round(load_ms, 2),
        "peak_rss_mib": round(rss_mib, 1),
        "splits": splits,
    }


def pct(val: float | None) -> str:
    return "—" if val is None else f"{val * 100:.1f}%"


def print_summary(results: list[dict[str, Any]]) -> None:
    print("\n| Model | ONNX (MB) | Bundle (MB) | Load (ms) | Peak RSS (MiB) | Split | p50 (ms) | p95 (ms) | PersonName P / R (part.) | Address P / R (part.) | Clean FP % |")
    print("|---|---:|---:|---:|---:|---|---:|---:|---|---|---:|")
    for res in results:
        for split_name in ("tune", "holdout", "all"):
            sp = res["splits"][split_name]
            pn = sp["entity_types"]["PersonName"]
            ad = sp["entity_types"]["Address"]
            print(
                f"| {res['model']} | {res['sizes']['onnx_mb']:.2f} | {res['sizes']['bundle_mb']:.2f} "
                f"| {res['load_ms']:.1f} | {res['peak_rss_mib']:.1f} | {split_name} "
                f"| {sp['latency_ms']['p50']:.1f} | {sp['latency_ms']['p95']:.1f} "
                f"| {pct(pn['precision'])} / {pct(pn['recall'])} ({pct(pn['partial_recall'])}) "
                f"| {pct(ad['precision'])} / {pct(ad['recall'])} ({pct(ad['partial_recall'])}) "
                f"| {pct(sp['clean_fp_rate'])} ({sp['clean_fp_count']}/{sp['clean_total']}) |"
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--models",
        nargs="+",
        choices=tuple(MODEL_SPECS),
        default=list(MODEL_SPECS),
        help="Models to benchmark in isolated subprocesses.",
    )
    parser.add_argument("--models-dir", type=Path, default=DEFAULT_MODELS_DIR)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--download", action="store_true", help="Download missing pinned model files.")
    parser.add_argument("--threads", type=int, default=0, help="ORT intra-op threads (0 = min(cpus, 4)).")
    parser.add_argument("--kavach-threshold", type=float, default=0.50)
    parser.add_argument("--edge-threshold", type=float, default=0.30)
    parser.add_argument("--json-out", type=Path, help="Optional path to write full JSON results.")
    parser.add_argument("--json", action="store_true", help="Emit JSON results to stdout.")
    # Internal single-model worker mode for isolated peak RSS measurement.
    parser.add_argument("--single-model", choices=tuple(MODEL_SPECS), help=argparse.SUPPRESS)
    parser.add_argument("--threshold", type=float, default=None, help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.single_model:
        result = run_single_model(args)
        print(json.dumps(result))
        return 0

    results: list[dict[str, Any]] = []
    for model_key in args.models:
        cmd = [
            sys.executable,
            str(Path(__file__).resolve()),
            "--single-model",
            model_key,
            "--models-dir",
            str(args.models_dir),
            "--dataset",
            str(args.dataset),
            "--threads",
            str(args.threads),
        ]
        if args.download:
            cmd.append("--download")
        if model_key == "kavach-v1":
            cmd.extend(["--threshold", str(args.kavach_threshold)])
        elif model_key == "gliner-pii-edge-v1.0":
            cmd.extend(["--threshold", str(args.edge_threshold)])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise SystemExit(
                f"Benchmark failed for {model_key} (exit {proc.returncode}):\n"
                f"{proc.stderr or proc.stdout}"
            )
        results.append(json.loads(proc.stdout))

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(results, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print_summary(results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
