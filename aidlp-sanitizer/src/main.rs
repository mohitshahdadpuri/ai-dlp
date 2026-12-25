use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use fastembed::{EmbeddingModel, TextEmbedding, TextInitOptions};
use oar_ocr::{
    oarocr::OAROCRBuilder,
    utils::load_image,
};
use regex::{Regex, RegexSet};
use rusqlite::{params, Connection};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use tracing::info;
use chrono::Local;

// ===========================================================================
// Host diagnostics — a log file you can actually read
// ===========================================================================
//
// stdout IS the native-messaging protocol. One stray byte on it desynchronises
// the 4-byte framing and Chrome drops the port, so nothing here ever writes to
// stdout: diagnostics go to a file, and to stderr, which Chrome keeps out of
// the pipe. Without this a host that dies mid-file leaves the extension with
// "Native host has exited" and nothing else to go on.
//
// Configured, highest precedence first:
//   1. environment — AIDLP_LOG (level), AIDLP_LOG_FILE, AIDLP_LOG_MAX_BYTES
//   2. aidlp-host.json beside the executable
//   3. the defaults below
//
// Chrome launches the host with its own environment, so on Windows the JSON
// file is usually the only practical way to configure it.
//
//   {
//     "log": { "enabled": true, "level": "info",
//              "path": "aidlp-host.log", "maxBytes": 5242880 },
//     "maxSizeMb": 500
//   }

const LOG_OFF: u8 = 0;
const LOG_ERROR: u8 = 1;
const LOG_WARN: u8 = 2;
const LOG_INFO: u8 = 3;
const LOG_DEBUG: u8 = 4;
const LOG_TRACE: u8 = 5;

const DEFAULT_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;
const DEFAULT_LOG_FILE: &str = "aidlp-host.log";
const HOST_CONFIG_FILE: &str = "aidlp-host.json";

/// Log a line at `level`. Formats lazily, so a disabled level costs one compare.
macro_rules! hlog {
    ($lvl:expr, $($arg:tt)*) => {
        if $crate::host_log_enabled($lvl) {
            $crate::host_log_write($lvl, &format!($($arg)*));
        }
    };
}

// Prompt-text scanning for the browser extension (the on-device replacement
// for the DLP server's /api/text). Reached through the "scan_text" message.
mod context;
mod detector;
mod ner;
mod llm;
mod text_scan;
mod image_scan;

mod validate;

struct HostLog {
    path: PathBuf,
    level: u8,
    max_bytes: u64,
}

static HOST_LOG: OnceLock<Option<Mutex<HostLog>>> = OnceLock::new();
static HOST_CONFIG: OnceLock<serde_json::Value> = OnceLock::new();

/// `aidlp-host.json` beside the exe, or Null when there isn't one. Read once —
/// Chrome gives the host an unpredictable working directory, so the path is
/// resolved against the executable rather than the cwd.
fn host_config() -> &'static serde_json::Value {
    HOST_CONFIG.get_or_init(|| {
        let path = resolve_near_exe(HOST_CONFIG_FILE);
        match fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null),
            Err(_) => serde_json::Value::Null,
        }
    })
}

fn log_level_from_str(s: &str) -> Option<u8> {
    match s.trim().to_ascii_lowercase().as_str() {
        "off" | "none" | "false" | "0" => Some(LOG_OFF),
        "error" => Some(LOG_ERROR),
        "warn" | "warning" => Some(LOG_WARN),
        "info" | "true" | "1" => Some(LOG_INFO),
        "debug" => Some(LOG_DEBUG),
        "trace" => Some(LOG_TRACE),
        _ => None,
    }
}

fn can_append(path: &Path) -> bool {
    fs::OpenOptions::new().create(true).append(true).open(path).is_ok()
}

/// Resolve the configuration and open the log. Safe to call more than once.
fn init_host_log() {
    HOST_LOG.get_or_init(|| {
        let section = host_config().get("log");
        let get_str = |key: &str| {
            section
                .and_then(|l| l.get(key))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        };

        // Default to `info`: a native host nobody can see is a native host
        // nobody can debug, and this is the only record of why it died.
        let mut level = get_str("level")
            .as_deref()
            .and_then(log_level_from_str)
            .unwrap_or(LOG_INFO);

        if section.and_then(|l| l.get("enabled")).and_then(|v| v.as_bool()) == Some(false) {
            level = LOG_OFF;
        }
        if let Ok(v) = std::env::var("AIDLP_LOG") {
            if let Some(l) = log_level_from_str(&v) {
                level = l;
            }
        }
        if level == LOG_OFF {
            return None;
        }

        let name = std::env::var("AIDLP_LOG_FILE")
            .ok()
            .or_else(|| get_str("path"))
            .unwrap_or_else(|| DEFAULT_LOG_FILE.to_string());

        let max_bytes = std::env::var("AIDLP_LOG_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .or_else(|| {
                section
                    .and_then(|l| l.get("maxBytes"))
                    .and_then(|v| v.as_u64())
            })
            .unwrap_or(DEFAULT_LOG_MAX_BYTES);

        // Beside the exe by default. An install directory under Program Files
        // is not writable, and losing the log entirely is the one outcome that
        // defeats the point, so fall back to the temp directory.
        let beside_exe = resolve_near_exe(&name);
        let path = if can_append(&beside_exe) {
            beside_exe
        } else {
            let file = beside_exe
                .file_name()
                .map(|f| f.to_os_string())
                .unwrap_or_else(|| std::ffi::OsString::from(DEFAULT_LOG_FILE));
            let fallback = std::env::temp_dir().join(file);
            if can_append(&fallback) {
                fallback
            } else {
                return None;
            }
        };

        Some(Mutex::new(HostLog { path, level, max_bytes }))
    });
}

/// Cheap pre-check so `hlog!` does not format a message nobody will read.
fn host_log_enabled(level: u8) -> bool {
    match HOST_LOG.get() {
        Some(Some(lock)) => match lock.lock() {
            Ok(l) => level <= l.level,
            Err(poisoned) => level <= poisoned.into_inner().level,
        },
        _ => false,
    }
}

fn host_log_write(level: u8, msg: &str) {
    let lock = match HOST_LOG.get() {
        Some(Some(l)) => l,
        _ => return,
    };
    // A panic while logging would poison this, and the panic hook logs too —
    // recovering the guard keeps the crash report itself from being lost.
    let log = match lock.lock() {
        Ok(l) => l,
        Err(poisoned) => poisoned.into_inner(),
    };

    // Rotate first so one oversized run cannot grow without bound. A single
    // generation is enough to keep the run that crashed plus the one before it.
    if log.max_bytes > 0 {
        let size = fs::metadata(&log.path).map(|m| m.len()).unwrap_or(0);
        if size >= log.max_bytes {
            let mut backup = log.path.clone().into_os_string();
            backup.push(".1");
            let backup = PathBuf::from(backup);
            let _ = fs::remove_file(&backup);
            let _ = fs::rename(&log.path, &backup);
        }
    }

    let label = match level {
        LOG_ERROR => "ERROR",
        LOG_WARN => "WARN ",
        LOG_INFO => "INFO ",
        LOG_DEBUG => "DEBUG",
        _ => "TRACE",
    };
    let line = format!(
        "{} {} [{}] {}\n",
        Local::now().format("%Y-%m-%d %H:%M:%S%.3f"),
        label,
        std::process::id(),
        msg
    );

    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&log.path) {
        let _ = f.write_all(line.as_bytes());
        let _ = f.flush();
    }
    // stderr as well: Chrome keeps it out of the protocol pipe, and it is all
    // you get when running the host by hand from a terminal.
    eprint!("{}", line);
}

/// Where the log ended up, for the startup banner.
fn host_log_path() -> Option<PathBuf> {
    match HOST_LOG.get() {
        Some(Some(lock)) => match lock.lock() {
            Ok(l) => Some(l.path.clone()),
            Err(p) => Some(p.into_inner().path.clone()),
        },
        _ => None,
    }
}

/// Record panics before they unwind out of sight.
///
/// The default hook writes to stderr, which is invisible when Chrome is the
/// parent — and a panic is exactly the event worth having on disk, since it is
/// what the user experiences as "the exe crashed".
fn install_host_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let what = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown panic payload".to_string());
        let at = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown location".to_string());
        host_log_write(LOG_ERROR, &format!("PANIC at {} — {}", at, what));
        previous(info);
    }));
}

// ---------------------------------------------------------------------------
// Embedding-based document classifier
// ---------------------------------------------------------------------------
//
// Model: all-MiniLM-L6-v2  (~80 MB, CPU-only, no GPU needed)
// Strategy:
//   1. Each category has a set of prototype sentences describing it.
//   2. We embed those prototypes ONCE at startup (lazy, cached globally).
//   3. When a document is extracted, we embed a short representative chunk
//      (first 512 chars of meaningful text — fast, light).
//   4. Cosine similarity between the doc embedding and each category centroid.
//   5. Winner takes all if similarity >= confidence_threshold.
//
// This runs INLINE during the existing text extraction — no second read.
// ---------------------------------------------------------------------------

/// Category label + set of prototype sentences that describe it.
/// The centroid embedding of these sentences represents the category.
const CATEGORY_PROTOTYPES: &[(&str, &[&str])] = &[
    ("Finance", &[
        "invoice payment amount due balance sheet",
        "financial statement revenue profit loss tax",
        "bank account transaction credit debit ledger",
        "payroll salary compensation remuneration",
        "budget forecast quarterly earnings report",
        "GST TDS tax deduction source",
        "purchase order vendor payment receipt",
    ]),
    ("Legal", &[
        "agreement contract terms conditions clause",
        "whereas parties hereby indemnify jurisdiction",
        "non disclosure confidentiality obligation",
        "intellectual property copyright trademark license",
        "dispute arbitration governing law court",
        "termination breach liability damages",
        "amendment addendum schedule annexure",
    ]),
    ("HR", &[
        "employee joining letter offer appointment",
        "leave policy attendance appraisal performance review",
        "resignation termination notice period severance",
        "salary slip payslip provident fund ESI",
        "designation department reporting manager",
        "recruitment interview candidate onboarding",
        "training development skill competency",
    ]),
    ("Medical", &[
        "patient diagnosis prescription dosage medication",
        "clinical report lab test blood pressure",
        "hospital discharge summary treatment",
        "doctor physician nurse health record",
        "insurance claim medical reimbursement",
        "ICD diagnosis code procedure surgery",
    ]),
    ("IT", &[
        "server network firewall configuration IP address",
        "API key access token credentials password",
        "software deployment release version patch",
        "security vulnerability CVE penetration test",
        "database schema query table index",
        "infrastructure cloud AWS Azure GCP",
        "incident alert monitoring log error",
    ]),
    ("PII", &[
        "Aadhaar PAN passport national identity number",
        "date of birth address personal information",
        "mobile number email contact details",
        "GSTIN vehicle registration IMEI",
        "biometric fingerprint photograph KYC",
    ]),
    ("General", &[
        "document file content information",
        "report summary overview description",
        "data record entry note",
    ]),
];

/// Result of embedding-based classification.
#[derive(Debug, Clone)]
pub struct ClassificationResult {
    pub category:    String,
    pub confidence:  f32,   // cosine similarity 0.0–1.0
    pub classified:  bool,  // false when confidence is below threshold (best-guess only)
    pub all_scores:  Vec<(String, f32, String)>, // category, score, best-matching line for that category
    pub sample_text: String, // the extracted chunk used for the overall classification score
}

/// Process-wide ONNX Runtime environment shared by `ort` (GLiNER), `fastembed` (MiniLM),
/// and `oar-ocr` (PP-OCRv5). ONNX Runtime allows only one environment per process.
static ORT_ENV: OnceLock<Result<ort::environment::Environment, String>> = OnceLock::new();

pub(crate) fn ort_environment() -> Result<ort::environment::Environment> {
    ORT_ENV
        .get_or_init(|| {
            let env = ort::init()
                .build()
                .map_err(|e| format!("init ONNX Runtime environment: {e}"))?;
            // Register the same handle with oar-ocr before it builds any OCR session.
            oar_ocr::core::inference::set_ort_environment(env.clone())
                .map_err(|e| format!("register ONNX Runtime environment with oar-ocr: {e}"))?;
            Ok(env)
        })
        .clone()
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Global lazy-initialised embedding model.
/// Loaded once on first use, shared across all scans in the process.
static EMBEDDING_MODEL: OnceLock<Arc<Mutex<TextEmbedding>>> = OnceLock::new();

/// Global lazy-initialised category centroids.
/// Built once from prototype sentences, reused for every document classification.
static CATEGORY_CENTROIDS: OnceLock<Arc<Vec<(String, Vec<f32>)>>> = OnceLock::new();

/// Initialise (or return cached) embedding model.
/// Downloads model weights on first call if not already cached locally.
fn get_embedding_model() -> Result<Arc<Mutex<TextEmbedding>>> {
    if let Some(m) = EMBEDDING_MODEL.get() {
        return Ok(Arc::clone(m));
    }

    let model = TextEmbedding::try_new(
        TextInitOptions::new(EmbeddingModel::AllMiniLML6V2)
            .with_environment(ort_environment()?)
            .with_show_download_progress(false),
    )
    .context("Failed to initialise fastembed AllMiniLML6V2 model")?;

    let arc = Arc::new(Mutex::new(model));
    let _ = EMBEDDING_MODEL.set(Arc::clone(&arc));
    Ok(arc)
}

/// Return cached centroids, or build them now using the provided model.
/// Building takes ~0.2s once — subsequent calls are instant (Arc clone).
fn get_or_build_centroids(model: &Mutex<TextEmbedding>) -> Result<Arc<Vec<(String, Vec<f32>)>>> {
    if let Some(c) = CATEGORY_CENTROIDS.get() {
        return Ok(Arc::clone(c));
    }
    let centroids = build_category_centroids(model)?;
    let arc = Arc::new(centroids);
    let _ = CATEGORY_CENTROIDS.set(Arc::clone(&arc));
    Ok(arc)
}

/// Compute cosine similarity between two f32 vectors.
fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    let dot: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let na: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if na == 0.0 || nb == 0.0 { 0.0 } else { dot / (na * nb) }
}

/// Compute the centroid (mean) of a list of embeddings.
fn centroid(embeddings: &[Vec<f32>]) -> Vec<f32> {
    if embeddings.is_empty() { return vec![]; }
    let dim = embeddings[0].len();
    let mut sum = vec![0f32; dim];
    for emb in embeddings {
        for (i, v) in emb.iter().enumerate() {
            sum[i] += v;
        }
    }
    let n = embeddings.len() as f32;
    sum.iter().map(|v| v / n).collect()
}

/// Precompute category centroid embeddings.
/// Called once per process. Returns Vec<(category_name, centroid_embedding)>.
fn build_category_centroids(model: &Mutex<TextEmbedding>) -> Result<Vec<(String, Vec<f32>)>> {
    let mut centroids = Vec::new();
    let mut model = model.lock().unwrap();

    for (category, prototypes) in CATEGORY_PROTOTYPES {
        let texts: Vec<String> = prototypes.iter().map(|s| s.to_string()).collect();
        let embeddings = model
            .embed(texts, None)
            .with_context(|| format!("Failed to embed prototypes for '{}'", category))?;
        let c = centroid(&embeddings);
        centroids.push((category.to_string(), c));
    }

    Ok(centroids)
}

/// Classify a document text using embedding similarity.
///
/// `text`               — extracted text from the document (any length)
/// `confidence_threshold` — minimum cosine similarity to assign a category
///                          (0.0 = always classify, 0.5 = moderate, 0.7 = strict)
///
/// Returns None only if there is no text/centroids to score at all.
/// If the best score is below `confidence_threshold`, a result is still
/// returned with `classified = false` and `category` set to the best guess —
/// callers should treat the category as advisory-only in that case, but the
/// score is preserved so low-confidence documents remain diagnosable.
///
/// LIGHTWEIGHT: only the first 512 non-whitespace characters are embedded —
/// enough for topic detection, avoids heavy tokenisation of large documents.
pub fn classify_document(
    text: &str,
    confidence_threshold: f32,
    model: &Mutex<TextEmbedding>,
    centroids: &[(String, Vec<f32>)],
) -> Option<ClassificationResult> {
    if text.trim().is_empty() || centroids.is_empty() {
        return None;
    }

    // Extract a representative 512-char chunk from the beginning of the text
    // (skip leading whitespace/boilerplate by taking from first meaningful line)
    let chunk: String = text
        .lines()
        .filter(|l| l.trim().len() > 10) // skip near-empty lines
        .take(20)
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(512)
        .collect();

    if chunk.trim().is_empty() {
        return None;
    }

    // Embed the document chunk
    let doc_emb = match model.lock().unwrap().embed(vec![chunk.clone()], None) {
        Ok(e) => e.into_iter().next()?,
        Err(e) => {
            eprintln!("Warning: embedding failed: {}", e);
            return None;
        }
    };

    // Split the full document into line-level segments so that, per category,
    // we can point at the specific line that actually drove its score — the
    // 512-char `chunk` above is only used for the overall classification
    // decision and is the same for every category, which isn't useful evidence.
    const MAX_SEGMENTS: usize = 200;
    let segments: Vec<String> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| l.len() > 10)
        .map(|l| l.chars().take(200).collect::<String>())
        .take(MAX_SEGMENTS)
        .collect();

    let segment_embeddings: Vec<Vec<f32>> = if segments.is_empty() {
        Vec::new()
    } else {
        model.lock().unwrap().embed(segments.clone(), None).unwrap_or_default()
    };

    // Score against all category centroids, and for each pick the single
    // segment (line) most similar to that category as its matching text.
    let mut scores: Vec<(String, f32, String)> = centroids
        .iter()
        .map(|(cat, centroid_emb)| {
            let score = cosine_similarity(&doc_emb, centroid_emb);
            let matching_text = segment_embeddings
                .iter()
                .zip(segments.iter())
                .map(|(seg_emb, seg_text)| (cosine_similarity(seg_emb, centroid_emb), seg_text))
                .max_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal))
                .map(|(_, t)| t.clone())
                .unwrap_or_default();
            (cat.clone(), score, matching_text)
        })
        .collect();

    // Sort descending by score
    scores.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

    let (best_cat, best_score, _) = &scores[0];
    let classified = *best_score >= confidence_threshold;

    Some(ClassificationResult {
        category:    best_cat.clone(),
        confidence:  *best_score,
        classified,
        all_scores:  scores,
        sample_text: chunk,
    })
}

/// Non-blocking document topic classification for the native-messaging host.
///
/// Uses the `AllMiniLML6V2` embedding model when already cached locally;
/// otherwise falls back to fast prototype-term overlap so a file upload never
/// stalls downloading ~80 MB of ONNX weights over the network.
fn classify_text_for_host(text: &str) -> Option<(String, f32)> {
    if text.trim().is_empty() {
        return None;
    }
    let has_cached_model = EMBEDDING_MODEL.get().is_some()
        || resolve_near_exe(".fastembed_cache").is_dir()
        || Path::new(".fastembed_cache").is_dir();

    if has_cached_model {
        if let Ok(model) = get_embedding_model() {
            if let Ok(centroids) = get_or_build_centroids(&model) {
                if let Some(res) = classify_document(text, 0.55, &model, &centroids) {
                    if res.classified && res.category != "General" {
                        return Some((res.category, res.confidence));
                    }
                    return None;
                }
            }
        }
    }

    let sample: String = text.chars().take(2000).collect();
    let sample_lower = sample.to_lowercase();
    let words: std::collections::HashSet<&str> = sample_lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 2)
        .collect();

    let mut best: Option<(&str, usize, f32)> = None;
    for &(category, prototypes) in CATEGORY_PROTOTYPES {
        if category == "General" {
            continue;
        }
        let mut proto_terms: std::collections::HashSet<String> = std::collections::HashSet::new();
        for p in prototypes {
            for term in p.split_whitespace() {
                proto_terms.insert(term.to_lowercase());
            }
        }
        let hits = proto_terms
            .iter()
            .filter(|t| words.contains(t.as_str()))
            .count();
        if hits >= 3 {
            let conf = (0.50 + (hits as f32 * 0.05)).min(0.95);
            if best.map_or(true, |(_, bh, _)| hits > bh) {
                best = Some((category, hits, conf));
            }
        }
    }
    best.map(|(cat, _, conf)| (cat.to_string(), conf))
}



// ---------------------------------------------------------------------------
// External JSON pattern loading
// ---------------------------------------------------------------------------
//
// patterns.json format:
// [
//   { "label": "PAN",   "pattern": "\\b([A-Z]{3}[CPHFATBLJG][A-Z]\\d{4}[A-Z])\\b" },
//   { "label": "EMAIL", "pattern": "..." },
//   ...
// ]

// ---------------------------------------------------------------------------
// Keyword-list patterns
// ---------------------------------------------------------------------------
//
// patterns.json entries may also describe a keyword-list match instead of a
// regex, using "filePath" instead of "pattern":
//
//   {
//     "label": "ProjectCodenames",
//     "filePath": "C:\\path\\to\\keywords.txt",
//     "CaseSensitive": "true",
//     "MinimumWordMatchCount": 5
//   }
//
// The file at `filePath` holds one keyword per line (blank lines ignored).
// A document is considered a match for the label once at least
// `MinimumWordMatchCount` distinct keywords from that file are found
// somewhere in its extracted text.

/// One entry parsed out of patterns.json — either a regex or a keyword list.
enum PatternEntry {
    Regex {
        label: String,
        detector: String,
        pattern: String,
        validator: Option<validate::Validator>,
        min_entropy: Option<f64>,
        opt_in: bool,
    },
    Keyword(KeywordDef),
}

/// Compiled regex pattern in a [`PatternSet`], sharing validator and entropy
/// filtering with prompt scanning (`text_scan.rs`).
#[derive(Clone)]
struct RegexPattern {
    label: String,
    detector: String,
    re: Regex,
    value_group: bool,
    validator: Option<validate::Validator>,
    min_entropy: Option<f64>,
    opt_in: bool,
}

/// Raw keyword-list config parsed from a patterns.json entry, before the
/// keyword file itself has been read.
struct KeywordDef {
    label:                     String,
    detector:                  String,
    file_path:                 String,
    case_sensitive:            bool,
    minimum_word_match_count:  usize,
}

/// A keyword-list pattern with its keywords already loaded from disk.
#[derive(Clone)]
struct KeywordPattern {
    label:                     String,
    detector:                  String,
    keywords:                  Vec<String>, // lower-cased already when !case_sensitive
    case_sensitive:            bool,
    minimum_word_match_count:  usize,
    source_file:               String,
}

fn load_pattern_entries_from_json(path: &str) -> Result<Vec<PatternEntry>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("Failed to read patterns file '{}'", path))?;
    load_pattern_entries_from_str(&content)
        .with_context(|| format!("Invalid JSON in patterns file '{}'", path))
}

fn load_pattern_entries_from_str(content: &str) -> Result<Vec<PatternEntry>> {
    let entries: serde_json::Value = serde_json::from_str(content)?;

    let arr = entries.as_array()
        .ok_or_else(|| anyhow::anyhow!("patterns.json must be a JSON array"))?;

    let mut out = Vec::new();
    for (i, entry) in arr.iter().enumerate() {
        let label = entry["label"].as_str()
            .ok_or_else(|| anyhow::anyhow!("Entry {} missing \"label\" field", i))?
            .to_string();
        let alias = text_scan::builtin_alias(&label);
        let detector = entry
            .get("detector")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(alias.map(|(d, _)| d))
            .unwrap_or(&label)
            .to_string();

        if let Some(pattern) = entry.get("pattern").and_then(|v| v.as_str()) {
            let validator = entry.get("validate").and_then(|v| v.as_str()).and_then(|value| {
                let parsed = validate::Validator::from_name(value, &detector);
                if parsed.is_none() {
                    hlog!(LOG_WARN, "pattern {detector}: ignoring unknown validator {value:?}");
                }
                parsed
            });
            let min_entropy = validate::parse_min_entropy(entry, &detector);
            let opt_in = entry.get("optIn").and_then(|v| v.as_bool()).unwrap_or(false);
            out.push(PatternEntry::Regex {
                label,
                detector,
                pattern: pattern.to_string(),
                validator,
                min_entropy,
                opt_in,
            });
        } else if let Some(file_path) = entry.get("filePath").and_then(|v| v.as_str()) {
            let case_sensitive = entry.get("CaseSensitive")
                .and_then(|v| v.as_str().map(|s| s.eq_ignore_ascii_case("true")))
                .or_else(|| entry.get("CaseSensitive").and_then(|v| v.as_bool()))
                .unwrap_or(false);
            let minimum_word_match_count = entry.get("MinimumWordMatchCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(1)
                .max(1) as usize;
            out.push(PatternEntry::Keyword(KeywordDef {
                label,
                detector,
                file_path: file_path.to_string(),
                case_sensitive,
                minimum_word_match_count,
            }));
        } else {
            bail!("Entry {} ('{}') must have either \"pattern\" or \"filePath\"", i, label);
        }
    }
    Ok(out)
}

/// Read one keyword per line (blank lines skipped, duplicates removed) from
/// a keyword-list file. Keywords are lower-cased at load time when the
/// pattern is not case-sensitive, so matching is a plain substring check.
fn load_keywords_from_file(path: &str, case_sensitive: bool) -> Result<Vec<String>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("Failed to read keyword file '{}'", path))?;

    let mut seen = std::collections::HashSet::new();
    let mut keywords = Vec::new();
    for line in content.lines() {
        let word = line.trim();
        if word.is_empty() { continue; }
        let key = if case_sensitive { word.to_string() } else { word.to_lowercase() };
        if seen.insert(key.clone()) {
            keywords.push(key);
        }
    }
    Ok(keywords)
}

/// Score `text` against a set of keyword-list patterns. A pattern fires once
/// at least `minimum_word_match_count` distinct keywords from its file are
/// found in `text` (substring match, respecting the pattern's case rule).
fn match_keywords(text: &str, patterns: &[KeywordPattern]) -> Vec<PatternMatch> {
    if patterns.is_empty() || text.trim().is_empty() {
        return vec![];
    }

    let text_lower = text.to_lowercase();
    let mut hits = Vec::new();

    for kp in patterns {
        let haystack: &str = if kp.case_sensitive { text } else { &text_lower };
        let matched: Vec<&str> = kp.keywords.iter()
            .filter(|k| haystack.contains(k.as_str()))
            .map(|k| k.as_str())
            .collect();

        if matched.len() >= kp.minimum_word_match_count {
            hits.push(PatternMatch {
                label:          kp.label.clone(),
                matched_text:   matched.join(", "),
                source:         format!(
                    "keyword list '{}' ({} of {} keywords matched)",
                    kp.source_file, matched.len(), kp.keywords.len()
                ),
                is_image_match: false,
                regex:          format!("keyword-list:{}", kp.source_file),
            });
        }
    }
    hits
}

// ---------------------------------------------------------------------------
// PatternSet — RegexSet for fast screening + individual Regex for extraction
// ---------------------------------------------------------------------------

pub struct PatternSet {
    set:              RegexSet,
    patterns:         Vec<RegexPattern>,
    keyword_patterns: Vec<KeywordPattern>,
}

impl PatternSet {
    /// Build from an external JSON file.
    /// Optionally filter to only the labels in `filter_labels`.
    /// Entries may be regex patterns ("pattern") or keyword lists ("filePath").
    pub fn from_json(
        json_path: &str,
        filter_labels: Option<&std::collections::HashSet<&str>>,
    ) -> Result<Self> {
        let raw = load_pattern_entries_from_json(json_path)?;
        Self::from_entries(raw, filter_labels)
    }

    #[cfg(test)]
    pub fn from_json_str(
        json_src: &str,
        filter_labels: Option<&std::collections::HashSet<&str>>,
    ) -> Result<Self> {
        let raw = load_pattern_entries_from_str(json_src)?;
        Self::from_entries(raw, filter_labels)
    }

    fn from_entries(
        raw: Vec<PatternEntry>,
        filter_labels: Option<&std::collections::HashSet<&str>>,
    ) -> Result<Self> {
        let explicit_filter = filter_labels.is_some();
        let filtered: Vec<PatternEntry> = raw.into_iter()
            .filter(|entry| {
                let (label, detector) = match entry {
                    PatternEntry::Regex { label, detector, .. } => (label.as_str(), detector.as_str()),
                    PatternEntry::Keyword(def)                  => (def.label.as_str(), def.detector.as_str()),
                };
                filter_labels.map_or(true, |set| set.contains(label) || set.contains(detector))
            })
            .collect();

        let mut patterns: Vec<RegexPattern> = Vec::new();
        let mut keyword_patterns: Vec<KeywordPattern> = Vec::new();

        for entry in filtered {
            match entry {
                PatternEntry::Regex { label, detector, pattern, validator, min_entropy, opt_in } => {
                    match Regex::new(&pattern) {
                        Ok(re) => {
                            let value_group = re.capture_names().any(|g| g == Some("value"));
                            patterns.push(RegexPattern {
                                label,
                                detector,
                                re,
                                value_group,
                                validator,
                                min_entropy,
                                opt_in: opt_in && !explicit_filter,
                            });
                        }
                        Err(e) => eprintln!("Warning: skipping pattern '{}': {}", label, e),
                    }
                }
                PatternEntry::Keyword(def) => {
                    match load_keywords_from_file(&def.file_path, def.case_sensitive) {
                        Ok(keywords) if !keywords.is_empty() => {
                            keyword_patterns.push(KeywordPattern {
                                label:                    def.label,
                                detector:                 def.detector,
                                keywords,
                                case_sensitive:           def.case_sensitive,
                                minimum_word_match_count: def.minimum_word_match_count,
                                source_file:              def.file_path,
                            });
                        }
                        Ok(_) => eprintln!(
                            "Warning: keyword file '{}' for '{}' has no keywords — skipping",
                            def.file_path, def.label
                        ),
                        Err(e) => eprintln!("Warning: skipping keyword pattern '{}': {}", def.label, e),
                    }
                }
            }
        }

        let valid_pats: Vec<&str> = patterns.iter()
            .map(|p| p.re.as_str())
            .collect();

        let set = RegexSet::new(&valid_pats)
            .expect("RegexSet build failed");

        Ok(PatternSet { set, patterns, keyword_patterns })
    }

    pub fn filter_by_policies(&self, policies: &text_scan::PolicyIndex) -> Self {
        let patterns: Vec<RegexPattern> = self
            .patterns
            .iter()
            .filter(|p| {
                if p.opt_in {
                    policies.is_explicitly_enabled(&p.detector)
                        && policies.should_sanitize_detector(&p.detector)
                } else {
                    policies.should_sanitize_detector(&p.detector)
                }
            })
            .map(|p| RegexPattern { opt_in: false, ..p.clone() })
            .collect();
        let valid_pats: Vec<&str> = patterns.iter().map(|p| p.re.as_str()).collect();
        let set = RegexSet::new(&valid_pats).expect("RegexSet build failed");
        let keyword_patterns: Vec<KeywordPattern> = self
            .keyword_patterns
            .iter()
            .filter(|kp| policies.should_sanitize_detector(&kp.detector))
            .cloned()
            .collect();
        PatternSet { set, patterns, keyword_patterns }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty() && self.keyword_patterns.is_empty()
    }
}

// ---------------------------------------------------------------------------
// File type classification
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum FileKind {
    Image,          // jpg, png, gif, bmp, tiff, webp
    Pdf,            // pdf
    Docx,           // docx
    Doc,            // doc (legacy binary Word)
    Xlsx,           // xlsx, xls, ods
    PlainText,      // txt, csv, sql, json, xml, yaml, yml, config, pem, crt, key, eml, ...
    Archive,        // zip, rar, 7z, apk, ipa  — scan entry names + extract text entries
    Email,          // msg, pst, ost            — extract subject/body
    BinarySkip,     // mp3, mp4                 — no text content, skip gracefully
    Unsupported(String),
}

fn classify_file(path: &Path) -> FileKind {
    match path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .as_deref()
    {
        // Images — OCR path
        Some("jpg") | Some("jpeg") | Some("png")
        | Some("bmp") | Some("tiff") | Some("tif")
        | Some("webp") | Some("gif")
            => FileKind::Image,

        // PDF
        Some("pdf")
            => FileKind::Pdf,

        // Modern Word
        Some("docx")
            => FileKind::Docx,

        // Legacy binary Word (.doc)
        Some("doc")
            => FileKind::Doc,

        // Spreadsheets
        Some("xlsx") | Some("xls") | Some("ods")
            => FileKind::Xlsx,

        // Archives & mobile packages (ZIP-based or RAR/7z)
        Some("zip") | Some("rar") | Some("7z")
        | Some("apk") | Some("ipa")
            => FileKind::Archive,

        // Email formats
        Some("msg") | Some("pst") | Some("ost")
            => FileKind::Email,

        // Binary media — no extractable text
        Some("mp3") | Some("mp4")
            => FileKind::BinarySkip,

        // Plain text — everything readable as UTF-8 text
        Some("txt") | Some("csv") | Some("log")
        | Some("json") | Some("xml") | Some("html") | Some("htm")
        | Some("md")  | Some("tsv") | Some("yaml") | Some("yml")
        | Some("toml")| Some("sql") | Some("config") | Some("ini")
        // Certificate / key files are base64 plain text
        | Some("pem") | Some("crt") | Some("key")
        // Email text format
        | Some("eml")
            => FileKind::PlainText,

        Some(ext) => FileKind::Unsupported(ext.to_string()),
        None      => FileKind::Unsupported("(no extension)".to_string()),
    }
}

// ---------------------------------------------------------------------------
// Text extractors
// ---------------------------------------------------------------------------

/// Extract text from a legacy binary .doc file.
///
/// Strategy: .doc is a Compound Document Binary Format. Pure-Rust parsing
/// is complex, so we use a two-step approach:
///   1. Try to run `antiword` (free CLI tool) if it is on PATH.
///   2. Fall back to raw UTF-8 / Latin-1 scraping — pulls visible ASCII
///      strings from the binary blob (noisy but better than nothing).
fn extract_doc_text(path: &Path) -> Result<String> {
    // Attempt 1: antiword (best quality, requires install)
    if let Ok(output) = std::process::Command::new("antiword")
        .arg(path)
        .output()
    {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout).to_string();
            if !text.trim().is_empty() {
                return Ok(text);
            }
        }
    }

    // Attempt 2: raw string extraction from binary blob
    // Reads the file as bytes and pulls contiguous runs of printable ASCII
    // (len ≥ 4). Noisy but catches most visible text in simple .doc files.
    let bytes = fs::read(path)
        .with_context(|| format!("Failed to read DOC '{}'", path.display()))?;

    let mut text = String::new();
    let mut run = Vec::new();

    for &b in &bytes {
        if b >= 0x20 && b < 0x7f {
            run.push(b as char);
        } else {
            if run.len() >= 4 {
                text.push_str(&run.iter().collect::<String>());
                text.push(' ');
            }
            run.clear();
        }
    }
    if run.len() >= 4 {
        text.push_str(&run.iter().collect::<String>());
    }

    Ok(text)
}

/// Extract text content from archives: ZIP, RAR, 7z, APK, IPA.
///
/// Strategy:
///   - For ZIP-based formats (zip, apk, ipa): open with the `zip` crate,
///     read all entries. For each entry:
///       • Always include the entry name (filenames can contain sensitive data).
///       • If the entry looks like a text file (by extension), read its content.
///   - For RAR / 7z: use CLI tools (`unrar l`, `7z l`) to list entry names only
///     (full extraction requires native libs). Fall back to entry-name scan.
///
/// Returns a single text block with all extracted content.
const MAX_ZIP_ENTRY_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ARCHIVE_TEXT_ENTRY_BYTES: u64 = 5 * 1024 * 1024;

/// Read a single ZIP entry without trusting the header's declared size.
/// Stops at `min(entry_limit, *remaining_budget) + 1` bytes to defeat zip bombs.
fn read_zip_entry_capped<R: std::io::Read>(
    reader: R,
    entry_name: &str,
    entry_limit: u64,
    remaining_budget: &mut u64,
) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let limit = entry_limit.min(*remaining_budget);
    let mut buf = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("read zip entry '{}'", entry_name))?;
    if buf.len() as u64 > limit {
        bail!(
            "zip entry '{}' exceeds decompressed size limit ({} bytes; remaining archive budget {} bytes)",
            entry_name,
            entry_limit,
            *remaining_budget
        );
    }
    *remaining_budget = remaining_budget.saturating_sub(buf.len() as u64);
    Ok(buf)
}

fn extract_archive_text(path: &Path) -> Result<String> {
    let ext = path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .unwrap_or_default();

    let mut text = String::new();

    match ext.as_str() {
        // ZIP-based: zip, apk, ipa
        "zip" | "apk" | "ipa" => {
            let file = fs::File::open(path)
                .with_context(|| format!("Cannot open archive '{}'", path.display()))?;
            let mut archive = zip::ZipArchive::new(file)
                .with_context(|| format!("Cannot read ZIP archive '{}'", path.display()))?;
            let mut remaining_budget = MAX_ZIP_TOTAL_BYTES;

            for i in 0..archive.len() {
                let mut entry = match archive.by_index(i) {
                    Ok(e)  => e,
                    Err(_) => continue,
                };
                let entry_name = match entry.name() {
                    Ok(n) => n.into_owned(),
                    Err(_) => continue,
                };
                // Always include the entry path — filenames may contain sensitive info
                text.push_str(&entry_name);
                text.push('\n');

                // Also read text-like entries (verify actual decompressed bytes, never trust header)
                if is_text_entry(&entry_name) && entry.size() < MAX_ARCHIVE_TEXT_ENTRY_BYTES {
                    let buf = read_zip_entry_capped(
                        &mut entry,
                        &entry_name,
                        MAX_ARCHIVE_TEXT_ENTRY_BYTES,
                        &mut remaining_budget,
                    )?;
                    if let Ok(s) = String::from_utf8(buf) {
                        text.push_str(&s);
                        text.push('\n');
                    }
                }
            }
        }

        // RAR / 7z: list entry names via CLI
        "rar" => {
            if let Ok(out) = std::process::Command::new("unrar")
                .args(["l", path.to_str().unwrap_or("")])
                .output()
            {
                text.push_str(&String::from_utf8_lossy(&out.stdout));
            } else {
                // unrar not installed — note it in the output
                text.push_str(&format!(
                    "[RAR: install unrar to extract content from '{}']",
                    path.display()
                ));
            }
        }

        "7z" => {
            if let Ok(out) = std::process::Command::new("7z")
                .args(["l", path.to_str().unwrap_or("")])
                .output()
            {
                text.push_str(&String::from_utf8_lossy(&out.stdout));
            } else {
                text.push_str(&format!(
                    "[7z: install 7-Zip to extract content from '{}']",
                    path.display()
                ));
            }
        }

        _ => {}
    }

    Ok(text)
}

/// Returns true if a ZIP entry name looks like a readable text file.
fn is_text_entry(name: &str) -> bool {
    let name_lower = name.to_lowercase();
    matches!(
        std::path::Path::new(&name_lower)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or(""),
        "txt" | "xml" | "json" | "yaml" | "yml" | "csv"
        | "html" | "htm" | "js" | "ts" | "java" | "kt"
        | "properties" | "config" | "ini" | "plist"
        | "sql" | "md" | "toml" | "smali"
    )
}

/// Extract text from email formats: .eml (handled as plain text already),
/// .msg (Outlook binary), .pst / .ost (Outlook data store).
///
/// Strategy:
///   - .msg: use `msgconvert` CLI if available; otherwise raw string scrape.
///   - .pst / .ost: use `readpst` CLI (libpst) if available; otherwise note
///     that a tool is required — these are large binary databases.
fn extract_email_text(path: &Path) -> Result<String> {
    let ext = path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "msg" => {
            // Attempt msgconvert (Perl script, common on Linux/WSL)
            if let Ok(out) = std::process::Command::new("msgconvert")
                .args(["--mbox", "/dev/stdout", path.to_str().unwrap_or("")])
                .output()
            {
                if out.status.success() {
                    return Ok(String::from_utf8_lossy(&out.stdout).to_string());
                }
            }

            // Fallback: raw ASCII string extraction (same as .doc fallback)
            let bytes = fs::read(path)
                .with_context(|| format!("Failed to read MSG '{}'", path.display()))?;
            Ok(extract_printable_strings(&bytes))
        }

        "pst" | "ost" => {
            // readpst (libpst) extracts PST to mbox files
            let tmp_dir = std::env::temp_dir()
                .join(format!("oar_pst_{}", uuid_simple()));
            fs::create_dir_all(&tmp_dir).ok();

            let extracted = if let Ok(out) = std::process::Command::new("readpst")
                .args([
                    "-o", tmp_dir.to_str().unwrap_or(""),
                    "-r",
                    path.to_str().unwrap_or(""),
                ])
                .output()
            {
                if out.status.success() {
                    // Read all .mbox files produced
                    let mut content = String::new();
                    if let Ok(entries) = fs::read_dir(&tmp_dir) {
                        for entry in entries.flatten() {
                            if let Ok(text) = fs::read_to_string(entry.path()) {
                                content.push_str(&text);
                                content.push('\n');
                            }
                        }
                    }
                    content
                } else {
                    format!(
                        "[PST/OST: readpst failed for '{}'. Install libpst for full extraction.]",
                        path.display()
                    )
                }
            } else {
                format!(
                    "[PST/OST: readpst not found. Install libpst (Windows: use WSL) \
                     to scan '{}'.]",
                    path.display()
                )
            };

            // Clean up temp dir
            fs::remove_dir_all(&tmp_dir).ok();
            Ok(extracted)
        }

        _ => Ok(String::new()),
    }
}

/// Pull contiguous runs of printable ASCII (len ≥ 4) from raw bytes.
/// Used as a fallback for binary formats with no dedicated parser.
fn extract_printable_strings(bytes: &[u8]) -> String {
    let mut text = String::new();
    let mut run: Vec<char> = Vec::new();
    for &b in bytes {
        if b >= 0x20 && b < 0x7f {
            run.push(b as char);
        } else {
            if run.len() >= 4 {
                text.push_str(&run.iter().collect::<String>());
                text.push(' ');
            }
            run.clear();
        }
    }
    if run.len() >= 4 {
        text.push_str(&run.iter().collect::<String>());
    }
    text
}

fn extract_pdf_text(path: &Path) -> Result<(String, bool)> {
    let text = match pdf_extract::extract_text(path) {
        Ok(t) => t,
        Err(first) => {
            // pdf-extract carries its own, much older lopdf, and it refuses
            // files the current one reads without complaint — a cross-reference
            // stream (PDF 1.5, so most things) comes back from it as "Invalid
            // file trailer".
            //
            // This crate already depends on lopdf 0.48 for the redaction pass
            // itself, so the second opinion costs nothing, and the cost of not
            // asking is high: a refusal here is a file the gate reports as
            // unscannable and, under the default policy, sends anyway.
            pdf_text_via_lopdf(path).map_err(|second| {
                anyhow::anyhow!(
                    "Failed to read PDF '{}': {first}; and lopdf could not read it \
                     either: {second}",
                    path.display()
                )
            })?
        }
    };
    let meaningful_chars = text.chars().filter(|c| !c.is_whitespace()).count();
    Ok((text, meaningful_chars < 50))
}

/// Pull the shown text out of every page's content stream, using lopdf.
///
/// Deliberately the same walk the redaction pass makes over the same operators.
/// Anything this can read is therefore something the redactor can go on to
/// rewrite — the two cannot end up disagreeing about whether a file is
/// supported, which is the one way a fallback here could do harm.
fn pdf_text_via_lopdf(path: &Path) -> Result<String> {
    let doc = lopdf::Document::load(path)
        .map_err(|e| anyhow::anyhow!("lopdf could not load PDF: {e}"))?;

    let mut text = String::new();
    for (_num, page_id) in doc.get_pages() {
        let content_bytes = doc.get_page_content(page_id);
        let content = match lopdf::content::Content::decode(&content_bytes) {
            Ok(c) => c,
            Err(_) => continue, // an undecodable page is not a broken document
        };

        for op in &content.operations {
            match op.operator.as_str() {
                "Tj" | "'" | "\"" => {
                    for obj in &op.operands {
                        if let lopdf::Object::String(bytes, _fmt) = obj {
                            text.push_str(&String::from_utf8_lossy(bytes));
                        }
                    }
                    text.push(' ');
                }
                "TJ" => {
                    for obj in &op.operands {
                        if let lopdf::Object::Array(arr) = obj {
                            for el in arr {
                                if let lopdf::Object::String(bytes, _fmt) = el {
                                    text.push_str(&String::from_utf8_lossy(bytes));
                                }
                            }
                        }
                    }
                    text.push(' ');
                }
                _ => {}
            }
        }
        text.push('\n');
    }

    Ok(text)
}

fn extract_docx_text(path: &Path) -> Result<String> {
    let bytes = fs::read(path)
        .with_context(|| format!("Failed to read DOCX '{}'", path.display()))?;
    let docx = docx_rs::read_docx(&bytes)
        .map_err(|e| anyhow::anyhow!("DOCX parse error: {:?}", e))?;
    let mut text = String::new();
    for child in docx.document.children {
        if let docx_rs::DocumentChild::Paragraph(para) = child {
            for pc in para.children {
                if let docx_rs::ParagraphChild::Run(run) = pc {
                    for rc in run.children {
                        if let docx_rs::RunChild::Text(t) = rc {
                            text.push_str(&t.text);
                            text.push(' ');
                        }
                    }
                }
            }
            text.push('\n');
        }
    }
    Ok(text)
}

fn extract_xlsx_text(path: &Path) -> Result<String> {
    use calamine::{open_workbook_auto, Reader};
    let mut workbook = open_workbook_auto(path)
        .with_context(|| format!("Failed to open spreadsheet '{}'", path.display()))?;
    let mut text = String::new();
    for sheet_name in workbook.sheet_names().to_vec() {
        if let Ok(range) = workbook.worksheet_range(&sheet_name) {
            for row in range.rows() {
                let cells: Vec<String> = row.iter().map(|c| c.to_string()).collect();
                text.push_str(&cells.join(" "));
                text.push('\n');
            }
        }
    }
    Ok(text)
}

// ---------------------------------------------------------------------------
// Embedded image extraction from DOCX / XLSX
// ---------------------------------------------------------------------------

fn extract_images_from_zip(path: &Path, media_prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let file = fs::File::open(path)
        .with_context(|| format!("Cannot open '{}'", path.display()))?;
    let mut archive = zip::ZipArchive::new(file)
        .with_context(|| format!("Cannot read ZIP '{}'", path.display()))?;
    let mut images = Vec::new();
    let mut remaining_budget = MAX_ZIP_TOTAL_BYTES;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry
            .name()
            .with_context(|| format!("invalid zip entry name at index {}", i))?
            .into_owned();
        if name.starts_with(media_prefix) {
            let ext = Path::new(&name)
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_lowercase())
                .unwrap_or_default();
            if matches!(ext.as_str(),
                "jpg" | "jpeg" | "png" | "bmp" | "tiff" | "tif" | "webp" | "gif")
            {
                let buf = read_zip_entry_capped(
                    &mut entry,
                    &name,
                    MAX_ZIP_ENTRY_BYTES,
                    &mut remaining_budget,
                )?;
                images.push((name, buf));
            }
        }
    }
    Ok(images)
}

fn uuid_simple() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    format!("{}{}", t.as_secs(), t.subsec_nanos())
}

fn ocr_image_bytes(
    name: &str,
    bytes: &[u8],
    ocr: &oar_ocr::oarocr::OAROCR,
    min_confidence: f32,
    sleep_ms: u64,
) -> Result<Vec<OcrRegion>> {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("png");
    let tmp_path = std::env::temp_dir()
        .join(format!("oar_embed_{}.{}", uuid_simple(), ext));
    fs::write(&tmp_path, bytes)
        .with_context(|| format!("Cannot write temp image for '{}'", name))?;

    let result = (|| -> Result<Vec<OcrRegion>> {
        let img = load_image(&tmp_path)
            .with_context(|| format!("Cannot load embedded image '{}'", name))?;
        let results = ocr.predict(&[img]).context("OCR inference failed")?;
        if sleep_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
        }
        let regions = results.into_iter().next()
            .map(|r| r.text_regions.into_iter().enumerate()
                .filter_map(|(i, region)| {
                    region.text_with_confidence().and_then(|(text, conf)| {
                        if conf >= min_confidence {
                            Some(OcrRegion {
                                text:       text.to_string(),
                                confidence: conf,
                                source:     format!("embedded image '{}' region {}", name, i + 1),
                            })
                        } else { None }
                    })
                })
                .collect())
            .unwrap_or_default();
        Ok(regions)
    })();

    let _ = fs::remove_file(&tmp_path);
    result
}

// ---------------------------------------------------------------------------
// Scanned PDF rendering
// ---------------------------------------------------------------------------

fn ocr_scanned_pdf(
    path: &Path,
    ocr: &oar_ocr::oarocr::OAROCR,
    min_confidence: f32,
    quiet: bool,
    sleep_ms: u64,
) -> Result<Vec<OcrRegion>> {
    use std::process::Command;
    let tmp_prefix = std::env::temp_dir().join("oar_ocr_pdf_page");
    let tmp_prefix_str = tmp_prefix.to_str().context("temp path not UTF-8")?;

    if !quiet { eprintln!("Scanned PDF detected — rendering pages with pdftoppm…"); }

    let status = Command::new("pdftoppm")
        .args(["-png", "-r", "200", path.to_str().unwrap(), tmp_prefix_str])
        .status();

    let page_images: Vec<PathBuf> = match status {
        Ok(s) if s.success() => {
            let mut imgs: Vec<PathBuf> = glob::glob(&format!("{}-*.png", tmp_prefix_str))
                .unwrap_or_else(|_| glob::glob("").unwrap())
                .filter_map(|e| e.ok())
                .collect();
            imgs.sort();
            imgs
        }
        _ => {
            eprintln!("Warning: pdftoppm not found. Install poppler-utils for scanned PDF support.");
            vec![path.to_path_buf()]
        }
    };

    if page_images.is_empty() { return Ok(vec![]); }
    if !quiet { eprintln!("Running OCR on {} page(s)…", page_images.len()); }

    let mut all_regions = Vec::new();
    for (page_idx, img_path) in page_images.iter().enumerate() {
        let img = match load_image(img_path) {
            Ok(i)  => i,
            Err(e) => { eprintln!("Warning: page {}: {}", page_idx + 1, e); continue; }
        };
        let results = ocr.predict(&[img]).context("OCR inference failed")?;
        // Sleep between pages to give the OS breathing room
        if sleep_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
        }
        if let Some(result) = results.into_iter().next() {
            for region in result.text_regions {
                if let Some((text, conf)) = region.text_with_confidence() {
                    if conf >= min_confidence {
                        all_regions.push(OcrRegion {
                            text:       text.to_string(),
                            confidence: conf,
                            source:     format!("PDF page {}", page_idx + 1),
                        });
                    }
                }
            }
        }
        if img_path != path { let _ = fs::remove_file(img_path); }
    }
    Ok(all_regions)
}

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct OcrRegion {
    text:       String,
    confidence: f32,
    source:     String,
}

#[derive(Debug)]
struct PatternMatch {
    label:          String,
    matched_text:   String,
    source:         String,
    is_image_match: bool,   // true when the hit came from OCR on an image/embedded-image
    regex:          String, // the pattern string that produced this match
}

#[derive(Debug)]
enum ScanResult {
    Image {
        path:    PathBuf,
        regions: Vec<OcrRegion>,
        matches: Vec<PatternMatch>,
    },
    PdfText {
        path:    PathBuf,
        matches: Vec<PatternMatch>,
    },
    PdfScanned {
        path:    PathBuf,
        regions: Vec<OcrRegion>,
        matches: Vec<PatternMatch>,
    },
    Docx {
        path:          PathBuf,
        matches:       Vec<PatternMatch>,
        image_regions: Vec<OcrRegion>,
        image_matches: Vec<PatternMatch>,
    },
    Doc {
        path:    PathBuf,
        matches: Vec<PatternMatch>,
    },
    Xlsx {
        path:          PathBuf,
        matches:       Vec<PatternMatch>,
        image_regions: Vec<OcrRegion>,
        image_matches: Vec<PatternMatch>,
    },
    PlainText {
        path:    PathBuf,
        matches: Vec<PatternMatch>,
    },
    Archive {
        path:    PathBuf,
        matches: Vec<PatternMatch>,
    },
    Email {
        path:    PathBuf,
        matches: Vec<PatternMatch>,
    },
    BinarySkip {
        path: PathBuf,
    },
    /// File extension not recognised — logged to DB with ScanError, no regex run
    Unsupported {
        path: PathBuf,
        ext:  String,
    },
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Parser)]
#[command(name = "oar-ocr-app", version,
    about = "Image OCR + sensitive-data scanner (PaddleOCR ONNX models)")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    #[arg(long, global = true)]
    quiet: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Run OCR on one or more image files
    Ocr(OcrArgs),
    /// Run OCR on all images in a directory
    Dir(DirArgs),
    /// Smart scan: auto-detects file type, runs OCR or text extraction, then regex
    Scan(ScanArgs),
    /// Batch scan: read file paths from an input CSV, write one row per file to output CSV
    BatchScan(BatchScanArgs),
    /// Sanitize: detect flaws and write a masked / hashed / removed copy
    Sanitize(SanitizeArgs),
}

#[derive(Parser)]
struct OcrArgs {
    #[arg(required = true, value_name = "IMAGE")]
    images: Vec<PathBuf>,
    #[arg(long, value_name = "FILE", default_value = "models/pp-ocrv5_mobile_det.onnx")]
    det_model: PathBuf,
    #[arg(long, value_name = "FILE", default_value = "models/pp-ocrv5_mobile_rec.onnx")]
    rec_model: PathBuf,
    #[arg(long, value_name = "FILE", default_value = "models/ppocrv5_dict.txt")]
    dict: PathBuf,
    #[arg(long)] orient_model: Option<PathBuf>,
    #[arg(long)] line_orient_model: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    output: OutputFormat,
    #[arg(long, default_value_t = 0.5)] min_confidence: f32,
    #[arg(long, default_value_t = 4)]   image_batch: usize,
    #[arg(long, default_value_t = 32)]  region_batch: usize,
}

#[derive(Parser)]
struct DirArgs {
    #[arg(value_name = "DIR")] directory: PathBuf,
    #[arg(long, default_value = "*.{jpg,jpeg,png,bmp,tiff,webp}")] pattern: String,
    #[command(flatten)] ocr: OcrArgs,
}

#[derive(Parser)]
struct ScanArgs {
    #[arg(required = true, value_name = "FILE")] file: PathBuf,
    #[arg(long, value_name = "FILE", default_value = "models/pp-ocrv5_mobile_det.onnx")]
    det_model: PathBuf,
    #[arg(long, value_name = "FILE", default_value = "models/pp-ocrv5_mobile_rec.onnx")]
    rec_model: PathBuf,
    #[arg(long, value_name = "FILE", default_value = "models/ppocrv5_dict.txt")]
    dict: PathBuf,
    #[arg(long, default_value_t = 0.5)] min_confidence: f32,
    #[arg(long = "only", value_name = "LABEL", action = clap::ArgAction::Append)]
    only: Vec<String>,
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    output: OutputFormat,
    /// Path to SQLite database file (can be outside current directory).
    /// If provided, scan result is inserted into FileCategoryDetails,
    /// with FileMetaDataID resolved from FileMetaData.FilePath.
    #[arg(long, value_name = "PATH")]
    db_path: Option<String>,

    /// Path to the JSON file containing regex patterns.
    /// Format: [{"label": "PAN", "pattern": "..."}, ...]
    #[arg(long, value_name = "FILE", default_value = "patterns.json")]
    patterns_file: String,

    /// Mark this scan as uploaded (sets IsUploaded=1 in FileCategoryDetails).
    #[arg(long, default_value_t = false)]
    is_uploaded: bool,

    /// Maximum CPU threads for ONNX Runtime inference.
    /// Lower = less CPU usage, slower scan. Default: 2.
    /// Set to 0 to let ONNX Runtime decide (uses all cores).
    #[arg(long, default_value_t = 2)]
    threads: usize,

    /// Milliseconds to sleep between OCR pages/images.
    /// Gives the OS breathing room between inference bursts.
    /// Default: 0 (no sleep). Try 100-500 to reduce CPU spikes.
    #[arg(long, default_value_t = 0)]
    ocr_sleep_ms: u64,

    /// Lower this process's priority to below-normal (Windows only).
    /// Keeps other processes fully responsive while inference runs.
    #[arg(long, default_value_t = false)]
    low_priority: bool,

    /// Run embedding-based semantic classification on the extracted text.
    /// Classifies document into: Finance, Legal, HR, Medical, IT, PII, General.
    /// Requires downloading ~80MB model on first run (cached locally after).
    #[arg(long, default_value_t = false)]
    classify: bool,

    /// Minimum cosine similarity score (0.0–1.0) to accept a classification.
    /// Below this threshold the document is marked as Unclassified.
    /// Recommended: 0.45 for broad, 0.55 for moderate, 0.65 for strict.
    #[arg(long, default_value_t = 0.50)]
    confidence_threshold: f32,
}

#[derive(Parser)]
struct BatchScanArgs {
    /// Input CSV — must have a `filepath` header column, or one path per line
    #[arg(value_name = "INPUT_CSV")]  input_csv:  PathBuf,
    /// Output CSV — one row per file
    #[arg(value_name = "OUTPUT_CSV")] output_csv: PathBuf,

    #[arg(long, value_name = "FILE", default_value = "models/pp-ocrv5_mobile_det.onnx")]
    det_model: PathBuf,
    #[arg(long, value_name = "FILE", default_value = "models/pp-ocrv5_mobile_rec.onnx")]
    rec_model: PathBuf,
    #[arg(long, value_name = "FILE", default_value = "models/ppocrv5_dict.txt")]
    dict: PathBuf,

    #[arg(long, default_value_t = 0.5)] min_confidence: f32,

    #[arg(long = "only", value_name = "LABEL", action = clap::ArgAction::Append)]
    only: Vec<String>,

    /// Path to the JSON file containing regex patterns.
    /// Format: [{"label": "PAN", "pattern": "..."}, ...]
    #[arg(long, value_name = "FILE", default_value = "patterns.json")]
    patterns_file: String,

    /// Enable OCR on standalone image files (jpg/png/…) in the batch.
    /// Defaults to true. Pass --no-image-ocr to skip image files entirely.
    #[arg(long = "image-ocr", default_value_t = true, action = clap::ArgAction::Set)]
    image_ocr: bool,

    /// Enable OCR on embedded images inside DOCX files.
    /// Defaults to true. Pass --no-docx-image-ocr to skip.
    #[arg(long = "docx-image-ocr", default_value_t = true, action = clap::ArgAction::Set)]
    docx_image_ocr: bool,

    /// Enable OCR on embedded images inside XLSX files.
    /// Defaults to true. Pass --no-xlsx-image-ocr to skip.
    #[arg(long = "xlsx-image-ocr", default_value_t = true, action = clap::ArgAction::Set)]
    xlsx_image_ocr: bool,

    /// Enable OCR on scanned (image-only) PDF files.
    /// Defaults to true. Pass --no-pdf-ocr to skip.
    #[arg(long = "pdf-ocr", default_value_t = true, action = clap::ArgAction::Set)]
    pdf_ocr: bool,
}

/// Grouped OCR enable/disable flags — passed down into scan_file.
#[derive(Clone, Copy)]
struct OcrFlags {
    image_ocr:       bool,  // standalone image files
    docx_image_ocr:  bool,  // embedded images in DOCX
    xlsx_image_ocr:  bool,  // embedded images in XLSX
    pdf_ocr:         bool,  // scanned PDF pages
}

impl OcrFlags {
    /// All enabled — used by the interactive `scan` subcommand.
    fn all_enabled() -> Self {
        Self { image_ocr: true, docx_image_ocr: true, xlsx_image_ocr: true, pdf_ocr: true }
    }

    fn from_batch_args(args: &BatchScanArgs) -> Self {
        Self {
            image_ocr:      args.image_ocr,
            docx_image_ocr: args.docx_image_ocr,
            xlsx_image_ocr: args.xlsx_image_ocr,
            pdf_ocr:        args.pdf_ocr,
        }
    }
}

#[derive(Clone, ValueEnum)]
enum OutputFormat { Text, Json, Verbose }

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn main() -> Result<()> {
    // Chrome launches the native-messaging host with the calling extension's
    // origin as an argument — detect that and run the stdio host instead of
    // parsing CLI subcommands (clap would reject the unknown origin arg).
    if is_native_launch() {
        return run_native_host();
    }

    let cli = Cli::parse();

    if !cli.quiet {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
            )
            .init();
    }

    match &cli.command {
        Commands::Ocr(args) => run_ocr(&args.images.clone(), args, cli.quiet)?,
        Commands::Dir(args) => {
            let images = collect_images(&args.directory, &args.pattern)?;
            if images.is_empty() { bail!("No images found in '{}'", args.directory.display()); }
            if !cli.quiet { eprintln!("Found {} image(s)", images.len()); }
            run_ocr(&images, &args.ocr, cli.quiet)?;
        }
        Commands::Scan(args) => {
            let result = run_scan(args, cli.quiet)?;
            print_scan_result(&result, &args.output);
        }
        Commands::Sanitize(args) => run_sanitize(args, cli.quiet)?,
        Commands::BatchScan(args) => {
            run_batch_scan(args, cli.quiet)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pattern matching helpers  (two-phase: RegexSet screen → targeted extraction)
// ---------------------------------------------------------------------------

/// Match a single text block against the PatternSet.
///
/// Phase 1 — `RegexSet::matches(text)` returns the indices of patterns that
///            match anywhere in `text` in a single DFA pass.
/// Phase 2 — Only those specific `Regex` objects are run with `find_iter` to
///            collect the actual match spans and text.
///
/// On a typical document line fewer than 3 of 22 patterns will fire, so
/// phases 1+2 is substantially faster than running all 22 `find_iter` calls.
/// Build a newline-position index for O(log n) line-number lookup.
/// Returns a Vec of byte offsets where '\n' occurs in `text`.
fn build_newline_index(text: &str) -> Vec<usize> {
    text.char_indices()
        .filter(|(_, c)| *c == '\n')
        .map(|(i, _)| i)
        .collect()
}

/// Given a newline-position index, return the 1-based line number for
/// a match at `byte_offset` using binary search — O(log n).
fn line_number_at(newline_index: &[usize], byte_offset: usize) -> usize {
    match newline_index.binary_search(&byte_offset) {
        Ok(pos)  => pos + 1,
        Err(pos) => pos + 1,
    }
}

/// Match all patterns against a **full text block** in one pass.
///
/// Phase 1: RegexSet::matches(text) scans the entire text in one DFA pass,
///          returning which pattern indices fire anywhere in the text.
///          If none fire, return immediately (fast path).
///
/// Phase 2: Only the patterns that fired are run with find_iter across the
///          whole text. Line numbers are derived lazily from a newline index
///          built only when phase 2 finds at least one hit.
///
/// Faster than line-by-line because:
///   - RegexSet screen runs once instead of once-per-line.
///   - Each find_iter runs once over the whole string.
///   - str::lines() / string splitting eliminated entirely.
///   - Line numbers computed with binary search only when a hit exists.
fn match_full_text(
    text:           &str,
    source_prefix:  &str,
    ps:             &PatternSet,
    is_image_match: bool,
) -> Vec<PatternMatch> {
    if text.is_empty() {
        return vec![];
    }

    // Phase 1: screen the entire text
    let matching_indices: Vec<usize> = ps.set.matches(text).into_iter().collect();
    if matching_indices.is_empty() {
        return vec![];
    }

    // Newline index built lazily on the first actual hit
    let mut newline_index: Option<Vec<usize>> = None;
    let mut hits = Vec::new();

    // Phase 2: run only the patterns that fired, across the full text
    for idx in matching_indices {
        let p = &ps.patterns[idx];
        if p.opt_in {
            continue;
        }
        for m in validate::regex_findings(&p.re, text, p.value_group) {
            let Some(m) = validate::filter_match(&p.re, text, m, p.validator, p.min_entropy) else {
                continue;
            };
            let nl = newline_index.get_or_insert_with(|| build_newline_index(text));
            let line_no = line_number_at(nl, m.start());

            let source = if source_prefix.is_empty() {
                format!("line {}", line_no)
            } else {
                format!("{} line {}", source_prefix, line_no)
            };

            hits.push(PatternMatch {
                label:          p.label.clone(),
                matched_text:   m.as_str().to_string(),
                source,
                is_image_match,
                regex:          p.re.as_str().to_string(),
            });
        }
    }
    hits
}

fn match_ocr_regions(regions: &[OcrRegion], ps: &PatternSet) -> Vec<PatternMatch> {
    let mut all: Vec<PatternMatch> = Vec::new();

    for region in regions {
        // is_image_match = true — these hits come from OCR on image content
        all.extend(match_full_text(&region.text, &region.source, ps, true));
    }

    // Also match full joined text to catch values split across region boundaries
    let full = regions.iter().map(|r| r.text.as_str()).collect::<Vec<_>>().join(" ");
    for hit in match_full_text(&full, "full OCR text", ps, true) {
        if !all.iter().any(|m| m.label == hit.label && m.matched_text == hit.matched_text) {
            all.push(hit);
        }
    }
    all
}

// ---------------------------------------------------------------------------
// CPU throttle helpers
// ---------------------------------------------------------------------------

/// Set ONNX Runtime thread-count env vars before building the pipeline.
/// These are read by ONNX Runtime at session creation time.
///
/// OMP_NUM_THREADS  — controls OpenMP parallelism inside ops (e.g. matrix multiply)
/// ORT_NUM_THREADS  — controls the ONNX Runtime inter-op thread pool
///
/// Both default to 0 (= use all cores). Setting them to a small number
/// (e.g. 2) cuts CPU usage substantially at the cost of slower inference.
fn apply_thread_limit(threads: usize) {
    if threads > 0 {
        let t = threads.to_string();
        // These are read by ONNX Runtime at session init — must be set before build()
        std::env::set_var("OMP_NUM_THREADS", &t);
        std::env::set_var("ORT_NUM_THREADS", &t);
        // Also limit Rayon thread pool used by some preprocessing steps
        std::env::set_var("RAYON_NUM_THREADS", &t);
    }
}

/// On Windows, lower the current process to BELOW_NORMAL_PRIORITY_CLASS.
/// Other processes remain fully responsive even while inference runs.
/// Uses a cmd.exe one-liner — no extra crates needed.
fn apply_low_priority() {
    #[cfg(target_os = "windows")]
    {
        // wmic process where processid=<pid> call setpriority "below normal"
        let pid = std::process::id();
        let _ = std::process::Command::new("wmic")
            .args([
                "process",
                "where",
                &format!("processid={}", pid),
                "call",
                "setpriority",
                "below normal",
            ])
            .output();
    }
    #[cfg(not(target_os = "windows"))]
    {
        // On Linux/macOS use `renice` to lower priority (+10 = lower)
        let pid = std::process::id();
        let _ = std::process::Command::new("renice")
            .args(["+10", "-p", &pid.to_string()])
            .output();
    }
}

// ---------------------------------------------------------------------------
// OCR builder
// ---------------------------------------------------------------------------

fn build_ocr_from_paths(det: &Path, rec: &Path, dict: &Path) -> Result<oar_ocr::oarocr::OAROCR> {
    let _ = ort_environment()?;
    OAROCRBuilder::new(
        det.to_str().context("invalid det_model path")?,
        rec.to_str().context("invalid rec_model path")?,
        dict.to_str().context("invalid dict path")?,
    )
    .build()
    .context("Failed to build OCR pipeline")
}

// ---------------------------------------------------------------------------
// Core scan logic
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// SQLite helpers for single-file scan
// ---------------------------------------------------------------------------

/// Open the SQLite DB and ensure FileCategoryDetails exists.
fn open_db(db_path: &str) -> Result<Connection> {
    let conn = Connection::open(db_path)
        .with_context(|| format!("Failed to open SQLite DB at '{}'", db_path))?;

    // WAL mode for better write performance
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
        .context("Failed to set PRAGMA options")?;

    // Create table if it doesn't exist
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS FileCategoryDetails (
            ID                        INTEGER PRIMARY KEY AUTOINCREMENT,
            FileMetaDataID            INTEGER,
            FilePath                  TEXT    NOT NULL,
            FileType                  TEXT,
            HasMatches                INTEGER NOT NULL DEFAULT 0,
            MatchCount                INTEGER NOT NULL DEFAULT 0,
            Matches                   TEXT,
            IsUploaded                INTEGER NOT NULL DEFAULT 0,
            ScannedAt                 TEXT    NOT NULL,
            ScanError                 TEXT,
            ClassifiedCategory        TEXT,
            ClassificationConfidence  REAL,
            AllCategoryScores         TEXT
        );",
    )
    .context("Failed to create FileCategoryDetails table")?;

    // Migrate existing tables that may be missing the new columns.
    // SQLite does not support IF NOT EXISTS on ALTER TABLE — we use
    // a try-ignore pattern: attempt to add each column, ignore error
    // if it already exists (SQLITE_ERROR with "duplicate column").
    for (col, def) in &[
        ("ClassifiedCategory",       "TEXT"),
        ("ClassificationConfidence", "REAL"),
        ("AllCategoryScores",        "TEXT"),
    ] {
        let sql = format!(
            "ALTER TABLE FileCategoryDetails ADD COLUMN {} {}",
            col, def
        );
        // Ignore error — column already exists
        let _ = conn.execute_batch(&sql);
    }

    Ok(conn)
}

/// Look up FileMetaData.ID where FilePath = `file_path`.
/// Returns None if not found.
fn get_file_metadata_id(conn: &Connection, file_path: &str) -> Option<i64> {
    conn.query_row(
        "SELECT ID FROM FileMetaData WHERE FilePath = ?1 LIMIT 1",
        params![file_path],
        |row| row.get::<_, i64>(0),
    )
    .ok()
}

/// Update FileMetaData.UploadPriority = 1 for the given ID.
/// Called after a successful scan so the record is flagged for upload.
/// Logs a warning on failure but never propagates the error — the scan
/// result is still valid even if the priority update fails.
fn update_upload_priority(conn: &Connection, file_metadata_id: i64) {
    if let Err(e) = conn.execute(
        "UPDATE FileMetaData SET UploadPriority = 1 WHERE ID = ?1",
        params![file_metadata_id],
    ) {
        eprintln!(
            "Warning: could not set UploadPriority for FileMetaData ID {}: {}",
            file_metadata_id, e
        );
    }
}

/// Build the JSON string for the Matches column from a list of hits.
///
/// Output format:
/// [
///   {"label": "PAN", "matched_text": "ABCDE1234F", "source": "PDF line 3"},
///   {"label": "EMAIL", "matched_text": "a@b.com",   "source": "PDF line 7"}
/// ]
///
/// Returns None when hits is empty (stored as SQL NULL).
fn build_matches_json(hits: &[(&str, &str, &str, bool, &str)]) -> Option<String> {
    if hits.is_empty() {
        return None;
    }

    let entries: Vec<String> = hits
        .iter()
        .map(|(source, label, matched_text, is_image_match, regex)| {
            serde_json::json!({
                "label":          label,
                "matched_text":   matched_text,
                "source":         source,
                "is_image_match": is_image_match,
                "regex":          regex,
                "WordCloud":      serde_json::Value::Null,
            })
            .to_string()
        })
        .collect();

    Some(format!("[{}]", entries.join(",")))
}

/// Insert one row into FileCategoryDetails.
fn insert_file_category(
    conn:                    &Connection,
    file_metadata_id:        Option<i64>,
    file_path:               &str,
    file_type:               &str,
    has_matches:             bool,
    match_count:             usize,
    matches_json:            Option<&str>,
    is_uploaded:             bool,
    scan_error:              Option<&str>,
    classification:          Option<&ClassificationResult>, // embedding result
) -> Result<()> {
    let scanned_at = Local::now().format("%Y-%m-%dT%H:%M:%S").to_string();

    // Build classification columns.
    // ClassifiedCategory is only set when confidence cleared the threshold;
    // confidence/all_scores are kept regardless so low-confidence documents
    // (best guess below threshold) remain diagnosable for threshold tuning.
    let classified_category   = classification
        .filter(|c| c.classified)
        .map(|c| c.category.as_str());
    let classification_conf   = classification.map(|c| c.confidence as f64);
    let all_scores_json       = classification.map(|c| {
        // Per category: its score plus the specific line in the document that
        // was closest to it — e.g. what text drove the "Finance" score vs the
        // "HR" score, so a low-confidence (or wrongly classified) result is
        // diagnosable later without re-running the scan.
        let scores: serde_json::Value = serde_json::Value::Object(
            c.all_scores.iter()
                .map(|(cat, score, text)| {
                    (cat.clone(), serde_json::json!({
                        "score": *score as f64,
                        "text":  text,
                    }))
                })
                .collect()
        );
        serde_json::json!({
            "scores": scores,
            "sample_text": c.sample_text,
        }).to_string()
    });

    conn.execute(
        "INSERT INTO FileCategoryDetails
            (FileMetaDataID, FilePath, FileType, HasMatches, MatchCount,
             Matches, IsUploaded, ScannedAt, ScanError,
             ClassifiedCategory, ClassificationConfidence, AllCategoryScores)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            file_metadata_id,
            file_path,
            file_type,
            has_matches as i32,
            match_count as i64,
            matches_json,
            is_uploaded as i32,
            scanned_at,
            scan_error,
            classified_category,
            classification_conf,
            all_scores_json.as_deref(),
        ],
    )
    .context("Failed to insert into FileCategoryDetails")?;

    Ok(())
}

/// Merge extra pattern hits (e.g. from keyword-list matching) into a
/// ScanResult's existing `matches` vector, so every downstream consumer
/// (DB insert, CSV output, text/verbose/JSON printers) picks them up
/// exactly like a regex hit — no separate plumbing needed.
fn append_matches(result: &mut ScanResult, extra: Vec<PatternMatch>) {
    if extra.is_empty() { return; }
    match result {
        ScanResult::Image        { matches, .. }
        | ScanResult::PdfText    { matches, .. }
        | ScanResult::PdfScanned { matches, .. }
        | ScanResult::Docx       { matches, .. }
        | ScanResult::Doc        { matches, .. }
        | ScanResult::Xlsx       { matches, .. }
        | ScanResult::PlainText  { matches, .. }
        | ScanResult::Archive    { matches, .. }
        | ScanResult::Email      { matches, .. } => matches.extend(extra),
        ScanResult::BinarySkip   { .. }
        | ScanResult::Unsupported { .. } => {}
    }
}

/// Collect all pattern hits from any ScanResult variant into a flat list.
/// Returns Vec of (source, label, matched_text, is_image_match).
/// Returns Vec of (source, label, matched_text, is_image_match, regex)
fn collect_hits(result: &ScanResult) -> Vec<(&str, &str, &str, bool, &str)> {
    match result {
        ScanResult::Image        { matches, .. }
        | ScanResult::PdfText    { matches, .. }
        | ScanResult::PdfScanned { matches, .. }
        | ScanResult::PlainText  { matches, .. }
        | ScanResult::Doc        { matches, .. }
        | ScanResult::Archive    { matches, .. }
        | ScanResult::Email      { matches, .. } => {
            matches.iter()
                .map(|m| (m.source.as_str(), m.label.as_str(), m.matched_text.as_str(), m.is_image_match, m.regex.as_str()))
                .collect()
        }
        ScanResult::Docx { matches, image_matches, .. }
        | ScanResult::Xlsx { matches, image_matches, .. } => {
            matches.iter().chain(image_matches.iter())
                .map(|m| (m.source.as_str(), m.label.as_str(), m.matched_text.as_str(), m.is_image_match, m.regex.as_str()))
                .collect()
        }
        ScanResult::BinarySkip   { .. }
        | ScanResult::Unsupported { .. } => vec![],
    }
}

// ---------------------------------------------------------------------------
// Core scan logic
// ---------------------------------------------------------------------------

fn run_scan(args: &ScanArgs, quiet: bool) -> Result<ScanResult> {
    if !args.file.exists() {
        bail!("File not found: '{}'", args.file.display());
    }

    let filter: Option<std::collections::HashSet<&str>> = if args.only.is_empty() {
        None
    } else {
        Some(args.only.iter().map(|s| s.as_str()).collect())
    };

    let ps = PatternSet::from_json(&args.patterns_file, filter.as_ref())
        .with_context(|| format!("Failed to load patterns from '{}'", args.patterns_file))?;
    if ps.is_empty() {
        bail!("No patterns loaded from '{}'. Check --only labels or the JSON file.", args.patterns_file);
    }

    // ---- CPU throttle: apply before building OCR (env vars read at session init) ----
    apply_thread_limit(args.threads);
    if args.low_priority {
        apply_low_priority();
        if !quiet { eprintln!("Process priority set to below-normal."); }
    }
    if !quiet && args.threads > 0 {
        eprintln!("ONNX thread limit: {} thread(s).", args.threads);
    }

    let ocr = build_ocr_from_paths(&args.det_model, &args.rec_model, &args.dict)?;

    // scan_file returns (ScanResult, extracted_text).
    // The extracted_text is the same text already read for regex — zero extra I/O.
    let (mut result, extracted_text) = scan_file(
        &args.file, &ps, args.min_confidence, quiet,
        Some(&ocr), OcrFlags::all_enabled(), args.ocr_sleep_ms,
    )?;

    // ---- Keyword-list matching — runs once over the full extracted text ----
    append_matches(&mut result, match_keywords(&extracted_text, &ps.keyword_patterns));

    // ---- Embedding classification (inline — uses already-extracted text) ----
    // Only runs if --classify flag is set. Model is loaded lazily and cached
    // globally — first call costs ~2s download + init, subsequent calls are free.
    let classification: Option<ClassificationResult> = if args.classify && !extracted_text.trim().is_empty() {
        if !quiet { eprintln!("Classifying document via embedding similarity…"); }

        match get_embedding_model() {
            Err(e) => {
                eprintln!("Warning: embedding model unavailable: {} — skipping classification", e);
                None
            }
            Ok(model) => {
                // Build centroids once per process (cached via OnceLock below)
                match get_or_build_centroids(&model) {
                    Err(e) => {
                        eprintln!("Warning: could not build category centroids: {}", e);
                        None
                    }
                    Ok(centroids) => {
                        let cls = classify_document(
                            &extracted_text,
                            args.confidence_threshold,
                            &model,
                            &centroids,
                        );
                        if !quiet {
                            match &cls {
                                Some(c) if c.classified => eprintln!(
                                    "Classification: {} (confidence {:.3}, threshold {:.3})",
                                    c.category, c.confidence, args.confidence_threshold
                                ),
                                Some(c) => eprintln!(
                                    "Classification: below threshold {:.3} — Unclassified \
                                     (best guess: {} at {:.3})",
                                    args.confidence_threshold, c.category, c.confidence
                                ),
                                None => eprintln!(
                                    "Classification: no scorable text — Unclassified"
                                ),
                            }
                        }
                        cls
                    }
                }
            }
        }
    } else {
        None
    };

    // ---- SQLite persistence (only if --db-path was supplied) ----
    if let Some(ref db_path) = args.db_path {
        let file_path = args.file.to_string_lossy();
        let file_type = scan_result_file_type(&result);

        // Determine scan error message — only set for Unsupported files
        let scan_error: Option<String> = match &result {
            ScanResult::Unsupported { ext, .. } => {
                Some(format!("Unsupported file type: .{}", ext))
            }
            _ => None,
        };

        match open_db(db_path) {
            Err(e) => {
                eprintln!("Warning: could not open DB '{}': {} — result not saved", db_path, e);
            }
            Ok(conn) => {
                // Resolve FK from FileMetaData
                let file_metadata_id = get_file_metadata_id(&conn, &file_path);
                if file_metadata_id.is_none() && !quiet {
                    eprintln!(
                        "Warning: no FileMetaData row found for '{}' — \
                         FileMetaDataID will be NULL",
                        file_path
                    );
                }

                let hits = collect_hits(&result);
                let has_matches  = !hits.is_empty();
                let match_count  = hits.len();
                let matches_json = build_matches_json(&hits);

                match insert_file_category(
                    &conn,
                    file_metadata_id,
                    &file_path,
                    file_type,
                    has_matches,
                    match_count,
                    matches_json.as_deref(),
                    args.is_uploaded,
                    scan_error.as_deref(),
                    classification.as_ref(),   // <-- classification result wired in
                ) {
                    Ok(()) => {
                        if !quiet {
                            eprintln!(
                                "DB: inserted into FileCategoryDetails \
                                 (FileMetaDataID={:?}, matches={}, category={}, error={:?})",
                                file_metadata_id,
                                match_count,
                                classification.as_ref()
                                    .map(|c| if c.classified {
                                        format!("{} ({:.3})", c.category, c.confidence)
                                    } else {
                                        format!("Unclassified (best guess: {} at {:.3})", c.category, c.confidence)
                                    })
                                    .unwrap_or_else(|| "Unclassified".into()),
                                scan_error
                            );
                        }

                        // Update FileMetaData.UploadPriority = 1 only when
                        // at least one regex pattern matched — skip if no hits
                        // or if the file type was unsupported (nothing scanned).
                        if scan_error.is_none() && has_matches {
                            if let Some(fmd_id) = file_metadata_id {
                                update_upload_priority(&conn, fmd_id);
                                if !quiet {
                                    eprintln!(
                                        "DB: FileMetaData ID {} UploadPriority set to 1",
                                        fmd_id
                                    );
                                }
                            }
                        } else if !has_matches && !quiet {
                            eprintln!(
                                "DB: no regex matches — FileMetaData UploadPriority unchanged"
                            );
                        }
                    }
                    Err(e) => eprintln!("Warning: DB insert failed: {:#}", e),
                }
            }
        }
    }

    Ok(result)
}

fn scan_file(
    file: &Path,
    ps: &PatternSet,
    min_confidence: f32,
    quiet: bool,
    ocr: Option<&oar_ocr::oarocr::OAROCR>,
    ocr_flags: OcrFlags,
    ocr_sleep_ms: u64,
) -> Result<(ScanResult, String)> {   // returns (result, extracted_text_for_classification)

    fn need_ocr(ocr: Option<&oar_ocr::oarocr::OAROCR>) -> Result<&oar_ocr::oarocr::OAROCR> {
        ocr.context("OCR engine required but not initialised")
    }

    fn maybe_sleep(ms: u64) {
        if ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
    }

    match classify_file(file) {

        // ----------------------------------------------------------------
        // Standalone image
        // ----------------------------------------------------------------
        FileKind::Image => {
            if !ocr_flags.image_ocr {
                if !quiet { eprintln!("Skipping image (OCR disabled): '{}'", file.display()); }
                return Ok((ScanResult::Image {
                    path: file.to_path_buf(),
                    regions: vec![],
                    matches: vec![],
                }, String::new()));
            }
            if !quiet { eprintln!("Image — OCR: '{}'", file.display()); }
            let ocr_handle = need_ocr(ocr)?;
            let img = load_image(file)
                .with_context(|| format!("Failed to load '{}'", file.display()))?;
            let results = ocr_handle.predict(&[img]).context("OCR inference failed")?;
            maybe_sleep(ocr_sleep_ms);
            let regions: Vec<OcrRegion> = results.into_iter().next()
                .map(|r| r.text_regions.into_iter().enumerate()
                    .filter_map(|(i, region)| {
                        region.text_with_confidence().and_then(|(text, conf)| {
                            if conf >= min_confidence {
                                Some(OcrRegion {
                                    text:       text.to_string(),
                                    confidence: conf,
                                    source:     format!("OCR region {}", i + 1),
                                })
                            } else { None }
                        })
                    })
                    .collect())
                .unwrap_or_default();
            let matches = match_ocr_regions(&regions, ps);
            let ocr_text = regions.iter().map(|r| r.text.as_str()).collect::<Vec<_>>().join(" ");
            Ok((ScanResult::Image { path: file.to_path_buf(), regions, matches }, ocr_text))
        }

        // ----------------------------------------------------------------
        // PDF
        // ----------------------------------------------------------------
        FileKind::Pdf => {
            eprintln!("[{}] Docx file — scanning: '{}'",Local::now().format("%Y-%m-%d %H:%M:%S"), file.display()); 
            
            let (text, is_scanned) = extract_pdf_text(file)?;
            if is_scanned {
                if !ocr_flags.pdf_ocr {
                    if !quiet { eprintln!("Scanned PDF detected but PDF OCR disabled — skipping OCR."); }
                    return Ok((ScanResult::PdfScanned {
                        path: file.to_path_buf(),
                        regions: vec![],
                        matches: vec![],
                    }, String::new()));
                }
                if !quiet { eprintln!("Scanned PDF — switching to OCR…"); }
                let ocr_handle = need_ocr(ocr)?;
                let regions = ocr_scanned_pdf(file, ocr_handle, min_confidence, quiet, ocr_sleep_ms)?;
                let matches = match_ocr_regions(&regions, ps);
                let ocr_text = regions.iter().map(|r| r.text.as_str()).collect::<Vec<_>>().join(" ");
                Ok((ScanResult::PdfScanned { path: file.to_path_buf(), regions, matches }, ocr_text))
            } else {
                let matches = match_full_text(&text, "PDF", ps, false);
                Ok((ScanResult::PdfText { path: file.to_path_buf(), matches }, text))
            }
        }

        // ----------------------------------------------------------------
        // DOCX — paragraph text + optional embedded image OCR
        // ----------------------------------------------------------------
        FileKind::Docx => {
            eprintln!("[{}] Docx file — scanning: '{}'",Local::now().format("%Y-%m-%d %H:%M:%S"), file.display()); 
            
            let text = extract_docx_text(file)?;
			eprintln!("[{}] Docx file — Scanned: '{}'",Local::now().format("%Y-%m-%d %H:%M:%S"), file.display()); 
            
            let matches = match_full_text(&text, "DOCX", ps, false);
			eprintln!("[{}] Docx file — RegEx Matched: '{}'",Local::now().format("%Y-%m-%d %H:%M:%S"), file.display()); 
            

            let (image_regions, image_matches) = if ocr_flags.docx_image_ocr {
                let raw = extract_images_from_zip(file, "word/media/")
                    .unwrap_or_else(|e| { eprintln!("Warning (DOCX images): {}", e); vec![] });
                if raw.is_empty() {
                    if !quiet { eprintln!("  No embedded images in DOCX."); }
                    (vec![], vec![])
                } else {
                    if !quiet { eprintln!("  {} embedded image(s) — running OCR…", raw.len()); }
                    let ocr_handle = need_ocr(ocr)?;
                    let mut all_regions = Vec::new();
                    for (name, bytes) in &raw {
                        match ocr_image_bytes(name, bytes, ocr_handle, min_confidence, ocr_sleep_ms) {
                            Ok(r)  => all_regions.extend(r),
                            Err(e) => eprintln!("Warning: OCR failed for '{}': {}", name, e),
                        }
                    }
                    let image_matches = match_ocr_regions(&all_regions, ps);
                    (all_regions, image_matches)
                }
            } else {
                if !quiet { eprintln!("  DOCX embedded image OCR disabled — skipping."); }
                (vec![], vec![])
            };

            let docx_clf_text = format!("{} {}", text, image_regions.iter().map(|r| r.text.as_str()).collect::<Vec<_>>().join(" "));
            Ok((ScanResult::Docx { path: file.to_path_buf(), matches, image_regions, image_matches }, docx_clf_text))
        }

        // ----------------------------------------------------------------
        // XLSX — cell text + optional embedded image OCR
        // ----------------------------------------------------------------
        FileKind::Xlsx => {
            eprintln!("[{}] Xlsx file — scanning: '{}'",Local::now().format("%Y-%m-%d %H:%M:%S"), file.display()); 
            
            let text = extract_xlsx_text(file)?;
			eprintln!("[{}] Xlsx file — Scanned: '{}'",Local::now().format("%Y-%m-%d %H:%M:%S"), file.display()); 
            
            let matches = match_full_text(&text, "XLSX", ps, false);
			eprintln!("[{}] Xlsx file — RegEx Match Dome: '{}'",Local::now().format("%Y-%m-%d %H:%M:%S"), file.display()); 
            
            let (image_regions, image_matches) = if ocr_flags.xlsx_image_ocr {
                let raw = extract_images_from_zip(file, "xl/media/")
                    .unwrap_or_else(|e| { eprintln!("Warning (XLSX images): {}", e); vec![] });
                if raw.is_empty() {
                    if !quiet { eprintln!("  No embedded images in spreadsheet."); }
                    (vec![], vec![])
                } else {
                    if !quiet { eprintln!("  {} embedded image(s) — running OCR…", raw.len()); }
                    let ocr_handle = need_ocr(ocr)?;
                    let mut all_regions = Vec::new();
                    for (name, bytes) in &raw {
                        match ocr_image_bytes(name, bytes, ocr_handle, min_confidence, ocr_sleep_ms) {
                            Ok(r)  => all_regions.extend(r),
                            Err(e) => eprintln!("Warning: OCR failed for '{}': {}", name, e),
                        }
                    }
                    let image_matches = match_ocr_regions(&all_regions, ps);
                    (all_regions, image_matches)
                }
            } else {
                if !quiet { eprintln!("  XLSX embedded image OCR disabled — skipping."); }
                (vec![], vec![])
            };

            let xlsx_clf_text = format!("{} {}", text, image_regions.iter().map(|r| r.text.as_str()).collect::<Vec<_>>().join(" "));
            Ok((ScanResult::Xlsx { path: file.to_path_buf(), matches, image_regions, image_matches }, xlsx_clf_text))
        }

        // ----------------------------------------------------------------
        // Plain text
        // ----------------------------------------------------------------
        FileKind::PlainText => {
             eprintln!("[{}] Text file — scanning: '{}'",Local::now().format("%Y-%m-%d %H:%M:%S"), file.display()); 
            let text = fs::read_to_string(file)
                .with_context(|| format!("Failed to read '{}'", file.display()))?;
			eprintln!("[{}] Text file — Scanned: '{}'",Local::now().format("%Y-%m-%d %H:%M:%S"), file.display());
            let matches = match_full_text(&text, "", ps, false);
			eprintln!("[{}] Text file — RegEx Matched Done: '{}'",Local::now().format("%Y-%m-%d %H:%M:%S"), file.display());
            Ok((ScanResult::PlainText { path: file.to_path_buf(), matches }, text))
        }

        // ----------------------------------------------------------------
        // DOC — legacy binary Word
        // ----------------------------------------------------------------
        FileKind::Doc => {
            if !quiet { eprintln!("DOC (legacy) — extracting text: '{}'", file.display()); }
            let text = extract_doc_text(file)
                .unwrap_or_else(|e| {
                    eprintln!("Warning (DOC extract): {}", e);
                    String::new()
                });
            let matches = match_full_text(&text, "DOC", ps, false);
            Ok((ScanResult::Doc { path: file.to_path_buf(), matches }, text))
        }

        // ----------------------------------------------------------------
        // Archive — zip, rar, 7z, apk, ipa
        // ----------------------------------------------------------------
        FileKind::Archive => {
            if !quiet { eprintln!("Archive — scanning entry names + text entries: '{}'", file.display()); }
            let text = extract_archive_text(file)
                .unwrap_or_else(|e| {
                    eprintln!("Warning (archive extract): {}", e);
                    String::new()
                });
            let matches = match_full_text(&text, "archive", ps, false);
            Ok((ScanResult::Archive { path: file.to_path_buf(), matches }, text))
        }

        // ----------------------------------------------------------------
        // Email — msg, pst, ost
        // ----------------------------------------------------------------
        FileKind::Email => {
            if !quiet { eprintln!("Email — extracting content: '{}'", file.display()); }
            let text = extract_email_text(file)
                .unwrap_or_else(|e| {
                    eprintln!("Warning (email extract): {}", e);
                    String::new()
                });
            let matches = match_full_text(&text, "email", ps, false);
            Ok((ScanResult::Email { path: file.to_path_buf(), matches }, text))
        }

        // ----------------------------------------------------------------
        // Binary media — mp3, mp4 — no text extractable
        // ----------------------------------------------------------------
        FileKind::BinarySkip => {
            if !quiet {
                eprintln!("Binary media file — skipping (no text content): '{}'", file.display());
            }
            Ok((ScanResult::BinarySkip { path: file.to_path_buf() }, String::new()))
        }

        FileKind::Unsupported(ext) => {
            if !quiet {
                eprintln!("Unsupported file type '.{}' — recording in DB: '{}'",
                    ext, file.display());
            }
            Ok((ScanResult::Unsupported {
                path: file.to_path_buf(),
                ext,
            }, String::new()))
        }
    }
}

// ---------------------------------------------------------------------------
// Batch scan  — one OUTPUT ROW PER FILE
// ---------------------------------------------------------------------------
//
// Output CSV columns:
//   row, filepath, file_type, has_matches, match_count,
//   matched_labels, matched_texts, matched_sources
//
// All match details are packed into semicolon-separated lists in the
// last three columns, so the file always occupies exactly one row.

fn read_input_csv(path: &Path) -> Result<Vec<String>> {
    let file = fs::File::open(path)
        .with_context(|| format!("Cannot open input CSV '{}'", path.display()))?;
    let reader = BufReader::new(file);
    let mut lines = reader.lines();

    let first = match lines.next() {
        Some(l) => l?,
        None    => return Ok(vec![]),
    };

    let header_fields: Vec<String> = first.split(',')
        .map(|s| s.trim().trim_matches('"').to_lowercase())
        .collect();
    let filepath_col = header_fields.iter().position(|h| h == "filepath");

    let mut paths = Vec::new();

    if let Some(col) = filepath_col {
        // Has proper header — skip it
        for line in lines {
            let line = line?;
            if line.trim().is_empty() { continue; }
            let fields: Vec<&str> = line.split(',').collect();
            if let Some(val) = fields.get(col) {
                let p = val.trim().trim_matches('"').to_string();
                if !p.is_empty() { paths.push(p); }
            }
        }
    } else {
        // No header — every line's first column is a path, including the first
        let p = first.split(',').next()
            .map(|s| s.trim().trim_matches('"').to_string())
            .unwrap_or_default();
        if !p.is_empty() { paths.push(p); }
        for line in lines {
            let line = line?;
            if line.trim().is_empty() { continue; }
            let p = line.split(',').next()
                .map(|s| s.trim().trim_matches('"').to_string())
                .unwrap_or_default();
            if !p.is_empty() { paths.push(p); }
        }
    }
    Ok(paths)
}

fn csv_field(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn all_matches_flat(result: &ScanResult) -> Vec<(&str, &str, &str)> {
    match result {
        ScanResult::Image        { matches, .. }
        | ScanResult::PdfText    { matches, .. }
        | ScanResult::PdfScanned { matches, .. }
        | ScanResult::PlainText  { matches, .. }
        | ScanResult::Doc        { matches, .. }
        | ScanResult::Archive    { matches, .. }
        | ScanResult::Email      { matches, .. } => {
            matches.iter().map(|m| (m.source.as_str(), m.label.as_str(), m.matched_text.as_str())).collect()
        }
        ScanResult::Docx { matches, image_matches, .. }
        | ScanResult::Xlsx { matches, image_matches, .. } => {
            matches.iter().chain(image_matches.iter())
                .map(|m| (m.source.as_str(), m.label.as_str(), m.matched_text.as_str()))
                .collect()
        }
        ScanResult::BinarySkip   { .. }
        | ScanResult::Unsupported { .. } => vec![],
    }
}

fn scan_result_file_type(result: &ScanResult) -> &'static str {
    match result {
        ScanResult::Image        { .. } => "Image (OCR)",
        ScanResult::PdfText      { .. } => "PDF (text)",
        ScanResult::PdfScanned   { .. } => "PDF (scanned OCR)",
        ScanResult::Docx         { .. } => "DOCX",
        ScanResult::Doc          { .. } => "DOC (legacy)",
        ScanResult::Xlsx         { .. } => "XLSX",
        ScanResult::PlainText    { .. } => "Plain text",
        ScanResult::Archive      { .. } => "Archive",
        ScanResult::Email        { .. } => "Email",
        ScanResult::BinarySkip   { .. } => "Binary (skipped)",
        ScanResult::Unsupported { ext, .. } => Box::leak(format!("Unsupported ({})", ext).into_boxed_str()),
    }
}

fn scan_result_path(result: &ScanResult) -> &Path {
    match result {
        ScanResult::Image        { path, .. }
        | ScanResult::PdfText    { path, .. }
        | ScanResult::PdfScanned { path, .. }
        | ScanResult::Docx       { path, .. }
        | ScanResult::Doc        { path, .. }
        | ScanResult::Xlsx       { path, .. }
        | ScanResult::PlainText  { path, .. }
        | ScanResult::Archive    { path, .. }
        | ScanResult::Email      { path, .. }
        | ScanResult::BinarySkip   { path }
        | ScanResult::Unsupported  { path, .. } => path,
    }
}

fn run_batch_scan(args: &BatchScanArgs, quiet: bool) -> Result<()> {
    let file_paths = read_input_csv(&args.input_csv)
        .with_context(|| format!("Failed to read input CSV '{}'", args.input_csv.display()))?;

    if file_paths.is_empty() {
        bail!("Input CSV '{}' contains no file paths.", args.input_csv.display());
    }

    if !quiet {
        eprintln!("Batch scan: {} file(s) from '{}'", file_paths.len(), args.input_csv.display());
        eprintln!("OCR flags — image:{} | docx_img:{} | xlsx_img:{} | pdf:{}",
            args.image_ocr, args.docx_image_ocr, args.xlsx_image_ocr, args.pdf_ocr);
    }

    let filter: Option<std::collections::HashSet<&str>> = if args.only.is_empty() {
        None
    } else {
        Some(args.only.iter().map(|s| s.as_str()).collect())
    };

    let ps = PatternSet::from_json(&args.patterns_file, filter.as_ref())
        .with_context(|| format!("Failed to load patterns from '{}'", args.patterns_file))?;
    if ps.is_empty() {
        bail!("No patterns loaded from '{}'. Check --only labels or the JSON file.", args.patterns_file);
    }

    let ocr_flags = OcrFlags::from_batch_args(args);

    // Build OCR once for the whole batch.
    // Even if all OCR flags are disabled we build it — it's cheap and avoids
    // conditional complexity. It simply won't be called.
    let ocr = build_ocr_from_paths(&args.det_model, &args.rec_model, &args.dict)?;

    let mut out = fs::File::create(&args.output_csv)
        .with_context(|| format!("Cannot create output CSV '{}'", args.output_csv.display()))?;

    // Header — ONE row per file, match details in semicolon-separated lists
    writeln!(out,
        "row,filepath,file_type,has_matches,match_count,matched_labels,matched_texts,matched_sources"
    )?;

    for (row_idx, fp) in file_paths.iter().enumerate() {
        let file = Path::new(fp);
        let row_num = row_idx + 1;

        if !file.exists() {
            eprintln!("[{}] Not found: '{}'", row_num, fp);
            writeln!(out,
                "{},{},not_found,false,0,,,",
                row_num,
                csv_field(fp)
            )?;
            continue;
        }

        if !quiet {
            eprintln!("[{}/{}] Scanning '{}'…", row_num, file_paths.len(), fp);
        }

        match scan_file(file, &ps, args.min_confidence, quiet, Some(&ocr), ocr_flags, 0) {
            Err(e) => {
                // Error — still one row, error details in matched_labels column
                writeln!(out,
                    "{},{},error,false,0,{},{},",
                    row_num,
                    csv_field(fp),
                    csv_field(&format!("SCAN_ERROR: {}", e)),
                    csv_field(""),
                )?;
            }
            Ok((mut result, extracted_text)) => {
                append_matches(&mut result, match_keywords(&extracted_text, &ps.keyword_patterns));

                let file_type = scan_result_file_type(&result);
                let hits      = all_matches_flat(&result);
                let has_match = !hits.is_empty();
                let count     = hits.len();

                // Pack all hits into semicolon-separated lists
                let labels:  String = hits.iter().map(|(_, l, _)| *l).collect::<Vec<_>>().join(";");
                let texts:   String = hits.iter().map(|(_, _, t)| *t).collect::<Vec<_>>().join(";");
                let sources: String = hits.iter().map(|(s, _, _)| *s).collect::<Vec<_>>().join(";");

                // ONE row per file
                writeln!(out,
                    "{},{},{},{},{},{},{},{}",
                    row_num,
                    csv_field(fp),
                    csv_field(file_type),
                    has_match,
                    count,
                    csv_field(&labels),
                    csv_field(&texts),
                    csv_field(&sources),
                )?;
            }
        }
    }

    if !quiet {
        eprintln!("Results written to '{}'", args.output_csv.display());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Single-file scan printers
// ---------------------------------------------------------------------------

fn print_scan_result(result: &ScanResult, format: &OutputFormat) {
    match format {
        OutputFormat::Text    => print_scan_text(result),
        OutputFormat::Verbose => print_scan_verbose(result),
        OutputFormat::Json    => print_scan_json(result),
    }
}

fn all_matches_for_display(result: &ScanResult) -> Vec<&PatternMatch> {
    match result {
        ScanResult::Image        { matches, .. }
        | ScanResult::PdfText    { matches, .. }
        | ScanResult::PdfScanned { matches, .. }
        | ScanResult::PlainText  { matches, .. }
        | ScanResult::Doc        { matches, .. }
        | ScanResult::Archive    { matches, .. }
        | ScanResult::Email      { matches, .. } => matches.iter().collect(),
        ScanResult::Docx  { matches, image_matches, .. }
        | ScanResult::Xlsx { matches, image_matches, .. } => {
            matches.iter().chain(image_matches.iter()).collect()
        }
        ScanResult::BinarySkip   { .. }
        | ScanResult::Unsupported { .. } => vec![],
    }
}

fn scan_result_parts(result: &ScanResult)
    -> (&Path, &'static str, Option<Vec<&OcrRegion>>, Vec<&PatternMatch>)
{
    let file_type = scan_result_file_type(result);
    let path      = scan_result_path(result);
    let matches   = all_matches_for_display(result);
    let regions: Option<Vec<&OcrRegion>> = match result {
        ScanResult::Image        { regions, .. }
        | ScanResult::PdfScanned { regions, .. } => Some(regions.iter().collect()),
        ScanResult::Docx { image_regions, .. }
        | ScanResult::Xlsx { image_regions, .. } => {
            if image_regions.is_empty() { None }
            else { Some(image_regions.iter().collect()) }
        }
        _ => None,
    };
    (path, file_type, regions, matches)
}

fn print_scan_text(result: &ScanResult) {
    let (path, mode, _, matches) = scan_result_parts(result);
    println!("=== {} | {} ===", mode, path.display());
    if matches.is_empty() {
        println!("No sensitive patterns detected.");
    } else {
        for m in matches {
            println!("[{}]  {}  →  \"{}\"", m.source, m.label, m.matched_text);
        }
    }
}

fn print_scan_verbose(result: &ScanResult) {
    let (path, mode, regions, matches) = scan_result_parts(result);
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("  Mode    : {}", mode);
    println!("  File    : {}", path.display());
    if let Some(ref r) = regions { println!("  Regions : {}", r.len()); }
    println!("  Matches : {}", matches.len());
    println!("╚══════════════════════════════════════════════════════════════╝");
    if let Some(regions) = regions {
        println!("\n── OCR Output ──");
        for r in regions {
            println!("  [{:.3}] [{}] {}", r.confidence, r.source, r.text);
        }
    }
    println!("\n── Pattern Matches ──");
    if matches.is_empty() {
        println!("  No sensitive patterns detected.");
    } else {
        println!("{:<25}  {:<30}  {}", "Label", "Source", "Matched Text");
        println!("{}", "─".repeat(85));
        for m in matches {
            println!("{:<25}  {:<30}  {}", m.label, m.source, m.matched_text);
        }
    }
}

fn print_scan_json(result: &ScanResult) {
    let (path, mode, regions, matches) = scan_result_parts(result);
    let mut obj = serde_json::json!({
        "mode":    mode,
        "file":    path.to_string_lossy(),
        "matched": !matches.is_empty(),
        "sensitive_matches": matches.iter().map(|m| serde_json::json!({
            "label":          m.label,
            "matched_text":   m.matched_text,
            "source":         m.source,
            "is_image_match": m.is_image_match,
            "regex":          m.regex,
            "WordCloud":      serde_json::Value::Null,
        })).collect::<Vec<_>>(),
    });
    if let Some(r) = regions {
        obj["ocr_regions"] = serde_json::json!(
            r.iter().map(|r| serde_json::json!({
                "text": r.text, "confidence": r.confidence, "source": r.source,
            })).collect::<Vec<_>>()
        );
    }
    println!("{}", serde_json::to_string_pretty(&obj).unwrap());
}

// ---------------------------------------------------------------------------
// OCR subcommand
// ---------------------------------------------------------------------------

fn run_ocr(image_paths: &[PathBuf], args: &OcrArgs, quiet: bool) -> Result<()> {
    let _ = ort_environment()?;
    let mut builder = OAROCRBuilder::new(
        args.det_model.to_str().context("invalid det_model path")?,
        args.rec_model.to_str().context("invalid rec_model path")?,
        args.dict.to_str().context("invalid dict path")?,
    )
    .image_batch_size(args.image_batch)
    .region_batch_size(args.region_batch);

    if let Some(ref p) = args.orient_model {
        builder = builder.with_document_image_orientation_classification(
            p.to_str().context("invalid orient_model path")?,
        );
    }
    if let Some(ref p) = args.line_orient_model {
        builder = builder.with_text_line_orientation_classification(
            p.to_str().context("invalid line_orient_model path")?,
        );
    }

    let ocr = builder.build().context("Failed to build OCR pipeline")?;
    let mut loaded = Vec::with_capacity(image_paths.len());
    for path in image_paths {
        if !quiet { info!("Loading '{}'", path.display()); }
        let img = load_image(path)
            .with_context(|| format!("Failed to load image '{}'", path.display()))?;
        loaded.push(img);
    }
    if !quiet { eprintln!("Running OCR on {} image(s)…", loaded.len()); }
    let results = ocr.predict(&loaded).context("OCR inference failed")?;
    match args.output {
        OutputFormat::Text    => print_text(&results, image_paths, args.min_confidence),
        OutputFormat::Verbose => print_verbose(&results, image_paths, args.min_confidence),
        OutputFormat::Json    => print_json(&results, image_paths, args.min_confidence)?,
    }
    Ok(())
}

fn print_text(results: &[oar_ocr::oarocr::OAROCRResult], paths: &[PathBuf], min_conf: f32) {
    for (result, path) in results.iter().zip(paths.iter()) {
        println!("=== {} ===", path.display());
        for region in &result.text_regions {
            if let Some((text, conf)) = region.text_with_confidence() {
                if conf >= min_conf { println!("{}", text); }
            }
        }
        println!();
    }
}

fn print_verbose(results: &[oar_ocr::oarocr::OAROCRResult], paths: &[PathBuf], min_conf: f32) {
    for (result, path) in results.iter().zip(paths.iter()) {
        println!("╔══════════════════════════════════════════╗");
        println!("  File : {}", path.display());
        println!("  Regions : {}", result.text_regions.len());
        println!("╚══════════════════════════════════════════╝");
        println!("{:<6}  {:<8}  {}", "#", "Conf", "Text");
        println!("{}", "─".repeat(60));
        let mut idx = 0usize;
        for region in &result.text_regions {
            if let Some((text, conf)) = region.text_with_confidence() {
                if conf >= min_conf {
                    println!("{:<6}  {:<8.3}  {}", idx, conf, text);
                    idx += 1;
                }
            }
        }
        println!();
    }
}

fn print_json(results: &[oar_ocr::oarocr::OAROCRResult], paths: &[PathBuf], min_conf: f32) -> Result<()> {
    let mut output = Vec::new();
    for (result, path) in results.iter().zip(paths.iter()) {
        let regions: Vec<serde_json::Value> = result.text_regions.iter()
            .filter_map(|r| {
                r.text_with_confidence().and_then(|(text, conf)| {
                    if conf >= min_conf {
                        let bbox: Vec<serde_json::Value> = r.bounding_box.points.iter()
                            .map(|p| serde_json::json!({ "x": p.x, "y": p.y }))
                            .collect();
                        Some(serde_json::json!({ "text": text, "confidence": conf, "bbox": bbox }))
                    } else { None }
                })
            })
            .collect();
        output.push(serde_json::json!({ "file": path.to_string_lossy(), "regions": regions }));
    }
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn collect_images(dir: &Path, pattern: &str) -> Result<Vec<PathBuf>> {
    let full_pattern = dir.join(pattern);
    let pattern_str = full_pattern.to_str().context("directory path is not valid UTF-8")?;
    let paths = glob::glob(pattern_str)
        .context("invalid glob pattern")?
        .filter_map(|e| e.ok())
        .collect();
    Ok(paths)
}

// ===========================================================================
// Sanitization / redaction  (added)
// ===========================================================================
//
// Detects sensitive values with the same PatternSet used for scanning, then
// writes a cleaned copy of the file with every hit masked, labelled, hashed,
// or removed.
//
// Fully supported:
//   * UTF-8 text family  (txt, csv, json, xml, html, md, yaml, sql, ini,
//                         pem, crt, key, eml, ...)
//   * OOXML / ODF office (docx, xlsx, pptx, docm, xlsm, pptm, odt, ods, odp)
//     — text-node level: rewrites the XML parts inside the zip container.
//
// Fail-closed by default:
//   * pdf, images, legacy .doc/.xls, archives, Outlook mail — these cannot be
//     safely rewritten in place, so by default we refuse rather than hand back
//     a file that still contains sensitive data. Override with --on-unsupported.

#[derive(Clone, Copy, ValueEnum)]
enum RedactMode {
    /// Replace each hit with a run of the mask character (keeps layout).
    Mask,
    /// Replace each hit with its label, e.g. [EMAIL].
    Label,
    /// Replace each hit with [LABEL:hash] — a stable pseudonym; value hidden.
    Hash,
    /// Delete each hit entirely.
    Remove,
}

fn mode_str(m: RedactMode) -> &'static str {
    match m {
        RedactMode::Mask => "mask",
        RedactMode::Label => "label",
        RedactMode::Hash => "hash",
        RedactMode::Remove => "remove",
    }
}

fn parse_mode(s: &str) -> RedactMode {
    match s.to_lowercase().as_str() {
        "label" => RedactMode::Label,
        "hash" => RedactMode::Hash,
        "remove" => RedactMode::Remove,
        _ => RedactMode::Mask,
    }
}

#[derive(Clone, Copy, ValueEnum, PartialEq)]
enum OnUnsupported {
    /// Refuse and write nothing (safe default — never emit uncleaned data).
    Fail,
    /// Copy the original through unchanged (UNSAFE: data is NOT redacted).
    Copy,
    /// Write nothing and exit 0.
    Skip,
}

/// What an archive does about the entries inside it that can't be sanitized.
///
/// Deliberately separate from `--on-unsupported`, which governs a whole file
/// handed to the host on its own. The two look alike but the risk is not the
/// same: passing a lone .png through means nothing at all was inspected,
/// whereas an archive still gets every text, Office and PDF entry redacted
/// and passes through only the handful it cannot read.
///
/// Failing the archive over one such entry is worse than it sounds. The
/// extension sees the refusal as "unscannable", and the common
/// `onUnscannable: allow` policy then releases the ORIGINAL archive — so one
/// unreadable logo means every document beside it is uploaded with its data
/// intact. Skipping the entry and redacting the rest strictly dominates that.
#[derive(Clone, Copy, ValueEnum, PartialEq)]
enum ArchiveUnsupported {
    /// Leave the entry as it is, redact everything else, and report it.
    Skip,
    /// Refuse the whole archive (strict; see the note above before choosing it).
    Fail,
}

#[derive(Parser)]
struct SanitizeArgs {
    /// File to sanitize.
    #[arg(required = true, value_name = "INPUT")]
    input: PathBuf,
    /// Where to write the sanitized copy.
    #[arg(required = true, value_name = "OUTPUT")]
    output: PathBuf,

    /// Redaction mode.
    #[arg(long, value_enum, default_value_t = RedactMode::Mask)]
    mode: RedactMode,

    /// Character used by `--mode mask`.
    #[arg(long, default_value_t = '*')]
    mask_char: char,

    /// JSON file of regex/keyword patterns (same format as `scan`).
    #[arg(long, value_name = "FILE", default_value = "patterns.json")]
    patterns_file: String,

    /// Restrict to specific labels (repeatable). Default: all labels.
    #[arg(long = "only", value_name = "LABEL", action = clap::ArgAction::Append)]
    only: Vec<String>,

    /// Also redact keyword-list matches, not just regex matches.
    #[arg(long, default_value_t = false)]
    include_keywords: bool,

    /// What to do for formats that can't be safely rewritten.
    #[arg(long, value_enum, default_value_t = OnUnsupported::Fail)]
    on_unsupported: OnUnsupported,

    /// What to do about entries inside an archive that can't be sanitized.
    /// Defaults to skipping them so the rest of the archive is still cleaned.
    #[arg(long, value_enum, default_value_t = ArchiveUnsupported::Skip)]
    archive_unsupported: ArchiveUnsupported,

    /// Output summary format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    output_format: OutputFormat,
}

/// Result of a sanitize run, reused by the CLI and the native-messaging host.
#[derive(Debug)]
struct SanitizeOutcome {
    supported: bool,
    copied: bool, // original copied through unchanged (unsafe override)
    redactions: usize,
    note: String,
    /// Archive entries that were left byte-for-byte as they were. Empty for
    /// every non-archive job.
    skipped: Vec<SkippedEntry>,
    /// Deduplicated detector names that produced redactions in the file.
    matched_detectors: Vec<String>,
    /// Topic category from the document classifier (Finance, Legal, HR, Medical, IT, PII).
    document_category: Option<String>,
    document_confidence: Option<f32>,
}

/// One archive entry the host could not sanitize and therefore passed through.
///
/// Reported per entry rather than as a count so the extension can name the
/// files. "1 file was skipped" gives someone no way to judge the risk; "the
/// logo PNG was skipped" does.
#[derive(Clone, Debug)]
struct SkippedEntry {
    name: String,
    /// Why it could not be sanitized, in words meant for whoever is uploading.
    reason: String,
}

/// `skipped` as JSON, for both the CLI's --output-format json and the
/// native-messaging result frame.
fn skipped_json(skipped: &[SkippedEntry]) -> serde_json::Value {
    serde_json::Value::Array(
        skipped
            .iter()
            .map(|s| serde_json::json!({ "name": s.name, "reason": s.reason }))
            .collect(),
    )
}

/// One region of `text` to redact, with the label and policy detector name.
struct RedSpan {
    start: usize,
    end: usize,
    label: String,
    detector: String,
}

fn push_unique_detectors(dst: &mut Vec<String>, src: &[String]) {
    for d in src {
        if !dst.contains(d) {
            dst.push(d.clone());
        }
    }
}

fn extract_xml_text_sample(xml: &str, out: &mut String, cap: usize) {
    if out.len() >= cap {
        return;
    }
    let mut in_tag = false;
    let mut just_closed = false;
    for ch in xml.chars() {
        if out.len() >= cap {
            break;
        }
        match ch {
            '<' => {
                in_tag = true;
                if just_closed && !out.ends_with(' ') {
                    out.push(' ');
                }
                just_closed = false;
            }
            '>' => in_tag = false,
            _ if !in_tag => {
                out.push(ch);
                just_closed = true;
            }
            _ => {}
        }
    }
}

// ---- CLI entry -------------------------------------------------------------

fn run_sanitize(args: &SanitizeArgs, quiet: bool) -> Result<()> {
    if !args.input.exists() {
        bail!("Input file not found: {}", args.input.display());
    }

    let only_set: std::collections::HashSet<&str> =
        args.only.iter().map(|s| s.as_str()).collect();
    let filter = if only_set.is_empty() { None } else { Some(&only_set) };

    let ps = PatternSet::from_json(&args.patterns_file, filter)
        .with_context(|| format!("Failed to load patterns from '{}'", args.patterns_file))?;
    if ps.is_empty() {
        bail!("No usable patterns in '{}'", args.patterns_file);
    }

    let outcome = sanitize_path(
        &args.input,
        &args.output,
        &ps,
        args.mode,
        args.mask_char,
        args.include_keywords,
        args.on_unsupported,
        args.archive_unsupported,
    )?;

    match &args.output_format {
        OutputFormat::Json => {
            let obj = serde_json::json!({
                "input":      args.input.to_string_lossy(),
                "output":     args.output.to_string_lossy(),
                "supported":  outcome.supported,
                "copied":     outcome.copied,
                "redactions": outcome.redactions,
                "mode":       mode_str(args.mode),
                "note":       outcome.note,
                "skipped":    skipped_json(&outcome.skipped),
            });
            println!("{}", serde_json::to_string_pretty(&obj).unwrap());
        }
        _ => {
            if !quiet {
                if outcome.supported || outcome.copied {
                    println!(
                        "Sanitized {} -> {}",
                        args.input.display(),
                        args.output.display()
                    );
                    println!(
                        "  redactions: {}   mode: {}",
                        outcome.redactions,
                        mode_str(args.mode)
                    );
                } else {
                    println!("Skipped: {}", outcome.note);
                }
                if !outcome.note.is_empty() {
                    println!("  {}", outcome.note);
                }
                // Listed one per line as well as in the note: the note is one
                // string meant for a UI, and a long archive turns it into an
                // unreadable comma run in a terminal.
                if !outcome.skipped.is_empty() {
                    println!("  left as-is (NOT redacted):");
                    for s in &outcome.skipped {
                        println!("    {}  — {}", s.name, s.reason);
                    }
                }
            }
        }
    }
    Ok(())
}

// ---- Strategy dispatch (by concrete extension) -----------------------------

fn sanitize_path(
    input: &Path,
    output: &Path,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
    on_unsupported: OnUnsupported,
    archive_unsupported: ArchiveUnsupported,
) -> Result<SanitizeOutcome> {
    let ext = input
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        // UTF-8 text family
        "txt" | "csv" | "log" | "json" | "xml" | "html" | "htm" | "md" | "tsv"
        | "yaml" | "yml" | "toml" | "sql" | "config" | "ini" | "pem" | "crt"
        | "key" | "eml" => {
            sanitize_plaintext_file(input, output, ps, mode, mask_char, include_keywords)
        }

        // OOXML / ODF (zip containers with XML text parts)
        "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "odt" | "ods" | "odp" => {
            sanitize_ooxml_file(input, output, ps, mode, mask_char, include_keywords)
        }

        // PDF — best-effort text-layer redaction, then verified by re-scan or
        // refused. Scanned/image-only PDFs are refused (no text layer).
        "pdf" => sanitize_pdf_file(input, output, ps, mode, mask_char, include_keywords),

        // Generic ZIP — recurse: each entry is sanitized by its own type.
        "zip" => sanitize_zip_file(
            input, output, ps, mode, mask_char, include_keywords, archive_unsupported,
        ),

        // Anything else cannot be safely rewritten in place.
        other => match on_unsupported {
            OnUnsupported::Copy => {
                fs::copy(input, output)
                    .with_context(|| format!("copy-through failed for '{}'", input.display()))?;
                Ok(SanitizeOutcome {
                    supported: false,
                    copied: true,
                    redactions: 0,
                    note: format!(
                        "format '.{}' is not redactable — copied through UNCHANGED (UNSAFE)",
                        other
                    ),
                    skipped: Vec::new(),
                    matched_detectors: Vec::new(),
                    document_category: None,
                    document_confidence: None,
                })
            }
            OnUnsupported::Skip => Ok(SanitizeOutcome {
                supported: false,
                copied: false,
                redactions: 0,
                note: format!("format '.{}' is not redactable — skipped", other),
                skipped: Vec::new(),
                matched_detectors: Vec::new(),
                document_category: None,
                document_confidence: None,
            }),
            OnUnsupported::Fail => bail!(
                "Cannot safely sanitize '.{}' (image / legacy .doc/.xls / rar / 7z / mail). \
                 Refusing so no uncleaned file is produced. Re-run with \
                 --on-unsupported copy to override (UNSAFE), or convert to a text/office format.",
                other
            ),
        },
    }
}

// ---- Plain text ------------------------------------------------------------

fn sanitize_plaintext_file(
    input: &Path,
    output: &Path,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> Result<SanitizeOutcome> {
    let raw = fs::read(input).with_context(|| format!("read '{}'", input.display()))?;
    let text = String::from_utf8_lossy(&raw);
    let was_lossy = matches!(text, std::borrow::Cow::Owned(_));

    let clf = classify_text_for_host(&text);
    let (clean, n, matched_detectors) =
        sanitize_text_with_detectors(&text, ps, mode, mask_char, include_keywords);
    fs::write(output, clean.as_bytes())
        .with_context(|| format!("write '{}'", output.display()))?;

    Ok(SanitizeOutcome {
        supported: true,
        copied: false,
        redactions: n,
        note: if was_lossy {
            "note: input was not valid UTF-8; output normalised to UTF-8".to_string()
        } else {
            String::new()
        },
        skipped: Vec::new(),
        matched_detectors,
        document_category: clf.as_ref().map(|(c, _)| c.clone()),
        document_confidence: clf.as_ref().map(|(_, s)| *s),
    })
}

// ---- OOXML / ODF -----------------------------------------------------------

fn sanitize_ooxml_file(
    input: &Path,
    output: &Path,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> Result<SanitizeOutcome> {
    let in_file =
        fs::File::open(input).with_context(|| format!("open '{}'", input.display()))?;
    let mut archive = zip::ZipArchive::new(in_file)
        .with_context(|| format!("'{}' is not a valid zip/office file", input.display()))?;

    let out_file =
        fs::File::create(output).with_context(|| format!("create '{}'", output.display()))?;
    let mut writer = zip::write::ZipWriter::new(out_file);

    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    let mut total = 0usize;
    let mut matched_detectors: Vec<String> = Vec::new();
    let mut clf_sample = String::new();
    let mut remaining_budget = MAX_ZIP_TOTAL_BYTES;

    for i in 0..archive.len() {
        let (name, is_dir, buf) = {
            let mut entry = archive
                .by_index(i)
                .with_context(|| format!("read zip entry {}", i))?;
            let name = entry
                .name()
                .with_context(|| format!("invalid zip entry name at index {}", i))?
                .into_owned();
            if name.ends_with('/') {
                (name, true, Vec::new())
            } else {
                let b = read_zip_entry_capped(
                    &mut entry,
                    &name,
                    MAX_ZIP_ENTRY_BYTES,
                    &mut remaining_budget,
                )?;
                (name, false, b)
            }
        };

        if is_dir {
            writer.add_directory(name, options).ok();
            continue;
        }

        let role = ooxml_part_role(&name);

        if role == PartRole::Skip {
            writer.start_file(name, options)?;
            writer.write_all(&buf)?;
            continue;
        }

        match String::from_utf8(buf) {
            Ok(xml) => {
                extract_xml_text_sample(&xml, &mut clf_sample, 4096);
                let (clean, n, dets) = if role == PartRole::Worksheet {
                    redact_worksheet_xml_with_detectors(&xml, ps, mode, mask_char, include_keywords)
                } else {
                    redact_xml_text_nodes_with_detectors(&xml, ps, mode, mask_char, include_keywords)
                };
                total += n;
                push_unique_detectors(&mut matched_detectors, &dets);
                writer.start_file(name, options)?;
                writer.write_all(clean.as_bytes())?;
            }
            Err(e) => {
                // Not UTF-8 after all — copy the raw bytes through untouched.
                writer.start_file(name, options)?;
                writer.write_all(&e.into_bytes())?;
            }
        }
    }

    writer.finish()?;
    let clf = classify_text_for_host(&clf_sample);

    Ok(SanitizeOutcome {
        supported: true,
        copied: false,
        redactions: total,
        note: "note: office redaction covers text nodes, shared strings and inline \
               strings; a value split across formatting runs may survive — re-save \
               the source to merge runs if so. A spreadsheet cell holding a redacted \
               number is retyped as text, because a masked value is no longer a \
               number. ODF (.ods) keeps cell values in attributes as well as text, \
               and only the text is redacted"
            .to_string(),
        skipped: Vec::new(),
        matched_detectors,
        document_category: clf.as_ref().map(|(c, _)| c.clone()),
        document_confidence: clf.as_ref().map(|(_, s)| *s),
    })
}

/// What one part of an office package is for.
#[derive(Clone, Copy, PartialEq)]
enum PartRole {
    /// Structure. Copy it through byte for byte.
    Skip,
    /// Carries user-visible text in its character data.
    Text,
    /// A spreadsheet sheet, where a cell's type decides what may be rewritten.
    Worksheet,
}

/// Decide what may be done to a part.
///
/// This used to be "anything under xl/, word/, ppt/ or docProps/", and that is
/// what made a masked workbook unopenable: xl/theme/theme1.xml is full of
/// values like `<a:satMod val="105000"/>`, the `Postal code` pattern is
/// `\d{3}\s?\d{3}`, and the theme came back with `val="******"` in it. Parts
/// that hold no user text are not worth the risk of rewriting at all.
fn ooxml_part_role(name: &str) -> PartRole {
    let n = name.to_lowercase();
    if n.contains("_rels/") || n == "[content_types].xml" || !n.ends_with(".xml") {
        return PartRole::Skip;
    }

    // A spreadsheet keeps its strings in two places and its structure in a
    // third. Only the first two are ours: xl/styles.xml, xl/theme/*,
    // xl/workbook.xml and xl/calcChain.xml are pure machinery.
    if n.starts_with("xl/worksheets/") {
        return PartRole::Worksheet;
    }
    if n == "xl/sharedstrings.xml" {
        return PartRole::Text;
    }
    if n.starts_with("xl/") {
        return PartRole::Skip;
    }

    if n.starts_with("word/") || n.starts_with("ppt/") {
        return PartRole::Text;
    }
    // Title, author and keywords are user text; app.xml is version numbers and
    // word counts.
    if n == "docprops/core.xml" {
        return PartRole::Text;
    }
    if n.starts_with("docprops/") {
        return PartRole::Skip;
    }

    if n == "content.xml" || n == "styles.xml" || n == "meta.xml" {
        return PartRole::Text;
    }
    PartRole::Skip
}

/// Redact the character data of an XML document and nothing else.
///
/// Tags, attributes, comments and processing instructions carry no user data,
/// and rewriting them is how a redactor turns a working file into a corrupt
/// one. Only what sits between the tags is offered to the pattern set.
#[cfg(test)]
fn redact_xml_text_nodes(
    xml: &str,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> (String, usize) {
    let (out, count, _) =
        redact_xml_text_nodes_with_detectors(xml, ps, mode, mask_char, include_keywords);
    (out, count)
}

fn redact_xml_text_nodes_with_detectors(
    xml: &str,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> (String, usize, Vec<String>) {
    let mut out = String::with_capacity(xml.len());
    let mut count = 0usize;
    let mut matched_detectors: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < xml.len() {
        if xml.as_bytes()[i] == b'<' {
            let rest = &xml[i..];

            // The delimiters are markup but a CDATA payload is text, and a
            // value hidden in one would otherwise walk straight through.
            if rest.starts_with("<![CDATA[") {
                if let Some(p) = rest.find("]]>") {
                    let close = i + p;
                    let (clean, n, dets) = sanitize_text_with_detectors(
                        &xml[i + 9..close], ps, mode, mask_char, include_keywords,
                    );
                    out.push_str("<![CDATA[");
                    out.push_str(&clean);
                    out.push_str("]]>");
                    count += n;
                    push_unique_detectors(&mut matched_detectors, &dets);
                    i = close + 3;
                    continue;
                }
            }

            let end = if rest.starts_with("<!--") {
                rest.find("-->").map(|p| i + p + 3)
            } else if rest.starts_with("<?") {
                rest.find("?>").map(|p| i + p + 2)
            } else {
                rest.find('>').map(|p| i + p + 1)
            };
            // An unterminated tag means the document is already broken; copying
            // the remainder verbatim at least does not make it worse.
            let end = end.unwrap_or(xml.len());
            out.push_str(&xml[i..end]);
            i = end;
        } else {
            let end = xml[i..].find('<').map(|p| i + p).unwrap_or(xml.len());
            let (clean, n, dets) =
                sanitize_text_with_detectors(&xml[i..end], ps, mode, mask_char, include_keywords);
            out.push_str(&clean);
            count += n;
            push_unique_detectors(&mut matched_detectors, &dets);
            i = end;
        }
    }

    (out, count, matched_detectors)
}

/// Redact a worksheet, one cell at a time.
///
/// A sheet cannot be treated as plain XML text even with the markup protected,
/// because `<v>` means different things depending on the cell's type: for a
/// string cell it is an INDEX into xl/sharedStrings.xml, and for a numeric cell
/// it has to parse as a number. Masking either in place breaks the sheet.
#[cfg(test)]
fn redact_worksheet_xml(
    xml: &str,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> (String, usize) {
    let (out, count, _) =
        redact_worksheet_xml_with_detectors(xml, ps, mode, mask_char, include_keywords);
    (out, count)
}

fn redact_worksheet_xml_with_detectors(
    xml: &str,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> (String, usize, Vec<String>) {
    let mut out = String::with_capacity(xml.len());
    let mut count = 0usize;
    let mut matched_detectors: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < xml.len() {
        let start = match next_cell_start(&xml[i..]) {
            Some(p) => i + p,
            None => {
                out.push_str(&xml[i..]);
                break;
            }
        };
        out.push_str(&xml[i..start]);

        let gt = match xml[start..].find('>') {
            Some(p) => start + p + 1,
            None => {
                out.push_str(&xml[start..]);
                break;
            }
        };
        let open_tag = &xml[start..gt];

        if open_tag.ends_with("/>") {
            out.push_str(open_tag); // an empty cell holds nothing to redact
            i = gt;
            continue;
        }

        let close = match xml[gt..].find("</c>") {
            Some(p) => gt + p,
            None => {
                out.push_str(&xml[start..]);
                break;
            }
        };

        let (tag, body, n, dets) = rewrite_cell(
            open_tag, &xml[gt..close], ps, mode, mask_char, include_keywords,
        );
        out.push_str(&tag);
        out.push_str(&body);
        out.push_str("</c>");
        count += n;
        push_unique_detectors(&mut matched_detectors, &dets);
        i = close + 4;
    }

    (out, count, matched_detectors)
}

/// Offset of the next `<c>` element, skipping `<col>`, `<cols>` and friends.
fn next_cell_start(s: &str) -> Option<usize> {
    let mut from = 0usize;
    while let Some(p) = s[from..].find("<c") {
        let at = from + p;
        match s[at + 2..].chars().next() {
            Some(' ') | Some('\t') | Some('\r') | Some('\n') | Some('>') | Some('/') => {
                return Some(at)
            }
            _ => from = at + 2,
        }
    }
    None
}

/// The cell's `t` attribute. Absent means numeric, which is the XLSX default.
fn cell_type(open_tag: &str) -> &str {
    if let Some(p) = open_tag.find(" t=\"") {
        let rest = &open_tag[p + 4..];
        if let Some(q) = rest.find('"') {
            return &rest[..q];
        }
    }
    "n"
}

fn strip_t_attr(tag: &str) -> String {
    match tag.find(" t=\"") {
        None => tag.to_string(),
        Some(p) => {
            let rest = &tag[p + 4..];
            match rest.find('"') {
                None => tag.to_string(),
                Some(q) => format!("{}{}", &tag[..p], &rest[q + 1..]),
            }
        }
    }
}

/// Byte range of the text inside the first `<tag>...</tag>` in `s`.
fn inner_range(s: &str, tag: &str) -> Option<(usize, usize)> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let a = s.find(&open)? + open.len();
    let b = s[a..].find(&close)? + a;
    Some((a, b))
}

/// Redact one cell, respecting what its type says the contents mean.
fn rewrite_cell(
    open_tag: &str,
    body: &str,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> (String, String, usize, Vec<String>) {
    match cell_type(open_tag) {
        // "s" is an index into sharedStrings, not the string itself — that is
        // redacted in xl/sharedStrings.xml, where it actually lives. Masking
        // the index corrupts the sheet and hides nothing. Booleans, errors and
        // dates are not free text either.
        "s" | "b" | "e" | "d" => (open_tag.to_string(), body.to_string(), 0, Vec::new()),

        // Already a string cell, so ordinary text-node redaction is right.
        "inlineStr" | "str" => {
            let (b, n, dets) =
                redact_xml_text_nodes_with_detectors(body, ps, mode, mask_char, include_keywords);
            (open_tag.to_string(), b, n, dets)
        }

        // Numeric. `<v>` has to parse as a number, so a masked value cannot go
        // back where it came from — the cell is retyped as an inline string.
        _ => {
            let (a, b) = match inner_range(body, "v") {
                Some(r) => r,
                None => return (open_tag.to_string(), body.to_string(), 0, Vec::new()),
            };
            let (clean, n, dets) =
                sanitize_text_with_detectors(&body[a..b], ps, mode, mask_char, include_keywords);
            if n == 0 {
                return (open_tag.to_string(), body.to_string(), 0, Vec::new());
            }
            // The formula goes with it. Leaving `<f>` behind would let Excel
            // recalculate the value that was just taken out.
            let mut tag = strip_t_attr(open_tag);
            while tag.ends_with('>') || tag.ends_with(' ') {
                tag.pop();
            }
            tag.push_str(" t=\"inlineStr\">");
            (tag, format!("<is><t>{}</t></is>", clean), n, dets)
        }
    }
}

// ---- Core text redaction ---------------------------------------------------

/// Redact every pattern hit in `text`. Returns (clean_text, redaction_count).
#[allow(dead_code)]
fn sanitize_text(
    text: &str,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> (String, usize) {
    let (out, count, _) = sanitize_text_with_detectors(text, ps, mode, mask_char, include_keywords);
    (out, count)
}

fn sanitize_text_with_detectors(
    text: &str,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> (String, usize, Vec<String>) {
    let spans = collect_spans(text, ps, include_keywords);
    if spans.is_empty() {
        return (text.to_string(), 0, Vec::new());
    }

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut count = 0usize;
    let mut matched_detectors: Vec<String> = Vec::new();

    for sp in spans {
        if sp.start < cursor {
            continue; // overlaps an already-redacted span
        }
        out.push_str(&text[cursor..sp.start]);
        let matched = &text[sp.start..sp.end];
        out.push_str(&redact_value(matched, &sp.label, mode, mask_char));
        if !matched_detectors.contains(&sp.detector) {
            matched_detectors.push(sp.detector);
        }
        cursor = sp.end;
        count += 1;
    }
    out.push_str(&text[cursor..]);
    (out, count, matched_detectors)
}

/// Collect all match spans (regex + optional keyword), sorted, widest-first.
fn collect_spans(text: &str, ps: &PatternSet, include_keywords: bool) -> Vec<RedSpan> {
    let mut spans: Vec<RedSpan> = Vec::new();

    // Phase 1: RegexSet screen -> Phase 2: targeted extraction (same as scan).
    for idx in ps.set.matches(text).into_iter() {
        let p = &ps.patterns[idx];
        if p.opt_in {
            continue;
        }
        for m in validate::regex_findings(&p.re, text, p.value_group) {
            let Some(m) = validate::filter_match(&p.re, text, m, p.validator, p.min_entropy) else {
                continue;
            };
            spans.push(RedSpan {
                start: m.start(),
                end: m.end(),
                label: p.label.clone(),
                detector: p.detector.clone(),
            });
        }
    }

    if include_keywords {
        for kp in &ps.keyword_patterns {
            for kw in &kp.keywords {
                if kw.is_empty() {
                    continue;
                }
                let pat = if kp.case_sensitive {
                    regex::escape(kw)
                } else {
                    format!("(?i){}", regex::escape(kw))
                };
                if let Ok(re) = Regex::new(&pat) {
                    for m in re.find_iter(text) {
                        if m.start() != m.end() {
                            spans.push(RedSpan {
                                start: m.start(),
                                end: m.end(),
                                label: kp.label.clone(),
                                detector: kp.detector.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    // Earliest first; at the same start keep the widest span.
    spans.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    // Dedupe overlapping/nested spans (e.g. overlapping secret rules or
    // `Password` matching the same value as a prefix-anchored `ApiKey` rule).
    let mut deduped: Vec<RedSpan> = Vec::with_capacity(spans.len());
    for sp in spans {
        if let Some(last) = deduped.last() {
            if sp.start < last.end {
                continue;
            }
        }
        deduped.push(sp);
    }
    deduped
}

/// Turn one matched value into its redacted replacement.
fn redact_value(matched: &str, label: &str, mode: RedactMode, mask_char: char) -> String {
    redact_value_with_salt(matched, label, mode, mask_char, host_hash_salt())
}

/// Turn one matched value into its redacted replacement using an explicit salt
/// for `RedactMode::Hash` (`[LABEL:<64 lowercase hex SHA-256 of salt\0value>]`).
fn redact_value_with_salt(
    matched: &str,
    label: &str,
    mode: RedactMode,
    mask_char: char,
    salt: &str,
) -> String {
    match mode {
        RedactMode::Mask => {
            let n = matched.chars().filter(|c| !c.is_whitespace()).count().max(1);
            std::iter::repeat(mask_char).take(n).collect()
        }
        RedactMode::Label => format!("[{}]", label),
        RedactMode::Hash => format!("[{}:{}]", label, text_scan::salted_sha256_hex(matched, salt)),
        RedactMode::Remove => String::new(),
    }
}

/// Heuristic: does this byte buffer look like UTF-8 text (vs binary)? Samples the
/// first 8 KiB. Used to classify zip members without trusting the extension, so
/// dotfiles and extensionless source files are redacted as text and true
/// binaries (images, fonts, executables) are left to the --archive-unsupported
/// policy.
fn looks_like_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let sample = &bytes[..bytes.len().min(8192)];
    if sample.contains(&0u8) {
        return false; // NUL byte => binary
    }
    match std::str::from_utf8(sample) {
        Ok(_) => true,
        // A multibyte char may be split at the sample edge; tolerate the last few.
        Err(e) => e.valid_up_to() >= sample.len().saturating_sub(4),
    }
}

// ===========================================================================
// Native-messaging host  (added)
// ===========================================================================
//
// Chrome launches this exe directly (its native-messaging manifest `path`
// points here) and passes the calling extension origin as an argument. main()
// detects that and calls run_native_host() instead of parsing CLI subcommands.
//
// Framing (Chrome native messaging): [4-byte little-endian length][UTF-8 JSON].
// stdout carries the protocol — nothing else may be written to stdout.
//
// Flow (one file per round; the extension serializes):
//   -> {"type":"config"}
//   <- {"type":"config","maxSizeBytes":N,"modes":["mask","label","hash","remove"]}
//   -> {"type":"upload_begin","id","name","size","mode","includeKeywords"?,
//         "patternsFile"?,"onUnsupported"?,"archiveUnsupported"?}
//   <- {"type":"upload_ready","id"}
//   -> {"type":"upload_chunk","id","data":<base64>}   (repeat)
//   -> {"type":"upload_end","id"}
//        (host sanitizes in-process, then streams the cleaned file back:)
//   <- {"type":"progress","id","phase":"sanitizing","elapsedMs":N}  (every 5 s)
//   <- {"type":"result_begin","id","name","size","redactions","note",
//         "supported","copied","skipped":[{"name","reason"}]}
//   <- {"type":"result_chunk","id","seq","data":<base64>}   (repeat, <1 MB each)
//   <- {"type":"result_end","id"}
//   <- {"type":"error","id","message"} on any failure

/// host -> extension is capped at 1 MB/message; 480 KiB raw ~= 640 KB base64.
const RESULT_CHUNK: usize = 480 * 1024;

/// How often the host says "still redacting" while a job is in flight, and how
/// often it checks whether the job is done. Both sides treat silence as death,
/// so this interval must stay well under the extension's inactivity timeout.
const HEARTBEAT_SECS: u64 = 5;
const HEARTBEAT_POLL: std::time::Duration = std::time::Duration::from_millis(250);

fn is_native_launch() -> bool {
    std::env::args().any(|a| {
        a.starts_with("chrome-extension://")
            || a.starts_with("--parent-window")
            || a == "--native-host"
    })
}

fn max_upload_bytes() -> u64 {
    std::env::var("FX_MAX_SIZE_MB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .or_else(|| host_config().get("maxSizeMb").and_then(|v| v.as_u64()))
        .unwrap_or(500)
        * 1024
        * 1024
}

/// Biggest frame we will allocate for.
///
/// The length prefix is attacker-controlled in the sense that any corruption on
/// the pipe lands here first, and `vec![0u8; len]` with a garbage `len` asks the
/// allocator for gigabytes — which aborts the process rather than failing the
/// message. The extension's largest legitimate frame is a 4 MB chunk in base64,
/// around 5.6 MB, so this leaves an order of magnitude of headroom.
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Drop a half-finished upload and its temp file.
///
/// Called when a message fails or panics: whatever bytes arrived for that id are
/// no longer trustworthy, and without this every crash leaves a file behind in
/// the temp directory.
fn discard_upload(
    uploads: &mut std::collections::HashMap<String, HostUpload>,
    id: &serde_json::Value,
) {
    if let Some(key) = id.as_str() {
        if let Some(up) = uploads.remove(key) {
            let _ = fs::remove_file(&up.path_in);
            hlog!(LOG_DEBUG, "discarded partial upload {} ({})", key, up.path_in.display());
        }
    }
}

/// Resolve a possibly-relative path against the executable's directory, since
/// Chrome launches the host with an unpredictable working directory.
fn resolve_near_exe(p: &str) -> PathBuf {
    let path = PathBuf::from(p);
    if path.is_absolute() {
        return path;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join(path);
        }
    }
    path
}

/// Largest prompt `scan_text` accepts. Well above any real prompt (a pasted
/// document included) and well under MAX_FRAME_BYTES, so an oversized one is
/// refused with a reason rather than desynchronising the pipe.
const MAX_TEXT_BYTES: usize = 16 * 1024 * 1024;

struct CachedDetectors {
    path: PathBuf,
    modified: Option<std::time::SystemTime>,
    detectors: Arc<text_scan::TextDetectors>,
}

static TEXT_DETECTORS: Mutex<Option<CachedDetectors>> = Mutex::new(None);

/// The compiled prompt detectors, built once per host process and rebuilt when
/// patterns.json changes on disk.
///
/// Compiling ~30 regexes is a few milliseconds; doing it on every keystroke
/// pause would be waste, and the extension keeps one host process alive for
/// all of its prompt scans.
fn text_detectors(path: &Path) -> Result<Arc<text_scan::TextDetectors>> {
    let modified = fs::metadata(path).and_then(|m| m.modified()).ok();

    // A panic elsewhere (inside catch_unwind) can poison the lock; the cache
    // itself is still sound, so carry on with it.
    let mut guard = TEXT_DETECTORS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = guard.as_ref() {
        if c.path == path && modified.is_some() && c.modified == modified {
            return Ok(c.detectors.clone());
        }
    }

    let src = fs::read_to_string(path)
        .with_context(|| format!("read patterns from {}", path.display()))?;
    let detectors = text_scan::TextDetectors::from_json_str(&src)
        .map_err(|e| anyhow::anyhow!("{}: {}", path.display(), e))?;

    for s in &detectors.skipped {
        hlog!(LOG_WARN, "prompt detector skipped — {}", s);
    }
    hlog!(LOG_INFO, "loaded {} prompt detector(s) from {}", detectors.len(), path.display());

    let detectors = Arc::new(detectors);
    *guard = Some(CachedDetectors { path: path.to_path_buf(), modified, detectors: detectors.clone() });
    Ok(detectors)
}

static DETECTOR_CONFIG: OnceLock<detector::DetectorConfig> = OnceLock::new();
static ENTITY_DETECTOR: OnceLock<Box<dyn detector::EntityDetector>> = OnceLock::new();

fn detector_config() -> &'static detector::DetectorConfig {
    DETECTOR_CONFIG.get_or_init(|| {
        detector::DetectorConfig::from_sources(host_config().get("detector"), |k| std::env::var(k).ok())
    })
}

/// Initialize the configured detector once per host process. The existing
/// llm settings and environment overrides apply when that engine is selected.
fn entity_detector() -> &'static dyn detector::EntityDetector {
    ENTITY_DETECTOR.get_or_init(|| {
        let config = detector_config();
        detector::build_detector(
            config.engine,
            || Box::new(detector::BoundedDetector::new(
                Arc::new(ner::NerDetector::new(config.ner.clone())),
                config.ner.timeout_ms,
                config.ner.max_input_chars,
            )),
            || context::ContextDetector::new(config.context.clone(), Box::new(context::LocalMiniLm)),
            configured_llm,
        )
    }).as_ref()
}

fn configured_llm() -> (bool, Box<dyn detector::EntityDetector>) {
    let mut cfg = llm::LlmConfig::from_sources(host_config().get("llm"), |k| std::env::var(k).ok());
    cfg.prompt_path = resolve_near_exe(&cfg.prompt_path).to_string_lossy().into_owned();
    if cfg.enabled {
        hlog!(
            LOG_INFO,
            "llm detection on — model {} at {}{}, timeout {}ms, prompt {}{}",
            cfg.model,
            cfg.endpoint,
            if cfg.fallbacks.is_empty() {
                String::new()
            } else {
                format!(
                    ", fallback {}",
                    cfg.fallbacks.iter().map(|t| format!("{} ({})", t.endpoint, t.model)).collect::<Vec<_>>().join(" then ")
                )
            },
            cfg.timeout_ms,
            cfg.prompt_path,
            if Path::new(&cfg.prompt_path).is_file() { "" } else { " (missing: using the built-in prompt)" }
        );
    } else if detector_config().engine == detector::Engine::Llm {
        hlog!(LOG_INFO, "llm detection off — prompts are scanned with regex detectors only");
    } else {
        hlog!(LOG_INFO, "llm escalation off via llm.enabled");
    }
    (cfg.enabled, Box::new(llm::LlmDetector::new(cfg)))
}

static MISSING_MODELS: OnceLock<Vec<&'static str>> = OnceLock::new();

/// Local model tiers the configured engine expects but cannot find on disk:
/// "gliner" (Tier 1 NER, tiered and ner) and "minilm" (Tier 2 context,
/// tiered with detector.context.enabled). Checked once per host process with
/// cheap file checks, and logged as a warning, because a missing model
/// otherwise only shows up as a `down` status on every prompt.
fn missing_models() -> &'static [&'static str] {
    MISSING_MODELS.get_or_init(|| {
        let config = detector_config();
        let engine = config.engine;
        let mut missing = Vec::new();
        if matches!(engine, detector::Engine::Tiered | detector::Engine::Ner) {
            let dir = resolve_near_exe(&config.ner.model_dir);
            let files = ner::missing_model_files(&dir);
            if !files.is_empty() {
                hlog!(
                    LOG_WARN,
                    "{} engine started WITHOUT the GLiNER model: missing {} in {} — Tier 1 NER reports down, so prompts an AI policy enforces are blocked until it is present. Place model_uint8.onnx, tokenizer.json and gliner_config.json there (the default installer build ships them).",
                    engine.as_str(), files.join(", "), dir.display()
                );
                missing.push("gliner");
            }
        }
        if engine == detector::Engine::Tiered && config.context.enabled {
            if let Err(e) = context::local_minilm_snapshot() {
                hlog!(
                    LOG_WARN,
                    "tiered engine started WITHOUT the MiniLM model — Tier 2 context scoring reports down, so prompts an AI policy enforces are blocked: {:#}. Place .fastembed_cache\\models--Qdrant--all-MiniLM-L6-v2-onnx beside the exe (the default installer build ships it).",
                    e
                );
                missing.push("minilm");
            }
        }
        if missing.is_empty() && engine != detector::Engine::Llm && engine != detector::Engine::Regex {
            hlog!(LOG_INFO, "{} engine: local models found", engine.as_str());
        }
        missing
    })
}

static HASH_SALT: OnceLock<String> = OnceLock::new();

/// The salt for `replace` tokens, highest precedence first:
///   1. AIDLP_HASH_SALT in the environment
///   2. "hashSalt" in aidlp-host.json (how a fleet shares one salt)
///   3. a random salt generated once and kept in %LOCALAPPDATA%\AIDLP\hash-salt
///
/// It must be STABLE: the same value has to get the same token in every
/// prompt of a conversation, across browser restarts. A fresh salt per process
/// would give the model a different placeholder for the same person each time.
/// It must also exist: an unsalted six-hex digest of an email address is
/// reversible by hashing a list of candidates.
fn host_hash_salt() -> &'static str {
    HASH_SALT.get_or_init(|| {
        if let Ok(s) = std::env::var("AIDLP_HASH_SALT") {
            if !s.trim().is_empty() {
                return s;
            }
        }
        if let Some(s) = host_config().get("hashSalt").and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                return s.to_string();
            }
        }
        match persisted_hash_salt() {
            Ok(s) => s,
            Err(e) => {
                hlog!(
                    LOG_WARN,
                    "could not keep a hash salt on disk ({:#}) — using one for this process only, \
                     so replace tokens will change when the browser restarts",
                    e
                );
                text_scan::random_hex(32)
            }
        }
    })
}

fn persisted_hash_salt() -> Result<String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))
        .ok_or_else(|| anyhow::anyhow!("neither LOCALAPPDATA nor HOME is set"))?;
    let dir = base.join("AIDLP");
    let path = dir.join("hash-salt");

    if let Ok(existing) = fs::read_to_string(&path) {
        let existing = existing.trim();
        if existing.len() >= 32 {
            return Ok(existing.to_string());
        }
    }

    fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    let salt = text_scan::random_hex(32);
    fs::write(&path, &salt).with_context(|| format!("write {}", path.display()))?;
    hlog!(LOG_INFO, "generated a new replace-token salt at {}", path.display());
    Ok(salt)
}

struct HostUpload {
    file: fs::File,
    path_in: PathBuf,
    name: String,
    mode: RedactMode,
    include_keywords: bool,
    patterns_file: String,
    image_protection: bool,
    /// The extension's policy set: filters which detectors redact a document,
    /// and governs an image job. Both branches added this field.
    policies: Option<serde_json::Value>,
    on_unsupported: OnUnsupported,
    archive_unsupported: ArchiveUnsupported,
    written: u64,
}

fn run_native_host() -> Result<()> {
    init_host_log();
    install_host_panic_hook();

    let max_bytes = max_upload_bytes();
    hlog!(
        LOG_INFO,
        "host started — pid {}, cap {} MB, exe {}",
        std::process::id(),
        max_bytes / (1024 * 1024),
        std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "?".into())
    );
    if let Some(p) = host_log_path() {
        hlog!(LOG_INFO, "logging to {}", p.display());
    }
    hlog!(LOG_INFO, "detector engine {}", detector_config().engine.as_str());
    // Warn now, not on the first prompt, when the engine's models are absent.
    missing_models();
    // Load the local models now, off the message loop, so the first prompt
    // does not wait for a cold model load. A prompt that arrives before it
    // finishes waits for it, and gets a timeout, not an unscanned pass, if the
    // load takes longer than detector::MODEL_LOAD_TIMEOUT.
    if let Err(e) = std::thread::Builder::new()
        .name("aidlp-warm".into())
        .spawn(|| {
            let started = std::time::Instant::now();
            entity_detector().warm();
            hlog!(LOG_INFO, "detector models warmed in {}ms", started.elapsed().as_millis());
        })
    {
        hlog!(LOG_WARN, "could not start the model warm-up thread: {}", e);
    }

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    let mut uploads: std::collections::HashMap<String, HostUpload> =
        std::collections::HashMap::new();

    loop {
        let msg = match host_read_message(&mut reader) {
            Ok(Some(v)) => v,
            Ok(None) => {
                hlog!(LOG_INFO, "stdin closed — the browser disconnected");
                break;
            }
            Err(e) => {
                hlog!(LOG_ERROR, "framing error, giving up on the pipe: {:#}", e);
                break;
            }
        };

        let id = msg.get("id").cloned().unwrap_or(serde_json::Value::Null);
        let kind = msg
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("?")
            .to_string();

        // Every message is handled inside catch_unwind.
        //
        // The document parsers this host leans on — PDF, OOXML, zip — panic on
        // malformed or truncated input rather than returning an error, and a
        // panic that escapes here kills the process. The user sees "the exe
        // crashed" and loses every queued job, when the honest outcome is that
        // ONE file could not be handled. Turning it into an error message keeps
        // the host alive and lets the extension's onUnscannable policy decide.
        //
        // Requires panic=unwind; see the release profile in Cargo.toml.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            host_handle(&msg, &max_bytes, &mut uploads, &mut writer)
        }));

        let failure = match outcome {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(format!("{e:#}")),
            // The hook has already written the panic and its location.
            Err(_) => Some(format!(
                "the host hit an internal error handling '{}' — see the log for the panic",
                kind
            )),
        };

        if let Some(why) = failure {
            hlog!(LOG_ERROR, "{} id={} failed: {}", kind, id, why);
            discard_upload(&mut uploads, &id);
            let _ = host_write_message(
                &mut writer,
                &serde_json::json!({"type":"error","id":id,"message": why}),
            );
        }
    }

    // Anything still in flight when the pipe closed has a temp file to clean up.
    for (_, up) in uploads.drain() {
        let _ = fs::remove_file(&up.path_in);
    }
    hlog!(LOG_INFO, "host exiting");
    Ok(())
}

fn host_handle(
    msg: &serde_json::Value,
    max_bytes: &u64,
    uploads: &mut std::collections::HashMap<String, HostUpload>,
    out: &mut impl Write,
) -> Result<()> {
    let kind = msg.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let id = msg.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let id_key = id.as_str().unwrap_or("").to_string();

    match kind {
        "config" => host_write_message(
            out,
            &serde_json::json!({
                "type": "config",
                "id": id,
                "maxSizeBytes": *max_bytes,
                "modes": ["mask", "label", "hash", "remove"],
                // What this build can do. An extension talking to an older exe
                // finds "scan_text" missing here instead of discovering it as
                // an "unknown type" error on the first prompt.
                "capabilities": ["sanitize", "scan_text", "image_ocr_v1"],
                "maxTextBytes": MAX_TEXT_BYTES,
                "engine": detector_config().engine.as_str(),
                // Local model tiers the engine expects but could not find.
                "missingModels": missing_models(),
            }),
        ),

        // Prompt text, scanned on the machine. The same answer /api/text gave,
        // so the extension's policy engine and composer edits are unchanged.
        //
        // -> {type:'scan_text', id, text, tool?, event?, policies?, patternsFile?}
        // <- {type:'scan_text', id, success, danger, removedValues, replacements,
        //     matches, warnings, allowedByPolicy, matchedPatterns?, sanitizedText}
        //
        // `policies` is the set the extension is enforcing (the server's
        // /api/policies list, or its built-in defaults when that is down). With
        // none, every detector is unmapped and every hit is removed.
        //
        // NOTHING about the prompt is logged except counts: a DLP host that
        // writes prompts and matched values to a log file has become the leak.
        "scan_text" => {
            let text = msg
                .get("text")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("scan_text needs a \"text\" string"))?;
            if text.len() > MAX_TEXT_BYTES {
                bail!(
                    "prompt is {} bytes, over the {}-byte text cap",
                    text.len(),
                    MAX_TEXT_BYTES
                );
            }
            let patterns_file = msg
                .get("patternsFile")
                .and_then(|v| v.as_str())
                .unwrap_or("patterns.json");

            let started = std::time::Instant::now();
            let detectors = text_detectors(&resolve_near_exe(patterns_file))?;
            let policies = text_scan::PolicyIndex::from_json(msg.get("policies"));
            let detection = entity_detector().scan_prompt(text, &policies);
            let llm = detection.entities;
            let outcome = text_scan::scan_with_llm(text, &detectors, &policies, host_hash_salt(), &llm);

            let field = |k: &str| msg.get(k).and_then(|v| v.as_str()).unwrap_or("?");
            hlog!(
                LOG_INFO,
                "scan_text id={} tool={} event={} chars={} policies={} danger={} blocked={} removed={} replaced={} warned={} allowed={} llm={} llmMs={} llmHits={} llmDropped={} in {}ms",
                id, field("tool"), field("event"), text.chars().count(), policies.len(),
                outcome.danger, outcome.blocked, outcome.removed, outcome.replaced, outcome.warned,
                outcome.allowed, llm.status.as_str(), llm.latency_ms, outcome.llm_hits,
                outcome.llm_dropped, started.elapsed().as_millis()
            );
            if let Some(why) = &llm.error {
                // Transport reasons only (refused, timeout, bad JSON position).
                hlog!(LOG_WARN, "scan_text id={} llm {}: {}", id, llm.status.as_str(), why);
            }

            let mut reply = outcome.json;
            if let Some(report) = detection.context {
                report.add_to_reply(&mut reply, &detector_config().context, &policies);
            }
            reply["type"] = serde_json::json!("scan_text");
            reply["engine"] = serde_json::json!(detector_config().engine.as_str());
            let missing = missing_models();
            if !missing.is_empty() {
                // Rides on `llm` so the extension keeps it with the history
                // entry and the console can show a degraded-models note.
                reply["missingModels"] = serde_json::json!(missing);
                if reply["llm"].is_object() {
                    reply["llm"]["missingModels"] = serde_json::json!(missing);
                }
            }
            reply["id"] = id;
            host_write_message(out, &reply)
        }

        "upload_begin" => {
            let name = msg
                .get("name")
                .and_then(|v| v.as_str())
                .map(sanitize_component)
                .unwrap_or_else(|| "upload.bin".to_string());
            let size = msg.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            if size > *max_bytes {
                return host_write_message(
                    out,
                    &serde_json::json!({"type":"error","id":id,
                        "message":"file exceeds cap","maxSizeBytes":*max_bytes}),
                );
            }
            let mode = parse_mode(msg.get("mode").and_then(|v| v.as_str()).unwrap_or("mask"));
            let include_keywords = msg
                .get("includeKeywords")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let patterns_file = msg
                .get("patternsFile")
                .and_then(|v| v.as_str())
                .unwrap_or("patterns.json")
                .to_string();

            let on_unsupported = match msg
                .get("onUnsupported")
                .and_then(|v| v.as_str())
                .unwrap_or("fail")
            {
                "copy" => OnUnsupported::Copy,
                "skip" => OnUnsupported::Skip,
                _ => OnUnsupported::Fail,
            };

            // Defaults to skip, unlike onUnsupported. An older extension that
            // does not send the field gets the behaviour that keeps cleaning
            // the rest of the archive, which is what makes this fix reach
            // installs that are not updated in step with the host.
            let archive_unsupported = match msg
                .get("archiveUnsupported")
                .and_then(|v| v.as_str())
                .unwrap_or("skip")
            {
                "fail" => ArchiveUnsupported::Fail,
                _ => ArchiveUnsupported::Skip,
            };

            // Preserve the original extension so sanitize_path can route by
            // type (.txt -> text, .docx -> office). Without it the temp file
            // has no extension and every file falls into the fail-closed branch.
            let in_ext = std::path::Path::new(&name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("");
            let in_stem = format!("aidlp_in_{}", uuid_simple());
            let path_in = std::env::temp_dir().join(if in_ext.is_empty() {
                in_stem
            } else {
                format!("{}.{}", in_stem, in_ext)
            });
            let file = fs::File::create(&path_in)
                .with_context(|| format!("create temp input {}", path_in.display()))?;

            hlog!(
                LOG_INFO,
                "upload_begin id={} name={:?} size={} mode={} keywords={} onUnsupported={:?} archiveUnsupported={:?} -> {}",
                id, name, size, mode_str(mode), include_keywords,
                msg.get("onUnsupported").and_then(|v| v.as_str()).unwrap_or("fail"),
                msg.get("archiveUnsupported").and_then(|v| v.as_str()).unwrap_or("skip"),
                path_in.display()
            );

            let policies = msg.get("policies").cloned();

            uploads.insert(
                id_key,
                HostUpload {
                    file,
                    path_in,
                    name,
                    mode,
                    include_keywords,
                    patterns_file,
                    image_protection: msg["imageProtection"].as_bool().unwrap_or(false),
                    on_unsupported,
                    archive_unsupported,
                    policies,
                    written: 0,
                },
            );
            host_write_message(out, &serde_json::json!({"type":"upload_ready","id":id}))
        }

        "upload_chunk" => {
            let data = msg
                .get("data")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing chunk data"))?;
            let bytes = b64_decode(data)?;
            let up = uploads
                .get_mut(&id_key)
                .ok_or_else(|| anyhow::anyhow!("unknown upload id"))?;
            up.written += bytes.len() as u64;
            if up.written > *max_bytes {
                let path = up.path_in.clone();
                uploads.remove(&id_key);
                let _ = fs::remove_file(&path);
                bail!("file exceeds cap");
            }
            up.file.write_all(&bytes)?;
            Ok(())
        }

        "upload_end" => {
            let mut up = uploads
                .remove(&id_key)
                .ok_or_else(|| anyhow::anyhow!("unknown upload id"))?;
            up.file.flush()?;
            drop(up.file);

            // Build the pattern set (resolve patterns.json next to the exe).
            let patterns_path = resolve_near_exe(&up.patterns_file);
            let ps = PatternSet::from_json(&patterns_path.to_string_lossy(), None).with_context(
                || format!("load patterns from {}", patterns_path.display()),
            )?;
            if ps.is_empty() {
                let _ = fs::remove_file(&up.path_in);
                bail!("no usable patterns in {}", patterns_path.display());
            }

            let policy_index = up
                .policies
                .as_ref()
                .map(|p| text_scan::PolicyIndex::from_json(Some(p)));
            let ps_filtered = policy_index
                .as_ref()
                .filter(|pi| pi.len() > 0)
                .map(|pi| ps.filter_by_policies(pi));
            let ps_ref = ps_filtered.as_ref().unwrap_or(&ps);

            hlog!(
                LOG_INFO,
                "upload_end id={} name={:?} bytes={} patterns={}",
                id, up.name, up.written, patterns_path.display()
            );

            let path_out = std::env::temp_dir().join(format!("aidlp_out_{}", uuid_simple()));

            // Redaction runs on its own thread so this one can keep the pipe
            // warm while it works.
            //
            // A big PDF takes minutes, and for all of that time the old code
            // sent nothing at all. A silent pipe is indistinguishable from a
            // hung host, so the extension timed the job out and the finished
            // result arrived to a caller that had already given up. The
            // heartbeat is what makes "still working" observable.
            let (path_in, mode, keywords, unsupported, archive_unsupported) = (
                &up.path_in, up.mode, up.include_keywords, up.on_unsupported,
                up.archive_unsupported,
            );
            let image_name = &up.name;
            let image_policies = up.policies.as_ref();
            let image_job = up.image_protection || image_scan::is_image(path_in);
            // ps_ref stays the policy-filtered set built above; main's side
            // re-declared it as &ps, which would undo that filtering.
            let out_path = &path_out;
            let outcome = std::thread::scope(|scope| {
                let worker = scope.spawn(move || {
                    if image_job {
                        return image_scan::sanitize(path_in, out_path, image_name, image_policies, &patterns_path);
                    }
                    // caller's policy (default Fail); PDF path still self-verifies
                    sanitize_path(
                        path_in, out_path, ps_ref, mode, '*', keywords, unsupported,
                        archive_unsupported,
                    ).map(|o| (o, None))
                });

                let started = std::time::Instant::now();
                let mut sent = 0u64;
                while !worker.is_finished() {
                    std::thread::sleep(HEARTBEAT_POLL);
                    let elapsed = started.elapsed();
                    let due = elapsed.as_secs() / HEARTBEAT_SECS;
                    if due > sent {
                        sent = due;
                        // A failed write means the extension is gone. Nothing
                        // to do about it here — the result write below reports
                        // the broken pipe properly.
                        let _ = host_write_message(
                            out,
                            &serde_json::json!({
                                "type": "progress",
                                "id": id,
                                "phase": "sanitizing",
                                "elapsedMs": elapsed.as_millis() as u64,
                            }),
                        );
                    }
                }

                // The outer catch_unwind cannot see a panic on another thread,
                // so this is where a malformed-document panic has to be turned
                // back into an ordinary per-file error.
                worker.join().unwrap_or_else(|_| {
                    Err(anyhow::anyhow!("the sanitizer panicked on this file — see aidlp-host.log"))
                })
            });
            let _ = fs::remove_file(&up.path_in);

            let (outcome, image_meta) = match outcome {
                Ok(o) => o,
                Err(e) => {
                    // The refusals are deliberate (an image, a scanned PDF, a
                    // legacy binary) and look identical to a real failure from
                    // the extension's side, so name which one this was.
                    hlog!(LOG_WARN, "sanitize refused id={} name={:?}: {:#}", id, up.name, e);
                    let _ = fs::remove_file(&path_out);
                    return Err(e);
                }
            };

            hlog!(
                LOG_INFO,
                "sanitized id={} name={:?} redactions={} supported={} copied={} note={:?}",
                id, up.name, outcome.redactions, outcome.supported, outcome.copied, outcome.note
            );

            // One line per skipped entry, at WARN: these are the files that
            // left the machine without being inspected, and someone reading
            // this log after the fact needs to find them without reassembling
            // a truncated note field.
            for s in &outcome.skipped {
                hlog!(
                    LOG_WARN,
                    "left as-is id={} archive={:?} entry={:?} reason={:?}",
                    id, up.name, s.name, s.reason
                );
            }

            let result = host_stream_result(out, &id, &up.name, &path_out, &outcome, image_meta.as_ref());
            let _ = fs::remove_file(&path_out);
            result
        }

        other => host_write_message(
            out,
            &serde_json::json!({"type":"error","id":id,
                "message": format!("unknown type: {other}")}),
        ),
    }
}

fn host_stream_result(
    out: &mut impl Write,
    id: &serde_json::Value,
    name: &str,
    path_out: &Path,
    outcome: &SanitizeOutcome,
    image_meta: Option<&serde_json::Value>,
) -> Result<()> {
    use std::io::Read;

    let mut file = fs::File::open(path_out)
        .with_context(|| format!("open result {}", path_out.display()))?;
    let size = file.metadata()?.len();

    host_write_message(
        out,
        &serde_json::json!({
            "image": image_meta,
            "type": "result_begin",
            "id": id,
            "name": name,
            "size": size,
            "redactions": outcome.redactions,
            "note": outcome.note,
            // Whether the format was actually redactable, and whether the
            // original was copied through untouched (the --on-unsupported copy
            // override). A caller that only sees `redactions: 0` cannot tell
            // "clean" from "never inspected", and treating the second as clean
            // is exactly the silent failure this host exists to avoid.
            "supported": outcome.supported,
            "copied": outcome.copied,
            // Archive entries left byte-for-byte alone. Named, not counted:
            // the extension shows this list to whoever is uploading, and the
            // decision they are being asked to make is about these files.
            "skipped": skipped_json(&outcome.skipped),
            "matchedDetectors": outcome.matched_detectors,
            "documentCategory": outcome.document_category,
            "documentConfidence": outcome.document_confidence,
        }),
    )?;

    let mut buf = vec![0u8; RESULT_CHUNK];
    let mut seq: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        host_write_message(
            out,
            &serde_json::json!({
                "type": "result_chunk",
                "id": id,
                "seq": seq,
                "data": b64_encode(&buf[..n]),
            }),
        )?;
        seq += 1;
    }

    hlog!(LOG_INFO, "streamed result id={} bytes={} chunks={}", id, size, seq);
    host_write_message(out, &serde_json::json!({"type":"result_end","id":id}))
}

// ---- native-messaging framing ---------------------------------------------

fn host_read_message(r: &mut impl std::io::Read) -> Result<Option<serde_json::Value>> {
    let mut len_buf = [0u8; 4];
    if !read_full(r, &mut len_buf)? {
        return Ok(None); // clean EOF between messages
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        bail!(
            "frame of {} bytes exceeds the {}-byte limit — the pipe is out of sync",
            len,
            MAX_FRAME_BYTES
        );
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    let v: serde_json::Value = serde_json::from_slice(&buf)?;
    Ok(Some(v))
}

fn read_full(r: &mut impl std::io::Read, buf: &mut [u8]) -> Result<bool> {
    let mut read = 0;
    while read < buf.len() {
        let n = r.read(&mut buf[read..])?;
        if n == 0 {
            if read == 0 {
                return Ok(false);
            }
            bail!("unexpected EOF mid-frame");
        }
        read += n;
    }
    Ok(true)
}

fn host_write_message(w: &mut impl Write, v: &serde_json::Value) -> Result<()> {
    let data = serde_json::to_vec(v)?;
    let len = data.len() as u32;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(&data)?;
    w.flush()?;
    Ok(())
}

/// Reduce a client-supplied name to a bare, safe filename.
fn sanitize_component(name: &str) -> String {
    let base = name
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty() || base == "." || base == ".." || base.contains('\0') {
        "upload.bin".to_string()
    } else {
        base.to_string()
    }
}

// ---- dependency-free base64 (standard alphabet) ---------------------------

fn b64_encode(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(A[((n >> 18) & 63) as usize] as char);
        out.push(A[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { A[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { A[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn b64_decode(s: &str) -> Result<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        if chunk.is_empty() {
            break;
        }
        let mut n = 0u32;
        let mut pad = 0;
        for (i, &c) in chunk.iter().enumerate() {
            n <<= 6;
            if c == b'=' {
                pad += 1;
            } else {
                n |= val(c).ok_or_else(|| anyhow::anyhow!("invalid base64"))?;
            }
            let _ = i;
        }
        // If a group had fewer than 4 chars (no padding), left-align it.
        for _ in 0..(4 - chunk.len()) {
            n <<= 6;
            pad += 1;
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

// ---- PDF (text-layer redaction, verified-or-refused) -----------------------
//
// Requires the `lopdf` crate. Add to Cargo.toml:
//     lopdf = "0.48"
//
// Approach: rewrite the string operands of text-show operators (Tj, TJ, ', ")
// in every page content stream. Then re-extract the text and re-run detection;
// if ANY sensitive value survives (e.g. split across runs, or a subset/CID
// font we couldn't decode), delete the output and fail closed. Scanned PDFs
// (no text layer) are refused outright.

fn sanitize_pdf_file(
    input: &Path,
    output: &Path,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> Result<SanitizeOutcome> {
    // 1) Scanned / image-only PDFs have no text layer to redact.
    let (text, is_scanned) =
        extract_pdf_text(input).with_context(|| "reading PDF text layer")?;
    if is_scanned {
        bail!(
            "PDF looks scanned / image-only (little or no text layer). Text redaction \
             can't touch pixels, so refusing (fail-closed). This would need OCR-box \
             redaction of the page images."
        );
    }

    let clf = classify_text_for_host(&text);

    // 2) Nothing detected -> the PDF is already clean; copy it through.
    if collect_spans(&text, ps, include_keywords).is_empty() {
        fs::copy(input, output)
            .with_context(|| format!("copy clean PDF to '{}'", output.display()))?;
        return Ok(SanitizeOutcome {
            supported: true,
            copied: false,
            redactions: 0,
            note: "no sensitive values detected in the PDF text layer".to_string(),
            skipped: Vec::new(),
            matched_detectors: Vec::new(),
            document_category: clf.as_ref().map(|(c, _)| c.clone()),
            document_confidence: clf.as_ref().map(|(_, s)| *s),
        });
    }

    // 3) Redact string operands in every page's content stream.
    let mut doc = lopdf::Document::load(input)
        .map_err(|e| anyhow::anyhow!("lopdf could not load PDF: {e}"))?;
    let mut total = 0usize;
    let mut matched_detectors: Vec<String> = Vec::new();

    let pages: Vec<(u32, (u32, u16))> = doc.get_pages().into_iter().collect();
    for (_num, page_id) in pages {
        let content_bytes = doc.get_page_content(page_id);
        let mut content = match lopdf::content::Content::decode(&content_bytes) {
            Ok(c) => c,
            Err(_) => continue,
        };

        let mut changed = false;
        for op in &mut content.operations {
            match op.operator.as_str() {
                // Show-text operators whose operand(s) include a literal string.
                "Tj" | "'" | "\"" => {
                    for obj in &mut op.operands {
                        if let lopdf::Object::String(bytes, _fmt) = obj {
                            let (nb, n, dets) =
                                redact_pdf_bytes(bytes, ps, mode, mask_char, include_keywords);
                            if n > 0 {
                                *bytes = nb;
                                total += n;
                                push_unique_detectors(&mut matched_detectors, &dets);
                                changed = true;
                            }
                        }
                    }
                }
                // Array form: [(str) num (str) ...] TJ
                "TJ" => {
                    for obj in &mut op.operands {
                        if let lopdf::Object::Array(arr) = obj {
                            for el in arr.iter_mut() {
                                if let lopdf::Object::String(bytes, _fmt) = el {
                                    let (nb, n, dets) = redact_pdf_bytes(
                                        bytes, ps, mode, mask_char, include_keywords,
                                    );
                                    if n > 0 {
                                        *bytes = nb;
                                        total += n;
                                        push_unique_detectors(&mut matched_detectors, &dets);
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if changed {
            let encoded = content
                .encode()
                .map_err(|e| anyhow::anyhow!("re-encode content stream: {e}"))?;
            doc.change_page_content(page_id, encoded)
                .map_err(|e| anyhow::anyhow!("write content stream: {e}"))?;
        }
    }

    doc.save(output)
        .map_err(|e| anyhow::anyhow!("save redacted PDF: {e}"))?;

    // 4) Verify: re-extract and re-detect. Any survivor => fail closed.
    let (vtext, _) = extract_pdf_text(output).unwrap_or_default();
    let remaining = collect_spans(&vtext, ps, include_keywords);
    if !remaining.is_empty() {
        let _ = fs::remove_file(output);
        bail!(
            "PDF redaction incomplete: {} sensitive value(s) still detectable after \
             redaction (likely text split across show-text operators, or a subset/CID \
             font). Refusing so no uncleaned PDF is produced.",
            remaining.len()
        );
    }

    Ok(SanitizeOutcome {
        supported: true,
        copied: false,
        redactions: total,
        note: "PDF text-layer redaction verified by re-scan. Note: values split across \
               text-show operators or in subset/CID fonts force a refusal rather than a \
               partial clean."
            .to_string(),
        skipped: Vec::new(),
        matched_detectors,
        document_category: clf.as_ref().map(|(c, _)| c.clone()),
        document_confidence: clf.as_ref().map(|(_, s)| *s),
    })
}

/// Redact a PDF literal string. PDF simple-font strings are byte-per-glyph; we
/// decode Latin-1 (byte == char for ASCII, which covers emails/PAN/GSTIN/IBAN),
/// redact, then re-encode. Non-Latin-1 output (shouldn't occur from ASCII
/// redaction) degrades to '?'.
fn redact_pdf_bytes(
    bytes: &[u8],
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
) -> (Vec<u8>, usize, Vec<String>) {
    let s: String = bytes.iter().map(|&b| b as char).collect();
    let (clean, n, dets) = sanitize_text_with_detectors(&s, ps, mode, mask_char, include_keywords);
    if n == 0 {
        return (bytes.to_vec(), 0, Vec::new());
    }
    let out: Vec<u8> = clean
        .chars()
        .map(|c| {
            let u = c as u32;
            if u <= 0xFF {
                u as u8
            } else {
                b'?'
            }
        })
        .collect();
    (out, n, dets)
}

// ---- Generic ZIP (recurse into entries) ------------------------------------
//
// Each entry is sanitized by its own extension: text in memory, office / nested
// zip / pdf via a temp round-trip through sanitize_path.
//
// Entries that can't be handled follow --archive-unsupported. The default,
// Skip, writes the entry back byte-for-byte, redacts everything else, and
// names it in `skipped` so the caller can show what was left alone. Fail
// refuses the whole archive instead — see ArchiveUnsupported for why that is
// not the safer choice it looks like.

fn sanitize_zip_file(
    input: &Path,
    output: &Path,
    ps: &PatternSet,
    mode: RedactMode,
    mask_char: char,
    include_keywords: bool,
    archive_unsupported: ArchiveUnsupported,
) -> Result<SanitizeOutcome> {
    let in_file =
        fs::File::open(input).with_context(|| format!("open '{}'", input.display()))?;
    let mut archive = zip::ZipArchive::new(in_file)
        .with_context(|| format!("'{}' is not a valid zip", input.display()))?;

    let out_file =
        fs::File::create(output).with_context(|| format!("create '{}'", output.display()))?;
    let mut writer = zip::write::ZipWriter::new(out_file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    let mut total = 0usize;
    let mut passed_through: Vec<SkippedEntry> = Vec::new();
    let mut matched_detectors: Vec<String> = Vec::new();
    let mut remaining_budget = MAX_ZIP_TOTAL_BYTES;

    for i in 0..archive.len() {
        let (name, is_dir, buf) = {
            let mut entry = archive
                .by_index(i)
                .with_context(|| format!("read zip entry {}", i))?;
            let name = entry
                .name()
                .with_context(|| format!("invalid zip entry name at index {}", i))?
                .into_owned();
            if name.ends_with('/') {
                (name, true, Vec::new())
            } else {
                let b = read_zip_entry_capped(
                    &mut entry,
                    &name,
                    MAX_ZIP_ENTRY_BYTES,
                    &mut remaining_budget,
                )?;
                (name, false, b)
            }
        };

        if is_dir {
            writer.add_directory(name, options).ok();
            continue;
        }

        let ext = Path::new(&name)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_lowercase())
            .unwrap_or_default();

        // Nested containers are detected by extension (their bytes are binary).
        let is_nested = matches!(
            ext.as_str(),
            "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "odt" | "ods" | "odp"
                | "pdf" | "zip"
        );
        // Everything else is classified by content, not extension, so dotfiles
        // and extensionless text (.gitignore, .env, Dockerfile, LICENSE, source
        // code, ...) are correctly treated as text instead of "unknown".
        let is_text = !is_nested && looks_like_text(&buf);

        if is_text {
            let s = String::from_utf8_lossy(&buf);
            let (clean, n, dets) = sanitize_text_with_detectors(&s, ps, mode, mask_char, include_keywords);
            total += n;
            push_unique_detectors(&mut matched_detectors, &dets);
            writer.start_file(name, options)?;
            writer.write_all(clean.as_bytes())?;
        } else if is_nested {
            // Round-trip through a temp file so sanitize_path can handle it.
            let stem = uuid_simple();
            let tin = std::env::temp_dir().join(format!("aidlp_zin_{}.{}", stem, ext));
            let tout = std::env::temp_dir().join(format!("aidlp_zout_{}.{}", stem, ext));
            fs::write(&tin, &buf)?;
            let res = sanitize_path(
                &tin, &tout, ps, mode, mask_char, include_keywords,
                // A nested container that turns out to be unreadable is an
                // entry we could not scan, so it follows the archive policy
                // too rather than the whole-file one.
                OnUnsupported::Fail,
                archive_unsupported,
            );
            let _ = fs::remove_file(&tin);
            match res {
                Ok(o) => {
                    total += o.redactions;
                    push_unique_detectors(&mut matched_detectors, &o.matched_detectors);
                    let data = fs::read(&tout).with_context(|| "read sanitized zip entry")?;
                    let _ = fs::remove_file(&tout);
                    writer.start_file(&name, options)?;
                    writer.write_all(&data)?;
                    // A nested zip reports its own skips; re-label them with
                    // the path they actually live at so the extension can show
                    // "outer.zip -> inner.zip -> logo.png" rather than a bare
                    // "logo.png" that appears in no listing of this archive.
                    for s in o.skipped {
                        passed_through.push(SkippedEntry {
                            name: format!("{} -> {}", name, s.name),
                            reason: s.reason,
                        });
                    }
                }
                Err(e) => {
                    let _ = fs::remove_file(&tout);
                    match archive_unsupported {
                        ArchiveUnsupported::Fail => {
                            return Err(e.context(format!("zip entry '{}'", name)));
                        }
                        ArchiveUnsupported::Skip => {
                            // Keep the original bytes: the alternative is
                            // losing the entry, and an archive that silently
                            // drops files is worse than one that names what it
                            // could not clean.
                            writer.start_file(&name, options)?;
                            writer.write_all(&buf)?;
                            passed_through.push(SkippedEntry {
                                name,
                                reason: format!("could not be read: {}", root_cause(&e)),
                            });
                        }
                    }
                }
            }
        } else {
            match archive_unsupported {
                ArchiveUnsupported::Fail => bail!(
                    "zip entry '{}' is binary/unrecognized and can't be sanitized. \
                     Refusing the archive (fail-closed). Allow unscannable entries \
                     to be skipped (--archive-unsupported skip) to clean the rest \
                     of the archive and keep this entry as-is.",
                    name
                ),
                ArchiveUnsupported::Skip => {
                    writer.start_file(&name, options)?;
                    writer.write_all(&buf)?;
                    passed_through.push(SkippedEntry {
                        name,
                        reason: if ext.is_empty() {
                            "binary or unrecognized content".to_string()
                        } else {
                            format!("'.{}' has no text the scanner can read", ext)
                        },
                    });
                }
            }
        }
    }

    writer.finish()?;

    let note = if passed_through.is_empty() {
        String::new()
    } else {
        format!(
            "{} entr{} left as-is (NOT redacted): {}",
            passed_through.len(),
            if passed_through.len() == 1 { "y" } else { "ies" },
            passed_through
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    };

    Ok(SanitizeOutcome {
        supported: true,
        copied: false,
        redactions: total,
        note,
        skipped: passed_through,
        matched_detectors,
        document_category: None,
        document_confidence: None,
    })
}

/// The innermost message of an error chain — what actually went wrong, without
/// the "zip entry 'x': reading 'y': ..." scaffolding wrapped around it.
fn root_cause(e: &anyhow::Error) -> String {
    e.chain().last().map(|c| c.to_string()).unwrap_or_else(|| e.to_string())
}

// ---------------------------------------------------------------------------
// Office redaction tests
//
// These exist because the redactor used to run over raw OOXML and produced
// workbooks Excel refused to open. Every case below is one of the ways that
// happened, so a regression shows up here rather than in someone's file.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod office_tests {
    use super::*;

    /// A cut-down pattern set built around the two entries that caused the
    /// corruption: both `Postal code` and the IIN pattern match any six digits,
    /// which is what a theme file is full of.
    fn patterns() -> PatternSet {
        let raw = [
            ("Postal code", "Postal", r"\b(\d{3}\s?\d{3})\b"),
            ("Credit card num", "CreditCard", r"\b\d{13,19}\b"),
            ("PAN", "PAN", r"\b([A-Z]{3}[CPHFATBLJG][A-Z]\d{4}[A-Z])\b"),
        ];
        let patterns: Vec<RegexPattern> = raw
            .iter()
            .map(|(l, d, p)| RegexPattern {
                label: l.to_string(),
                detector: d.to_string(),
                re: Regex::new(p).unwrap(),
                value_group: false,
                validator: None,
                min_entropy: None,
                opt_in: false,
            })
            .collect();
        let set = RegexSet::new(patterns.iter().map(|p| p.re.as_str())).unwrap();
        PatternSet { set, patterns, keyword_patterns: Vec::new() }
    }

    fn text(xml: &str) -> (String, usize) {
        redact_xml_text_nodes(xml, &patterns(), RedactMode::Mask, '*', false)
    }

    fn sheet(xml: &str) -> (String, usize) {
        redact_worksheet_xml(xml, &patterns(), RedactMode::Mask, '*', false)
    }

    // The original bug, exactly: xl/theme/theme1.xml carries values like
    // val="105000", the redactor rewrote them to val="******", and Excel then
    // reported the whole workbook as corrupt.
    #[test]
    fn markup_is_never_rewritten() {
        let xml = r#"<a:satMod val="105000"/><a:shade val="100000"/>"#;
        assert_eq!(text(xml), (xml.to_string(), 0));
    }

    #[test]
    fn comments_and_processing_instructions_are_left_alone() {
        let xml = r#"<?xml version="1.0"?><!-- 105000 --><a/>"#;
        assert_eq!(text(xml), (xml.to_string(), 0));
    }

    #[test]
    fn character_data_is_still_redacted() {
        let (out, n) = text("<si><t>ABCPE1234F</t></si>");
        assert_eq!(out, "<si><t>**********</t></si>");
        assert_eq!(n, 1);
    }

    #[test]
    fn cdata_payload_is_redacted_but_its_delimiters_are_not() {
        let (out, n) = text("<t><![CDATA[ABCPE1234F]]></t>");
        assert_eq!(out, "<t><![CDATA[**********]]></t>");
        assert_eq!(n, 1);
    }

    // <v> under t="s" is an INDEX into sharedStrings, not the string. Masking
    // it corrupts the sheet and hides nothing, because the text itself is
    // redacted in xl/sharedStrings.xml where it actually lives.
    #[test]
    fn shared_string_index_is_untouched() {
        let xml = r#"<c r="A2" t="s"><v>100234</v></c>"#;
        assert_eq!(sheet(xml), (xml.to_string(), 0));
    }

    #[test]
    fn ordinary_numbers_are_untouched() {
        let xml = r#"<c r="C2"><v>42</v></c>"#;
        assert_eq!(sheet(xml), (xml.to_string(), 0));
    }

    // A masked number is not a number, so the cell has to change type or Excel
    // rejects the sheet it sits in.
    #[test]
    fn numeric_pii_is_retyped_as_an_inline_string() {
        let (out, n) = sheet(r#"<c r="B2" s="3"><v>4532015112830366</v></c>"#);
        assert_eq!(
            out,
            r#"<c r="B2" s="3" t="inlineStr"><is><t>****************</t></is></c>"#
        );
        assert_eq!(n, 1);
    }

    #[test]
    fn an_existing_type_is_replaced_not_duplicated() {
        let (out, _) = sheet(r#"<c r="B2" t="n"><v>4532015112830366</v></c>"#);
        assert_eq!(out.matches("t=\"").count(), 1, "{}", out);
        assert!(out.contains(r#"t="inlineStr""#), "{}", out);
    }

    // Leaving <f> behind would let Excel recalculate the value just removed.
    #[test]
    fn a_redacted_formula_loses_its_formula() {
        let (out, _) = sheet(r#"<c r="E2"><f>A1</f><v>4532015112830366</v></c>"#);
        assert!(!out.contains("<f>"), "{}", out);
    }

    #[test]
    fn inline_strings_are_redacted_in_place() {
        let (out, n) = sheet(r#"<c r="D2" t="inlineStr"><is><t>ABCPE1234F</t></is></c>"#);
        assert_eq!(out, r#"<c r="D2" t="inlineStr"><is><t>**********</t></is></c>"#);
        assert_eq!(n, 1);
    }

    #[test]
    fn col_elements_are_not_mistaken_for_cells() {
        let xml = r#"<cols><col min="1" max="1" width="100234"/></cols>"#;
        assert_eq!(sheet(xml), (xml.to_string(), 0));
    }

    #[test]
    fn empty_cells_survive() {
        let xml = r#"<c r="A1" s="2"/><c r="B1"><v>42</v></c>"#;
        assert_eq!(sheet(xml), (xml.to_string(), 0));
    }

    #[test]
    fn structural_parts_are_skipped_entirely() {
        for name in [
            "xl/theme/theme1.xml",
            "xl/styles.xml",
            "xl/workbook.xml",
            "xl/calcChain.xml",
            "docProps/app.xml",
            "xl/_rels/workbook.xml.rels",
            "xl/media/image1.png",
        ] {
            assert!(ooxml_part_role(name) == PartRole::Skip, "{}", name);
        }

        assert!(ooxml_part_role("xl/sharedStrings.xml") == PartRole::Text);
        assert!(ooxml_part_role("word/document.xml") == PartRole::Text);
        assert!(ooxml_part_role("docProps/core.xml") == PartRole::Text);
        assert!(ooxml_part_role("content.xml") == PartRole::Text);
        assert!(ooxml_part_role("xl/worksheets/sheet1.xml") == PartRole::Worksheet);
    }

    #[test]
    fn cell_type_defaults_to_numeric() {
        assert_eq!(cell_type(r#"<c r="A1">"#), "n");
        assert_eq!(cell_type(r#"<c r="A1" s="2" t="s">"#), "s");
        // ` s="2"` must not be read as a t attribute.
        assert_eq!(cell_type(r#"<c r="A1" s="2">"#), "n");
    }
}

// ---------------------------------------------------------------------------
// Archive skip-and-report tests
//
// The behaviour these pin down came from a real upload: a zip holding
// spreadsheets and one aidlpLogo.png was refused outright, the extension read
// the refusal as "unscannable", and the default allow-on-unscannable policy
// then sent the ORIGINAL zip. One unreadable logo meant every spreadsheet
// beside it went up with its data intact.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod archive_tests {
    use super::*;
    use std::io::Write as _;

    fn patterns() -> PatternSet {
        let raw = [("PAN", "PAN", r"\b([A-Z]{5}\d{4}[A-Z])\b")];
        let patterns: Vec<RegexPattern> = raw
            .iter()
            .map(|(l, d, p)| RegexPattern {
                label: l.to_string(),
                detector: d.to_string(),
                re: Regex::new(p).unwrap(),
                value_group: false,
                validator: None,
                min_entropy: None,
                opt_in: false,
            })
            .collect();
        let set = RegexSet::new(patterns.iter().map(|p| p.re.as_str())).unwrap();
        PatternSet { set, patterns, keyword_patterns: Vec::new() }
    }

    /// A zip with one text entry holding a PAN and one entry of PNG bytes.
    /// The PNG header is what `looks_like_text` rejects, so this reproduces
    /// the unscannable-entry case without needing a real image.
    fn fixture(dir: &Path) -> PathBuf {
        let path = dir.join(format!("aidlp_test_{}.zip", uuid_simple()));
        let file = fs::File::create(&path).unwrap();
        let mut w = zip::write::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);

        w.start_file("docs/notes.txt", opts).unwrap();
        w.write_all(b"the PAN is ABCDE1234F, keep it safe").unwrap();

        w.start_file("images/aidlpLogo.png", opts).unwrap();
        w.write_all(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0])
            .unwrap();

        w.finish().unwrap();
        path
    }

    fn run(policy: ArchiveUnsupported) -> Result<(SanitizeOutcome, Vec<u8>, PathBuf)> {
        let dir = std::env::temp_dir();
        let input = fixture(&dir);
        let output = dir.join(format!("aidlp_test_out_{}.zip", uuid_simple()));
        let outcome = sanitize_zip_file(
            &input, &output, &patterns(), RedactMode::Mask, '*', false, policy,
        );
        let _ = fs::remove_file(&input);
        match outcome {
            Ok(o) => {
                let bytes = fs::read(&output).unwrap();
                Ok((o, bytes, output))
            }
            Err(e) => {
                let _ = fs::remove_file(&output);
                Err(e)
            }
        }
    }

    fn entry(zip_bytes: &[u8], name: &str) -> Vec<u8> {
        use std::io::Read as _;
        let mut a = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes.to_vec())).unwrap();
        let mut f = a.by_name(name).unwrap();
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).unwrap();
        buf
    }

    // The point of the whole change: the readable entry is still cleaned.
    #[test]
    fn unscannable_entry_does_not_stop_the_rest_being_redacted() {
        let (outcome, bytes, out) = run(ArchiveUnsupported::Skip).unwrap();
        assert_eq!(outcome.redactions, 1, "the PAN in notes.txt should be masked");
        let notes = String::from_utf8(entry(&bytes, "docs/notes.txt")).unwrap();
        assert!(notes.contains("**********"), "{}", notes);
        assert!(!notes.contains("ABCDE1234F"), "{}", notes);
        let _ = fs::remove_file(out);
    }

    // Skipped does not mean dropped: an archive that quietly loses files is
    // worse than one that says which it could not clean.
    #[test]
    fn the_skipped_entry_is_kept_byte_for_byte() {
        let (_, bytes, out) = run(ArchiveUnsupported::Skip).unwrap();
        let png = entry(&bytes, "images/aidlpLogo.png");
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        assert_eq!(png.len(), 12);
        let _ = fs::remove_file(out);
    }

    // Named, not counted — the extension shows this list to the user.
    #[test]
    fn the_skipped_entry_is_reported_by_name_and_reason() {
        let (outcome, _, out) = run(ArchiveUnsupported::Skip).unwrap();
        assert_eq!(outcome.skipped.len(), 1);
        assert_eq!(outcome.skipped[0].name, "images/aidlpLogo.png");
        assert!(
            outcome.skipped[0].reason.contains("png"),
            "reason should name the format: {}",
            outcome.skipped[0].reason
        );
        assert!(outcome.note.contains("images/aidlpLogo.png"), "{}", outcome.note);
        assert!(outcome.note.contains("NOT redacted"), "{}", outcome.note);
        let _ = fs::remove_file(out);
    }

    // `supported` stays true: the archive WAS processed. Reporting it as
    // unsupported is what made the gate fall back to releasing the original.
    #[test]
    fn a_skipping_archive_still_reports_itself_as_scanned() {
        let (outcome, _, out) = run(ArchiveUnsupported::Skip).unwrap();
        assert!(outcome.supported);
        assert!(!outcome.copied);
        let _ = fs::remove_file(out);
    }

    // The strict setting is still available and still refuses.
    #[test]
    fn fail_policy_refuses_the_whole_archive() {
        let err = run(ArchiveUnsupported::Fail).unwrap_err();
        let msg = format!("{:#}", err);
        assert!(msg.contains("images/aidlpLogo.png"), "{}", msg);
    }

    #[test]
    fn skipped_serialises_as_name_and_reason_pairs() {
        let v = skipped_json(&[SkippedEntry {
            name: "a/b.png".to_string(),
            reason: "no text".to_string(),
        }]);
        assert_eq!(v[0]["name"], "a/b.png");
        assert_eq!(v[0]["reason"], "no text");
    }

    #[test]
    fn policy_filtered_pattern_set_skips_warn_and_inactive_detectors() {
        let raw = [
            ("PAN", "PAN", r"\b([A-Z]{5}\d{4}[A-Z])\b"),
            ("IPv4 Address", "IPv4", r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
            ("Postal code", "Postal", r"\b(\d{3}\s?\d{3})\b"),
        ];
        let patterns: Vec<RegexPattern> = raw
            .iter()
            .map(|(l, d, p)| RegexPattern {
                label: l.to_string(),
                detector: d.to_string(),
                re: Regex::new(p).unwrap(),
                value_group: false,
                validator: None,
                min_entropy: None,
                opt_in: false,
            })
            .collect();
        let set = RegexSet::new(patterns.iter().map(|p| p.re.as_str())).unwrap();
        let ps = PatternSet { set, patterns, keyword_patterns: Vec::new() };

        let policies = text_scan::PolicyIndex::from_json(Some(&serde_json::json!([
            { "id": "pol-tax-id", "status": "active", "action": "redact", "detectors": ["PAN"] },
            { "id": "pol-infra", "status": "active", "action": "warn", "detectors": ["IPv4"] },
            { "id": "pol-loose", "status": "inactive", "action": "redact", "detectors": ["Postal"] }
        ])));

        let filtered = ps.filter_by_policies(&policies);
        let (clean, n, dets) = sanitize_text_with_detectors(
            "PAN ABCDE1234F on 10.20.30.40 pin 400001",
            &filtered,
            RedactMode::Mask,
            '*',
            false,
        );
        assert_eq!(n, 1);
        assert_eq!(dets, vec!["PAN".to_string()]);
        assert_eq!(clean, "PAN ********** on 10.20.30.40 pin 400001");
    }

    #[test]
    fn host_classifier_identifies_legal_document_without_network() {
        let sample = "This non disclosure agreement establishes confidentiality obligation, \
                      indemnity clause, governing law, dispute arbitration, breach liability and damages.";
        let clf = classify_text_for_host(sample);
        assert!(clf.is_some(), "expected Legal classification");
        let (cat, conf) = clf.unwrap();
        assert_eq!(cat, "Legal");
        assert!(conf >= 0.55);
    }

    #[test]
    fn hash_mode_uses_salted_sha256_deterministically_without_leakage() {
        let raw = "ABCDE1234F";
        let salt_a = "salt-alpha-0123456789abcdef";
        let salt_b = "salt-bravo-0123456789abcdef";

        let h1 = redact_value_with_salt(raw, "PAN", RedactMode::Hash, '*', salt_a);
        let h2 = redact_value_with_salt(raw, "PAN", RedactMode::Hash, '*', salt_a);
        let h_other_salt = redact_value_with_salt(raw, "PAN", RedactMode::Hash, '*', salt_b);
        let h_other_val = redact_value_with_salt("PQRST6789K", "PAN", RedactMode::Hash, '*', salt_a);

        // Deterministic for identical value + salt so repeated values correlate.
        assert_eq!(h1, h2);
        // Salt-dependent and value-dependent.
        assert_ne!(h1, h_other_salt);
        assert_ne!(h1, h_other_val);
        // Never leaks the raw value or salt.
        assert!(!h1.contains(raw));
        assert!(!h1.contains(salt_a));
        // Exact format: [LABEL:<64 lowercase hex chars>]
        let digest = h1
            .strip_prefix("[PAN:")
            .and_then(|s| s.strip_suffix(']'))
            .expect("expected [PAN:<hex>] format");
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }

    #[test]
    fn opt_in_pattern_set_entry_skips_unless_explicitly_enabled() {
        let uuid_pat = r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12})\b";
        let patterns = vec![RegexPattern {
            label: "UUID".to_string(),
            detector: "UUID".to_string(),
            re: Regex::new(uuid_pat).unwrap(),
            value_group: false,
            validator: None,
            min_entropy: None,
            opt_in: true,
        }];
        let set = RegexSet::new([uuid_pat]).unwrap();
        let ps = PatternSet { set, patterns, keyword_patterns: Vec::new() };
        let sample = "req 550e8400-e29b-41d4-a716-446655440000";

        // Default sanitize (no explicit enable): skipped.
        let (_, n_default, _) = sanitize_text_with_detectors(sample, &ps, RedactMode::Mask, '*', false);
        assert_eq!(n_default, 0);

        // Policy empty / unmapped or allow: still skipped (never fails closed).
        let unmapped = ps.filter_by_policies(&text_scan::PolicyIndex::from_json(None));
        assert!(unmapped.is_empty());
        let allowed = ps.filter_by_policies(&text_scan::PolicyIndex::from_json(Some(&serde_json::json!([
            { "id": "p-uuid", "status": "active", "action": "allow", "detectors": ["UUID"] }
        ]))));
        assert!(allowed.is_empty());

        // Policy active redact: included and sanitized.
        let enabled = ps.filter_by_policies(&text_scan::PolicyIndex::from_json(Some(&serde_json::json!([
            { "id": "p-uuid", "status": "active", "action": "redact", "detectors": ["UUID"] }
        ]))));
        let (_, n_enabled, dets) = sanitize_text_with_detectors(sample, &enabled, RedactMode::Mask, '*', false);
        assert_eq!(n_enabled, 1);
        assert_eq!(dets, vec!["UUID".to_string()]);
    }

    #[test]
    fn zip_entry_cap_enforces_per_entry_and_total_budget() {
        let mut budget = 100u64;
        // Fits within both entry limit and remaining budget.
        let ok = read_zip_entry_capped(std::io::Cursor::new(vec![b'a'; 60]), "a.txt", 80, &mut budget).unwrap();
        assert_eq!(ok.len(), 60);
        assert_eq!(budget, 40);

        // Exceeds per-entry limit even if budget allows more (boundary: limit + 1).
        let mut budget2 = 100u64;
        let err = read_zip_entry_capped(std::io::Cursor::new(vec![b'b'; 51]), "big.txt", 50, &mut budget2).unwrap_err();
        assert!(err.to_string().contains("big.txt"), "{err:#}");
        assert!(err.to_string().contains("exceeds decompressed size limit"), "{err:#}");
        assert_eq!(budget2, 100, "failed read must not corrupt budget");

        // Exceeds remaining total archive budget across multiple entries.
        let err = read_zip_entry_capped(std::io::Cursor::new(vec![b'c'; 41]), "second.txt", 80, &mut budget).unwrap_err();
        assert!(err.to_string().contains("second.txt"), "{err:#}");
        assert_eq!(budget, 40);

        // Exact boundary (equal to remaining budget) succeeds and zeroes remaining budget.
        let ok2 = read_zip_entry_capped(std::io::Cursor::new(vec![b'd'; 40]), "exact.txt", 80, &mut budget).unwrap();
        assert_eq!(ok2.len(), 40);
        assert_eq!(budget, 0);
    }

    #[test]
    fn sanitize_zip_rejects_oversized_compressed_entry() {
        let dir = std::env::temp_dir();
        let input = dir.join(format!("aidlp_bomb_test_{}.zip", uuid_simple()));
        let output = dir.join(format!("aidlp_bomb_out_{}.zip", uuid_simple()));
        {
            let file = fs::File::create(&input).unwrap();
            let mut w = zip::write::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            w.start_file("bomb.txt", opts).unwrap();
            // Write 32 MiB + 1 KiB of zeros (compresses to ~32 KiB on disk).
            let chunk = vec![0u8; 1024 * 1024];
            for _ in 0..32 {
                w.write_all(&chunk).unwrap();
            }
            w.write_all(&[0u8; 1024]).unwrap();
            w.finish().unwrap();
        }
        let err = sanitize_zip_file(
            &input,
            &output,
            &patterns(),
            RedactMode::Mask,
            '*',
            false,
            ArchiveUnsupported::Skip,
        )
        .unwrap_err();
        let _ = fs::remove_file(&input);
        let _ = fs::remove_file(&output);
        assert!(
            err.to_string().contains("exceeds decompressed size limit"),
            "{err:#}"
        );
    }

    #[test]
    fn shipped_patterns_build_pattern_set_without_panic() {
        let src = include_str!("../patterns.json");
        let ps = PatternSet::from_json_str(src, None).expect("shipped patterns.json must build PatternSet");
        assert!(!ps.is_empty());
        assert_eq!(ps.patterns.len(), 104);
    }

    #[test]
    fn pattern_set_enforces_validators_value_group_and_min_entropy() {
        let spec = r#"[
            { "label": "HighEnt", "detector": "ApiKey", "minEntropy": 3.5, "pattern": "\\btok_[A-Za-z0-9]{16}\\b" },
            { "label": "Pass", "detector": "Password", "validate": "secret", "pattern": "(?i)\\bpassword=(?P<value>[^\\s]+)" },
            { "label": "Aadhaar", "detector": "Aadhar", "validate": "verhoeff", "pattern": "\\b[2-9]\\d{11}\\b" }
        ]"#;
        let ps = PatternSet::from_json_str(spec, None).unwrap();

        // Low-entropy token, masked password, and invalid Verhoeff must be dropped.
        let low = "tok_aaaaaaaaaaaaaaaa password=******** 234567890123";
        assert!(collect_spans(low, &ps, false).is_empty());
        assert!(match_full_text(low, "", &ps, false).is_empty());

        // High-entropy token, real password (value group only), and valid Verhoeff pass.
        let high = "tok_0123456789abcdef password=S3cr3tPass 234567890124";
        let (clean, count, dets) = sanitize_text_with_detectors(high, &ps, RedactMode::Mask, '*', false);
        assert_eq!(count, 3);
        assert_eq!(dets, vec!["ApiKey", "Password", "Aadhar"]);
        assert_eq!(clean, "******************** password=********** ************");
        let hits = match_full_text(high, "", &ps, false);
        assert_eq!(hits.len(), 3);
        assert!(hits.iter().any(|h| h.matched_text == "S3cr3tPass"));

        // Shipped PatternSet dedupes overlapping `api_key = gsk_...` to one ApiKey span.
        let shipped = PatternSet::from_json_str(include_str!("../patterns.json"), None).unwrap();
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let gsk_body: String = (0..52).map(|i| alphabet[(i * 11) % alphabet.len()] as char).collect();
        let sample = format!("api_key = gsk_{gsk_body}");
        let spans = collect_spans(&sample, &shipped, false);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].detector, "ApiKey");
    }
}
