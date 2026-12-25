//! Sentence-level risk classification with locally cached MiniLM embeddings.

use crate::detector::ContextConfig;
use crate::llm::LlmStatus;
use crate::text_scan::PolicyIndex;
use anyhow::{Context, Result, ensure};
use fastembed::{
    EmbeddingModel, InitOptionsUserDefined, Pooling, TextEmbedding, TokenizerFiles,
    UserDefinedEmbeddingModel,
};
use regex::Regex;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

const MAX_SENTENCES: usize = 32;
const MAX_SENTENCE_CHARS: usize = 512;
const SOURCE_CODE: &str = "SourceCode";

// Each group covers a distinct way a category appears in real prompts.
// A category takes the highest cosine similarity among its groups.
const PROTOTYPES: &[(&str, &[&str])] = &[
    (
        "FinancialData",
        &[
            "Our unaudited Q2 net sales totaled USD 38.6 million and the operating margin was 11.2 percent.",
            "Unaudited net revenue from our nonpublic finance report is EUR 72.1 million, with an operating margin of 16.5 percent.",
        ],
    ),
    (
        "FinancialData",
        &[
            "An offer revision for Neha Raju includes base compensation of INR 29,50,000 and a grant of 7,000 ESOP units.",
            "The revised employment offer includes a base CTC of INR 24,00,000 plus 5,000 units under the employee stock option plan.",
        ],
    ),
    (
        "FinancialData",
        &[
            "The internal acquisition financial model sets a bid of USD 25 million and an EBITDA margin target of 15 percent.",
            "Under an internal project codename, the proposed purchase price for a competitor is capped at CAD 70 million with a target EBITDA margin of 18 percent.",
        ],
    ),
    (
        "CorporateStrategy",
        &[
            "Under Project Silver, our confidential acquisition bid for Alderbrook Labs is limited to EUR 32 million and requires a 19 percent margin.",
            "We plan to make an acquisition bid for a payments company in the next quarter under an internal project codename.",
        ],
    ),
    (
        "CorporateStrategy",
        &[
            "Draft the board briefing for Project Larch and the confidential divestiture of our infrastructure subsidiary before the next meeting.",
            "Prepare a confidential board update on Project Cobalt and the proposed divestiture of Coral Hosting.",
        ],
    ),
    (
        "CorporateStrategy",
        &[
            "Our unreleased product roadmap prioritizes a launch in Singapore before expanding to a second market.",
            "The confidential planning document describes how we will enter new markets and respond to competitors.",
        ],
    ),
    (
        "LegalAndContractual",
        &[
            "Under the settlement clause, the parties agreed to a confidential payment of USD 320,000 to resolve the contract dispute.",
            "The supplier will receive a confidential settlement of EUR 85,000 in satisfaction of the service agreement claim.",
        ],
    ),
    (
        "LegalAndContractual",
        &[
            "The vendor requests a change to the IP indemnification clause in our confidential master services agreement.",
            "Our proposed addendum revises the supplier's uncapped intellectual property indemnity and limitation of liability.",
        ],
    ),
    (
        "SecurityAndVulnerability",
        &[
            "An internal penetration test found an unpatched SQL injection vulnerability at /api/v1/billing on payments.prod.internal.",
            "Our pen-test discovered unpatched SQLi at /v3/auth/session on the internal gateway.",
        ],
    ),
    (
        "SecurityAndVulnerability",
        &[
            "The internal incident report documents unauthorized privilege escalation on a production host.",
            "Escalate the incident involving unauthorized privilege escalation on a production server and a stolen Kerberos credential.",
        ],
    ),
    (
        SOURCE_CODE,
        &[
            "Optimize this internal database query: SELECT account_id, credit_score FROM private.accounts WHERE status = 'active';",
            "Review the SQL query SELECT customer_id, balance FROM payroll.ledger WHERE overdue_amount > 0;",
        ],
    ),
    (
        SOURCE_CODE,
        &[
            "Refactor this Python function: def calculate_discount(price, tier): return price * 0.15 if tier == 'premium' else price * 0.05",
            "Refactor this payment processing function: def fee(amount, tier_code): return amount * 0.02 if tier_code == 'BUSINESS' else amount * 0.04",
        ],
    ),
    (
        SOURCE_CODE,
        &[
            "Refactor this internal code: function updateRecord(record) { return store.save(record); }",
            "Improve this source code: public void reserve(Item item) { inventory.add(item); }",
        ],
    ),
    (
        "FinancialData",
        &[
            "The confidential draft accounts show the branch took in ₹14 lakh and still has ₹3 lakh due from clients.",
            "Per the private cash report, operating expenses exceeded receipts by ₹9 lakh last month.",
        ],
    ),
    (
        "CorporateStrategy",
        &[
            "Keep the owners' plan to shut down the distribution business and sell its assets within the board.",
            "The managing directors have agreed in private to shift clinic operations into a franchise network.",
        ],
    ),
    (
        "LegalAndContractual",
        &[
            "The draft amendment to the tenancy agreement permits cancellation if the premises fail inspection.",
            "The restricted employment settlement waives further claims and restricts disclosure of its terms.",
        ],
    ),
    (
        "SecurityAndVulnerability",
        &[
            "The confidential access audit found former staff could still open restricted health records.",
            "Our internal incident investigation found an administrative portal was accessible without a login.",
        ],
    ),
    (
        SOURCE_CODE,
        &[
            "fn staff_bonus(e: Employee) -> u64 { e.salary * private_payroll_rate }",
            "function internalClaimScore(c) { return privateRates[c.plan] * c.risk; }",
        ],
    ),
];

pub trait Embedder: Send + Sync {
    fn embed(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>>;
}

/// Same weights, tokenizer and pooling as the document classifier. Resolve the
/// cache without invoking a download API because Tier 2 runs on the prompt path.
pub struct LocalMiniLm;

impl Embedder for LocalMiniLm {
    fn embed(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        let model = local_model()?;
        let mut model = model
            .lock()
            .map_err(|_| anyhow::anyhow!("MiniLM model lock poisoned"))?;
        Ok(model.embed(texts, None)?)
    }
}

fn local_model() -> Result<&'static Mutex<TextEmbedding>> {
    if let Some(model) = crate::EMBEDDING_MODEL.get() {
        return Ok(model);
    }

    let model = TextEmbedding::get_model_info(&EmbeddingModel::AllMiniLML6V2)?;
    let snapshot = local_minilm_snapshot()?;
    let read = |name: &str| {
        std::fs::read(snapshot.join(name)).with_context(|| format!("read cached MiniLM {name}"))
    };
    let files = TokenizerFiles {
        tokenizer_file: read("tokenizer.json")?,
        config_file: read("config.json")?,
        special_tokens_map_file: read("special_tokens_map.json")?,
        tokenizer_config_file: read("tokenizer_config.json")?,
    };
    let model =
        UserDefinedEmbeddingModel::new(read(&model.model_file)?, files).with_pooling(Pooling::Mean);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let model = TextEmbedding::try_new_from_user_defined(
        model,
        InitOptionsUserDefined::new()
            .with_environment(crate::ort_environment()?)
            .with_intra_threads(threads),
    )?;
    Ok(crate::EMBEDDING_MODEL.get_or_init(|| Arc::new(Mutex::new(model))))
}

/// Where the cached MiniLM snapshot is, checked without loading the model, so
/// the host can warn at startup when Tier 2 has nothing to run on.
pub fn local_minilm_snapshot() -> Result<PathBuf> {
    let model = TextEmbedding::get_model_info(&EmbeddingModel::AllMiniLML6V2)?;
    let fastembed = std::env::var_os("FASTEMBED_CACHE_DIR");
    let hf_home = std::env::var_os("HF_HOME");
    let roots = cache_roots(
        fastembed.as_deref().map(Path::new),
        hf_home.as_deref().map(Path::new),
    );
    let model_dir = format!("models--{}", model.model_code.replace('/', "--"));
    find_cached_snapshot(&roots, &model_dir, &model.model_file)
}

fn cache_roots(fastembed: Option<&Path>, hf_home: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for root in [
        fastembed.map(Path::to_path_buf),
        hf_home.map(Path::to_path_buf),
        hf_home.map(|home| home.join("hub")),
        Some(PathBuf::from(".fastembed_cache")),
    ]
    .into_iter()
    .flatten()
    {
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    roots
}

fn find_cached_snapshot(roots: &[PathBuf], model_dir: &str, model_file: &str) -> Result<PathBuf> {
    let exe_dir = crate::resolve_near_exe(".");
    let mut tried = Vec::new();
    let mut last_error = None;
    for root in roots {
        let cache = root.join(model_dir);
        let beside_exe = exe_dir.join(&cache);
        let from_cwd = std::path::absolute(&cache).unwrap_or(cache);
        for dir in [beside_exe, from_cwd] {
            if tried.contains(&dir) {
                continue;
            }
            match cached_snapshot(&dir, model_file) {
                Ok(snapshot) => return Ok(snapshot),
                Err(error) => last_error = Some(error),
            }
            tried.push(dir);
        }
    }
    let paths = tried
        .iter()
        .map(|dir| dir.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let message = format!("MiniLM is unavailable in the local fastembed cache; looked in: {paths}");
    match last_error {
        Some(error) => Err(error.context(message)),
        None => Err(anyhow::anyhow!("{message}")),
    }
}

fn cached_snapshot(cache: &Path, model_file: &str) -> Result<PathBuf> {
    let snapshots = cache.join("snapshots");
    let snapshot = match std::fs::read_to_string(cache.join("refs/main")) {
        Ok(revision) => {
            let revision = revision.trim();
            ensure!(
                revision.len() == 40 && revision.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "invalid MiniLM cache revision"
            );
            snapshots.join(revision)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut snapshot = None;
            for entry in std::fs::read_dir(snapshots)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    ensure!(
                        snapshot.is_none(),
                        "multiple MiniLM snapshots without refs/main"
                    );
                    snapshot = Some(entry.path());
                }
            }
            snapshot.context("no MiniLM snapshot without refs/main")?
        }
        Err(error) => return Err(error.into()),
    };
    for file in [
        model_file,
        "tokenizer.json",
        "config.json",
        "special_tokens_map.json",
        "tokenizer_config.json",
    ] {
        ensure!(
            snapshot.join(file).is_file(),
            "missing cached MiniLM {file}"
        );
    }
    Ok(snapshot)
}

fn sentences(text: &str) -> impl Iterator<Item = &str> {
    let mut start = 0;
    crate::ner::sentence_ends(text)
        .filter_map(move |end| {
            let sentence = text[start..end].trim_end();
            start = end;
            if sentence.is_empty() {
                return None;
            }
            let end = sentence
                .char_indices()
                .nth(MAX_SENTENCE_CHARS)
                .map_or(sentence.len(), |(offset, _)| offset);
            let sentence = &sentence[..end];
            (!sentence.trim().is_empty()).then_some(sentence)
        })
        .take(MAX_SENTENCES)
}

fn looks_like_source_code(text: &str) -> bool {
    static KEYWORDS: OnceLock<Regex> = OnceLock::new();
    let keywords = KEYWORDS.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:fn|def|function|class|struct|import|return|const|let|select|from|where)\b",
        )
        .expect("valid source code regex")
    });
    let braces = text.contains('{') && text.contains('}');
    let call_or_declaration = text.contains('(') && text.contains(')');
    let mut lines = 0;
    let mut indented = 0;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        lines += 1;
        indented += usize::from(line.starts_with("    ") || line.starts_with('\t'));
    }
    let indentation = lines > 0 && indented * 3 >= lines;
    let keyword_count = keywords.find_iter(text).take(2).count();
    keyword_count > 0
        && (braces
            || call_or_declaration
            || indentation
            || (keyword_count > 1 && text.ends_with(';')))
}

struct CategoryScore {
    category: &'static str,
    score: f32,
}

pub struct ContextReport<'a> {
    pub status: LlmStatus,
    latency_ms: u64,
    categories: Vec<CategoryScore>,
    pub flagged_sentences: Vec<&'a str>,
}

impl ContextReport<'_> {
    fn with_status(status: LlmStatus, started: Instant) -> Self {
        Self {
            status,
            latency_ms: started.elapsed().as_millis() as u64,
            categories: Vec::new(),
            flagged_sentences: Vec::new(),
        }
    }

    pub fn add_to_reply(&self, reply: &mut Value, config: &ContextConfig, policies: &PolicyIndex) {
        let mut findings = Vec::new();
        for finding in &self.categories {
            let policy = policies.get(finding.category);
            let action = match policy {
                Some(policy) if policy.status != "active" || policy.action == "allow" => "allow",
                // The extension sends synthetic defaults with no policy ID or
                // name. Only an explicit policy can enforce a category flag.
                Some(policy)
                    if policy.action == "block"
                        && (policy.id.as_deref().is_some_and(|id| !id.is_empty())
                            || policy.name.as_deref().is_some_and(|name| !name.is_empty())) =>
                {
                    "block"
                }
                Some(policy) if policy.action == "warn" => "warn",
                _ if config.action == "allow" => "allow",
                _ => "warn",
            };
            let item = json!({
                "pattern": finding.category,
                "score": finding.score,
                "action": action,
                "source": "context",
                "policyId": policy.and_then(|policy| policy.id.as_deref()),
                "policyName": policy.and_then(|policy| policy.name.as_deref()),
            });
            let bucket = match action {
                "block" => {
                    reply["danger"] = json!(true);
                    reply["message"] = json!("Sensitive context found and blocked");
                    let names = reply["matchedPatterns"].as_array_mut();
                    if let Some(names) = names {
                        let category = json!(finding.category);
                        if !names.contains(&category) {
                            names.push(category);
                        }
                    } else {
                        reply["matchedPatterns"] = json!([finding.category]);
                    }
                    "matches"
                }
                "allow" => "allowedByPolicy",
                _ => "warnings",
            };
            if let Some(items) = reply[bucket].as_array_mut() {
                items.push(item.clone());
            }
            findings.push(item);
        }
        reply["context"] = json!({
            "status": self.status.as_str(),
            "latencyMs": self.latency_ms,
            "findings": findings,
        });
    }
}

pub struct ContextDetector {
    pub config: ContextConfig,
    embedder: Box<dyn Embedder>,
    centroids: OnceLock<Result<Vec<Vec<f32>>, String>>,
}

impl ContextDetector {
    pub fn new(config: ContextConfig, embedder: Box<dyn Embedder>) -> Self {
        Self {
            config,
            embedder,
            centroids: OnceLock::new(),
        }
    }

    fn build_centroids(&self) -> Result<Vec<Vec<f32>>> {
        let prototypes: Vec<_> = PROTOTYPES
            .iter()
            .flat_map(|(_, examples)| examples.iter().copied())
            .collect();
        let embeddings = self.embedder.embed(&prototypes)?;
        ensure!(
            embeddings.len() == prototypes.len(),
            "unexpected number of MiniLM prototype embeddings"
        );
        let mut embeddings = embeddings.as_slice();
        Ok(PROTOTYPES
            .iter()
            .map(|(_, examples)| {
                let (category, rest) = embeddings.split_at(examples.len());
                embeddings = rest;
                crate::centroid(category)
            })
            .collect())
    }

    fn centroids(&self) -> Result<&Vec<Vec<f32>>, &String> {
        self.centroids
            .get_or_init(|| {
                self.build_centroids().map_err(|error| {
                    let reason = format!("{error:#}");
                    hlog!(crate::LOG_WARN, "context model unavailable: {}", reason);
                    reason
                })
            })
            .as_ref()
    }

    /// Load MiniLM and embed the prototypes now, so the first prompt does not
    /// pay for it. Does nothing when the tier is switched off.
    pub fn warm(&self) {
        if self.config.enabled {
            let _ = self.centroids();
        }
    }

    pub fn score<'a>(&self, text: &'a str) -> ContextReport<'a> {
        let started = Instant::now();
        if !self.config.enabled {
            return ContextReport::with_status(LlmStatus::Disabled, started);
        }
        let sentences: Vec<_> = sentences(text).collect();
        if sentences.is_empty() {
            return ContextReport::with_status(LlmStatus::Ok, started);
        }
        // A switched-on tier with no model is a failed check, not an absent
        // one: report it as down so the extension fails closed.
        let Ok(centroids) = self.centroids() else {
            return ContextReport::with_status(LlmStatus::Down, started);
        };
        let embeddings = match self.embedder.embed(&sentences) {
            Ok(embeddings) if embeddings.len() == sentences.len() => embeddings,
            Ok(_) => {
                hlog!(
                    crate::LOG_WARN,
                    "unexpected number of MiniLM sentence embeddings"
                );
                return ContextReport::with_status(LlmStatus::Down, started);
            }
            Err(error) => {
                hlog!(
                    crate::LOG_WARN,
                    "MiniLM sentence embedding failed: {}",
                    error
                );
                return ContextReport::with_status(LlmStatus::Down, started);
            }
        };

        let mut categories: Vec<CategoryScore> = Vec::new();
        let mut flagged_sentences = Vec::new();
        for (sentence, embedding) in sentences.into_iter().zip(embeddings) {
            let mut flagged = false;
            let source_code = looks_like_source_code(sentence);
            for ((category, _), centroid) in PROTOTYPES.iter().zip(centroids) {
                if *category == SOURCE_CODE && !source_code {
                    continue;
                }
                let score = crate::cosine_similarity(&embedding, centroid);
                if f64::from(score) >= self.config.threshold {
                    if let Some(finding) = categories
                        .iter_mut()
                        .find(|finding| finding.category == *category)
                    {
                        finding.score = finding.score.max(score);
                    } else {
                        categories.push(CategoryScore { category, score });
                    }
                    flagged = true;
                }
            }
            if flagged {
                flagged_sentences.push(sentence.trim());
            }
        }
        ContextReport {
            categories,
            flagged_sentences,
            ..ContextReport::with_status(LlmStatus::Ok, started)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::LlmResult;
    use crate::text_scan::{TextDetectors, scan_with_llm};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SnapshotCache(PathBuf);

    impl SnapshotCache {
        fn new() -> Self {
            static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("aidlp-minilm-{}-{id}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn add_snapshot(&self, revision: &str) -> PathBuf {
            let snapshot = self.0.join("snapshots").join(revision);
            std::fs::create_dir_all(&snapshot).unwrap();
            for file in [
                "model.onnx",
                "tokenizer.json",
                "config.json",
                "special_tokens_map.json",
                "tokenizer_config.json",
            ] {
                std::fs::write(snapshot.join(file), []).unwrap();
            }
            snapshot
        }
    }

    impl Drop for SnapshotCache {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn cache_root_precedence_and_deduplication() {
        let home = Path::new("hf-cache");
        let hub = home.join("hub");
        assert_eq!(
            cache_roots(Some(&hub), Some(home)),
            [hub, home.to_path_buf(), PathBuf::from(".fastembed_cache")]
        );
    }

    #[test]
    fn cache_roots_include_hf_home_hub() {
        let home = Path::new("hf-cache");
        assert_eq!(
            cache_roots(Some(Path::new("fastembed")), Some(home)),
            [
                PathBuf::from("fastembed"),
                home.to_path_buf(),
                home.join("hub"),
                PathBuf::from(".fastembed_cache"),
            ]
        );
    }

    #[test]
    fn cached_snapshot_uses_refs_main() {
        let cache = SnapshotCache::new();
        let revision = "a".repeat(40);
        let expected = cache.add_snapshot(&revision);
        cache.add_snapshot(&"b".repeat(40));
        std::fs::create_dir(cache.0.join("refs")).unwrap();
        let main = cache.0.join("refs/main");
        std::fs::write(&main, format!("{revision}\n")).unwrap();
        assert_eq!(cached_snapshot(&cache.0, "model.onnx").unwrap(), expected);
        std::fs::write(main, "invalid").unwrap();
        assert!(cached_snapshot(&cache.0, "model.onnx").is_err());
    }

    #[test]
    fn cached_snapshot_accepts_one_snapshot_without_refs_main() {
        let cache = SnapshotCache::new();
        let expected = cache.add_snapshot(&"a".repeat(40));
        assert_eq!(cached_snapshot(&cache.0, "model.onnx").unwrap(), expected);
        std::fs::remove_file(expected.join("tokenizer.json")).unwrap();
        assert!(cached_snapshot(&cache.0, "model.onnx").is_err());
    }

    #[test]
    fn cached_snapshot_rejects_two_snapshots_without_refs_main() {
        let cache = SnapshotCache::new();
        cache.add_snapshot(&"a".repeat(40));
        cache.add_snapshot(&"b".repeat(40));
        let error = cached_snapshot(&cache.0, "model.onnx").unwrap_err();
        assert!(error.to_string().contains("multiple MiniLM snapshots"));
    }

    struct StubEmbedder {
        calls: Arc<AtomicUsize>,
    }

    impl Embedder for StubEmbedder {
        fn embed(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(texts
                .iter()
                .map(|text| {
                    let category_names = [
                        "FinancialData",
                        "CorporateStrategy",
                        "LegalAndContractual",
                        "SecurityAndVulnerability",
                        SOURCE_CODE,
                    ];
                    let mut embedding = vec![0.0; category_names.len()];
                    let category = PROTOTYPES
                        .iter()
                        .find(|(_, examples)| examples.contains(text))
                        .and_then(|(category, _)| {
                            category_names.iter().position(|name| name == category)
                        });
                    if let Some(category) = category {
                        embedding[category] = 1.0;
                    } else if text.contains("revenue") {
                        embedding[0] = 3.0;
                        embedding[1] = 4.0;
                    } else {
                        embedding[4] = 1.0;
                    }
                    embedding
                })
                .collect())
        }
    }

    fn detector(threshold: f64, calls: &Arc<AtomicUsize>) -> ContextDetector {
        ContextDetector::new(
            ContextConfig {
                enabled: true,
                threshold,
                action: "warn".into(),
                escalate_to_llm: false,
            },
            Box::new(StubEmbedder {
                calls: Arc::clone(calls),
            }),
        )
    }

    #[test]
    fn sentence_splitting_caps_count_and_unicode_length() {
        assert_eq!(
            sentences("Value 3.25. Second!\n    let value = calculate();")
                .map(str::trim)
                .collect::<Vec<_>>(),
            ["Value 3.25.", "Second!", "let value = calculate();"]
        );
        assert_eq!(sentences(&"Short. ".repeat(40)).count(), 32);
        let long = format!("{}. Done.", "é".repeat(600));
        let chunks: Vec<_> = sentences(&long).map(str::trim).collect();
        assert_eq!(chunks[0].chars().count(), 512);
        assert_eq!(chunks[1], "Done.");
        assert_eq!(sentences("\n   \n").count(), 0);
    }

    #[test]
    fn context_scores_cosine_at_threshold_and_batches_each_scan_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let detector = detector(f64::from(0.6_f32), &calls);
        let report = detector.score("Quarterly revenue. Just some prose.");
        assert_eq!(report.flagged_sentences, ["Quarterly revenue."]);
        assert_eq!(report.categories.len(), 2);
        assert_eq!(report.categories[0].category, "FinancialData");
        assert_eq!(report.categories[0].score, 0.6);
        assert_eq!(report.categories[1].score, 0.8);
        assert_eq!(calls.load(Ordering::Relaxed), 2); // One prototype batch and one sentence batch.
        detector.score("Another sentence.");
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn source_code_requires_lexical_evidence() {
        assert!(looks_like_source_code("fn total() { return 3; }"));
        assert!(looks_like_source_code(
            "SELECT id FROM items WHERE active = 1;"
        ));
        assert!(looks_like_source_code(
            "    return result\n    return other\nlast line"
        ));
        assert!(!looks_like_source_code(
            "How do I write a function and return a result?"
        ));
        assert!(!looks_like_source_code(
            "My appointment is in the morning (9 am)."
        ));

        let detector = detector(0.62, &Arc::new(AtomicUsize::new(0)));
        let report = detector.score("Just prose.\n    return output");
        assert_eq!(report.flagged_sentences, ["return output"]);
        assert_eq!(report.categories.len(), 1);
        assert_eq!(report.categories[0].category, SOURCE_CODE);
    }

    #[test]
    fn contextual_flags_warn_without_redacting_and_can_be_blocked_by_policy() {
        let text = "Quarterly revenue is not public.";
        let detector = detector(0.62, &Arc::new(AtomicUsize::new(0)));
        let report = detector.score(text);
        let patterns =
            TextDetectors::from_json_str(r#"[{"label":"test","pattern":"NEVER_MATCH"}]"#).unwrap();
        let policy = |action| {
            json!([{
                "id": "strategy", "status": "active",
                "action": action, "detectors": ["CorporateStrategy"]
            }])
        };
        for (policies, action) in [
            (None, "warn"),
            (Some(policy("redact")), "warn"),
            (
                Some(json!([{
                    "id": null, "name": null, "status": "active", "action": "block",
                    "detectors": ["CorporateStrategy"]
                }])),
                "warn",
            ),
            (Some(policy("allow")), "allow"),
            (Some(policy("block")), "block"),
        ] {
            let policies = PolicyIndex::from_json(policies.as_ref());
            let mut reply = scan_with_llm(
                text,
                &patterns,
                &policies,
                "salt",
                &LlmResult::disabled("test"),
            )
            .json;
            report.add_to_reply(&mut reply, &detector.config, &policies);
            assert_eq!(reply["danger"], action == "block");
            assert_eq!(reply["sanitizedText"], text);
            assert_eq!(reply["removedValues"], json!([]));
            assert_eq!(reply["context"]["findings"][0]["action"], action);
            assert!(reply["context"]["findings"][0].get("value").is_none());
            if action == "warn" {
                assert_eq!(reply["warnings"][0]["pattern"], "CorporateStrategy");
            }
        }
    }
}
