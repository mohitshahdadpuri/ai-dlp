//! Host configuration and the common result contract for model-based detectors.

use crate::context::{ContextDetector, ContextReport};
use crate::llm::{LlmDetector, LlmResult, LlmStatus};
use crate::text_scan::{CustomLlmDetector, PolicyIndex};
use serde_json::Value;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Engine {
    #[default]
    Tiered,
    Ner,
    Regex,
    Llm,
}

impl Engine {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tiered => "tiered",
            Self::Ner => "ner",
            Self::Regex => "regex",
            Self::Llm => "llm",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NerConfig {
    pub model_dir: String,
    pub threshold: Option<f64>,
    pub max_chars: u64,
    /// How long a prompt may wait for NER before it is reported as a timeout.
    pub timeout_ms: u64,
    /// Prompts longer than this are not run through NER at all and are
    /// reported as a timeout, so a huge paste cannot hold the host for minutes.
    pub max_input_chars: u64,
}

/// Default NER deadline. Below the extension's own 8 s scan budget, so the
/// extension hears "timeout" from the host instead of giving up on it.
pub const DEFAULT_NER_TIMEOUT_MS: u64 = 5000;
/// How long a prompt may wait for a model that is still loading, on top of the
/// NER deadline. Both together stay below the 20 s the extension gives a host
/// that has not answered yet.
pub const MODEL_LOAD_TIMEOUT: Duration = Duration::from_secs(12);
/// Default NER input cap: five 4000-character chunks.
pub const DEFAULT_NER_MAX_INPUT_CHARS: u64 = 20_000;

#[derive(Clone, Debug, PartialEq)]
pub struct ContextConfig {
    pub enabled: bool,
    pub threshold: f64,
    pub action: String,
    pub escalate_to_llm: bool,
}

#[derive(Debug, PartialEq)]
pub struct DetectorConfig {
    pub engine: Engine,
    pub ner: NerConfig,
    pub context: ContextConfig,
}

impl DetectorConfig {
    /// Read the optional `detector` section of aidlp-host.json.
    pub fn from_sources(file: Option<&Value>, env: impl Fn(&str) -> Option<String>) -> Self {
        let file = file.unwrap_or(&Value::Null);
        let override_engine = env("AIDLP_DETECTOR_ENGINE");
        let file_engine = file.get("engine");
        let engine = match override_engine
            .as_deref()
            .or_else(|| file_engine.and_then(Value::as_str))
            .map(|value| value.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("tiered") => Engine::Tiered,
            Some("ner") => Engine::Ner,
            Some("regex") => Engine::Regex,
            Some("llm") => Engine::Llm,
            None if file_engine.is_none() => Engine::default(),
            _ => {
                hlog!(crate::LOG_WARN, "unknown detector engine; defaulting to tiered");
                Engine::default()
            }
        };

        let ner = file.get("ner").unwrap_or(&Value::Null);
        let context = file.get("context").unwrap_or(&Value::Null);
        Self {
            engine,
            ner: NerConfig {
                model_dir: env("AIDLP_NER_MODEL_DIR").filter(|dir| !dir.trim().is_empty())
                    .or_else(|| ner.get("modelDir").and_then(Value::as_str).map(str::to_owned))
                    .or_else(|| file.get("ner_model_dir").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_else(|| "models/gliner".into()),
                threshold: ner.get("threshold").and_then(Value::as_f64),
                max_chars: ner.get("maxChars").and_then(Value::as_u64).unwrap_or(4000),
                timeout_ms: ner.get("timeoutMs").and_then(Value::as_u64)
                    .filter(|ms| *ms > 0)
                    .unwrap_or(DEFAULT_NER_TIMEOUT_MS),
                max_input_chars: ner.get("maxInputChars").and_then(Value::as_u64)
                    .filter(|chars| *chars > 0)
                    .unwrap_or(DEFAULT_NER_MAX_INPUT_CHARS),
            },
            context: ContextConfig {
                enabled: context.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                threshold: context.get("threshold").and_then(Value::as_f64).unwrap_or(0.40),
                action: context.get("action").and_then(Value::as_str).unwrap_or("warn").to_string(),
                escalate_to_llm: context.get("escalateToLlm").and_then(Value::as_bool)
                    .or_else(|| file.get("llm_escalation").and_then(Value::as_bool))
                    .unwrap_or(false),
            },
        }
    }
}

pub struct Detection<'a> {
    pub entities: LlmResult,
    pub context: Option<ContextReport<'a>>,
}

pub trait EntityDetector: Send + Sync {
    /// Name reported in the compatibility `llm.model` field when disabled.
    fn name(&self) -> &str;
    fn detect(&self, text: &str, custom: &[CustomLlmDetector]) -> LlmResult;
    fn detect_patient(&self, text: &str) -> LlmResult;

    /// Load any local model now rather than on the first prompt. Called once
    /// on a background thread when the host starts.
    fn warm(&self) {}

    fn scan_prompt<'a>(&self, text: &'a str, policies: &PolicyIndex) -> Detection<'a> {
        let entities = if policies.any_llm_detector_active() {
            self.detect(text, policies.custom_llm_detectors())
        } else {
            LlmResult::disabled(self.name())
        };
        Detection { entities, context: None }
    }

    fn scan_patient<'a>(&self, text: &'a str, _policies: &PolicyIndex) -> Detection<'a> {
        Detection { entities: self.detect_patient(text), context: None }
    }
}

impl EntityDetector for LlmDetector {
    fn name(&self) -> &str {
        self.model_name()
    }

    fn detect(&self, text: &str, custom: &[CustomLlmDetector]) -> LlmResult {
        self.detect_with_custom(text, custom)
    }

    fn detect_patient(&self, text: &str) -> LlmResult {
        LlmDetector::detect_patient(self, text)
    }
}

/// Puts a deadline and an input cap on a local model detector.
///
/// ONNX inference cannot be cancelled, so the work runs on a worker thread and
/// the prompt waits for it only until the deadline. A prompt that outlives it
/// is reported as `timeout`, which the extension treats as a failed AI check;
/// the deadline starts once the model is loaded, and loading has its own.
/// the worker finishes in the background. At most `MAX_IN_FLIGHT` workers run
/// at once, so a wedged model cannot pile up threads: past that, prompts are
/// reported as `timeout` straight away.
pub struct BoundedDetector {
    inner: Arc<dyn EntityDetector>,
    timeout: Duration,
    load_timeout: Duration,
    max_input_chars: usize,
    in_flight: Arc<AtomicUsize>,
}

const MAX_IN_FLIGHT: usize = 2;

struct InFlight(Arc<AtomicUsize>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl BoundedDetector {
    pub fn new(inner: Arc<dyn EntityDetector>, timeout_ms: u64, max_input_chars: u64) -> Self {
        Self {
            inner,
            timeout: Duration::from_millis(timeout_ms.max(1)),
            load_timeout: MODEL_LOAD_TIMEOUT,
            max_input_chars: usize::try_from(max_input_chars.max(1)).unwrap_or(usize::MAX),
            in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn failed(&self, status: LlmStatus, started: Instant, error: String) -> LlmResult {
        LlmResult {
            status,
            latency_ms: started.elapsed().as_millis() as u64,
            error: Some(error),
            ..LlmResult::disabled(self.inner.name())
        }
    }

    fn run(&self, text: &str, work: impl FnOnce(&dyn EntityDetector, &str) -> LlmResult + Send + 'static) -> LlmResult {
        let started = Instant::now();
        let chars = text.chars().count();
        if chars > self.max_input_chars {
            return self.failed(LlmStatus::Timeout, started, format!(
                "prompt is {chars} characters, over the {}-character NER limit; not scanned",
                self.max_input_chars
            ));
        }
        if self.in_flight.fetch_add(1, Ordering::SeqCst) >= MAX_IN_FLIGHT {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            return self.failed(LlmStatus::Timeout, started,
                "NER is still busy with earlier prompts".into());
        }
        let guard = InFlight(Arc::clone(&self.in_flight));
        let inner = Arc::clone(&self.inner);
        let text = text.to_owned();
        let (loaded_tx, loaded_rx) = mpsc::channel();
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new().name("aidlp-ner".into()).spawn(move || {
            let _guard = guard;
            // Returns at once when the model is loaded (or known to be broken).
            inner.warm();
            let _ = loaded_tx.send(());
            let _ = tx.send(work(inner.as_ref(), &text));
        });
        if let Err(e) = spawned {
            return self.failed(LlmStatus::Down, started, format!("could not start NER: {e}"));
        }
        if let Err(mpsc::RecvTimeoutError::Timeout) = loaded_rx.recv_timeout(self.load_timeout) {
            return self.failed(LlmStatus::Timeout, started, format!(
                "the NER model was still loading after {} ms", self.load_timeout.as_millis()
            ));
        }
        match rx.recv_timeout(self.timeout) {
            Ok(mut result) => {
                result.latency_ms = started.elapsed().as_millis() as u64;
                result
            }
            Err(mpsc::RecvTimeoutError::Timeout) => self.failed(LlmStatus::Timeout, started, format!(
                "NER did not finish within {} ms", self.timeout.as_millis()
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.failed(LlmStatus::Down, started, "NER stopped without an answer".into())
            }
        }
    }
}

impl EntityDetector for BoundedDetector {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn detect(&self, text: &str, custom: &[CustomLlmDetector]) -> LlmResult {
        let custom = custom.to_vec();
        self.run(text, move |inner, text| inner.detect(text, &custom))
    }

    fn detect_patient(&self, text: &str) -> LlmResult {
        self.run(text, |inner, text| inner.detect_patient(text))
    }

    fn warm(&self) {
        self.inner.warm();
    }

    // As NerDetector does: image text also honours the admin's custom AI rules.
    fn scan_patient<'a>(&self, text: &'a str, policies: &PolicyIndex) -> Detection<'a> {
        Detection { entities: self.detect(text, policies.custom_llm_detectors()), context: None }
    }
}

/// Select the configured tiers and initialize the LLM only for engines
/// configured to use it.
pub fn build_detector(
    engine: Engine,
    ner: impl FnOnce() -> Box<dyn EntityDetector>,
    context: impl FnOnce() -> ContextDetector,
    llm: impl FnOnce() -> (bool, Box<dyn EntityDetector>),
) -> Box<dyn EntityDetector> {
    match engine {
        Engine::Llm => llm().1,
        Engine::Ner => ner(),
        Engine::Regex => Box::new(RegexOnly),
        Engine::Tiered => {
            let context = context();
            let escalation = if context.config.enabled && context.config.escalate_to_llm {
                let (enabled, detector) = llm();
                enabled.then_some(detector)
            } else {
                None
            };
            Box::new(TieredDetector { ner: ner(), context, escalation })
        }
    }
}

struct RegexOnly;

impl EntityDetector for RegexOnly {
    fn name(&self) -> &str {
        Engine::Regex.as_str()
    }

    fn detect(&self, _text: &str, _custom: &[CustomLlmDetector]) -> LlmResult {
        LlmResult::disabled(self.name())
    }

    fn detect_patient(&self, text: &str) -> LlmResult {
        self.detect(text, &[])
    }
}

struct TieredDetector {
    ner: Box<dyn EntityDetector>,
    context: ContextDetector,
    escalation: Option<Box<dyn EntityDetector>>,
}

impl TieredDetector {
    fn run<'a>(
        &self, text: &'a str, custom: &[CustomLlmDetector], entity_policies_active: bool,
    ) -> Detection<'a> {
        let ner = if entity_policies_active {
            self.ner.detect(text, custom)
        } else {
            LlmResult::disabled(self.ner.name())
        };
        let context = self.context.score(text);
        let escalation = self.escalation.as_ref().filter(|_| {
            entity_policies_active && !context.flagged_sentences.is_empty()
        }).map(|llm| {
            let flagged = context.flagged_sentences.join("\n");
            llm.detect(&flagged, custom)
        });
        // Tier 2 is required whenever it is switched on: if it could not run,
        // the context policies it feeds were never checked.
        let context_tier = LlmResult {
            status: context.status,
            error: (context.status != LlmStatus::Ok && context.status != LlmStatus::Disabled)
                .then(|| "context model unavailable".to_owned()),
            ..LlmResult::disabled("context")
        };
        Detection {
            entities: merge_results(std::iter::once(ner).chain(escalation).chain([context_tier])),
            context: Some(context),
        }
    }
}

/// How bad a tier's status is: a tier that was not asked to run (disabled)
/// says nothing, and a failed tier outweighs every tier that answered.
fn severity(status: LlmStatus) -> u8 {
    match status {
        LlmStatus::Disabled => 0,
        LlmStatus::Ok => 1,
        LlmStatus::Timeout => 2,
        LlmStatus::Down => 3,
    }
}

/// Combine the tiers that ran. The status is the WORST status of the tiers
/// that were asked to run, so one failed tier makes the whole check failed
/// and the extension fails closed; entities from tiers that did answer are
/// still kept.
fn merge_results(results: impl IntoIterator<Item = LlmResult>) -> LlmResult {
    let mut combined = LlmResult::disabled(Engine::Tiered.as_str());
    let mut seen = HashSet::new();
    for result in results {
        combined.latency_ms += result.latency_ms;
        if severity(result.status) > severity(combined.status) {
            combined.status = result.status;
            combined.error = result.error;
            combined.endpoint = result.endpoint;
        }
        if result.status == LlmStatus::Ok {
            combined.entities.extend(result.entities.into_iter().filter(|entity| {
                seen.insert((entity.kind.clone(), entity.value.clone()))
            }));
        }
    }
    combined
}

impl EntityDetector for TieredDetector {
    fn name(&self) -> &str {
        Engine::Tiered.as_str()
    }

    fn warm(&self) {
        self.ner.warm();
        self.context.warm();
    }

    fn detect(&self, text: &str, custom: &[CustomLlmDetector]) -> LlmResult {
        self.run(text, custom, true).entities
    }

    fn detect_patient(&self, text: &str) -> LlmResult {
        self.run(text, &[], true).entities
    }

    fn scan_prompt<'a>(&self, text: &'a str, policies: &PolicyIndex) -> Detection<'a> {
        self.run(text, policies.custom_llm_detectors(), policies.any_llm_detector_active())
    }

    fn scan_patient<'a>(&self, text: &'a str, policies: &PolicyIndex) -> Detection<'a> {
        self.run(text, policies.custom_llm_detectors(), true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::{LlmConfig, LlmEntity};
    use serde_json::json;

    #[test]
    fn regex_engine_does_not_construct_model_tiers() {
        let config = DetectorConfig::from_sources(None, |key| {
            (key == "AIDLP_DETECTOR_ENGINE").then(|| "regex".to_owned())
        });
        let detector = build_detector(
            config.engine,
            || panic!("unexpected NER"),
            || panic!("unexpected context"),
            || panic!("unexpected LLM"),
        );
        assert_eq!(detector.name(), "regex");
        assert_eq!(detector.detect_patient("test").status, LlmStatus::Disabled);
    }

    #[test]
    fn detector_config_defaults_to_tiered() {
        for file in [None, Some(&json!({})), Some(&json!({"engine": "unknown"})),
                     Some(&json!({"engine": 123}))] {
            let config = DetectorConfig::from_sources(file, |_| None);
            assert_eq!(config.engine, Engine::Tiered);
            assert_eq!(config.ner.model_dir, "models/gliner");
            assert_eq!(config.ner.threshold, None);
            assert_eq!(config.ner.max_chars, 4000);
            assert_eq!(config.ner.timeout_ms, DEFAULT_NER_TIMEOUT_MS);
            assert_eq!(config.ner.max_input_chars, DEFAULT_NER_MAX_INPUT_CHARS);
            assert!(config.context.enabled);
            assert_eq!(config.context.threshold, 0.40);
            assert_eq!(config.context.action, "warn");
            assert!(!config.context.escalate_to_llm);
        }
    }

    #[test]
    fn detector_config_reads_each_engine_and_its_settings() {
        for (value, expected) in [
            ("tiered", Engine::Tiered), ("ner", Engine::Ner), (" LLM ", Engine::Llm),
        ] {
            let file = json!({
                "engine": value,
                "ner": {"modelDir": "demo", "threshold": 0.7, "maxChars": 6000,
                        "timeoutMs": 2500, "maxInputChars": 9000},
                "context": {"enabled": false, "threshold": 0.8, "action": "block", "escalateToLlm": true}
            });
            let config = DetectorConfig::from_sources(Some(&file), |_| None);
            assert_eq!(config.engine, expected);
            assert_eq!(config.ner, NerConfig {
                model_dir: "demo".into(), threshold: Some(0.7), max_chars: 6000,
                timeout_ms: 2500, max_input_chars: 9000,
            });
            assert_eq!(config.context, ContextConfig {
                enabled: false, threshold: 0.8, action: "block".into(), escalate_to_llm: true,
            });
        }
    }

    #[test]
    fn detector_engine_env_takes_precedence_case_insensitively() {
        let file = json!({"engine": "tiered"});
        for (value, expected) in [(" NeR ", Engine::Ner), ("unknown", Engine::Tiered)] {
            let config = DetectorConfig::from_sources(Some(&file), |key| {
                (key == "AIDLP_DETECTOR_ENGINE").then(|| value.into())
            });
            assert_eq!(config.engine, expected);
        }
    }

    #[test]
    fn llm_wrapper_delegates_both_paths_to_the_existing_detector() {
        let config = LlmConfig {
            enabled: false,
            model: "test-model".into(),
            ..LlmConfig::default()
        };
        let llm = LlmDetector::new(config);
        let detector: &dyn EntityDetector = &llm;
        let text = "patient name";
        assert_eq!(detector.name(), "test-model");
        let prompt = detector.detect(text, &[]);
        let image = detector.detect_patient(text);
        assert_eq!(prompt.status, LlmStatus::Disabled);
        assert_eq!(image.status, LlmStatus::Disabled);
        assert_eq!(prompt.to_json(), llm.detect_with_custom(text, &[]).to_json());
        assert_eq!(image.to_json(), llm.detect_patient(text).to_json());
    }

    #[test]
    fn tier_results_merge_by_kind_and_value_and_sum_latency() {
        let first = LlmEntity { kind: "first".into(), value: "duplicate".into() };
        let second = LlmEntity { kind: "second".into(), value: first.value.clone() };
        let result = merge_results([
            LlmResult {
                status: LlmStatus::Timeout, latency_ms: 8,
                ..LlmResult::disabled("slow tier")
            },
            LlmResult {
                status: LlmStatus::Ok, latency_ms: 4, entities: vec![first.clone()],
                ..LlmResult::disabled("tier one")
            },
            LlmResult {
                status: LlmStatus::Ok, latency_ms: 2, entities: vec![first.clone(), second.clone()],
                ..LlmResult::disabled("tier two")
            },
        ]);
        // One tier timed out, so the check as a whole did not complete, even
        // though the others answered. Their entities are still kept.
        assert_eq!(result.status, LlmStatus::Timeout);
        assert_eq!(result.latency_ms, 14);
        assert_eq!(result.entities, [first, second]);
    }

    #[test]
    fn merged_status_is_the_worst_of_the_tiers_that_ran() {
        let tier = |status| LlmResult { status, ..LlmResult::disabled("tier") };
        use LlmStatus::*;
        for (statuses, expected) in [
            (vec![], Disabled),
            (vec![Disabled, Disabled], Disabled),
            (vec![Ok, Disabled], Ok),
            (vec![Disabled, Ok, Ok], Ok),
            (vec![Ok, Timeout], Timeout),
            (vec![Timeout, Ok], Timeout),
            (vec![Ok, Down, Timeout], Down),
            (vec![Down, Ok], Down),
        ] {
            let merged = merge_results(statuses.iter().map(|status| tier(*status)));
            assert_eq!(merged.status, expected, "{statuses:?}");
        }
        let failed = merge_results([
            LlmResult { status: Ok, ..LlmResult::disabled("ner") },
            LlmResult { status: Down, error: Some("refused".into()), ..LlmResult::disabled("llm") },
        ]);
        assert_eq!(failed.error.as_deref(), Some("refused"));
    }

    #[test]
    fn escalation_alias_is_used_when_nested_setting_is_absent() {
        let alias = json!({"llm_escalation": true});
        assert!(DetectorConfig::from_sources(Some(&alias), |_| None).context.escalate_to_llm);
        let nested = json!({"llm_escalation": true, "context": {"escalateToLlm": false}});
        assert!(!DetectorConfig::from_sources(Some(&nested), |_| None).context.escalate_to_llm);
    }

    struct RecordingDetector {
        name: &'static str,
        calls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl EntityDetector for RecordingDetector {
        fn name(&self) -> &str {
            self.name
        }

        fn detect(&self, text: &str, _: &[CustomLlmDetector]) -> LlmResult {
            self.calls.lock().unwrap().push(text.to_owned());
            LlmResult { status: LlmStatus::Ok, ..LlmResult::disabled(self.name) }
        }

        fn detect_patient(&self, text: &str) -> LlmResult {
            self.detect(text, &[])
        }
    }

    struct ScriptedEmbedder;
    impl crate::context::Embedder for ScriptedEmbedder {
        fn embed(&self, texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
            Ok(texts.iter().map(|text| {
                if text.trim_start().starts_with("Ordinary") { vec![0.0, 1.0] } else { vec![1.0, 0.0] }
            }).collect())
        }
    }

    #[test]
    fn configured_engines_and_escalation_call_only_the_selected_tiers() {
        use std::sync::{Arc, Mutex};

        let flagged = "Flagged sentence. Ordinary sentence.";
        let clean = "Ordinary sentence.";
        for (engine, enabled, escalate, llm_enabled, text, expected_llm) in [
            (Engine::Llm, true, true, true, flagged, Some(flagged)),
            (Engine::Ner, true, true, true, flagged, None),
            (Engine::Tiered, true, false, true, flagged, None),
            (Engine::Tiered, false, true, true, flagged, None),
            (Engine::Tiered, true, true, false, flagged, None),
            (Engine::Tiered, true, true, true, clean, None),
            (Engine::Tiered, true, true, true, flagged, Some("Flagged sentence.")),
        ] {
            let ner_calls = Arc::new(Mutex::new(Vec::new()));
            let llm_calls = Arc::new(Mutex::new(Vec::new()));
            let detector = build_detector(
                engine,
                || Box::new(RecordingDetector { name: "ner", calls: Arc::clone(&ner_calls) }),
                || ContextDetector::new(ContextConfig {
                    enabled, threshold: 0.62, action: "warn".into(), escalate_to_llm: escalate,
                }, Box::new(ScriptedEmbedder)),
                || (llm_enabled, Box::new(RecordingDetector { name: "llm", calls: Arc::clone(&llm_calls) })),
            );
            let policy = PolicyIndex::from_json(None);
            let scan = detector.scan_prompt(text, &policy);
            assert_eq!(scan.context.is_some(), engine == Engine::Tiered);
            if let Some(context) = scan.context {
                assert_eq!(context.status, if enabled { LlmStatus::Ok } else { LlmStatus::Disabled });
                assert_eq!(!context.flagged_sentences.is_empty(), enabled && text == flagged);
            }
            let ner = ner_calls.lock().unwrap();
            let llm = llm_calls.lock().unwrap();
            assert_eq!(ner.as_slice(), if engine == Engine::Llm { Vec::new() } else { vec![text] });
            assert_eq!(llm.as_slice(), expected_llm.into_iter().collect::<Vec<_>>());
        }
    }

    /// Stands in for a local model: optionally slow, as a cold load or a long
    /// prompt on a slow CPU is, and records what it was asked to scan.
    struct SlowDetector {
        load: Duration,
        loaded: std::sync::OnceLock<()>,
        delay: Duration,
        calls: Arc<std::sync::Mutex<Vec<usize>>>,
    }

    impl EntityDetector for SlowDetector {
        fn name(&self) -> &str {
            "slow"
        }

        fn warm(&self) {
            self.loaded.get_or_init(|| std::thread::sleep(self.load));
        }

        fn detect(&self, text: &str, _: &[CustomLlmDetector]) -> LlmResult {
            std::thread::sleep(self.delay);
            self.calls.lock().unwrap().push(text.chars().count());
            LlmResult { status: LlmStatus::Ok, ..LlmResult::disabled("slow") }
        }

        fn detect_patient(&self, text: &str) -> LlmResult {
            self.detect(text, &[])
        }
    }

    fn bounded(delay_ms: u64, timeout_ms: u64, max_chars: u64) -> (BoundedDetector, Arc<std::sync::Mutex<Vec<usize>>>) {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let inner = SlowDetector {
            load: Duration::ZERO,
            loaded: std::sync::OnceLock::new(),
            delay: Duration::from_millis(delay_ms),
            calls: Arc::clone(&calls),
        };
        (BoundedDetector::new(Arc::new(inner), timeout_ms, max_chars), calls)
    }

    fn loading(load_ms: u64, delay_ms: u64, load_timeout_ms: u64) -> BoundedDetector {
        let inner = SlowDetector {
            load: Duration::from_millis(load_ms),
            loaded: std::sync::OnceLock::new(),
            delay: Duration::from_millis(delay_ms),
            calls: Arc::default(),
        };
        BoundedDetector {
            load_timeout: Duration::from_millis(load_timeout_ms),
            ..BoundedDetector::new(Arc::new(inner), 200, 1000)
        }
    }

    #[test]
    fn model_loading_does_not_use_up_the_prompt_deadline() {
        let detector = loading(600, 0, 10_000);
        assert_eq!(detector.detect("Jane Smith", &[]).status, LlmStatus::Ok);
        // The deadline still applies to the scan itself, loaded or not.
        let slow = loading(600, 1500, 10_000).detect("Jane Smith", &[]);
        assert_eq!(slow.status, LlmStatus::Timeout);
        assert!(slow.error.as_deref().is_some_and(|e| e.contains("did not finish within 200 ms")));
    }

    #[test]
    fn model_that_does_not_finish_loading_reports_timeout_not_clean() {
        let detector = loading(1500, 0, 100);
        let started = Instant::now();
        let result = detector.detect("Jane Smith", &[]);
        assert_eq!(result.status, LlmStatus::Timeout);
        assert!(result.entities.is_empty());
        assert!(result.error.as_deref().is_some_and(|e| e.contains("still loading after 100 ms")));
        assert!(started.elapsed() < Duration::from_millis(1000), "{:?}", started.elapsed());
    }

    #[test]
    fn bounded_detector_passes_through_answers_inside_the_deadline() {
        let (detector, calls) = bounded(0, 2000, 100);
        let result = detector.detect("Jane Smith", &[]);
        assert_eq!(result.status, LlmStatus::Ok);
        assert_eq!(detector.detect_patient("Jane").status, LlmStatus::Ok);
        assert_eq!(*calls.lock().unwrap(), [10, 4]);
    }

    #[test]
    fn slow_prompt_reports_timeout_not_clean() {
        let (detector, _) = bounded(1500, 100, 1000);
        let started = Instant::now();
        let result = detector.detect("Jane Smith lives at 12 Oak Street", &[]);
        assert_eq!(result.status, LlmStatus::Timeout);
        assert!(result.entities.is_empty());
        assert!(result.error.as_deref().is_some_and(|e| e.contains("did not finish within 100 ms")));
        // The prompt waits for the deadline, not for the model.
        assert!(started.elapsed() < Duration::from_millis(1000), "{:?}", started.elapsed());
    }

    #[test]
    fn stuck_model_does_not_pile_up_workers() {
        let (detector, _) = bounded(1500, 50, 1000);
        for _ in 0..MAX_IN_FLIGHT {
            assert_eq!(detector.detect("one", &[]).status, LlmStatus::Timeout);
        }
        let started = Instant::now();
        let busy = detector.detect("two", &[]);
        assert_eq!(busy.status, LlmStatus::Timeout);
        assert!(busy.error.as_deref().is_some_and(|e| e.contains("still busy")));
        assert!(started.elapsed() < Duration::from_millis(40), "busy answer should not wait");
    }

    #[test]
    fn prompt_over_the_input_cap_is_not_scanned_and_reports_timeout() {
        let (detector, calls) = bounded(0, 2000, 10);
        assert_eq!(detector.detect("0123456789", &[]).status, LlmStatus::Ok);
        // Characters, not bytes: ten non-ASCII characters are still inside the cap.
        assert_eq!(detector.detect("éééééééééé", &[]).status, LlmStatus::Ok);
        let long = detector.detect("01234567890", &[]);
        assert_eq!(long.status, LlmStatus::Timeout);
        assert!(long.error.as_deref().is_some_and(|e| e.contains("over the 10-character NER limit")));
        assert_eq!(detector.detect_patient(&"x".repeat(11)).status, LlmStatus::Timeout);
        assert_eq!(*calls.lock().unwrap(), [10, 10], "over-cap prompts never reach the model");
    }

    #[test]
    fn tiered_engine_with_missing_models_fails_the_ai_check() {
        let config = DetectorConfig::from_sources(Some(&json!({
            "engine": "tiered",
            "ner": {"modelDir": "missing-gliner-tiered-fixture"}
        })), |_| None);
        struct NoModel;
        impl crate::context::Embedder for NoModel {
            fn embed(&self, _: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
                anyhow::bail!("MiniLM is unavailable")
            }
        }
        for context_model_present in [true, false] {
            let detector = build_detector(
                config.engine,
                || Box::new(BoundedDetector::new(
                    Arc::new(crate::ner::NerDetector::new(config.ner.clone())),
                    config.ner.timeout_ms,
                    config.ner.max_input_chars,
                )),
                || ContextDetector::new(config.context.clone(), if context_model_present {
                    Box::new(ScriptedEmbedder)
                } else {
                    Box::new(NoModel)
                }),
                || panic!("escalation is off by default"),
            );
            let policy = PolicyIndex::from_json(None);
            let scan = detector.scan_prompt("Ordinary note for Jane Smith.", &policy);
            // Down, which the extension's policy engine treats as a failed AI
            // check and blocks on: never "disabled", which it sends as clean.
            assert_eq!(scan.entities.status, LlmStatus::Down);
            assert_eq!(scan.entities.to_json()["status"], "down");
            assert_eq!(
                scan.context.unwrap().status,
                if context_model_present { LlmStatus::Ok } else { LlmStatus::Down }
            );
        }
    }

    #[test]
    fn missing_context_model_alone_fails_the_ai_check() {
        struct NoModel;
        impl crate::context::Embedder for NoModel {
            fn embed(&self, _: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
                anyhow::bail!("MiniLM is unavailable")
            }
        }
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let detector = build_detector(
            Engine::Tiered,
            || Box::new(RecordingDetector { name: "ner", calls: Arc::clone(&calls) }),
            || ContextDetector::new(ContextConfig {
                enabled: true, threshold: 0.4, action: "warn".into(), escalate_to_llm: false,
            }, Box::new(NoModel)),
            || panic!("escalation is off"),
        );
        let scan = detector.scan_prompt("Ordinary sentence.", &PolicyIndex::from_json(None));
        assert_eq!(scan.entities.status, LlmStatus::Down);
        assert_eq!(scan.entities.error.as_deref(), Some("context model unavailable"));
    }
}
