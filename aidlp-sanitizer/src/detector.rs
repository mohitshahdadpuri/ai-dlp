//! Host configuration and the common result contract for model-based detectors.

use crate::context::{ContextDetector, ContextReport};
use crate::llm::{LlmDetector, LlmResult, LlmStatus};
use crate::text_scan::{CustomLlmDetector, PolicyIndex};
use serde_json::Value;
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Engine {
    Tiered,
    Ner,
    Regex,
    #[default]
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
}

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
                hlog!(crate::LOG_WARN, "unknown detector engine; defaulting to llm");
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
        Detection {
            entities: merge_results(std::iter::once(ner).chain(escalation)),
            context: Some(context),
        }
    }
}

fn merge_results(results: impl IntoIterator<Item = LlmResult>) -> LlmResult {
    let mut combined = LlmResult::disabled(Engine::Tiered.as_str());
    let mut seen = HashSet::new();
    for result in results {
        combined.latency_ms += result.latency_ms;
        if result.status == LlmStatus::Ok {
            combined.status = LlmStatus::Ok;
            combined.error = None;
            combined.endpoint = None;
            combined.entities.extend(result.entities.into_iter().filter(|entity| {
                seen.insert((entity.kind.clone(), entity.value.clone()))
            }));
        } else if combined.status == LlmStatus::Disabled && result.status != LlmStatus::Disabled {
            combined.status = result.status;
            combined.error = result.error;
            combined.endpoint = result.endpoint;
        }
    }
    combined
}

impl EntityDetector for TieredDetector {
    fn name(&self) -> &str {
        Engine::Tiered.as_str()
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
    fn detector_config_defaults_to_llm() {
        for file in [None, Some(&json!({})), Some(&json!({"engine": "unknown"})),
                     Some(&json!({"engine": 123}))] {
            let config = DetectorConfig::from_sources(file, |_| None);
            assert_eq!(config.engine, Engine::Llm);
            assert_eq!(config.ner.model_dir, "models/gliner");
            assert_eq!(config.ner.threshold, None);
            assert_eq!(config.ner.max_chars, 4000);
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
                "ner": {"modelDir": "demo", "threshold": 0.7, "maxChars": 6000},
                "context": {"enabled": false, "threshold": 0.8, "action": "block", "escalateToLlm": true}
            });
            let config = DetectorConfig::from_sources(Some(&file), |_| None);
            assert_eq!(config.engine, expected);
            assert_eq!(config.ner, NerConfig { model_dir: "demo".into(), threshold: Some(0.7), max_chars: 6000 });
            assert_eq!(config.context, ContextConfig {
                enabled: false, threshold: 0.8, action: "block".into(), escalate_to_llm: true,
            });
        }
    }

    #[test]
    fn detector_engine_env_takes_precedence_case_insensitively() {
        let file = json!({"engine": "tiered"});
        for (value, expected) in [(" NeR ", Engine::Ner), ("unknown", Engine::Llm)] {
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
        assert_eq!(result.status, LlmStatus::Ok);
        assert_eq!(result.latency_ms, 14);
        assert_eq!(result.entities, [first, second]);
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

}
