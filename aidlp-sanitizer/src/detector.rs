//! Host configuration and the common result contract for model-based detectors.

use crate::llm::{LlmDetector, LlmResult, LlmStatus};
use crate::text_scan::CustomLlmDetector;
use serde_json::Value;
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Engine {
    Tiered,
    Ner,
    #[default]
    Llm,
}

impl Engine {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tiered => "tiered",
            Self::Ner => "ner",
            Self::Llm => "llm",
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct NerConfig {
    pub model_dir: String,
    pub threshold: f64,
    pub max_chars: u64,
}

#[derive(Debug, PartialEq)]
pub struct ContextConfig {
    pub enabled: bool,
    pub threshold: f64,
    pub action: String,
    pub escalate_to_llm: bool,
}

#[derive(Debug, PartialEq)]
pub struct DetectorConfig {
    pub engine: Engine,
    // The host parses these settings in M1. Their consumers arrive in M2/M3.
    #[allow(dead_code)]
    pub ner: NerConfig,
    #[allow(dead_code)]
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
                model_dir: ner.get("modelDir").and_then(Value::as_str)
                    .unwrap_or("models/gliner").to_string(),
                threshold: ner.get("threshold").and_then(Value::as_f64).unwrap_or(0.5),
                max_chars: ner.get("maxChars").and_then(Value::as_u64).unwrap_or(4000),
            },
            context: ContextConfig {
                enabled: context.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                threshold: context.get("threshold").and_then(Value::as_f64).unwrap_or(0.62),
                action: context.get("action").and_then(Value::as_str).unwrap_or("warn").to_string(),
                escalate_to_llm: context.get("escalateToLlm").and_then(Value::as_bool).unwrap_or(false),
            },
        }
    }
}

pub trait EntityDetector: Send + Sync {
    /// Name reported in the compatibility `llm.model` field when disabled.
    fn name(&self) -> &str;
    fn detect(&self, text: &str, custom: &[CustomLlmDetector]) -> LlmResult;
    fn detect_patient(&self, text: &str) -> LlmResult;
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

/// Tier 0 runs in text_scan for every engine. In M1, both Tiered and Ner have
/// no model tiers, so the model result is Disabled and the host runs Tier 0
/// alone. LLM escalation needs a Tier 2 result and arrives with that tier.
pub struct TieredDetector {
    engine: Engine,
    tiers: Vec<Box<dyn EntityDetector>>,
}

impl TieredDetector {
    pub fn new(engine: Engine) -> Self {
        Self { engine, tiers: Vec::new() }
    }

    fn collect_results(&self, detect: impl Fn(&dyn EntityDetector) -> LlmResult) -> LlmResult {
        let mut combined = LlmResult::disabled(self.name());
        let mut seen = HashSet::new();
        for tier in &self.tiers {
            let result = detect(tier.as_ref());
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
}

impl EntityDetector for TieredDetector {
    fn name(&self) -> &str {
        self.engine.as_str()
    }

    fn detect(&self, text: &str, custom: &[CustomLlmDetector]) -> LlmResult {
        self.collect_results(|tier| tier.detect(text, custom))
    }

    fn detect_patient(&self, text: &str) -> LlmResult {
        self.collect_results(|tier| tier.detect_patient(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::{LlmConfig, LlmEntity};
    use serde_json::json;

    #[test]
    fn detector_config_defaults_to_llm() {
        for file in [None, Some(&json!({})), Some(&json!({"engine": "unknown"})),
                     Some(&json!({"engine": 123}))] {
            let config = DetectorConfig::from_sources(file, |_| None);
            assert_eq!(config.engine, Engine::Llm);
            assert_eq!(config.ner.model_dir, "models/gliner");
            assert_eq!(config.ner.threshold, 0.5);
            assert_eq!(config.ner.max_chars, 4000);
            assert!(config.context.enabled);
            assert_eq!(config.context.threshold, 0.62);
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
            assert_eq!(config.ner, NerConfig { model_dir: "demo".into(), threshold: 0.7, max_chars: 6000 });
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
                assert_eq!(key, "AIDLP_DETECTOR_ENGINE");
                Some(value.into())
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
    fn tiered_and_ner_have_no_model_in_m1() {
        for engine in [Engine::Tiered, Engine::Ner] {
            let detector = TieredDetector::new(engine);
            for result in [detector.detect("text", &[]), detector.detect_patient("image text")] {
                assert_eq!(result.status, LlmStatus::Disabled);
                assert_eq!(result.model, engine.as_str());
                assert_eq!(result.latency_ms, 0);
                assert!(result.entities.is_empty());
            }
        }
    }

    #[test]
    fn tier_results_merge_by_kind_and_value_and_sum_latency() {
        struct Stub(LlmResult);
        impl EntityDetector for Stub {
            fn name(&self) -> &str { &self.0.model }
            fn detect(&self, _: &str, _: &[CustomLlmDetector]) -> LlmResult { self.0.clone() }
            fn detect_patient(&self, _: &str) -> LlmResult { self.0.clone() }
        }

        let first = LlmEntity { kind: "first".into(), value: "duplicate".into() };
        let second = LlmEntity { kind: "second".into(), value: first.value.clone() };
        let detector = TieredDetector {
            engine: Engine::Tiered,
            tiers: vec![
                Box::new(Stub(LlmResult {
                    status: LlmStatus::Timeout, latency_ms: 8,
                    ..LlmResult::disabled("slow tier")
                })),
                Box::new(Stub(LlmResult {
                    status: LlmStatus::Ok, latency_ms: 4, entities: vec![first.clone()],
                    ..LlmResult::disabled("tier one")
                })),
                Box::new(Stub(LlmResult {
                    status: LlmStatus::Ok, latency_ms: 2, entities: vec![first.clone(), second.clone()],
                    ..LlmResult::disabled("tier two")
                })),
            ],
        };
        let result = detector.detect("text", &[]);
        assert_eq!(result.status, LlmStatus::Ok);
        assert_eq!(result.latency_ms, 14);
        assert_eq!(result.entities, [first, second]);
    }
}
