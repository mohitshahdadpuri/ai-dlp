//! GLiNER v2.1 span inference using the host's ONNX Runtime.

use crate::detector::{Detection, EntityDetector, NerConfig};
use crate::llm::{LlmEntity, LlmResult, LlmStatus};
use crate::text_scan::{CustomLlmDetector, PolicyIndex};
use anyhow::{Context, Result, bail, ensure};
use ort::session::Session;
use ort::value::{Tensor, TensorElementType, ValueType};
use regex::{Match, Regex};
use serde_json::Value;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;
use tokenizers::{Encoding, Tokenizer};

const MODEL_NAME: &str = "gliner";
const LABELS: &[(&str, &str)] = &[
    ("person", "PersonName"),
    ("address", "Address"),
    ("organization", "Organization"),
    ("date of birth", "DateOfBirth"),
    ("bank account number", "BankAccount"),
    ("medical condition", "MedicalInfo"),
    ("personal identification number", "OtherPII"),
    ("password or credential", "CredentialsAndSecrets"),
];

fn labels(custom: &[CustomLlmDetector]) -> Vec<(&str, &str)> {
    LABELS
        .iter()
        .copied()
        .chain(
            custom
                .iter()
                .map(|entry| (entry.name.as_str(), entry.name.as_str())),
        )
        .collect()
}

fn words(text: &str) -> Vec<Match<'_>> {
    static WORDS: OnceLock<Regex> = OnceLock::new();
    WORDS
        .get_or_init(|| Regex::new(r"\w+(?:[-_]\w+)*|\S").expect("valid word regex"))
        .find_iter(text)
        .collect()
}

/// Byte offsets at the ends of sentences, keeping decimal points and
/// punctuation within words intact.
pub(crate) fn sentence_ends(text: &str) -> impl Iterator<Item = usize> + '_ {
    let mut chars = text.char_indices();
    std::iter::from_fn(move || {
        for (offset, ch) in chars.by_ref() {
            if ch == '\n'
                || (matches!(ch, '.' | '!' | '?' | '।' | '。' | '！' | '？')
                    && text[offset + ch.len_utf8()..].starts_with(char::is_whitespace))
            {
                return Some(offset + ch.len_utf8());
            }
        }
        None
    })
    .chain(std::iter::once(text.len()))
}

fn chunks(mut text: &str, max_chars: usize) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if text.is_empty() {
            return None;
        }
        let Some((limit, _)) = text.char_indices().nth(max_chars) else {
            return Some(std::mem::take(&mut text));
        };
        // A character cutoff is needed for sentences longer than the limit.
        let lookahead = text[limit..].chars().next().map_or(0, char::len_utf8);
        let end = sentence_ends(&text[..limit + lookahead])
            .take_while(|&end| end <= limit)
            .last()
            .or_else(|| {
                text[..limit]
                    .rfind(char::is_whitespace)
                    .filter(|&end| end > 0)
            })
            .unwrap_or(limit);
        let (chunk, rest) = text.split_at(end);
        text = rest;
        Some(chunk)
    })
}

fn word_mask(encoding: &Encoding, prompt_words: usize) -> Vec<i64> {
    let mut previous = None;
    encoding
        .get_word_ids()
        .iter()
        .map(|&word| {
            let mask = match word {
                Some(index) if word != previous && index as usize >= prompt_words => {
                    index as i64 - prompt_words as i64 + 1
                }
                _ => 0,
            };
            previous = word;
            mask
        })
        .collect()
}

fn spans(count: usize, max_width: usize) -> (Vec<i64>, Vec<bool>) {
    let mut indices = Vec::with_capacity(count * max_width * 2);
    let mut mask = Vec::with_capacity(count * max_width);
    for start in 0..count {
        for end in start..start + max_width {
            indices.extend([start as i64, end as i64]);
            mask.push(end < count);
        }
    }
    (indices, mask)
}

fn decode(
    text: &str,
    words: &[Match<'_>],
    labels: &[(&str, &str)],
    width: usize,
    logits: &[f32],
    threshold: f64,
) -> Vec<LlmEntity> {
    let mut candidates = Vec::new();
    for (index, logits) in logits.chunks_exact(labels.len()).enumerate() {
        let start = index / width;
        let end = start + index % width;
        if end >= words.len() {
            continue;
        }
        for (label, &logit) in logits.iter().enumerate() {
            let score = 1.0 / (1.0 + (-f64::from(logit)).exp());
            if score >= threshold {
                candidates.push((score, start, end, label));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mut occupied = vec![false; words.len()];
    let mut entities = Vec::new();
    for (_, start, end, label) in candidates {
        let positions = &mut occupied[start..=end];
        if !positions.iter().any(|&used| used) {
            positions.fill(true);
            entities.push(LlmEntity {
                kind: labels[label].1.to_string(),
                value: text[words[start].start()..words[end].end()].to_string(),
            });
        }
    }
    entities
}

struct ModelConfig {
    max_width: usize,
    max_len: usize,
}

impl ModelConfig {
    fn from_json(json: Value) -> Result<Self> {
        ensure!(json.is_object(), "expected a GLiNER config object");
        let setting = |key, default| {
            json.get(key)
                .cloned()
                .map_or(Ok(default), serde_json::from_value::<usize>)
        };
        let max_width = setting("max_width", 12)?;
        let max_len = setting("max_len", 384)?;
        ensure!(
            (1..=512).contains(&max_width) && max_len > 0,
            "invalid GLiNER span width or word limit"
        );
        Ok(Self { max_width, max_len })
    }
}

struct Model {
    session: Mutex<Session>,
    tokenizer: Tokenizer,
    config: ModelConfig,
    max_tokens: usize,
    lengths_rank: usize,
    logits_name: String,
}

fn model_path(dir: &Path) -> std::path::PathBuf {
    let quantized = dir.join("model_quantized.onnx");
    if quantized.is_file() {
        quantized
    } else {
        dir.join("model.onnx")
    }
}

impl Model {
    fn load(dir: &Path) -> Result<Self> {
        let onnx = model_path(dir);
        ensure!(onnx.is_file(), "missing model_quantized.onnx or model.onnx");
        let config = ModelConfig::from_json(
            serde_json::from_slice(
                &std::fs::read(dir.join("gliner_config.json"))
                    .context("read gliner_config.json")?,
            )
            .context("parse gliner_config.json")?,
        )?;
        let mut tokenizer = Tokenizer::from_file(dir.join("tokenizer.json"))
            .map_err(|e| anyhow::anyhow!("read tokenizer.json: {e}"))?;
        for token in ["<<ENT>>", "<<SEP>>"] {
            ensure!(
                tokenizer.token_to_id(token).is_some(),
                "missing tokenizer token {token}"
            );
        }
        let max_tokens = tokenizer
            .get_truncation()
            .map_or(512, |config| config.max_length);
        tokenizer
            .with_truncation(None)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        tokenizer.with_padding(None);
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
        let session = Session::builder()
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .with_intra_threads(threads)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .commit_from_file(onnx)
            .context("load GLiNER ONNX session")?;

        let names = [
            "input_ids",
            "attention_mask",
            "words_mask",
            "text_lengths",
            "span_idx",
            "span_mask",
        ];
        ensure!(
            session.inputs().len() == names.len()
                && names
                    .iter()
                    .all(|name| session.inputs().iter().any(|input| input.name() == *name)),
            "unexpected GLiNER ONNX inputs"
        );
        let lengths = session
            .inputs()
            .iter()
            .find(|input| input.name() == "text_lengths");
        let lengths_rank = match lengths.map(|input| input.dtype()) {
            Some(ValueType::Tensor { shape, .. }) if (1..=2).contains(&shape.len()) => shape.len(),
            _ => bail!("invalid GLiNER text_lengths shape"),
        };
        let logits = session
            .outputs()
            .iter()
            .filter(|output| {
                matches!(output.dtype(), ValueType::Tensor {
                ty: TensorElementType::Float32, shape, ..
            } if shape.len() == 4)
            })
            .max_by_key(|output| output.name() == "logits")
            .context("missing GLiNER span logits output")?;
        let logits_name = logits.name().to_string();
        Ok(Self {
            session: Mutex::new(session),
            tokenizer,
            config,
            max_tokens,
            lengths_rank,
            logits_name,
        })
    }

    fn infer(&self, text: &str, labels: &[(&str, &str)], threshold: f64) -> Result<Vec<LlmEntity>> {
        let words = words(text);
        let mut prompt = Vec::with_capacity(labels.len() * 2 + 1);
        for &(label, _) in labels {
            prompt.extend(["<<ENT>>", label]);
        }
        prompt.push("<<SEP>>");
        let mut entities = Vec::new();
        let mut remaining = words.as_slice();
        while !remaining.is_empty() {
            let mut count = remaining.len().min(self.config.max_len);
            let encoding = loop {
                let mut sequence = prompt.clone();
                sequence.extend(remaining[..count].iter().map(Match::as_str));
                let encoding = self
                    .tokenizer
                    .encode(sequence, true)
                    .map_err(|e| anyhow::anyhow!("encode GLiNER input: {e}"))?;
                if encoding.len() <= self.max_tokens {
                    break encoding;
                }
                ensure!(
                    count > 1,
                    "GLiNER label prompt or word exceeds the model token limit"
                );
                count /= 2;
            };
            entities.extend(self.infer_window(
                text,
                &remaining[..count],
                labels,
                &encoding,
                prompt.len(),
                threshold,
            )?);
            remaining = &remaining[count..];
        }
        Ok(entities)
    }

    fn infer_window(
        &self,
        text: &str,
        words: &[Match<'_>],
        labels: &[(&str, &str)],
        encoding: &Encoding,
        prompt_len: usize,
        threshold: f64,
    ) -> Result<Vec<LlmEntity>> {
        let count = words.len();
        let width = self.config.max_width;
        let (indices, mask) = spans(count, width);
        let seq_shape = [1, encoding.len()];
        let ids = encoding
            .get_ids()
            .iter()
            .copied()
            .map(i64::from)
            .collect::<Vec<_>>();
        let attention = encoding
            .get_attention_mask()
            .iter()
            .copied()
            .map(i64::from)
            .collect::<Vec<_>>();
        let lengths_shape = [1, 1];
        let mut session = self
            .session
            .lock()
            .map_err(|_| anyhow::anyhow!("GLiNER session lock poisoned"))?;
        let output = session.run(ort::inputs! {
            "input_ids" => Tensor::from_array((seq_shape, ids))?,
            "attention_mask" => Tensor::from_array((seq_shape, attention))?,
            "words_mask" => Tensor::from_array((seq_shape, word_mask(encoding, prompt_len)))?,
            "text_lengths" => Tensor::from_array((&lengths_shape[..self.lengths_rank], vec![count as i64]))?,
            "span_idx" => Tensor::from_array(([1, count * width, 2], indices))?,
            "span_mask" => Tensor::from_array(([1, count * width], mask))?,
        })?;
        let (shape, logits) = output
            .get(&self.logits_name)
            .context("missing GLiNER output")?
            .try_extract_tensor::<f32>()?;
        ensure!(
            shape[..] == [1, count as i64, width as i64, labels.len() as i64],
            "unexpected GLiNER logits shape {shape}"
        );
        Ok(decode(text, words, labels, width, logits, threshold))
    }
}

pub struct NerDetector {
    config: NerConfig,
    model: OnceLock<Result<Model, String>>,
}

impl NerDetector {
    pub fn new(config: NerConfig) -> Self {
        Self {
            config,
            model: OnceLock::new(),
        }
    }

    fn model(&self) -> Result<&Model, &String> {
        self.model
            .get_or_init(|| {
                let dir = crate::resolve_near_exe(&self.config.model_dir);
                Model::load(&dir).map_err(|e| {
                    let reason = format!("NER model unavailable at {}: {e:#}", dir.display());
                    hlog!(crate::LOG_WARN, "{}", reason);
                    reason
                })
            })
            .as_ref()
    }
}

impl EntityDetector for NerDetector {
    fn name(&self) -> &str {
        MODEL_NAME
    }

    fn detect(&self, text: &str, custom: &[CustomLlmDetector]) -> LlmResult {
        let started = Instant::now();
        let mut result = LlmResult::disabled(self.name());
        let Ok(model) = self.model() else {
            return result;
        };
        let labels = labels(custom);
        let max_chars = self.config.max_chars.clamp(1, usize::MAX as u64) as usize;
        result.status = LlmStatus::Ok;
        for chunk in chunks(text, max_chars) {
            match model.infer(chunk, &labels, self.config.threshold) {
                Ok(entities) => result.entities.extend(entities),
                Err(e) => {
                    result.status = LlmStatus::Down;
                    result.error = Some(format!("NER inference failed: {e:#}"));
                    result.entities.clear();
                    break;
                }
            }
        }
        result.latency_ms = started.elapsed().as_millis() as u64;
        result
    }

    fn detect_patient(&self, text: &str) -> LlmResult {
        self.detect(text, &[])
    }

    fn scan_patient<'a>(&self, text: &'a str, policies: &PolicyIndex) -> Detection<'a> {
        Detection {
            entities: self.detect(text, policies.custom_llm_detectors()),
            context: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::DetectorConfig;
    use serde_json::json;

    #[test]
    fn splitter_retains_unicode_and_hyphenated_word_offsets() {
        let text = "é李, Anne-Marie_a 😀.";
        let tokens: Vec<_> = words(text)
            .into_iter()
            .map(|word| (word.as_str(), word.start(), word.end()))
            .collect();
        assert_eq!(
            tokens,
            [
                ("é李", 0, 5),
                (",", 5, 6),
                ("Anne-Marie_a", 7, 19),
                ("😀", 20, 24),
                (".", 24, 25),
            ]
        );
    }

    #[test]
    fn chunking_prefers_sentence_boundaries_and_respects_unicode_limits() {
        assert_eq!(
            chunks("A 2.5. Next. ééééééééé", 8).collect::<Vec<_>>(),
            ["A 2.5.", " Next.", " ééééééé", "éé"]
        );
    }

    #[test]
    fn spans_are_inclusive_and_mask_out_of_bounds_ends() {
        let (indices, mask) = spans(2, 3);
        assert_eq!(indices, [0, 0, 0, 1, 0, 2, 1, 1, 1, 2, 1, 3]);
        assert_eq!(mask, [true, true, false, true, false, false]);
    }

    #[test]
    fn only_first_subtoken_per_text_word_gets_its_word_index() {
        let pieces = [
            "[UNK]", "<<ENT>>", "per", "##son", "<<SEP>>", "An", "##ne", "Lee",
        ];
        let vocab = pieces
            .into_iter()
            .enumerate()
            .map(|(id, piece)| (piece.to_owned(), json!(id)))
            .collect::<serde_json::Map<String, Value>>();
        let tokenizer = Tokenizer::from_bytes(
            json!({
                "model": {"type": "WordPiece", "unk_token": "[UNK]", "vocab": vocab,
                          "continuing_subword_prefix": "##", "max_input_chars_per_word": 100}
            })
            .to_string(),
        )
        .unwrap();
        let encoded = tokenizer
            .encode(vec!["<<ENT>>", "person", "<<SEP>>", "Anne", "Lee"], true)
            .unwrap();
        assert_eq!(encoded.get_tokens(), &pieces[1..]);
        assert_eq!(word_mask(&encoded, 3), [0, 0, 0, 0, 1, 0, 2]);
    }

    #[test]
    fn decoding_thresholds_sigmoid_and_takes_highest_non_overlapping_span() {
        let text = "Anne Marie, Delhi";
        let tokens = words(text);
        let labels = [("person", "PersonName"), ("address", "Address")];
        let mut logits = vec![-10.0; tokens.len() * 2 * labels.len()];
        logits[0] = 1.0; // Anne loses to Anne Marie.
        logits[2] = 3.0; // Anne Marie
        logits[8] = 0.0; // Comma is exactly at the default threshold.
        logits[13] = 1.0; // Delhi
        logits[14] = 10.0; // Invalid end past Delhi.
        let actual = decode(text, &tokens, &labels, 2, &logits, 0.51);
        assert_eq!(
            actual,
            [
                LlmEntity {
                    kind: "PersonName".into(),
                    value: "Anne Marie".into()
                },
                LlmEntity {
                    kind: "Address".into(),
                    value: "Delhi".into()
                },
            ]
        );
        assert_eq!(
            decode(text, &tokens, &labels, 2, &logits, 0.5)[2].value,
            ","
        );
    }

    #[test]
    fn labels_map_to_builtin_and_admin_detector_kinds() {
        let custom = [CustomLlmDetector {
            name: "ProjectCodename".into(),
            placeholder: "PROJECT".into(),
            prompt: String::new(),
            examples: Vec::new(),
        }];
        let labels = labels(&custom);
        for &(_, kind) in &labels[..LABELS.len()] {
            assert!(
                crate::text_scan::LLM_DETECTORS
                    .iter()
                    .any(|&(name, _)| name == kind)
            );
        }
        assert_eq!(labels.last(), Some(&("ProjectCodename", "ProjectCodename")));
    }

    #[test]
    fn model_path_and_config_resolution() {
        let file = json!({"ner_model_dir":"legacy", "ner":{"modelDir":"nested"}});
        let config = DetectorConfig::from_sources(Some(&file), |key| {
            (key == "AIDLP_NER_MODEL_DIR").then(|| "override".into())
        });
        assert_eq!(config.ner.model_dir, "override");
        assert_eq!(
            DetectorConfig::from_sources(Some(&file), |_| None)
                .ner
                .model_dir,
            "nested"
        );
        let legacy = json!({"ner_model_dir":"legacy"});
        assert_eq!(
            DetectorConfig::from_sources(Some(&legacy), |_| None)
                .ner
                .model_dir,
            "legacy"
        );
        let default = DetectorConfig::from_sources(None, |_| None);
        let dir = crate::resolve_near_exe(&default.ner.model_dir);
        assert_eq!(
            dir,
            std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .join("models/gliner")
        );

        let fixture = std::env::current_exe()
            .unwrap()
            .with_file_name("ner-model-path-test");
        std::fs::create_dir_all(&fixture).unwrap();
        let quantized = fixture.join("model_quantized.onnx");
        assert_eq!(model_path(&fixture), fixture.join("model.onnx"));
        std::fs::write(&quantized, "").unwrap();
        assert_eq!(model_path(&fixture), quantized);
        std::fs::remove_dir_all(&fixture).unwrap();
        assert_eq!(ModelConfig::from_json(json!({})).unwrap().max_width, 12);
        assert_eq!(
            ModelConfig::from_json(json!({"max_width":5}))
                .unwrap()
                .max_width,
            5
        );
    }

    #[test]
    fn missing_model_is_disabled_and_failure_is_cached() {
        let config = DetectorConfig::from_sources(None, |_| None);
        let detector = NerDetector::new(NerConfig {
            model_dir: "missing-gliner-test-fixture".into(),
            ..config.ner
        });
        for result in [
            detector.detect("Anne Marie", &[]),
            detector.detect_patient("Anne Marie"),
        ] {
            assert_eq!(result.status, LlmStatus::Disabled);
            assert!(result.entities.is_empty());
        }
        assert!(
            matches!(detector.model.get(), Some(Err(reason)) if reason.contains("model unavailable"))
        );
    }

    #[test]
    #[ignore = "requires a local GLiNER ONNX export in AIDLP_NER_MODEL_DIR"]
    fn real_gliner_model() {
        let Ok(dir) = std::env::var("AIDLP_NER_MODEL_DIR") else {
            return;
        };
        let config = DetectorConfig::from_sources(None, |_| None);
        let detector = NerDetector::new(NerConfig {
            model_dir: dir,
            threshold: 0.35,
            ..config.ner
        });
        assert!(detector.model().is_ok(), "{:?}", detector.model().err());
        let result = detector.detect("My name is Jane Smith and I live at 12 Oak Street.", &[]);
        assert_eq!(result.status, LlmStatus::Ok, "{:?}", result.error);
        assert!(
            result
                .entities
                .iter()
                .any(|entity| entity.kind == "PersonName" && entity.value == "Jane Smith"),
            "{:?}",
            result.entities
        );
        assert!(
            result
                .entities
                .iter()
                .any(|entity| entity.kind == "Address" && entity.value == "12 Oak Street"),
            "{:?}",
            result.entities
        );
    }
}
