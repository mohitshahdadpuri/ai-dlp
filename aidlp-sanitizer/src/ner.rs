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

const MULTILINGUAL_PII_LABELS: &[(&str, &str)] = &[
    ("person", "PersonName"),
    ("address", "Address"),
    ("organization", "Organization"),
    ("date of birth", "DateOfBirth"),
    ("bank account number", "BankAccount"),
    ("medical condition", "MedicalInfo"),
    ("identity card number", "OtherPII"),
    ("password", "CredentialsAndSecrets"),
    ("date", "DateOfBirth"),
];

/// From this score up, the multilingual model's `person` spans are taken as they
/// are. Names in short chat prompts ("email my manager Ravi Kumar") often score
/// lower, so weaker spans count too, if they also pass `plausible_weak_name`.
const CONFIDENT_PERSON: f64 = 0.27;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    V21,
    MultilingualPii,
}

impl Profile {
    fn labels(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::V21 => LABELS,
            Self::MultilingualPii => MULTILINGUAL_PII_LABELS,
        }
    }

    fn threshold(self, label: (&str, &str), configured: Option<f64>) -> f64 {
        if let Some(threshold) = configured {
            return threshold;
        }
        match (self, label) {
            (Self::MultilingualPii, ("address", "Address")) => 0.19,
            (Self::MultilingualPii, ("person", "PersonName")) => 0.17,
            (Self::MultilingualPii, ("date of birth", "DateOfBirth")) => 0.19,
            (Self::MultilingualPii, ("date", "DateOfBirth")) => 0.17,
            (Self::MultilingualPii, ("organization", "Organization")) => 0.55,
            (Self::MultilingualPii, ("bank account number", "BankAccount")) => 0.42,
            (Self::MultilingualPii, ("medical condition", "MedicalInfo")) => 0.45,
            (
                Self::MultilingualPii,
                ("identity card number", "OtherPII") | ("password", "CredentialsAndSecrets"),
            ) => 0.65,
            _ => 0.5,
        }
    }
}

fn labels(profile: Profile, custom: &[CustomLlmDetector]) -> Vec<(&str, &str)> {
    profile
        .labels()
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

enum Window<E> {
    /// The first `count` words fit, with their encoding.
    Fit(usize, E),
    /// The first word alone is over the token limit.
    OversizedWord,
}

/// How many of `words` (at most `max_len`) fit in `max_tokens`, halving the
/// count until they do. `encode(count)` encodes the label prompt plus the
/// first `count` words and returns the token count. Errors only when the label
/// prompt alone leaves no room, which no input can fix.
fn fit_window<E>(
    words: usize,
    max_len: usize,
    max_tokens: usize,
    mut encode: impl FnMut(usize) -> Result<(usize, E)>,
) -> Result<Window<E>> {
    let mut count = words.min(max_len).max(1);
    loop {
        let (tokens, encoding) = encode(count)?;
        if tokens <= max_tokens {
            return Ok(Window::Fit(count, encoding));
        }
        if count > 1 {
            count /= 2;
            continue;
        }
        let (prompt_tokens, _) = encode(0)?;
        ensure!(
            prompt_tokens < max_tokens,
            "GLiNER label prompt exceeds the model token limit"
        );
        return Ok(Window::OversizedWord);
    }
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
    profile: Profile,
    configured_threshold: Option<f64>,
) -> Vec<LlmEntity> {
    let thresholds: Vec<_> = labels
        .iter()
        .map(|&label| profile.threshold(label, configured_threshold))
        .collect();
    let mut candidates = Vec::new();
    for (index, logits) in logits.chunks_exact(labels.len()).enumerate() {
        let start = index / width;
        let end = start + index % width;
        if end >= words.len() {
            continue;
        }
        for (label, &logit) in logits.iter().enumerate() {
            let score = 1.0 / (1.0 + (-f64::from(logit)).exp());
            if score >= thresholds[label]
                && (labels[label] != ("date", "DateOfBirth")
                    || birth_date_context(&text[..words[start].start()]))
                && (labels[label] != ("person", "PersonName")
                    || profile != Profile::MultilingualPii
                    || configured_threshold.is_some()
                    || score >= CONFIDENT_PERSON
                    || plausible_weak_name(&words[start..=end]))
            {
                // Prefer a longer address when it scores close to a fragment.
                let rank = if profile == Profile::MultilingualPii && labels[label].1 == "Address" {
                    score + 0.02 * (end - start) as f64
                } else {
                    score
                };
                candidates.push((rank, start, end, label));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mut occupied = vec![false; words.len()];
    let mut selected = Vec::new();
    for (_, start, end, label) in candidates {
        let positions = &mut occupied[start..=end];
        if !positions.iter().any(|&used| used) {
            positions.fill(true);
            selected.push((labels[label].1, words[start].start(), words[end].end()));
        }
    }
    let window_end = words.last().map_or(0, Match::end);
    merge_addresses(&text[..window_end], selected)
}

/// Whether a low-scoring `person` span can be a name. At these scores the model
/// also returns job titles and roles ("Data Analyst", "my boss") and codes
/// ("Flat 2", "demo4505@oksbi"). Only the last word is compared: a role before
/// the name ("manager Ravi Kumar") must not hide the name.
fn plausible_weak_name(words: &[Match<'_>]) -> bool {
    const ROLES: &[&str] = &[
        "accountant", "admin", "administrator", "agent", "analyst", "applicant", "assistant",
        "associate", "boss", "branch", "candidate", "client", "colleague", "consultant",
        "coordinator", "customer", "department", "designer", "developer", "director", "employee",
        "engineer", "executive", "friend", "head", "intern", "job", "landlord", "lawyer", "lead",
        "leader", "manager", "nurse", "office", "officer", "patient", "president", "professor",
        "receptionist", "recruiter", "representative", "secretary", "specialist", "staff",
        "student", "supervisor", "supplier", "support", "teacher", "team", "teammate",
        "technician", "tenant", "trainer", "vendor",
    ];
    let has_digit = words.iter().any(|word| word.as_str().contains(char::is_numeric));
    let last = words.last().map_or(String::new(), |word| word.as_str().to_lowercase());
    !has_digit && !ROLES.contains(&last.as_str()) && !ROLES.contains(&last.trim_end_matches('s'))
}

fn birth_date_context(prefix: &str) -> bool {
    static CUES: OnceLock<Regex> = OnceLock::new();
    let cues = CUES.get_or_init(|| {
        Regex::new(r"(?i)\b(?:dob|date of birth|birth date|born|जन्मतिथि|जन्म की तारीख)\b")
            .expect("valid birth date cues")
    });
    let start = prefix
        .char_indices()
        .rev()
        .nth(47)
        .map_or(0, |(offset, _)| offset);
    let preceding = prefix[start..]
        .rsplit([';', '.', '!', '?', '\n', '।'])
        .next()
        .unwrap_or("");
    cues.is_match(preceding)
}

fn merge_addresses(text: &str, mut spans: Vec<(&str, usize, usize)>) -> Vec<LlmEntity> {
    static POSTAL_SUFFIX: OnceLock<Regex> = OnceLock::new();
    let postal = POSTAL_SUFFIX.get_or_init(|| {
        // Allow a nearby locality and a numeric PIN/ZIP after a detected address.
        Regex::new(concat!(
            r"^[,\s]+",
            r"(?:(?:[\p{Lu}\p{Lt}\p{Devanagari}][\p{L}\p{M}'-]*[ \t]+){1,4})?",
            r"(?:[1-9][0-9]{5}|[0-9]{5})\b",
        ))
        .expect("valid postal suffix")
    });
    spans.sort_by_key(|&(_, start, _)| start);
    let mut merged: Vec<(&str, usize, usize)> = Vec::with_capacity(spans.len());
    for (kind, start, end) in spans {
        if let Some((previous_kind, _, previous_end)) = merged.last_mut() {
            if kind == "Address"
                && *previous_kind == "Address"
                && text[*previous_end..start]
                    .chars()
                    .all(|ch| ch == ',' || ch.is_whitespace())
            {
                *previous_end = end;
                continue;
            }
        }
        merged.push((kind, start, end));
    }
    merged
        .iter()
        .enumerate()
        .map(|(index, &(kind, start, end))| {
            let mut end = end;
            if kind == "Address"
                && !text[start..end]
                    .split_whitespace()
                    .last()
                    .is_some_and(|word| {
                        matches!(word.len(), 5 | 6)
                            && word.bytes().all(|byte| byte.is_ascii_digit())
                    })
            {
                let limit = merged
                    .get(index + 1)
                    .map_or(text.len(), |&(_, start, _)| start);
                if let Some(suffix) = postal.find(&text[end..limit]) {
                    let after = end + suffix.end();
                    // A truncated numeric token or decimal amount is not a PIN.
                    let rest = &text[after..];
                    if !rest.starts_with(char::is_alphanumeric)
                        && !rest
                            .strip_prefix(['.', '-'])
                            .is_some_and(|tail| tail.starts_with(|ch: char| ch.is_ascii_digit()))
                    {
                        end = after;
                    }
                }
            }
            LlmEntity {
                kind: kind.to_string(),
                value: text[start..end].to_string(),
            }
        })
        .collect()
}

struct ModelConfig {
    max_width: usize,
    max_len: usize,
    ent_token: String,
    sep_token: String,
    class_token_index: Option<u32>,
    profile: Profile,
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
        let token = |key, default: &str| {
            json.get(key)
                .and_then(Value::as_str)
                .unwrap_or(default)
                .to_owned()
        };
        let ent_token = token("ent_token", "<<ENT>>");
        let sep_token = token("sep_token", "<<SEP>>");
        ensure!(
            !ent_token.is_empty() && !sep_token.is_empty() && ent_token != sep_token,
            "invalid GLiNER prompt markers"
        );
        let class_token_index = json
            .get("class_token_index")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        let profile = if json.get("model_name").and_then(Value::as_str)
            == Some("microsoft/mdeberta-v3-base")
        {
            Profile::MultilingualPii
        } else {
            Profile::V21
        };
        Ok(Self {
            max_width,
            max_len,
            ent_token,
            sep_token,
            class_token_index,
            profile,
        })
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

fn model_path_for(dir: &Path) -> std::path::PathBuf {
    ["model_uint8.onnx", "model_quantized.onnx", "model_int8.onnx"]
        .into_iter()
        .map(|name| dir.join(name))
        .find(|path| path.is_file())
        .unwrap_or_else(|| dir.join("model.onnx"))
}

/// The files `Model::load` needs that are absent from `dir`, checked without
/// loading anything, so the host can warn at startup instead of at first scan.
pub fn missing_model_files(dir: &Path) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if !model_path_for(dir).is_file() {
        missing.push("model_uint8.onnx");
    }
    for file in ["tokenizer.json", "gliner_config.json"] {
        if !dir.join(file).is_file() {
            missing.push(file);
        }
    }
    missing
}

fn x86_without_vnni() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        !std::arch::is_x86_feature_detected!("avx512vnni")
            && !std::arch::is_x86_feature_detected!("avxvnni")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        false
    }
}

impl Model {
    fn load(dir: &Path) -> Result<Self> {
        let onnx = model_path_for(dir);
        ensure!(
            onnx.is_file(),
            "missing model_uint8.onnx, model_quantized.onnx, model_int8.onnx or model.onnx"
        );
        if matches!(
            onnx.file_name().and_then(|name| name.to_str()),
            Some("model_int8.onnx" | "model_quantized.onnx")
        ) && x86_without_vnni()
        {
            hlog!(
                crate::LOG_WARN,
                "INT8 (U8S8) GLiNER exports lose accuracy on CPUs without VNNI. Use model_uint8.onnx from the same export."
            );
        }
        let config = ModelConfig::from_json(
            serde_json::from_slice(
                &std::fs::read(dir.join("gliner_config.json"))
                    .context("read gliner_config.json")?,
            )
            .context("parse gliner_config.json")?,
        )?;
        let mut tokenizer = Tokenizer::from_file(dir.join("tokenizer.json"))
            .map_err(|e| anyhow::anyhow!("read tokenizer.json: {e}"))?;
        let ent_id = tokenizer
            .token_to_id(&config.ent_token)
            .with_context(|| format!("missing tokenizer token {}", config.ent_token))?;
        ensure!(
            config.class_token_index.is_none_or(|index| index == ent_id),
            "GLiNER class_token_index does not match the tokenizer"
        );
        ensure!(
            tokenizer.token_to_id(&config.sep_token).is_some(),
            "missing tokenizer token {}",
            config.sep_token
        );
        let max_tokens = tokenizer
            .get_truncation()
            .map_or(512, |config| config.max_length);
        tokenizer
            .with_truncation(None)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        tokenizer.with_padding(None);
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
        let session = Session::builder(&crate::ort_environment()?)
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

    fn infer(
        &self,
        text: &str,
        labels: &[(&str, &str)],
        threshold: Option<f64>,
    ) -> Result<Vec<LlmEntity>> {
        let words = words(text);
        let mut prompt = Vec::with_capacity(labels.len() * 2 + 1);
        for &(label, _) in labels {
            prompt.extend([self.config.ent_token.as_str(), label]);
        }
        prompt.push(self.config.sep_token.as_str());
        let mut entities = Vec::new();
        let mut remaining = words.as_slice();
        while !remaining.is_empty() {
            let window = fit_window(remaining.len(), self.config.max_len, self.max_tokens, |count| {
                let mut sequence = prompt.clone();
                sequence.extend(remaining[..count].iter().map(Match::as_str));
                let encoding = self
                    .tokenizer
                    .encode(sequence, true)
                    .map_err(|e| anyhow::anyhow!("encode GLiNER input: {e}"))?;
                Ok((encoding.len(), encoding))
            })?;
            let (count, encoding) = match window {
                Window::Fit(count, encoding) => (count, encoding),
                Window::OversizedWord => {
                    // One "word" (a long hash, key or identifier) is too long
                    // for the model. It is not a name or an address, and the
                    // regex scan still sees it, so skip it, not the prompt.
                    hlog!(crate::LOG_DEBUG, "NER skipped one word over the model token limit");
                    remaining = &remaining[1..];
                    continue;
                }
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
        threshold: Option<f64>,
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
        Ok(decode(
            text,
            words,
            labels,
            width,
            logits,
            self.config.profile,
            threshold,
        ))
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
        // The engine was configured to run NER, so a missing model is a failed
        // check, not a switched-off one: report it as down and let the
        // extension fail closed instead of sending the prompt as clean.
        let model = match self.model() {
            Ok(model) => model,
            Err(reason) => {
                result.status = LlmStatus::Down;
                result.error = Some(reason.clone());
                result.latency_ms = started.elapsed().as_millis() as u64;
                return result;
            }
        };
        let labels = labels(model.config.profile, custom);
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

    fn warm(&self) {
        let _ = self.model();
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

    /// The words `infer` would send in each window, with `None` for a
    /// skipped word; `tokens[i]` is word i's token count.
    fn windows(tokens: &[usize], prompt: usize, max_len: usize, limit: usize) -> Result<Vec<Option<Vec<usize>>>> {
        let mut out = Vec::new();
        let mut next = 0;
        while next < tokens.len() {
            let rest = &tokens[next..];
            let encode = |count: usize| Ok((prompt + rest[..count].iter().sum::<usize>(), ()));
            match fit_window(rest.len(), max_len, limit, encode)? {
                Window::Fit(count, ()) => {
                    out.push(Some((next..next + count).collect()));
                    next += count;
                }
                Window::OversizedWord => {
                    out.push(None);
                    next += 1;
                }
            }
        }
        Ok(out)
    }

    #[test]
    fn an_oversized_word_is_skipped_and_the_rest_of_the_prompt_is_scanned() {
        assert_eq!(
            windows(&[1, 1, 600, 1, 1], 5, 384, 512).unwrap(),
            [Some(vec![0, 1]), None, Some(vec![3, 4])]
        );
        assert_eq!(windows(&[700], 5, 384, 512).unwrap(), [None]);
        assert_eq!(windows(&[2; 5], 5, 2, 512).unwrap(), [Some(vec![0, 1]), Some(vec![2, 3]), Some(vec![4])]);
    }

    #[test]
    fn a_label_prompt_over_the_limit_is_still_an_error() {
        let error = windows(&[1, 1], 600, 384, 512).unwrap_err();
        assert!(error.to_string().contains("label prompt exceeds"), "{error}");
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
        let actual = decode(text, &tokens, &labels, 2, &logits, Profile::V21, Some(0.51));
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
            decode(text, &tokens, &labels, 2, &logits, Profile::V21, Some(0.5))[1].value,
            ","
        );
    }

    /// Decode `text` as if the model gave each listed span this `person` score.
    fn person_names(
        text: &str,
        scores: &[(&str, f64)],
        profile: Profile,
        configured: Option<f64>,
    ) -> Vec<String> {
        let tokens = words(text);
        let width = 4;
        let mut logits = vec![-10.0; tokens.len() * width];
        for &(span, score) in scores {
            let from = text.find(span).unwrap();
            let start = tokens.iter().position(|word| word.start() == from).unwrap();
            let end = tokens.iter().position(|word| word.end() == from + span.len()).unwrap();
            logits[start * width + end - start] = (score / (1.0 - score)).ln() as f32;
        }
        decode(text, &tokens, &[("person", "PersonName")], width, &logits, profile, configured)
            .into_iter()
            .map(|entity| entity.value)
            .collect()
    }

    #[test]
    fn weak_person_scores_keep_names_and_drop_roles_and_codes() {
        let multilingual = |text, scores: &[(&str, f64)]| {
            person_names(text, scores, Profile::MultilingualPii, None)
        };
        // QA finding R-9: the model's own score for this name is about 0.25.
        let prompt = "Draft a leave email to my manager Ravi Kumar";
        assert_eq!(multilingual(prompt, &[("Ravi Kumar", 0.18)]), ["Ravi Kumar"]);
        assert!(multilingual(prompt, &[("Ravi Kumar", 0.16)]).is_empty());
        // A role before the name does not hide it, and a role on its own or
        // after the name does not take the name's place.
        assert_eq!(
            multilingual(prompt, &[("my manager", 0.25), ("manager Ravi Kumar", 0.2)]),
            ["manager Ravi Kumar"]
        );
        assert_eq!(
            multilingual("Ask Ravi Kumar Manager", &[("Ravi Kumar Manager", 0.25), ("Ravi Kumar", 0.2)]),
            ["Ravi Kumar"]
        );
        for (text, span) in [
            ("Interview a Data Analyst", "Data Analyst"),
            ("Notice to all Class Teachers", "Class Teachers"),
            ("My Boss said yes", "My Boss"),
            ("Send it to Flat 2 today", "Flat 2"),
            ("Pay demo4505@oksbi now", "demo4505@oksbi"),
        ] {
            assert!(multilingual(text, &[(span, 0.26)]).is_empty(), "{text}");
            // Anything the model is sure of is still reported.
            assert_eq!(multilingual(text, &[(span, 0.28)]), [span], "{text}");
        }
    }

    #[test]
    fn weak_name_rules_apply_only_to_the_multilingual_defaults() {
        let text = "Interview a Data Analyst";
        let scores = [("Data Analyst", 0.2)];
        assert_eq!(person_names(text, &scores, Profile::MultilingualPii, Some(0.1)), ["Data Analyst"]);
        assert!(person_names(text, &scores, Profile::V21, None).is_empty());
    }

    #[test]
    fn merges_address_fragments_with_locality_and_pin() {
        let text = "Flat 2, गुलमोहर भवन, Pune 411045; 14 Hill Road 12345.67";
        let spans = ["Flat 2", "गुलमोहर भवन", "14 Hill Road"]
            .into_iter()
            .map(|fragment| {
                let start = text.find(fragment).unwrap();
                ("Address", start, start + fragment.len())
            })
            .collect();
        let entities = merge_addresses(text, spans);
        assert_eq!(entities[0].value, "Flat 2, गुलमोहर भवन, Pune 411045");
        assert_eq!(entities[1].value, "14 Hill Road");
    }

    #[test]
    fn address_suffix_stops_before_other_entities() {
        let text = "14 Hill Road 411045";
        let entities = merge_addresses(text, vec![("Address", 0, 12), ("OtherPII", 13, 19)]);
        assert_eq!(entities[0].value, "14 Hill Road");
        assert_eq!(entities[1].value, "411045");
    }

    #[test]
    fn date_alias_requires_nearby_birth_context() {
        assert!(birth_date_context("DOB field: "));
        assert!(birth_date_context("कृपया जन्मतिथि "));
        assert!(!birth_date_context("DOB recorded. Invoice date "));
        assert!(!birth_date_context("Delivery date: "));
    }

    #[test]
    fn multilingual_config_sets_profile_and_accepts_prompt_markers() {
        let config = ModelConfig::from_json(json!({
            "model_name": "microsoft/mdeberta-v3-base", "max_width": 9, "max_len": 128,
            "ent_token": "[ENT]", "sep_token": "[SEP]", "class_token_index": 250103
        }))
        .unwrap();
        assert_eq!((config.max_width, config.max_len), (9, 128));
        assert_eq!(
            (config.ent_token.as_str(), config.sep_token.as_str()),
            ("[ENT]", "[SEP]")
        );
        assert_eq!(config.class_token_index, Some(250103));
        let address = ("address", "Address");
        assert_eq!(config.profile.threshold(address, None), 0.19);
        assert_eq!(config.profile.threshold(address, Some(0.8)), 0.8);
        assert_eq!(Profile::V21.threshold(address, None), 0.5);
        assert!(ModelConfig::from_json(json!({"ent_token":"[ENT]", "sep_token":"[ENT]"})).is_err());
    }

    #[test]
    fn labels_map_to_builtin_and_admin_detector_kinds() {
        let custom = [CustomLlmDetector {
            name: "ProjectCodename".into(),
            placeholder: "PROJECT".into(),
            prompt: String::new(),
            examples: Vec::new(),
        }];
        for profile in [Profile::V21, Profile::MultilingualPii] {
            let labels = labels(profile, &custom);
            for &(_, kind) in &labels[..profile.labels().len()] {
                assert!(
                    crate::text_scan::LLM_DETECTORS
                        .iter()
                        .any(|&(name, _)| name == kind)
                );
            }
            assert_eq!(labels.last(), Some(&("ProjectCodename", "ProjectCodename")));
        }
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
        let int8 = fixture.join("model_int8.onnx");
        let uint8 = fixture.join("model_uint8.onnx");
        let full = fixture.join("model.onnx");
        std::fs::write(&full, "").unwrap();
        assert_eq!(model_path_for(&fixture), full);
        std::fs::write(&int8, "").unwrap();
        assert_eq!(model_path_for(&fixture), int8);
        std::fs::write(&quantized, "").unwrap();
        assert_eq!(model_path_for(&fixture), quantized);
        std::fs::write(&uint8, "").unwrap();
        assert_eq!(model_path_for(&fixture), uint8);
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
    fn missing_model_files_lists_what_load_needs() {
        let dir = std::env::temp_dir().join(format!("aidlp-ner-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            missing_model_files(&dir),
            ["model_uint8.onnx", "tokenizer.json", "gliner_config.json"]
        );
        for file in ["model_uint8.onnx", "tokenizer.json", "gliner_config.json"] {
            std::fs::write(dir.join(file), b"{}").unwrap();
        }
        assert!(missing_model_files(&dir).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_model_is_down_and_failure_is_cached() {
        let config = DetectorConfig::from_sources(None, |_| None);
        let detector = NerDetector::new(NerConfig {
            model_dir: "missing-gliner-test-fixture".into(),
            ..config.ner
        });
        for result in [
            detector.detect("Anne Marie", &[]),
            detector.detect_patient("Anne Marie"),
        ] {
            assert_eq!(result.status, LlmStatus::Down);
            assert!(result.error.as_deref().is_some_and(|e| e.contains("model unavailable")));
            assert!(result.entities.is_empty());
        }
        assert!(
            matches!(detector.model.get(), Some(Err(reason)) if reason.contains("model unavailable"))
        );
    }

    #[test]
    #[ignore = "requires a local GLiNER ONNX export in AIDLP_NER_MODEL_DIR"]
    fn real_gliner_model() {
        let dir = std::env::var("AIDLP_NER_MODEL_DIR").expect("set the model directory");
        let config = DetectorConfig::from_sources(None, |_| None);
        let detector = NerDetector::new(NerConfig {
            model_dir: dir,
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
        // QA finding R-9: names after a lead-in, in short prompts.
        let names = |text: &str| -> Vec<String> {
            let entities = detector.detect(text, &[]).entities.into_iter();
            entities.filter(|entity| entity.kind == "PersonName").map(|entity| entity.value).collect()
        };
        for text in [
            "Draft a leave email to my manager Ravi Kumar",
            "our client Ravi Kumar approved the request yesterday",
            "Write a message to the customer Ravi Kumar about the delay",
        ] {
            assert_eq!(names(text), ["Ravi Kumar"], "{text}");
        }
        for text in ["Draft a leave email to my manager", "Prepare interview questions for a Data Analyst"] {
            assert!(names(text).is_empty(), "{text}");
        }
    }
}
