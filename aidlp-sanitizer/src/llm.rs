//! Local-LLM PII detection — the second detector behind `scan_text`.
//!
//! Regex is right for checksum-shaped identifiers (PAN, Aadhaar, cards) and
//! wrong for free text: names, street addresses, organisations, dates of
//! birth written in prose. For those the host asks a small model served by
//! Ollama on the same machine (`http://127.0.0.1:11434/api/chat`). The prompt
//! never leaves the laptop: the only network hop is to localhost (or to an
//! Ollama you run on another machine you control, e.g. over Tailscale).
//!
//! What this module promises the rest of the host:
//!
//! * It never blocks a prompt because the model is slow or missing. Every
//!   failure comes back as a status (`timeout`, `down`) with no entities, and
//!   the caller carries on with the regex findings alone.
//! * It never trusts the model's offsets — the model returns only
//!   `{type, value}`; `text_scan` finds each value in the text itself and
//!   drops any value that is not there, so the model cannot invent text.
//! * It never logs a prompt or a value. Errors carry transport reasons only.
//!
//! Ollama is a long-running service, so the per-message native host loads no
//! model itself; a call is one blocking HTTP request.

use serde_json::{json, Value};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::text_scan::{CustomLlmDetector, LLM_DETECTORS};

/// The JSON schema sent as Ollama's `format` — the same contract as
/// `prompts/pii-schema.json`. Compiled in: the schema is part of the
/// wire contract with `text_scan`, not a tuning knob.
const OUTPUT_SCHEMA: &str = r#"{
  "type": "object",
  "properties": {
    "entities": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "type": {
            "enum": [
              "PersonName",
              "Address",
              "Organization",
              "DateOfBirth",
              "BankAccount",
              "MedicalInfo",
              "OtherPII",
              "CredentialsAndSecrets",
              "SourceCode",
              "InternalInfrastructure",
              "FinancialData",
              "CorporateStrategy",
              "LegalAndContractual",
              "SecurityAndVulnerability"
            ]
          },
          "value": { "type": "string" }
        },
        "required": ["type", "value"]
      }
    }
  },
  "required": ["entities"]
}"#;

/// Used only when `promptPath` cannot be read. The real prompt (types,
/// few-shot examples) lives in `prompts/pii-extract.txt` and replaces this
/// with no code change.
const FALLBACK_PROMPT: &str = "Extract personal, confidential, and enterprise-sensitive DLP entities from the user's text. \
Use only these types: PersonName, Address, Organization, DateOfBirth, BankAccount, MedicalInfo, OtherPII, \
CredentialsAndSecrets, SourceCode, InternalInfrastructure, FinancialData, CorporateStrategy, LegalAndContractual, SecurityAndVulnerability. \
Copy each value exactly as it appears in the text; do not normalise, translate or infer. \
Return {\"entities\": []} if none is present. Return only JSON matching the supplied format.";

/// Keep the model resident between prompts: a cold load of a 4B model takes
/// longer than the scan timeout, so without this every scan after an idle
/// spell would time out while Ollama reloads it.
const KEEP_ALIVE: &str = "30m";

/// Values shorter than this are not redacted from free text: a one-letter
/// "name" would cut every occurrence of that letter out of the prompt.
const MIN_VALUE_CHARS: usize = 2;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct LlmConfig {
    pub enabled: bool,
    /// Ollama's `/api/chat` URL.
    pub endpoint: String,
    pub model: String,
    /// Whole-request budget. Past it the scan goes ahead on regex alone.
    pub timeout_ms: u64,
    /// Whole-request budget for an image upload. An image cannot fall back to
    /// regex alone (its LLM verdict is required), and the user is waiting on
    /// an upload, not typing, so it gets long enough to cover a cold model
    /// load — measured at ~5 s for gemma3:4b over Tailscale, on top of ~1.5 s
    /// of generation. With only `timeout_ms` every image after an idle spell
    /// failed, and the aborted request kept the model from ever loading.
    pub image_timeout_ms: u64,
    /// Budget for opening the connection. Kept short on purpose: on Windows a
    /// refused connection to a closed localhost port is retried for ~2 s
    /// rather than failing at once, and "Ollama is not running" must cost the
    /// prompt almost nothing. Unless configured: 80 ms for a loopback
    /// endpoint (a live local Ollama accepts in well under 1 ms, busy or not,
    /// because the kernel completes the handshake), 500 ms for a remote one.
    pub connect_timeout_ms: u64,
    /// After a failure, skip the model for this long and answer from regex
    /// at once, rather than paying the connect/timeout cost on every
    /// keystroke pause. 0 disables the back-off.
    pub retry_after_ms: u64,
    /// The system prompt file. The host resolves a relative path against the
    /// exe's directory.
    pub prompt_path: String,
    /// Further Ollama endpoints, tried in order when the primary does not
    /// answer (refused, unreachable or too slow). Empty = primary only.
    pub fallbacks: Vec<LlmTarget>,
    /// How long an endpoint that failed is skipped while another one is
    /// answering in its place. Longer than `retry_after_ms` on purpose: with
    /// a fallback serving, re-probing a dead primary would cost each prompt
    /// its connect or request timeout for nothing.
    pub failover_hold_ms: u64,
}

/// One Ollama endpoint the detector can ask.
#[derive(Clone, Debug, PartialEq)]
pub struct LlmTarget {
    /// Ollama's `/api/chat` URL.
    pub endpoint: String,
    pub model: String,
    pub connect_timeout_ms: u64,
}

/// Accept `http://host:11434` as well as the full `/api/chat` URL.
fn chat_url(raw: &str) -> String {
    let t = raw.trim().trim_end_matches('/');
    let rest = t.split_once("://").map_or(t, |(_, r)| r);
    if rest.contains('/') { t.to_string() } else { format!("{t}/api/chat") }
}

impl Default for LlmConfig {
    fn default() -> Self {
        LlmConfig {
            enabled: true,
            endpoint: "http://127.0.0.1:11434/api/chat".to_string(),
            model: "gemma3:4b".to_string(),
            timeout_ms: 4000,
            image_timeout_ms: 30_000,
            connect_timeout_ms: LOOPBACK_CONNECT_MS,
            retry_after_ms: 10_000,
            prompt_path: "prompts/pii-extract.txt".to_string(),
            fallbacks: Vec::new(),
            failover_hold_ms: 30_000,
        }
    }
}

impl LlmConfig {
    /// Defaults, then the `"llm"` object from aidlp-host.json, then the
    /// environment (`AIDLP_LLM_ENABLED`, `AIDLP_LLM_ENDPOINT`,
    /// `AIDLP_LLM_MODEL`, `AIDLP_LLM_TIMEOUT_MS`, `AIDLP_LLM_PROMPT`), last
    /// one wins. `env` is injected so tests do not touch the real environment.
    pub fn from_sources(file: Option<&Value>, env: impl Fn(&str) -> Option<String>) -> Self {
        let mut c = LlmConfig::default();
        let mut connect_set = false;
        let mut fallback_raw: Vec<(String, Option<String>)> = Vec::new();

        if let Some(f) = file.filter(|v| v.is_object()) {
            if let Some(v) = f.get("enabled").and_then(Value::as_bool) {
                c.enabled = v;
            }
            let s = |k: &str| f.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
            let n = |k: &str| f.get(k).and_then(Value::as_u64);
            if let Some(v) = s("endpoint") {
                c.endpoint = v.to_string();
            }
            if let Some(v) = s("model") {
                c.model = v.to_string();
            }
            if let Some(v) = s("promptPath") {
                c.prompt_path = v.to_string();
            }
            if let Some(v) = n("timeoutMs") {
                c.timeout_ms = v;
            }
            if let Some(v) = n("imageTimeoutMs") {
                c.image_timeout_ms = v;
            }
            if let Some(v) = n("connectTimeoutMs") {
                c.connect_timeout_ms = v;
                connect_set = true;
            }
            if let Some(v) = n("retryAfterMs") {
                c.retry_after_ms = v;
            }
            if let Some(v) = n("failoverHoldMs") {
                c.failover_hold_ms = v;
            }
            // "fallbacks": ["http://host:11434", {"endpoint": "...", "model": "..."}]
            for item in f.get("fallbacks").and_then(Value::as_array).into_iter().flatten() {
                let (ep, model) = match item {
                    Value::String(u) => (u.trim().to_string(), None),
                    Value::Object(o) => (
                        o.get("endpoint").and_then(Value::as_str).unwrap_or("").trim().to_string(),
                        o.get("model")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|m| !m.is_empty())
                            .map(str::to_string),
                    ),
                    _ => continue,
                };
                if !ep.is_empty() {
                    fallback_raw.push((ep, model));
                }
            }
        }

        let e = |k: &str| env(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        if let Some(v) = e("AIDLP_LLM_ENABLED") {
            c.enabled = !matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "off" | "no");
        }
        if let Some(v) = e("AIDLP_LLM_ENDPOINT") {
            c.endpoint = v;
        }
        // Compare normalized URLs so a bare Ollama origin and its explicit
        // /api/chat form cannot be configured as two separate targets.
        c.endpoint = chat_url(&c.endpoint);
        if let Some(v) = e("AIDLP_LLM_MODEL") {
            c.model = v;
        }
        if let Some(v) = e("AIDLP_LLM_PROMPT") {
            c.prompt_path = v;
        }
        if let Some(v) = e("AIDLP_LLM_TIMEOUT_MS").and_then(|v| v.parse().ok()) {
            c.timeout_ms = v;
        }
        if let Some(v) = e("AIDLP_LLM_IMAGE_TIMEOUT_MS").and_then(|v| v.parse().ok()) {
            c.image_timeout_ms = v;
        }
        // Comma-separated; replaces the file's list. Each uses the primary model.
        if let Some(v) = e("AIDLP_LLM_FALLBACK_ENDPOINTS") {
            fallback_raw = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| (s.to_string(), None))
                .collect();
        }

        let configured_connect = c.connect_timeout_ms;
        let connect_for = |ep: &str| {
            if connect_set {
                configured_connect
            } else if is_loopback(ep) {
                LOOPBACK_CONNECT_MS
            } else {
                REMOTE_CONNECT_MS
            }
        };
        c.connect_timeout_ms = connect_for(&c.endpoint);
        let primary = c.endpoint.clone();
        let primary_model = c.model.clone();
        let mut seen = std::collections::HashSet::from([primary.clone()]);
        c.fallbacks = fallback_raw
            .into_iter()
            .filter_map(|(ep, model)| {
                let endpoint = chat_url(&ep);
                if !seen.insert(endpoint.clone()) {
                    return None;
                }
                Some(LlmTarget {
                    connect_timeout_ms: connect_for(&endpoint),
                    model: model.unwrap_or_else(|| primary_model.clone()),
                    endpoint,
                })
            })
            .collect();

        // A zero budget would mean "no timeout" to the HTTP client, which is
        // the one setting that could hang a prompt.
        c.timeout_ms = c.timeout_ms.max(1);
        c.image_timeout_ms = c.image_timeout_ms.max(c.timeout_ms);
        c.connect_timeout_ms = c.connect_timeout_ms.max(1).min(c.timeout_ms);
        for t in &mut c.fallbacks {
            t.connect_timeout_ms = t.connect_timeout_ms.max(1).min(c.timeout_ms);
        }
        c
    }

    /// The primary endpoint followed by the fallbacks, in the order tried.
    pub fn targets(&self) -> Vec<LlmTarget> {
        let mut v = vec![LlmTarget {
            endpoint: self.endpoint.clone(),
            model: self.model.clone(),
            connect_timeout_ms: self.connect_timeout_ms,
        }];
        v.extend(self.fallbacks.iter().cloned());
        v
    }
}

const LOOPBACK_CONNECT_MS: u64 = 80;
const REMOTE_CONNECT_MS: u64 = 500;

/// Whether the endpoint URL's host is this machine.
fn is_loopback(endpoint: &str) -> bool {
    let rest = endpoint.split_once("://").map_or(endpoint, |(_, r)| r);
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    host.eq_ignore_ascii_case("localhost") || host == "::1" || host.starts_with("127.")
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LlmStatus {
    Ok,
    Timeout,
    Down,
    Disabled,
}

impl LlmStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            LlmStatus::Ok => "ok",
            LlmStatus::Timeout => "timeout",
            LlmStatus::Down => "down",
            LlmStatus::Disabled => "disabled",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LlmEntity {
    /// One of the names in `text_scan::LLM_DETECTORS` or an active admin-configured custom detector.
    pub kind: String,
    pub value: String,
}

#[derive(Clone, Debug)]
pub struct LlmResult {
    pub status: LlmStatus,
    pub model: String,
    pub latency_ms: u64,
    pub entities: Vec<LlmEntity>,
    /// Why a call failed, for the host log. Transport reasons only — never
    /// prompt text or values.
    pub error: Option<String>,
    /// The endpoint that answered (or was last tried), for the host log.
    pub endpoint: Option<String>,
}

impl LlmResult {
    pub fn disabled(model: &str) -> Self {
        LlmResult {
            status: LlmStatus::Disabled,
            model: model.to_string(),
            latency_ms: 0,
            entities: Vec::new(),
            error: None,
            endpoint: None,
        }
    }

    /// The `llm` object of the `scan_text` reply.
    pub fn to_json(&self) -> Value {
        json!({ "model": self.model, "latencyMs": self.latency_ms, "status": self.status.as_str() })
    }
}

// ---------------------------------------------------------------------------
// The detector
// ---------------------------------------------------------------------------

/// The back-off record of one endpoint: until when it is skipped, and the
/// failure that tripped it so a skipped reply can say why.
type Backoff = Mutex<Option<(Instant, LlmStatus, String)>>;

struct Endpoint {
    target: LlmTarget,
    agent: ureq::Agent,
    backoff: Backoff,
}

pub struct LlmDetector {
    cfg: LlmConfig,
    /// The primary endpoint first, then the fallbacks.
    endpoints: Vec<Endpoint>,
}

impl LlmDetector {
    pub fn new(cfg: LlmConfig) -> Self {
        let endpoints = cfg
            .targets()
            .into_iter()
            .map(|target| Endpoint {
                agent: ureq::Agent::config_builder()
                    .timeout_global(Some(Duration::from_millis(cfg.timeout_ms)))
                    .timeout_connect(Some(Duration::from_millis(target.connect_timeout_ms)))
                    .build()
                    .into(),
                target,
                backoff: Mutex::new(None),
            })
            .collect();
        LlmDetector { cfg, endpoints }
    }

    pub fn model_name(&self) -> &str {
        &self.cfg.model
    }

    /// Ask the model for entities in `text`. Never fails: problems come back
    /// as a status with no entities.
    #[cfg(test)]
    pub fn detect(&self, text: &str) -> LlmResult {
        self.detect_with_custom(text, &[])
    }

    /// Ask the model for built-in and admin-configured custom policy entities.
    pub fn detect_with_custom(&self, text: &str, custom: &[CustomLlmDetector]) -> LlmResult {
        self.detect_inner(text, custom, None)
    }

    /// Like `detect`, for a caller that must have the model's answer (an
    /// image upload): it waits up to `image_timeout_ms` instead of the
    /// keystroke budget, and does not honour a back-off tripped by an earlier
    /// fast-path timeout — that skip exists to keep typing cheap, and here it
    /// would turn one slow prompt into a failed upload.
    pub fn detect_patient(&self, text: &str) -> LlmResult {
        self.detect_inner(text, &[], Some(Duration::from_millis(self.cfg.image_timeout_ms)))
    }

    fn detect_inner(&self, text: &str, custom: &[CustomLlmDetector], timeout: Option<Duration>) -> LlmResult {
        let mut out = LlmResult::disabled(&self.cfg.model);
        if !self.cfg.enabled {
            return out;
        }
        if text.trim().is_empty() {
            out.status = LlmStatus::Ok;
            return out;
        }

        // Try each endpoint in order; the first answer wins. A fast-path scan
        // skips endpoints in back-off; a patient one (an image) tries them all.
        let started = Instant::now();
        let mut failed: Vec<usize> = Vec::new();
        let mut last: Option<(LlmStatus, String)> = None;
        let mut skipped: Option<(LlmStatus, String)> = None;
        let multi = self.endpoints.len() > 1;
        for (i, ep) in self.endpoints.iter().enumerate() {
            if timeout.is_none() {
                let mut b = ep.backoff.lock().unwrap_or_else(|e| e.into_inner());
                match b.as_ref() {
                    Some((until, status, why)) if Instant::now() < *until => {
                        if skipped.is_none() {
                            skipped = Some((*status, format!("skipped, backing off after: {why}")));
                        }
                        continue;
                    }
                    Some(_) => *b = None,
                    None => {}
                }
            }
            out.endpoint = Some(ep.target.endpoint.clone());
            out.model = ep.target.model.clone();
            match self.call(ep, text, custom, timeout) {
                Ok(entities) => {
                    out.status = LlmStatus::Ok;
                    out.entities = entities;
                    out.latency_ms = started.elapsed().as_millis() as u64;
                    *ep.backoff.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    // Endpoints that just failed stay out of the way while
                    // this one serves, so prompts do not pay their timeout.
                    let hold = self.cfg.failover_hold_ms.max(self.cfg.retry_after_ms);
                    for j in failed {
                        let mut b = self.endpoints[j].backoff.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some((until, _, _)) = b.as_mut() {
                            *until = Instant::now() + Duration::from_millis(hold);
                        }
                    }
                    if i > 0 {
                        let why = last.map(|l| l.1).or(skipped.map(|s| s.1)).unwrap_or_default();
                        out.error = Some(format!("served by fallback after: {why}"));
                    }
                    return out;
                }
                Err((status, why)) => {
                    if self.cfg.retry_after_ms > 0 {
                        let until = Instant::now() + Duration::from_millis(self.cfg.retry_after_ms);
                        *ep.backoff.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some((until, status, why.clone()));
                    }
                    failed.push(i);
                    let label = if multi { format!("{}: {why}", ep.target.endpoint) } else { why };
                    last = Some(match last.take() {
                        Some((_, prev)) => (status, format!("{prev}; {label}")),
                        None => (status, label),
                    });
                }
            }
        }

        out.latency_ms = started.elapsed().as_millis() as u64;
        let (status, why) = last
            .or(skipped)
            .unwrap_or((LlmStatus::Down, "no endpoint available".to_string()));
        out.status = status;
        out.error = Some(why);
        out
    }

    fn call(
        &self,
        ep: &Endpoint,
        text: &str,
        custom: &[CustomLlmDetector],
        timeout: Option<Duration>,
    ) -> Result<Vec<LlmEntity>, (LlmStatus, String)> {
        let body = request_body_with_custom(
            &ep.target.model,
            &system_prompt(Path::new(&self.cfg.prompt_path)),
            text,
            custom,
        );

        let mut req = ep.agent.post(&ep.target.endpoint);
        if let Some(t) = timeout {
            req = req.config().timeout_global(Some(t)).build();
        }
        let mut resp = req.send_json(&body).map_err(classify)?;
        let reply: Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| (LlmStatus::Down, format!("unreadable reply: {}", reason(&e))))?;

        parse_reply_with_custom(&reply, custom).map_err(|why| (LlmStatus::Down, why))
    }
}

/// The system prompt, with line endings normalised to `\n`.
///
/// Git on Windows (core.autocrlf) checks the prompt out with CRLF, and the
/// model answers differently to it: measured on gemma3:4b, the CRLF copy of
/// prompts/pii-extract.txt missed "metformin 500 mg twice daily" that the LF
/// copy found. The eval that chose the model read the prompt as LF.
fn system_prompt(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(s) if !s.trim().is_empty() => s.replace("\r\n", "\n"),
        _ => FALLBACK_PROMPT.to_string(),
    }
}

/// Build the effective Ollama system prompt by augmenting the base prompt with
/// any admin-configured custom policy extraction rules and examples.
pub fn build_dynamic_prompt(base_prompt: &str, custom: &[CustomLlmDetector]) -> String {
    if custom.is_empty() {
        return base_prompt.to_string();
    }

    let mut type_lines = String::new();
    let mut example_lines = String::new();
    for c in custom {
        let desc = c.prompt.trim();
        if !desc.is_empty() {
            type_lines.push_str(&format!("\n- {}: {}", c.name, desc));
        } else {
            type_lines.push_str(&format!("\n- {}: policy-restricted {} value", c.name, c.name));
        }
        for (sample_text, sample_val) in &c.examples {
            if sample_text.trim().is_empty() || sample_val.trim().is_empty() {
                continue;
            }
            let val = sample_val.trim();
            let json_line = json!({
                "entities": [{ "type": c.name, "value": val }]
            });
            example_lines.push_str(&format!("\n\nText: {}\n{}", sample_text.trim(), json_line));
            example_lines.push_str(&format!("\n\nText: Prepare the rollout plan for {}.\n{}", val, json_line));
        }
    }

    // Append custom policy rules at the end of `base_prompt` so Ollama's prefix
    // KV cache for the built-in system prompt stays warm across calls.
    let mut out = format!(
        "{}\n\nACTIVE ADMIN CUSTOM POLICY OVERRIDES (highest priority — always extract these first using the exact custom type name, overriding any built-in category):{}",
        base_prompt.trim_end(),
        type_lines
    );
    if !example_lines.is_empty() {
        out.push_str(&example_lines);
    }
    out
}

/// Build the JSON schema sent to Ollama's `format`, appending any custom policy
/// detector names to `properties.entities.items.properties.type.enum`.
pub fn build_dynamic_schema(custom: &[CustomLlmDetector]) -> Value {
    let mut schema: Value = serde_json::from_str(OUTPUT_SCHEMA).expect("OUTPUT_SCHEMA is valid JSON");
    if custom.is_empty() {
        return schema;
    }
    if let Some(arr) = schema
        .pointer_mut("/properties/entities/items/properties/type/enum")
        .and_then(Value::as_array_mut)
    {
        for c in custom {
            let exists = arr
                .iter()
                .filter_map(Value::as_str)
                .any(|s| s.eq_ignore_ascii_case(&c.name));
            if !exists {
                arr.push(Value::String(c.name.clone()));
            }
        }
    }
    schema
}

/// The `/api/chat` request.
#[cfg(test)]
pub fn request_body(model: &str, system: &str, text: &str) -> Value {
    request_body_with_custom(model, system, text, &[])
}

pub fn request_body_with_custom(
    model: &str,
    base_system: &str,
    text: &str,
    custom: &[CustomLlmDetector],
) -> Value {
    let system = build_dynamic_prompt(base_system, custom);
    let schema = build_dynamic_schema(custom);
    json!({
        "model": model,
        "messages": [
            { "role": "system", "content": system },
            // Labelled like the prompt's few-shot examples ("Text: ..."). Sent
            // bare, a prompt that reads as a task ("Summarize onboarding for
            // Ravi Kumar at 14 Marine Drive...") was taken as an instruction
            // and matched the empty-result example: gemma3:4b returned no
            // entities at all. Offsets are unaffected — the host locates
            // each returned value in the original text.
            { "role": "user", "content": format!("Text: {text}") },
        ],
        "format": schema,
        "stream": false,
        "keep_alive": KEEP_ALIVE,
        "options": { "temperature": 0 },
    })
}

/// Pull the entity list out of an Ollama `/api/chat` reply.
///
/// The model's answer is a JSON string inside `message.content`. Entities of
/// an unknown type, empty or one-character values, and duplicates are
/// dropped; the type is matched case-insensitively and canonicalised.
#[cfg(test)]
pub fn parse_reply(reply: &Value) -> Result<Vec<LlmEntity>, String> {
    parse_reply_with_custom(reply, &[])
}

pub fn parse_reply_with_custom(
    reply: &Value,
    custom: &[CustomLlmDetector],
) -> Result<Vec<LlmEntity>, String> {
    let content = reply
        .pointer("/message/content")
        .and_then(Value::as_str)
        .ok_or_else(|| "reply has no message.content".to_string())?;

    // `format` should make this bare JSON; a model that wraps it in a code
    // fence anyway still counts.
    let trimmed = content.trim();
    let trimmed = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .and_then(|s| s.strip_suffix("```"))
        .map(str::trim)
        .unwrap_or(trimmed);

    let parsed: Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("model answer is not JSON (line {}, col {})", e.line(), e.column()))?;
    let list = parsed
        .get("entities")
        .and_then(Value::as_array)
        .ok_or_else(|| "model answer has no \"entities\" array".to_string())?;

    let mut out: Vec<LlmEntity> = Vec::new();
    for e in list {
        let Some(kind) = e
            .get("type")
            .and_then(Value::as_str)
            .and_then(|t| canonical_type(t, custom))
        else {
            continue;
        };
        let Some(value) = e.get("value").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        if value.chars().count() < MIN_VALUE_CHARS {
            continue;
        }
        let ent = LlmEntity { kind, value: value.to_string() };
        if !out.contains(&ent) {
            out.push(ent);
        }
    }
    Ok(out)
}

fn canonical_type(t: &str, custom: &[CustomLlmDetector]) -> Option<String> {
    let t = t.trim();
    if let Some(builtin) = LLM_DETECTORS
        .iter()
        .map(|(name, _)| *name)
        .find(|n| n.eq_ignore_ascii_case(t))
    {
        return Some(builtin.to_string());
    }
    custom
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(t))
        .map(|c| c.name.clone())
}

/// Map a transport error to a status. "Nothing is listening" (refused, or a
/// connect that never completes) is `down`; a model that answers too slowly
/// is `timeout`.
fn classify(e: ureq::Error) -> (LlmStatus, String) {
    use ureq::Timeout as T;
    let status = match &e {
        ureq::Error::Timeout(T::Connect | T::Resolve) => LlmStatus::Down,
        ureq::Error::Timeout(_) => LlmStatus::Timeout,
        _ => LlmStatus::Down,
    };
    (status, reason(&e))
}

fn reason(e: &ureq::Error) -> String {
    // ureq's messages describe the transport (status code, io error kind,
    // which timeout); they never include request or response bodies.
    e.to_string()
}

// ---------------------------------------------------------------------------
// Tests — against an in-process fake Ollama, so no model or Python is needed
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};
    use std::thread;

    /// One fake `/api/chat` server. Answers every connection with `reply`
    /// (after `delay`), sends each request body down the channel, counts
    /// connections.
    struct FakeOllama {
        url: String,
        requests: mpsc::Receiver<Value>,
        hits: Arc<AtomicUsize>,
    }

    fn fake_ollama(reply: String, delay: Duration) -> FakeOllama {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/api/chat", listener.local_addr().unwrap());
        let (tx, rx) = mpsc::channel();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                counter.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(v) = lower.strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; len];
                let _ = reader.read_exact(&mut body);
                let _ = tx.send(serde_json::from_slice(&body).unwrap_or(Value::Null));
                thread::sleep(delay);
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.len(),
                    reply
                );
            }
        });
        FakeOllama { url, requests: rx, hits }
    }

    /// An Ollama `/api/chat` reply whose answer is `entities`.
    fn chat_reply(entities: Value) -> String {
        json!({
            "model": "gemma3:4b",
            "message": { "role": "assistant", "content": json!({ "entities": entities }).to_string() },
            "done": true
        })
        .to_string()
    }

    fn detector(url: &str, timeout_ms: u64) -> LlmDetector {
        LlmDetector::new(LlmConfig {
            endpoint: url.to_string(),
            timeout_ms,
            prompt_path: "does/not/exist.txt".to_string(),
            ..LlmConfig::default()
        })
    }

    #[test]
    fn happy_path_returns_entities_and_sends_the_contract_request() {
        let fake = fake_ollama(
            chat_reply(json!([
                { "type": "PersonName", "value": "Ravi Kumar" },
                { "type": "address", "value": " 14 Marine Drive, Mumbai " },
                { "type": "CredentialsAndSecrets", "value": "VivaLaVida#2026!" },
                { "type": "PersonName", "value": "Ravi Kumar" },
                { "type": "Nickname", "value": "Ravi" },
                { "type": "OtherPII", "value": "x" }
            ])),
            Duration::ZERO,
        );
        let r = detector(&fake.url, 2000).detect("Send Ravi Kumar's file to 14 Marine Drive, Mumbai");
        assert_eq!(r.status, LlmStatus::Ok, "{:?}", r.error);
        assert_eq!(
            r.entities,
            vec![
                LlmEntity { kind: "PersonName".into(), value: "Ravi Kumar".into() },
                LlmEntity { kind: "Address".into(), value: "14 Marine Drive, Mumbai".into() },
                LlmEntity { kind: "CredentialsAndSecrets".into(), value: "VivaLaVida#2026!".into() },
            ],
            "unknown type, one-char value and the duplicate are dropped; type canonicalised"
        );

        let req = fake.requests.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(req["model"], "gemma3:4b");
        assert_eq!(req["stream"], false);
        assert_eq!(req["options"]["temperature"], 0);
        assert_eq!(req["messages"][0]["role"], "system");
        assert_eq!(req["messages"][0]["content"], FALLBACK_PROMPT, "missing prompt file falls back");
        assert_eq!(
            req["messages"][1]["content"],
            "Text: Send Ravi Kumar's file to 14 Marine Drive, Mumbai",
            "the prompt is labelled as data, like the few-shot examples"
        );
        assert_eq!(req["format"]["required"][0], "entities");
        let enum_vals = &req["format"]["properties"]["entities"]["items"]["properties"]["type"]["enum"];
        assert_eq!(enum_vals[6], "OtherPII");
        assert_eq!(enum_vals[7], "CredentialsAndSecrets");
        assert_eq!(enum_vals[13], "SecurityAndVulnerability");
    }

    #[test]
    fn prompt_is_read_from_the_prompt_file() {
        let dir = std::env::temp_dir().join(format!("aidlp-llm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pii-extract.txt");
        std::fs::write(&path, "CUSTOM PROMPT").unwrap();
        assert_eq!(system_prompt(&path), "CUSTOM PROMPT");
        std::fs::write(&path, "line one\r\nline two\r\n").unwrap();
        assert_eq!(system_prompt(&path), "line one\nline two\n", "CRLF checkouts send LF");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_slow_model_times_out() {
        let fake = fake_ollama(chat_reply(json!([])), Duration::from_millis(1500));
        let started = Instant::now();
        let r = detector(&fake.url, 300).detect("hello Ravi");
        assert_eq!(r.status, LlmStatus::Timeout, "{:?}", r.error);
        assert!(r.entities.is_empty());
        assert!(started.elapsed() < Duration::from_millis(1200), "{:?}", started.elapsed());
    }

    #[test]
    fn an_image_scan_waits_out_a_cold_model_and_ignores_the_typing_back_off() {
        // A model still loading answers well past the keystroke budget.
        let fake = fake_ollama(chat_reply(json!([])), Duration::from_millis(800));
        let d = LlmDetector::new(LlmConfig {
            endpoint: fake.url.clone(),
            timeout_ms: 300,
            image_timeout_ms: 5000,
            prompt_path: "does/not/exist.txt".to_string(),
            ..LlmConfig::default()
        });
        assert_eq!(d.detect("hello Ravi").status, LlmStatus::Timeout, "fast path still gives up");
        let r = d.detect_patient("hello Ravi");
        assert_eq!(r.status, LlmStatus::Ok, "{:?}", r.error);
        assert_eq!(fake.hits.load(Ordering::SeqCst), 2, "the back-off did not skip the image call");
    }

    fn closed_port_url() -> String {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        format!("http://127.0.0.1:{port}/api/chat")
    }

    fn with_fallbacks(primary: &str, fallbacks: &[&str], timeout_ms: u64) -> LlmDetector {
        LlmDetector::new(LlmConfig {
            endpoint: primary.to_string(),
            timeout_ms,
            fallbacks: fallbacks
                .iter()
                .map(|u| LlmTarget { endpoint: u.to_string(), model: "gemma3:4b".into(), connect_timeout_ms: 80 })
                .collect(),
            prompt_path: "does/not/exist.txt".to_string(),
            ..LlmConfig::default()
        })
    }

    #[test]
    fn a_down_primary_fails_over_to_the_fallback() {
        let backup = fake_ollama(chat_reply(json!([{ "type": "PersonName", "value": "Mohit Shah" }])), Duration::ZERO);
        let d = with_fallbacks(&closed_port_url(), &[&backup.url], 2000);
        let r = d.detect("my name is Mohit Shah");
        assert_eq!(r.status, LlmStatus::Ok, "{:?}", r.error);
        assert_eq!(r.entities.len(), 1);
        assert_eq!(r.endpoint.as_deref(), Some(backup.url.as_str()));
        assert!(r.error.as_deref().unwrap_or("").starts_with("served by fallback"), "{:?}", r.error);
    }

    #[test]
    fn a_slow_primary_fails_over_and_is_held_off_while_the_fallback_serves() {
        let slow = fake_ollama(chat_reply(json!([])), Duration::from_millis(1500));
        let backup = fake_ollama(chat_reply(json!([])), Duration::ZERO);
        let d = with_fallbacks(&slow.url, &[&backup.url], 300);
        assert_eq!(d.detect("hello").status, LlmStatus::Ok);
        let started = Instant::now();
        assert_eq!(d.detect("hello again").status, LlmStatus::Ok);
        assert!(started.elapsed() < Duration::from_millis(250), "second scan skipped the slow primary: {:?}", started.elapsed());
        assert_eq!(slow.hits.load(Ordering::SeqCst), 1, "primary held off after failing over");
        assert_eq!(backup.hits.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_healthy_primary_never_touches_the_fallback() {
        let primary = fake_ollama(chat_reply(json!([])), Duration::ZERO);
        let backup = fake_ollama(chat_reply(json!([])), Duration::ZERO);
        let d = with_fallbacks(&primary.url, &[&backup.url], 2000);
        for _ in 0..3 {
            let r = d.detect("hello");
            assert_eq!(r.status, LlmStatus::Ok);
            assert!(r.error.is_none());
        }
        assert_eq!(backup.hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn every_endpoint_down_reports_down_with_each_reason() {
        let d = with_fallbacks(&closed_port_url(), &[&closed_port_url()], 2000);
        let r = d.detect("hello");
        assert_eq!(r.status, LlmStatus::Down);
        let why = r.error.unwrap_or_default();
        assert_eq!(why.matches("127.0.0.1:").count(), 2, "{why}");
        let skipped = d.detect("hello");
        assert_eq!(skipped.status, LlmStatus::Down);
        assert!(skipped.error.unwrap_or_default().starts_with("skipped"), "both in back-off");
    }

    #[test]
    fn fallbacks_parse_from_file_and_env() {
        let file = json!({
            "endpoint": "http://100.64.0.1:11434/api/chat",
            "fallbacks": ["http://100.64.0.2:11434", { "endpoint": "http://127.0.0.1:11434/api/chat", "model": "gemma3:1b" }, ""]
        });
        let c = LlmConfig::from_sources(Some(&file), |_| None);
        assert_eq!(
            c.fallbacks,
            vec![
                LlmTarget { endpoint: "http://100.64.0.2:11434/api/chat".into(), model: "gemma3:4b".into(), connect_timeout_ms: 500 },
                LlmTarget { endpoint: "http://127.0.0.1:11434/api/chat".into(), model: "gemma3:1b".into(), connect_timeout_ms: 80 },
            ]
        );
        assert_eq!(c.targets().len(), 3);
        let env = LlmConfig::from_sources(Some(&file), |k| {
            (k == "AIDLP_LLM_FALLBACK_ENDPOINTS").then(|| " http://10.0.0.9:11434 , ".into())
        });
        assert_eq!(env.fallbacks.len(), 1, "env replaces the file list");
        assert_eq!(env.fallbacks[0].endpoint, "http://10.0.0.9:11434/api/chat");
        let same = LlmConfig::from_sources(Some(&json!({ "endpoint": "http://h:1/api/chat", "fallbacks": ["http://h:1"] })), |_| None);
        assert!(same.fallbacks.is_empty(), "the primary is not its own fallback");
        let normalized = LlmConfig::from_sources(Some(&json!({
            "endpoint": "http://h:1",
            "fallbacks": ["http://h:1/api/chat", "http://backup:1", "http://backup:1/api/chat"]
        })), |_| None);
        assert_eq!(normalized.endpoint, "http://h:1/api/chat");
        assert_eq!(normalized.fallbacks.len(), 1, "normalized endpoints are unique");
    }

    #[test]
    fn nothing_listening_is_down() {
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let r = detector(&format!("http://127.0.0.1:{port}/api/chat"), 2000).detect("hello");
        assert_eq!(r.status, LlmStatus::Down, "{:?}", r.error);
        assert!(r.entities.is_empty());
    }

    #[test]
    fn garbage_answer_is_down_and_backs_off() {
        let fake = fake_ollama(
            json!({ "message": { "content": "Sure! Here are the names: Ravi" } }).to_string(),
            Duration::ZERO,
        );
        let d = detector(&fake.url, 2000);
        let r = d.detect("hello Ravi");
        assert_eq!(r.status, LlmStatus::Down);
        assert!(r.error.as_deref().unwrap_or("").contains("not JSON"), "{:?}", r.error);
        assert!(!r.error.unwrap().contains("Ravi"), "errors never carry text");

        // Inside the back-off window the model is not called at all.
        let started = Instant::now();
        let again = d.detect("hello Ravi");
        assert_eq!(again.status, LlmStatus::Down);
        assert_eq!(again.latency_ms, 0);
        assert!(started.elapsed() < Duration::from_millis(50));
        assert_eq!(fake.hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn disabled_makes_no_call() {
        let fake = fake_ollama(chat_reply(json!([])), Duration::ZERO);
        let d = LlmDetector::new(LlmConfig { enabled: false, endpoint: fake.url.clone(), ..LlmConfig::default() });
        let r = d.detect("Ravi Kumar");
        assert_eq!(r.status, LlmStatus::Disabled);
        assert_eq!(r.to_json(), json!({ "model": "gemma3:4b", "latencyMs": 0, "status": "disabled" }));
        thread::sleep(Duration::from_millis(50));
        assert_eq!(fake.hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn fenced_json_answers_are_accepted() {
        let reply = json!({ "message": { "content":
            "```json\n{\"entities\":[{\"type\":\"DateOfBirth\",\"value\":\"12/03/1988\"}]}\n```" } });
        assert_eq!(
            parse_reply(&reply).unwrap(),
            vec![LlmEntity { kind: "DateOfBirth".into(), value: "12/03/1988".into() }]
        );
    }

    #[test]
    fn custom_policy_rules_augment_ollama_prompt_schema_and_parsing() {
        let custom = vec![CustomLlmDetector {
            name: "ProjectCodename".into(),
            placeholder: "CODENAME".into(),
            prompt: "Internal project codenames like Project Orion".into(),
            examples: vec![(
                "Launch Project Orion on Friday.".into(),
                "Project Orion".into(),
            )],
        }];
        let fake = fake_ollama(
            chat_reply(json!([{ "type": "projectcodename", "value": "Project Orion" }])),
            Duration::ZERO,
        );
        let r = detector(&fake.url, 2000).detect_with_custom("Ship Project Orion today", &custom);
        assert_eq!(r.status, LlmStatus::Ok);
        assert_eq!(
            r.entities,
            vec![LlmEntity { kind: "ProjectCodename".into(), value: "Project Orion".into() }]
        );

        let req = fake.requests.recv_timeout(Duration::from_secs(2)).unwrap();
        let sys = req["messages"][0]["content"].as_str().unwrap();
        assert!(sys.contains("- ProjectCodename: Internal project codenames like Project Orion"));
        assert!(sys.contains("Text: Launch Project Orion on Friday."));
        let enum_vals = req["format"]["properties"]["entities"]["items"]["properties"]["type"]["enum"]
            .as_array()
            .unwrap();
        assert!(enum_vals.iter().any(|v| v == "ProjectCodename"));
    }

    #[test]
    fn config_layers_file_then_env() {
        let file = json!({ "enabled": true, "model": "gemma3:1b", "timeoutMs": 2500,
                           "endpoint": "http://100.1.2.3:11434/api/chat", "promptPath": "p.txt" });
        let c = LlmConfig::from_sources(Some(&file), |k| match k {
            "AIDLP_LLM_MODEL" => Some("qwen2.5:3b".into()),
            "AIDLP_LLM_TIMEOUT_MS" => Some("not a number".into()),
            _ => None,
        });
        assert_eq!(c.model, "qwen2.5:3b", "env wins");
        assert_eq!(c.timeout_ms, 2500, "an unparseable env value is ignored");
        assert_eq!(c.endpoint, "http://100.1.2.3:11434/api/chat");
        assert_eq!(c.prompt_path, "p.txt");

        let off = LlmConfig::from_sources(None, |k| (k == "AIDLP_LLM_ENABLED").then(|| "false".into()));
        assert!(!off.enabled);

        let d = LlmConfig::from_sources(Some(&json!({ "timeoutMs": 0 })), |_| None);
        assert_eq!((d.timeout_ms, d.connect_timeout_ms), (1, 1), "never an unbounded wait");
        assert_eq!(LlmConfig::from_sources(None, |_| None).endpoint, "http://127.0.0.1:11434/api/chat");

        // Connect budget: short for loopback, longer for a remote Ollama,
        // and an explicit value always wins.
        assert_eq!(LlmConfig::from_sources(None, |_| None).connect_timeout_ms, 80);
        assert_eq!(c.connect_timeout_ms, 500, "100.1.2.3 is remote (Tailscale)");
        let local = json!({ "endpoint": "http://localhost:11434/api/chat" });
        assert_eq!(LlmConfig::from_sources(Some(&local), |_| None).connect_timeout_ms, 80);
        let pinned = json!({ "endpoint": "http://100.1.2.3:11434/api/chat", "connectTimeoutMs": 150 });
        assert_eq!(LlmConfig::from_sources(Some(&pinned), |_| None).connect_timeout_ms, 150);
        let env_remote = LlmConfig::from_sources(None, |k| {
            (k == "AIDLP_LLM_ENDPOINT").then(|| "http://[fd7a::1]:11434/api/chat".into())
        });
        assert_eq!(env_remote.connect_timeout_ms, 500);
        assert!(is_loopback("http://[::1]:11434/api/chat") && is_loopback("http://127.0.0.1/api/chat"));
    }
}
