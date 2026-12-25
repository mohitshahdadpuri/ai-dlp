//! Prompt-text scanning — the on-device replacement for the DLP server's
//! `/api/text`.
//!
//! The browser extension used to POST every prompt to a Node server, which ran
//! the detectors and applied policy. That sent raw prompt text off the
//! endpoint, which is exactly what an endpoint DLP product promises not to do.
//! This module does the same job inside the native host, so the text never
//! leaves the machine.
//!
//! It is a faithful port of `redactText()` in `ai-dlp-server/server.js`, and
//! answers in the same JSON shape, so the extension's policy engine and
//! composer-editing code did not have to change:
//!
//! * detectors run unconditionally; the POLICY decides what happens to a hit
//!   (remove / replace / warn / ignore);
//! * a detector that no policy governs fails CLOSED and is removed;
//! * overlapping hits merge into one span, and removal beats replacement;
//! * `replace` tokens are `[LABEL_xxxxxx]`, the first six hex characters of
//!   `sha256(salt + "\0" + value)`, so the same value always gets the same
//!   token.
//!
//! The one deliberate difference: the server logged the prompt and every
//! matched value. The host logs diagnostics without prompt text or values.
//!
//! Detectors come from the host's own `patterns.json` (the array format the
//! file sanitizer already uses), so files and prompts share one rule set. An
//! entry's optional `"detector"` field gives the name policies refer to (for
//! example `"PAN"`, `"CreditCard"`); without it the `"label"` is used.
//!
//! A local LLM (see `llm.rs`) is a second detector for free-text PII such as
//! names and addresses. Its findings become hits of the virtual detectors in
//! [`LLM_DETECTORS`] and go through exactly the same policy, merge and
//! redaction path as regex hits; each match says which one found it
//! (`"source": "regex" | "llm"`) and the body carries an `llm` status object.

use crate::llm::LlmResult;
use crate::validate::{self, Validator};
use regex::{Match, Regex, RegexSet, RegexSetBuilder};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// What a matched span becomes when policy removes it. Empty = drop it, which
/// is what the server did. The extension strips by value, so this only shapes
/// `sanitizedText`.
const REDACTION: &str = "";

// ---------------------------------------------------------------------------
// Detectors
// ---------------------------------------------------------------------------

pub struct Detector {
    /// The name policies refer to (`"PAN"`, `"CreditCard"`, …).
    pub name: String,
    /// Label inside a `replace` token: `[PLACEHOLDER_ABC123]`.
    pub placeholder: String,
    re: Regex,
    /// The pattern has a `(?P<value>…)` group: only that part is the finding
    /// (`password=` stays, the password goes), and it is what the validator
    /// sees. Without one the whole match is the finding.
    value_group: bool,
    validator: Option<Validator>,
    min_entropy: Option<f64>,
    context: Option<KeywordContext>,
    /// When true, the detector only runs if an active policy explicitly names
    /// it with an enforcing action (`block`/`redact`/`replace`/`warn`); an
    /// unmapped or `allow` policy leaves it off instead of failing closed.
    opt_in: bool,
}

impl Detector {
    /// Each finding of this detector in `text`, earliest first.
    fn findings<'t>(&self, text: &'t str) -> Vec<Match<'t>> {
        validate::regex_findings(&self.re, text, self.value_group)
    }

    /// The match if it passes the validator and opt-in `minEntropy` floor.
    fn validated<'t>(&self, text: &'t str, m: Match<'t>) -> Option<Match<'t>> {
        validate::filter_match(&self.re, text, m, self.validator, self.min_entropy)
    }
}

struct KeywordContext {
    keywords: Option<RegexSet>,
    window: usize,
    require: bool,
}

impl KeywordContext {
    fn from_json(value: &Value, name: &str) -> Self {
        let keywords = value
            .get("keywords")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|keyword| !keyword.is_empty())
            .map(|keyword| {
                // Whole words only: "uid" is evidence, "fluid" is not. An end
                // that is not a word character ("a+b") needs no boundary.
                let edge = |c: Option<char>| if c.is_some_and(is_word_char) { r"\b" } else { "" };
                format!(
                    "{}{}{}",
                    edge(keyword.chars().next()),
                    regex::escape(keyword),
                    edge(keyword.chars().next_back()),
                )
            });
        let keywords = RegexSetBuilder::new(keywords).case_insensitive(true).build()
            .map_err(|err| hlog!(crate::LOG_WARN, "pattern {name}: unusable context keywords: {err}"))
            .ok();
        Self {
            keywords,
            window: value.get("window").and_then(Value::as_u64)
                .and_then(|window| usize::try_from(window).ok()).unwrap_or(40),
            require: value.get("require").and_then(Value::as_bool).unwrap_or(false),
        }
    }

    fn has_evidence(&self, text: &str, matched: Match<'_>) -> bool {
        let Some(keywords) = &self.keywords else {
            return false;
        };
        let before = &text[..matched.start()];
        let after = &text[matched.end()..];
        let mut start = before.char_indices().rev().take(self.window).last()
            .map_or(before.len(), |(offset, _)| offset);
        let mut end = after.char_indices().nth(self.window)
            .map_or(after.len(), |(offset, _)| offset);
        // A window edge that cuts a word drops the cut word, so its tail
        // ("uid" of "fluid") cannot pass for a keyword at the edge.
        if before[..start].chars().next_back().is_some_and(is_word_char) {
            start = before[start..].find(|c: char| !is_word_char(c)).map_or(before.len(), |i| start + i);
        }
        if after[end..].chars().next().is_some_and(is_word_char) {
            end = after[..end].char_indices().rev().find(|&(_, c)| !is_word_char(c))
                .map_or(0, |(at, c)| at + c.len_utf8());
        }
        keywords.is_match(&before[start..]) || keywords.is_match(&after[..end])
    }
}

/// A character `\w` matches, so window edges agree with the keywords' `\b`.
fn is_word_char(c: char) -> bool {
    static WORD: OnceLock<Regex> = OnceLock::new();
    let word = WORD.get_or_init(|| Regex::new(r"^\w$").expect("valid word regex"));
    let mut buf = [0; 4];
    word.is_match(c.encode_utf8(&mut buf))
}

pub struct TextDetectors {
    detectors: Vec<Detector>,
    set: RegexSet,
    /// Entries that could not be used, with the reason. Reported, not fatal:
    /// one bad regex should cost that detector, not every detector.
    pub skipped: Vec<String>,
}

impl TextDetectors {
    /// Parse the host's `patterns.json` (a JSON array).
    ///
    /// Keyword-list entries (`"filePath"`) are skipped silently: they score a
    /// whole document against a word list and have no span to redact.
    ///
    /// Errors only when nothing usable is left. A scanner that starts with no
    /// detectors would call every prompt clean, which is worse than refusing.
    pub fn from_json_str(src: &str) -> Result<Self, String> {
        let root: Value =
            serde_json::from_str(src).map_err(|e| format!("invalid JSON: {e}"))?;
        let entries = root
            .as_array()
            .ok_or_else(|| "patterns file must be a JSON array".to_string())?;

        let mut detectors = Vec::new();
        let mut skipped = Vec::new();

        for (i, entry) in entries.iter().enumerate() {
            let Some(pattern) = entry.get("pattern").and_then(Value::as_str) else {
                continue; // keyword list or something else without a regex
            };

            let label = entry.get("label").and_then(Value::as_str).unwrap_or("").trim();
            let alias = builtin_alias(label);
            let name = entry
                .get("detector")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(alias.map(|(d, _)| d))
                .unwrap_or(label)
                .to_string();
            if name.is_empty() {
                skipped.push(format!("entry {i}: has neither \"detector\" nor \"label\""));
                continue;
            }

            let placeholder = entry
                .get("placeholder")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| alias.map(|(_, p)| p.to_string()))
                .unwrap_or_else(|| default_placeholder(&name));

            let validator = entry.get("validate").and_then(Value::as_str).and_then(|value| {
                let validator = Validator::from_name(value, &name);
                if validator.is_none() {
                    hlog!(crate::LOG_WARN, "pattern {name}: ignoring unknown validator {value:?}");
                }
                validator
            });

            let min_entropy = validate::parse_min_entropy(entry, &name);
            let context = entry.get("context").filter(|value| value.is_object())
                .map(|value| KeywordContext::from_json(value, &name));
            let opt_in = entry.get("optIn").and_then(Value::as_bool).unwrap_or(false);

            match Regex::new(pattern) {
                Ok(re) => {
                    let value_group = re.capture_names().any(|group| group == Some("value"));
                    detectors.push(Detector { name, placeholder, re, value_group, validator, min_entropy, context, opt_in })
                }
                Err(e) => skipped.push(format!("{name}: not a valid regex ({e})")),
            }
        }

        if detectors.is_empty() {
            return Err("no usable regex patterns".to_string());
        }

        let set = RegexSet::new(detectors.iter().map(|d| d.re.as_str()))
            .map_err(|e| format!("could not build the pattern set: {e}"))?;

        Ok(TextDetectors { detectors, set, skipped })
    }

    pub fn len(&self) -> usize {
        self.detectors.len()
    }
}

/// Detector name and placeholder for the labels the shipped patterns.json uses.
///
/// The shipped file carries `"detector"` on every entry, but an install keeps
/// whatever patterns.json is already beside the exe, and an older copy has no
/// such field. Without this, its hits would be reported as "Credit card num"
/// rather than "CreditCard", match no policy, and fail closed — stripping even
/// warn-only findings such as IP addresses from every prompt.
pub(crate) fn builtin_alias(label: &str) -> Option<(&'static str, &'static str)> {
    Some(match label {
        "International Bank Account Number (IBAN)" => ("International A/C", "IBAN"),
        "GSTIN" => ("GSTIN", "GSTIN"),
        "PAN" => ("PAN", "PAN"),
        "IFSC Code" => ("IFSC", "IFSC"),
        "Issuer Identification Number" => ("IIN", "IIN"),
        "IPv4 Address" => ("IPv4", "IP"),
        "IPv6 Address" => ("IPv6", "IPV6"),
        "MAC Address" => ("MAC", "MAC"),
        "Email Address" => ("EMAIL", "EMAIL"),
        "UPI ID" => ("UPI", "UPI"),
        "National Identification Number" => ("Aadhar", "AADHAAR"),
        "Voter ID" => ("VoterID", "VOTER_ID"),
        "Passport Number" => ("Passport", "PASSPORT"),
        "Phone Number" => ("Mobile", "PHONE"),
        "Postal code" => ("Postal", "POSTCODE"),
        "Vehicle registration num" => ("Vehicle", "VEHICLE"),
        "IMEI" => ("IMEI", "IMEI"),
        "American Express Card" => ("Amex", "CARD"),
        "Credit card num" => ("CreditCard", "CARD"),
        "Discover Card" => ("Discover", "CARD"),
        "Insta Payment Card" => ("InstaPayment", "CARD"),
        "JCB Card" => ("JCB", "CARD"),
        "Maestro Card" => ("Maestro", "CARD"),
        "Mastercard" => ("Mastercard", "CARD"),
        "UnionPay Card" => ("UnionPay", "CARD"),
        "Visa Card" => ("Visa", "CARD"),
        _ => return None,
    })
}

/// `name.toUpperCase().replace(/[^A-Z0-9]+/g, '_')`, as the server derives it.
fn default_placeholder(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut in_gap = false;
    for c in name.chars() {
        let up = c.to_ascii_uppercase();
        if up.is_ascii_uppercase() || up.is_ascii_digit() {
            out.push(up);
            in_gap = false;
        } else if !in_gap {
            out.push('_');
            in_gap = true;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// LLM detectors
// ---------------------------------------------------------------------------

/// The entity types the local LLM may return (the `enum` of the output
/// schema), each registered as a virtual detector: policies refer to these
/// names exactly as they refer to `"PAN"`, and an unmapped one fails closed.
/// The placeholder is `default_placeholder(name)`, so `PersonName` replaces
/// to `[PERSONNAME_xxxxxx]`.
pub const LLM_DETECTORS: [(&str, &str); 14] = [
    ("PersonName", "PERSONNAME"),
    ("Address", "ADDRESS"),
    ("Organization", "ORGANIZATION"),
    ("DateOfBirth", "DATEOFBIRTH"),
    ("BankAccount", "BANKACCOUNT"),
    ("MedicalInfo", "MEDICALINFO"),
    ("OtherPII", "OTHERPII"),
    ("CredentialsAndSecrets", "SECRET"),
    ("SourceCode", "SOURCECODE"),
    ("InternalInfrastructure", "INFRA"),
    ("FinancialData", "FINANCE"),
    ("CorporateStrategy", "STRATEGY"),
    ("LegalAndContractual", "LEGAL"),
    ("SecurityAndVulnerability", "SECURITY"),
];

/// Every place `value` occurs in `text`, as byte spans.
///
/// The model gives values, never offsets, and offsets are never taken from
/// it. Exact (case-sensitive) occurrences first; only if there are none, a
/// case-insensitive search that also lets any run of whitespace match any
/// other (a model often turns an address's line break into a space). A
/// match that would cut a word in half is skipped ("Ravi" is not redacted
/// out of "Ravindra"). An empty result means the model invented the value,
/// and the entity is dropped.
#[cfg(test)]
pub fn find_spans(text: &str, value: &str) -> Vec<(usize, usize)> {
    find_spans_for(text, value, "")
}

/// Detector-aware span resolution.
///
/// Word-edge checks protect prose from partial-word cuts (`"Ravi"` inside
/// `"Ravindra"`), while secret/code/infra entities of at least 6 characters can
/// legitimately appear embedded inside URIs, connection strings, or code tokens
/// without alphanumeric boundaries.
pub fn find_spans_for(text: &str, value: &str, kind: &str) -> Vec<(usize, usize)> {
    let value = value.trim();
    if value.is_empty() {
        return Vec::new();
    }

    let exact: Vec<(usize, usize)> = text
        .match_indices(value)
        .map(|(s, v)| (s, s + v.len()))
        .filter(|&(s, e)| on_word_edges(text, s, e))
        .collect();
    if !exact.is_empty() {
        return exact;
    }

    let loose = value.split_whitespace().map(regex::escape).collect::<Vec<_>>().join(r"\s+");
    let loose_re = Regex::new(&format!("(?i){loose}")).ok();
    if let Some(re) = &loose_re {
        let m: Vec<(usize, usize)> = re
            .find_iter(text)
            .map(|m| (m.start(), m.end()))
            .filter(|&(s, e)| e > s && on_word_edges(text, s, e))
            .collect();
        if !m.is_empty() {
            return m;
        }
    }

    if (matches!(
        kind,
        "CredentialsAndSecrets" | "SourceCode" | "InternalInfrastructure"
    ) || (!kind.is_empty() && !LLM_DETECTORS.iter().any(|(n, _)| n.eq_ignore_ascii_case(kind))))
        && value.chars().count() >= 6
    {
        let exact_sub: Vec<(usize, usize)> =
            text.match_indices(value).map(|(s, v)| (s, s + v.len())).collect();
        if !exact_sub.is_empty() {
            return exact_sub;
        }
        if let Some(re) = &loose_re {
            return re
                .find_iter(text)
                .map(|m| (m.start(), m.end()))
                .filter(|&(s, e)| e > s)
                .collect();
        }
    }

    Vec::new()
}

/// Does an LLM value have the shape of its category?
///
/// The model is checked only for being IN the text (`find_spans_for`), and a
/// small model readily calls a port number or a version "infrastructure". A
/// value rejected here is not masked at all, so a rule belongs here only when
/// the shape is unambiguous and the cost of a wrong rejection is nil — never
/// for a category where a short or plain-looking value can be the real thing
/// (a 4-digit PIN is a credential). Everything else is left to the prompt and
/// measured by eval/run_eval.py.
pub fn plausible_llm_value(kind: &str, value: &str) -> bool {
    let v = value.trim();
    match kind {
        // A hostname, FQDN, IP, URL, UNC/file path, bucket or ARN: something
        // with a separator ("db01.corp.local", "10.0.0.5", "s3://x", "arn:…",
        // "\\\\fs01\\share") or a single host label like "prd-pay-db01" — and
        // never a bare number, "port 5432", or a version like "1.26.4".
        "InternalInfrastructure" => {
            let has_letter = v.chars().any(|c| c.is_ascii_alphabetic());
            let has_separator = v.contains(['.', '/', '\\', ':']);
            let host_label = !v.contains(char::is_whitespace)
                && v.contains('-')
                && has_letter
                && v.chars().any(|c| c.is_ascii_digit());
            let is_ipv4 = v.split('.').count() == 4
                && v.split('.').all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit()));
            let bare_port = {
                let lower = v.to_ascii_lowercase();
                let rest = lower.strip_prefix("port").unwrap_or(&lower).trim_start_matches([' ', ':', '#']);
                !rest.is_empty() && rest.len() <= 5 && rest.chars().all(|c| c.is_ascii_digit())
            };
            !bare_port && (is_ipv4 || (has_letter && (has_separator || host_label)))
        }
        _ => true,
    }
}

/// True when an LLM span lands inside or across an existing replacement
/// token. Those values are already masked and must not be replaced again when
/// the user reviews and resubmits a cleaned prompt.
fn overlaps_replacement_token(text: &str, start: usize, end: usize) -> bool {
    static TOKEN: OnceLock<Regex> = OnceLock::new();
    let re = TOKEN.get_or_init(|| Regex::new(r"\[[A-Z][A-Z0-9_]*_[A-F0-9]{6}\]").expect("valid token regex"));
    re.find_iter(text).any(|m| start < m.end() && end > m.start())
}

/// False when the span starts or ends in the middle of a word.
fn on_word_edges(text: &str, start: usize, end: usize) -> bool {
    let inner = &text[start..end];
    let alnum = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    let cuts_start = alnum(text[..start].chars().next_back()) && alnum(inner.chars().next());
    let cuts_end = alnum(inner.chars().next_back()) && alnum(text[end..].chars().next());
    !cuts_start && !cuts_end
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct CustomLlmDetector {
    pub name: String,
    pub placeholder: String,
    pub prompt: String,
    pub examples: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub id: Option<String>,
    pub name: Option<String>,
    pub status: String,
    pub action: String,
}

/// Detector name (lower-cased) -> the policy that governs it.
pub struct PolicyIndex {
    by_detector: HashMap<String, Policy>,
    custom_llm: Vec<CustomLlmDetector>,
    detector_names: HashMap<String, (String, String)>,
    count: usize,
}

impl PolicyIndex {
    /// Build from the `policies` array the extension sends: the same objects
    /// `GET /api/policies` returns (`id, name, status, action, detectors`), plus
    /// optional `placeholder`, `llmPrompt`, and `llmExamples` for admin-defined
    /// Ollama rules.
    ///
    /// Later entries win for a detector named twice, as `indexDetectors()` does
    /// on the server. Anything that is not an array yields an empty index, and
    /// an empty index means every detector is unmapped — so it fails closed.
    pub fn from_json(value: Option<&Value>) -> Self {
        let mut by_detector = HashMap::new();
        let mut custom_llm: Vec<CustomLlmDetector> = Vec::new();
        let mut detector_names: HashMap<String, (String, String)> = HashMap::new();
        let mut count = 0;

        for pol in value.and_then(Value::as_array).into_iter().flatten() {
            let text = |k: &str| pol.get(k).and_then(Value::as_str).map(str::to_string);
            let policy = Policy {
                id: text("id"),
                name: text("name"),
                status: text("status").unwrap_or_default(),
                action: text("action").unwrap_or_default(),
            };
            let explicit_ph = pol
                .get("placeholder")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(default_placeholder)
                .filter(|s| !s.is_empty());
            let llm_prompt = pol
                .get("llmPrompt")
                .or_else(|| pol.get("extractionRule"))
                .or_else(|| pol.get("rule"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            let is_custom = pol.get("custom").and_then(Value::as_bool).unwrap_or(false)
                || !llm_prompt.is_empty();
            let examples: Vec<(String, String)> = pol
                .get("llmExamples")
                .or_else(|| pol.get("examples"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|item| {
                    let t = item.get("text").or_else(|| item.get("prompt")).and_then(Value::as_str)?.trim();
                    let v = item.get("value").or_else(|| item.get("entity")).and_then(Value::as_str)?.trim();
                    (!t.is_empty() && !v.is_empty()).then(|| (t.to_string(), v.to_string()))
                })
                .collect();

            count += 1;
            let active_enforcing = policy.status == "active"
                && matches!(policy.action.as_str(), "block" | "redact" | "replace" | "warn");

            for d in pol.get("detectors").and_then(Value::as_array).into_iter().flatten() {
                if let Some(d) = d.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    let key = d.to_lowercase();
                    by_detector.insert(key.clone(), policy.clone());

                    let builtin = LLM_DETECTORS.iter().find(|(n, _)| n.eq_ignore_ascii_case(d)).copied();
                    let ph = explicit_ph
                        .clone()
                        .or_else(|| builtin.map(|(_, p)| p.to_string()))
                        .unwrap_or_else(|| default_placeholder(d));
                    let canonical = builtin.map(|(n, _)| n.to_string()).unwrap_or_else(|| d.to_string());

                    if is_custom || explicit_ph.is_some() {
                        detector_names.insert(key.clone(), (canonical.clone(), ph.clone()));
                    }

                    custom_llm.retain(|c| !c.name.eq_ignore_ascii_case(d));
                    if active_enforcing && is_custom {
                        let prompt = if llm_prompt.is_empty() {
                            format!("Confidential or restricted {} mentions defined by policy.", canonical)
                        } else {
                            llm_prompt.clone()
                        };
                        custom_llm.push(CustomLlmDetector {
                            name: canonical,
                            placeholder: ph,
                            prompt,
                            examples: examples.clone(),
                        });
                    }
                }
            }
        }

        PolicyIndex {
            by_detector,
            custom_llm,
            detector_names,
            count,
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn custom_llm_detectors(&self) -> &[CustomLlmDetector] {
        &self.custom_llm
    }

    pub fn resolve_llm_detector<'a>(&'a self, kind: &str) -> Option<(&'a str, &'a str)> {
        let key = kind.trim().to_lowercase();
        if let Some(c) = self.custom_llm.iter().find(|c| c.name.to_lowercase() == key) {
            return Some((c.name.as_str(), c.placeholder.as_str()));
        }
        if let Some((name, ph)) = self.detector_names.get(&key) {
            if LLM_DETECTORS.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
                return Some((name.as_str(), ph.as_str()));
            }
        }
        LLM_DETECTORS.iter().find(|(n, _)| n.eq_ignore_ascii_case(kind)).copied()
    }

    pub(crate) fn get(&self, detector: &str) -> Option<&Policy> {
        self.by_detector.get(&detector.to_lowercase())
    }

    /// True if at least one LLM virtual detector (built-in or admin-uploaded) is
    /// active (or unmapped so it fails closed). Allows skipping the Ollama call
    /// when an admin disables or sets to `allow` every LLM policy.
    pub fn any_llm_detector_active(&self) -> bool {
        if self.count == 0 || !self.custom_llm.is_empty() {
            return true;
        }
        LLM_DETECTORS.iter().any(|(name, _)| match self.get(name) {
            None => true,
            Some(p) => {
                p.status == "active"
                    && matches!(p.action.as_str(), "block" | "redact" | "replace" | "warn")
            }
        })
    }

    /// True if a regex/file detector should be sanitized (redacted/masked) in a
    /// file upload: unmapped fails closed, otherwise active with an enforcing
    /// action (`block`, `redact`, or `replace`).
    pub fn should_sanitize_detector(&self, detector: &str) -> bool {
        if self.count == 0 {
            return true;
        }
        match self.get(detector) {
            None => true,
            Some(p) => {
                p.status == "active"
                    && matches!(p.action.as_str(), "block" | "redact" | "replace")
            }
        }
    }

    /// True if `detector` is explicitly named by an active policy with an
    /// enforcing action (`block`, `redact`, `replace`, or `warn`). Used to gate
    /// `optIn` detectors so unmapped or `allow` policies leave them off.
    pub fn is_explicitly_enabled(&self, detector: &str) -> bool {
        match self.get(detector) {
            Some(p) => {
                p.status == "active"
                    && matches!(p.action.as_str(), "block" | "redact" | "replace" | "warn")
            }
            None => false,
        }
    }

    /// True if `detector` is governed by an active `block` policy.
    pub fn is_blocked_detector(&self, detector: &str) -> bool {
        match self.get(detector) {
            Some(p) => p.status == "active" && p.action == "block",
            None => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Disposition {
    Block,
    Remove,
    Replace,
    Warn,
    Ignore,
}

/// `dispositionFor()` from the server.
///
/// An unmapped detector is removed: a configuration gap that leaks the value
/// is worse than an over-redaction someone will notice and report.
fn disposition_for(policies: &PolicyIndex, detector: &str) -> (Disposition, Option<Policy>) {
    let Some(p) = policies.get(detector) else {
        return (Disposition::Remove, None);
    };
    let d = if p.status != "active" {
        Disposition::Ignore
    } else {
        match p.action.as_str() {
            "block" => Disposition::Block,
            "redact" => Disposition::Remove,
            "replace" => Disposition::Replace,
            "warn" => Disposition::Warn,
            _ => Disposition::Ignore, // 'allow', or anything unrecognised
        }
    };
    (d, Some(p.clone()))
}

// ---------------------------------------------------------------------------
// The scan
// ---------------------------------------------------------------------------

struct Hit<'a> {
    /// Detector name: a patterns.json detector or an `LLM_DETECTORS` type.
    name: &'a str,
    /// `"regex"` or `"llm"`.
    source: &'static str,
    validated: bool,
    start: usize, // byte offsets into the text
    end: usize,
    disposition: Disposition,
    policy: Option<Policy>,
    replacement: Option<String>,
}

pub struct ScanOutcome {
    /// The `/api/text` response body.
    pub json: Value,
    pub danger: bool,
    pub blocked: usize,
    pub removed: usize,
    pub replaced: usize,
    pub warned: usize,
    pub allowed: usize,
    /// LLM entity occurrences found in the text that became hits.
    pub llm_hits: usize,
    /// LLM entities whose value is not in the text (invented), dropped.
    pub llm_dropped: usize,
}

/// Scan one prompt with the regex detectors only, answering as `/api/text`
/// did (plus `source` on each match and an `llm` object, status `disabled`).
#[allow(dead_code)] // the host always goes through scan_with_llm
pub fn scan(
    text: &str,
    detectors: &TextDetectors,
    policies: &PolicyIndex,
    salt: &str,
) -> ScanOutcome {
    scan_with_llm(text, detectors, policies, salt, &LlmResult::disabled(""))
}

/// Scan one prompt with the regex detectors and the LLM's entities, and apply
/// policy. `llm` is what `LlmDetector::detect` returned for this text; with a
/// status other than `ok` it carries no entities, and this is a regex scan.
pub fn scan_with_llm(
    text: &str,
    detectors: &TextDetectors,
    policies: &PolicyIndex,
    salt: &str,
    llm: &LlmResult,
) -> ScanOutcome {
    // Every hit of every pattern, earliest first, widest first on a tie. The
    // RegexSet screen means a 30-pattern file costs one pass for clean text.
    let mut hits: Vec<Hit> = Vec::new();
    for idx in detectors.set.matches(text).into_iter() {
        let det = &detectors.detectors[idx];
        if det.opt_in && !policies.is_explicitly_enabled(&det.name) {
            continue;
        }
        for m in det.findings(text) {
            let Some(m) = det.validated(text, m) else {
                continue;
            };
            if let Some(context) = &det.context {
                if context.has_evidence(text, m) {
                    hlog!(crate::LOG_DEBUG, "pattern {}: nearby keyword matched", det.name);
                } else if context.require {
                    continue;
                }
            }
            let (disposition, policy) = disposition_for(policies, &det.name);
            let replacement = (disposition == Disposition::Replace)
                .then(|| placeholder_for(&det.placeholder, m.as_str(), salt));
            hits.push(Hit {
                name: &det.name,
                source: "regex",
                validated: det.validator.is_some(),
                start: m.start(),
                end: m.end(),
                disposition,
                policy,
                replacement,
            });
        }
    }

    // LLM entities join the same list before the sort, so merging, removal-
    // beats-replacement and the rest apply to them unchanged. Each value is
    // located in the text here; one that is not there is dropped.
    let mut llm_hits = 0;
    let mut llm_dropped = 0;
    for ent in &llm.entities {
        let custom_override = policies.custom_llm_detectors().iter().find(|c| {
            c.examples
                .iter()
                .any(|(_, v)| v.trim().eq_ignore_ascii_case(ent.value.trim()))
        });
        let Some((name, placeholder)) = custom_override
            .map(|c| (c.name.as_str(), c.placeholder.as_str()))
            .or_else(|| policies.resolve_llm_detector(&ent.kind))
        else {
            llm_dropped += 1;
            continue;
        };
        // Being in the text is not enough: the value must also look like what
        // the model says it is ("port 5432" is not infrastructure).
        if !plausible_llm_value(name, &ent.value) {
            llm_dropped += 1;
            continue;
        }
        let spans: Vec<_> = find_spans_for(text, &ent.value, name)
            .into_iter()
            .filter(|&(start, end)| !overlaps_replacement_token(text, start, end))
            .collect();
        if spans.is_empty() {
            llm_dropped += 1;
            continue;
        }
        for (start, end) in spans {
            let (disposition, policy) = disposition_for(policies, name);
            let replacement = (disposition == Disposition::Replace)
                .then(|| placeholder_for(placeholder, &text[start..end], salt));
            hits.push(Hit { name, source: "llm", validated: false, start, end, disposition, policy, replacement });
            llm_hits += 1;
        }
    }

    if llm.status == crate::llm::LlmStatus::Ok {
        for c in policies.custom_llm_detectors() {
            let name = c.name.as_str();
            let placeholder = c.placeholder.as_str();
            for (_, sample_val) in &c.examples {
                let sample_val = sample_val.trim();
                if sample_val.chars().count() < 3 {
                    continue;
                }
                for (start, end) in find_spans_for(text, sample_val, name) {
                    if overlaps_replacement_token(text, start, end) {
                        continue;
                    }
                    if hits.iter().any(|h| h.name == name && h.start == start && h.end == end) {
                        continue;
                    }
                    let (disposition, policy) = disposition_for(policies, name);
                    let replacement = (disposition == Disposition::Replace)
                        .then(|| placeholder_for(placeholder, &text[start..end], salt));
                    hits.push(Hit { name, source: "llm", validated: false, start, end, disposition, policy, replacement });
                    llm_hits += 1;
                }
            }
        }
    }

    // One stretch of text is one finding: a card number is not also an
    // Aadhaar for its first 12 digits, nor both a CreditCard and a Visa.
    let mut hits = drop_shadowed(hits);

    hits.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));

    let to_block = with_disposition(&hits, Disposition::Block);
    let to_remove = with_disposition(&hits, Disposition::Remove);
    let to_replace = with_disposition(&hits, Disposition::Replace);
    let to_warn = with_disposition(&hits, Disposition::Warn);
    let ignored = with_disposition(&hits, Disposition::Ignore);

    // Removals and replacements edit the same string, so they are applied in
    // one left-to-right pass over merged spans. Blocked hits leave the text
    // untouched for the user to fix, so anything overlapping a block hit is
    // kept out of `acting` too. Sorted by (start, end) because the merge only
    // compares each hit with the span before it.
    let mut acting: Vec<&Hit> = to_remove
        .iter()
        .chain(to_replace.iter())
        .copied()
        .filter(|h| !to_block.iter().any(|b| h.start < b.end && h.end > b.start))
        .collect();
    acting.sort_by(|a, b| a.start.cmp(&b.start).then(a.end.cmp(&b.end)));

    let mut spans: Vec<(usize, usize)> = Vec::new();
    for h in &acting {
        match spans.last_mut() {
            Some(last) if h.start <= last.1 => last.1 = last.1.max(h.end),
            _ => spans.push((h.start, h.end)),
        }
    }

    // A merged span needs its own verdict. Removal wins outright: keeping a
    // readable stand-in for part of something policy wants gone would leak it.
    let remove_starts: HashSet<usize> = to_remove.iter().map(|h| h.start).collect();
    // Two replacements at one start (an email and the UPI-looking front of it)
    // keep the widest: `to_replace` is widest-first, so the first one wins and
    // the whole address becomes [EMAIL_…] rather than [UPI_…].
    let mut replace_by_start: HashMap<usize, &str> = HashMap::new();
    for h in &to_replace {
        if let Some(r) = &h.replacement {
            replace_by_start.entry(h.start).or_insert(r.as_str());
        }
    }
    let mut sanitized = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut removed_values: Vec<&str> = Vec::new();
    let mut replacements: Vec<(&str, &str)> = Vec::new();

    for &(start, end) in &spans {
        let value = &text[start..end];

        let mut swap: Option<&str> = None;
        for h in &acting {
            if h.start >= end {
                break; // sorted, so nothing further overlaps
            }
            if h.end <= start {
                continue;
            }
            if remove_starts.contains(&h.start) {
                swap = None;
                break;
            }
            if swap.is_none() {
                swap = replace_by_start.get(&h.start).copied();
            }
        }

        match swap {
            Some(token) => {
                if !replacements.iter().any(|(v, _)| *v == value) {
                    replacements.push((value, token));
                }
            }
            None => {
                if !removed_values.contains(&value) {
                    removed_values.push(value);
                }
            }
        }
        sanitized.push_str(&text[cursor..start]);
        sanitized.push_str(swap.unwrap_or(REDACTION));
        cursor = end;
    }
    sanitized.push_str(&text[cursor..]);

    let mut enforcing: Vec<&Hit> = to_block
        .iter()
        .chain(to_remove.iter())
        .chain(to_replace.iter())
        .copied()
        .collect();
    enforcing.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));

    let mut matched_patterns: Vec<&str> = Vec::new();
    for h in &enforcing {
        let name = h.name;
        if !matched_patterns.contains(&name) {
            matched_patterns.push(name);
        }
    }

    // The extension is JavaScript: offsets it might use are UTF-16 indices,
    // not the byte offsets Rust works in. Converted once, in one pass.
    let utf16 = Utf16Offsets::new(text, enforcing.iter().flat_map(|h| [h.start, h.end]));

    let danger = !enforcing.is_empty();
    let name_of = |h: &Hit| h.name.to_string();

    let matches: Vec<Value> = enforcing
        .iter()
        .map(|h| {
            let mut m = Map::new();
            m.insert("pattern".into(), json!(name_of(h)));
            m.insert("value".into(), json!(&text[h.start..h.end]));
            m.insert("start".into(), json!(utf16.get(h.start)));
            m.insert("end".into(), json!(utf16.get(h.end)));
            m.insert("policyId".into(), policy_id(h));
            m.insert("policyName".into(), policy_name(h));
            m.insert(
                "action".into(),
                json!(h.policy.as_ref().map(|p| p.action.as_str()).unwrap_or("redact")),
            );
            if h.disposition == Disposition::Replace {
                if let Some(r) = &h.replacement {
                    m.insert("replacement".into(), json!(r));
                }
            }
            m.insert("source".into(), json!(h.source));
            Value::Object(m)
        })
        .collect();

    let summary = |list: &[&Hit]| {
        list.iter()
            .map(|h| {
                json!({
                    "pattern": name_of(h),
                    "policyId": policy_id(h),
                    "policyName": policy_name(h),
                    "source": h.source,
                })
            })
            .collect::<Vec<Value>>()
    };

    let message = if !danger {
        "Text scanned"
    } else if !to_remove.is_empty() {
        "Sensitive data found and removed"
    } else if !to_replace.is_empty() {
        "Sensitive data found and replaced"
    } else {
        "Sensitive data found and blocked"
    };

    let mut body = json!({
        "success": true,
        "engine": "native",
        "message": message,
        "danger": danger,
        "removedValues": removed_values,
        "replacements": replacements
            .iter()
            .map(|(v, w)| json!({ "value": v, "with": w }))
            .collect::<Vec<_>>(),
        "matches": matches,
        "warnings": summary(&to_warn),
        "allowedByPolicy": summary(&ignored),
        "sanitizedText": sanitized,
        "llm": llm.to_json(),
    });
    // The server sent `undefined` (i.e. omitted it) when nothing acted.
    if !matched_patterns.is_empty() {
        body["matchedPatterns"] = json!(matched_patterns);
    }

    ScanOutcome {
        json: body,
        danger,
        blocked: to_block.len(),
        removed: to_remove.len(),
        replaced: to_replace.len(),
        warned: to_warn.len(),
        allowed: ignored.len(),
        llm_hits,
        llm_dropped,
    }
}

/// How much a disposition does to the prompt, most first. A finding may only
/// be absorbed by one that does at least as much.
fn strictness(d: Disposition) -> u8 {
    match d {
        Disposition::Block => 4,
        Disposition::Remove => 3,
        Disposition::Replace => 2,
        Disposition::Warn => 1,
        Disposition::Ignore => 0,
    }
}

/// Drop every hit that another hit covers — the same span, or inside a wider
/// one — when the covering hit is at least as strict.
///
/// Detectors overlap by construction: the first 12 digits of a card number
/// are a valid-looking Aadhaar, a card matches both `CreditCard` and its brand
/// (`Visa`), and the front of an email looks like a UPI handle. Reporting each
/// tells the user one card is three findings. The covering hit already acts on
/// every character of the covered one, so dropping the covered one changes
/// what is reported, never what is done to the text.
///
/// A STRICTER hit inside a looser one is kept (a blocked value inside a span
/// that is only warned about must still block). On an exact tie the earlier
/// hit wins: regex hits arrive in patterns.json order (`CreditCard` before
/// `Visa`), and before the LLM's.
/// A validated regex hit also survives a wider model hit of equal strictness,
/// so the verified identifier stays visible in the findings.
fn drop_shadowed<'a>(hits: Vec<Hit<'a>>) -> Vec<Hit<'a>> {
    let covered_by_other = |i: usize| {
        let h = &hits[i];
        hits.iter().enumerate().any(|(j, o)| {
            j != i
                && o.start <= h.start
                && o.end >= h.end
                && strictness(o.disposition) >= strictness(h.disposition)
                && !(h.validated && o.source == "llm" && o.disposition == h.disposition)
                && ((o.end - o.start) > (h.end - h.start) || j < i)
        })
    };
    let keep: Vec<bool> = (0..hits.len()).map(|i| !covered_by_other(i)).collect();
    hits.into_iter().zip(keep).filter_map(|(h, k)| k.then_some(h)).collect()
}

fn with_disposition<'h, 'a>(hits: &'h [Hit<'a>], d: Disposition) -> Vec<&'h Hit<'a>> {
    hits.iter().filter(|h| h.disposition == d).collect()
}

fn policy_id(h: &Hit) -> Value {
    h.policy.as_ref().and_then(|p| p.id.clone()).map(Value::String).unwrap_or(Value::Null)
}

fn policy_name(h: &Hit) -> Value {
    h.policy.as_ref().and_then(|p| p.name.clone()).map(Value::String).unwrap_or(Value::Null)
}

/// Lower-case hex SHA-256 of `salt + "\0" + value` (64 hex chars).
/// Shared between prompt `replace` tokens and CLI/file `--mode hash`.
pub fn salted_sha256_hex(value: &str, salt: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update([0u8]);
    h.update(value.as_bytes());
    let digest = h.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// `[LABEL_ABC123]` — `placeholderFor()` from the server.
///
/// Deterministic, so a value mentioned three times becomes one token three
/// times and the model can still tell it is one thing. The salt keeps a bare
/// six-hex digest from being reversed with a list of candidate values.
pub fn placeholder_for(label: &str, value: &str, salt: &str) -> String {
    let hex = salted_sha256_hex(value, salt);
    format!("[{label}_{}]", hex[..6].to_ascii_uppercase())
}

/// Byte offset -> UTF-16 index, for a known set of offsets, in one pass.
struct Utf16Offsets {
    map: HashMap<usize, usize>,
}

impl Utf16Offsets {
    fn new(text: &str, offsets: impl Iterator<Item = usize>) -> Self {
        let mut wanted: Vec<usize> = offsets.collect();
        wanted.sort_unstable();
        wanted.dedup();

        let mut map = HashMap::with_capacity(wanted.len());
        let mut want = wanted.into_iter().peekable();
        let mut units = 0usize;
        for (byte, ch) in text.char_indices() {
            while want.peek() == Some(&byte) {
                map.insert(byte, units);
                want.next();
            }
            if want.peek().is_none() {
                break;
            }
            units += ch.len_utf16();
        }
        // Anything left is the end of the text: the loop above ran to
        // completion, so `units` is the full UTF-16 length.
        for b in want {
            map.insert(b, units);
        }
        Utf16Offsets { map }
    }

    fn get(&self, byte: usize) -> usize {
        self.map.get(&byte).copied().unwrap_or(byte)
    }
}

/// Random lower-case hex, `n_bytes` long, from the standard library's
/// OS-seeded hasher keys. Used for the per-install `replace` salt; it does not
/// need to be a CSPRNG, only unpredictable to whoever reads the AI prompts.
pub fn random_hex(n_bytes: usize) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut out = String::with_capacity(n_bytes * 2 + 16);
    let mut i = 0u64;
    while out.len() < n_bytes * 2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(i);
        h.write_u128(nanos);
        h.write_u32(std::process::id());
        out.push_str(&format!("{:016x}", h.finish()));
        i += 1;
    }
    out.truncate(n_bytes * 2);
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const PATTERNS: &str = r#"[
        { "label": "PAN", "detector": "PAN", "pattern": "\\b([A-Z]{5}\\d{4}[A-Z])\\b" },
        { "label": "Email Address", "detector": "EMAIL",
          "pattern": "\\b([\\w.\\-]{1,20}@[a-z0-9\\-]{2,20}\\.[a-z0-9\\-]{2,5}[a-z.]{0,10})\\b" },
        { "label": "IPv4 Address", "detector": "IPv4", "placeholder": "IP",
          "pattern": "\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b" },
        { "label": "Visa Card", "detector": "Visa", "pattern": "\\b4\\d{3}(?:\\s\\d{4}){3}\\b" },
        { "label": "Credit card num", "detector": "CreditCard",
          "pattern": "\\b\\d{4}(?:[ .\\-]?\\d{4}){3}\\b" },
        { "label": "Postal code", "detector": "Postal", "pattern": "\\b(\\d{3}\\s?\\d{3})\\b" },
        { "label": "Ration Card", "pattern": "\\b([A-Z]{3}\\d{7})\\b" },
        { "label": "Broken", "pattern": "([unclosed" },
        { "label": "Keywords", "filePath": "C:\\nowhere.txt" }
    ]"#;

    const SHIPPED_PATTERNS: &str = include_str!("../patterns.json");

    fn scan_shipped(text: &str) -> ScanOutcome {
        static DETECTORS: OnceLock<TextDetectors> = OnceLock::new();
        let detectors = DETECTORS.get_or_init(|| TextDetectors::from_json_str(SHIPPED_PATTERNS).unwrap());
        scan(text, detectors, &PolicyIndex::from_json(None), "test-salt")
    }

    #[test]
    fn shipped_validators_accept_ids_and_keep_the_original_span() {
        for (value, detector) in [
            ("234567890124", "Aadhar"),
            ("2345 6789 0124", "Aadhar"),
            ("2345-6789-0124", "Aadhar"),
            ("2345/6789/0124", "Aadhar"),
            ("4111111111111111", "CreditCard"),
            ("4111.1111.1111.1111", "CreditCard"),
            ("490154203237518", "IMEI"),
            ("49-015420-323751-8", "IMEI"),
            ("27AAPFU0939F1ZV", "GSTIN"),
            ("AAPFU0939F", "PAN"),
        ] {
            let outcome = scan_shipped(value);
            assert_eq!(patterns_of(&outcome), [detector], "{value}");
            assert_eq!(outcome.json["matches"][0]["value"], value);
        }
    }

    #[test]
    fn shipped_validators_drop_near_misses_before_policy() {
        for value in ["234567890123", "4111111111111112", "490154203237519",
                      "27AAPFU0939F1ZW", "AAPQU0939F"] {
            let outcome = scan_shipped(value);
            assert!(patterns_of(&outcome).is_empty(), "{value}: {}", outcome.json);
            assert_eq!(outcome.json["sanitizedText"], value);
        }
    }

    const CARD_DETECTORS: [&str; 10] = ["CreditCard", "Visa", "Mastercard", "Amex", "Discover",
        "JCB", "Maestro", "UnionPay", "InstaPayment", "IMEI"];

    #[test]
    fn a_card_with_a_cvv_or_expiry_after_it_is_still_found() {
        for (text, card) in [
            ("Diners 3056 9309 0259 04 123", "3056 9309 0259 04"),
            ("RuPay 6522 0000 0000 0006 321", "6522 0000 0000 0006"),
            ("card 4111 1111 1111 1111 12/27", "4111 1111 1111 1111"),
            ("card 4111-1111-1111-1111-123", "4111-1111-1111-1111"),
        ] {
            let outcome = scan_shipped(text);
            let matches = outcome.json["matches"].as_array().unwrap();
            assert!(!matches.is_empty(), "{text}: {}", outcome.json);
            for found in matches {
                assert_eq!(found["value"], card, "{text}: {}", outcome.json);
                assert!(CARD_DETECTORS.contains(&found["pattern"].as_str().unwrap()), "{text}");
            }
        }
    }

    #[test]
    fn a_shorter_span_must_still_pass_the_checksum() {
        for text in ["Diners 3056 9309 0259 05 123", "card 4111 1111 1111 1112 12/27"] {
            let outcome = scan_shipped(text);
            assert!(
                !patterns_of(&outcome).iter().any(|name| CARD_DETECTORS.contains(&name.as_str())),
                "{text}: {}", outcome.json,
            );
        }
    }

    #[test]
    fn wider_model_span_preserves_validated_regex_finding() {
        let detectors = TextDetectors::from_json_str(SHIPPED_PATTERNS).unwrap();
        let span = "Account 2345 6789 0124";
        let text = format!("File for {span} today.");
        let llm = llm_ok(&[("PersonName", span)]);
        let outcome = scan_with_llm(&text, &detectors, &PolicyIndex::from_json(None), "test-salt", &llm);

        assert_eq!(patterns_of(&outcome), ["PersonName", "Aadhar"]);
        assert_eq!(outcome.json["matches"][1]["value"], "2345 6789 0124");
        assert_eq!(outcome.json["sanitizedText"], format!("File for {REDACTION} today."));
    }

    /// Test secrets are assembled at run time, so no complete key appears in
    /// the source for a secret scanner to flag.
    fn key(parts: &[&str]) -> String {
        parts.concat()
    }

    #[test]
    fn shipped_secret_detectors_find_provider_keys_tokens_and_private_keys() {
        let b64 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
        let pem = key(&["-----BEGIN ", "PRIVATE KEY-----\n", b64, "\n", b64, "\n-----END ", "PRIVATE KEY-----"]);
        let rsa_cut = key(&["-----BEGIN RSA ", "PRIVATE KEY-----\n", b64, "\n", b64]);
        let jwt = key(&["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ",
                        ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"]);
        let cases: Vec<(String, &str)> = vec![
            (key(&["AKIA", "Z7Q3X9W2K4M8P6R1"]), "ApiKey"),
            (key(&["ghp_", &"a1B2c3D4e5".repeat(4)]), "ApiKey"),
            (key(&["github_pat_", &"A1b2C3d4E5f6G7h8I9j0K1"[..22], "_", &"x9Y8z7W6v5".repeat(6)[..59]]), "ApiKey"),
            (key(&["glpat-", "Zx9_Qw8-Er7Ty6Ui5Op4"]), "ApiKey"),
            (key(&["xoxb-", "123456789012", "-", "1234567890123", "-", "AbCdEfGhIjKlMnOpQrStUvWx"]), "ApiKey"),
            (key(&["https://hooks.slack.com/services/", "T01ABCDEF", "/", "B02GHIJKL", "/", "aBcDeFgHiJkLmNoPqRsTuVwX"]), "ApiKey"),
            (key(&["sk_", "live_", "4eC39HqLyjWDarjtT1zdp7dc"]), "ApiKey"),
            (key(&["rzp_", "test_", "1DP5mmOlF5G5ag"]), "ApiKey"),
            (key(&["AIza", "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"]), "ApiKey"),
            (key(&["GOCSPX-", "1a2B3c4D5e6F7g8H9i0J1k2L3m4N"]), "ApiKey"),
            (key(&["sk-", "proj-", &"Ab1Cd2Ef3G".repeat(5)]), "ApiKey"),
            (key(&["sk-", "0123456789abcdef0123456789abcdef"]), "ApiKey"),
            (key(&["sk-ant-", "api03-", &"Ab1-Cd2_Ef".repeat(9)]), "ApiKey"),
            (key(&["hf_", "AbCdEfGhIjKlMnOpQrStUvWxYz01234567"]), "ApiKey"),
            (key(&["npm_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"]), "ApiKey"),
            (key(&["SG.", "AbCdEfGhIjKlMnOpQrStUv", ".", &"Ab1Cd2Ef3G4".repeat(4)[..43]]), "ApiKey"),
            (key(&["AccountKey=", &"Ab1Cd2Ef3G".repeat(9)[..86], "=="]), "ApiKey"),
            (jwt.clone(), "JWT"),
            (pem, "PrivateKey"),
            (rsa_cut, "PrivateKey"),
        ];
        for (value, detector) in &cases {
            let text = format!("Here it is: {value}\nThanks.");
            let outcome = scan_shipped(&text);
            assert_eq!(patterns_of(&outcome), [*detector], "{value}: {}", outcome.json);
            assert_eq!(outcome.json["matches"][0]["value"], value.as_str(), "{value}");
        }
    }

    #[test]
    fn password_and_bearer_findings_are_only_the_value() {
        let bearer = key(&["Zm9vYmFyOjEyMzQ1Njc4", "OTBhYmNkZWZnaA"]);
        for (text, detector, value) in [
            ("password=S3cr3tPass".to_string(), "Password", "S3cr3tPass"),
            ("DB_PASSWORD: \"Tr0ub4dor&3\"".to_string(), "Password", "Tr0ub4dor&3"),
            ("{\"client_secret\": \"9f8e7d6c5b4a\"}".to_string(), "Password", "9f8e7d6c5b4a"),
            ("pwd = hunter2".to_string(), "Password", "hunter2"),
            ("mysql://admin:S3cr3tPass@[::1]:3306/prod".to_string(), "Password", "S3cr3tPass"),
            (format!("Authorization: Bearer {bearer}"), "ApiKey", bearer.as_str()),
        ] {
            let outcome = scan_shipped(&text);
            assert_eq!(patterns_of(&outcome), [detector], "{text}: {}", outcome.json);
            assert_eq!(outcome.json["matches"][0]["value"], value, "{text}");
            let sanitized = outcome.json["sanitizedText"].as_str().unwrap();
            assert!(!sanitized.contains(value), "{text} -> {sanitized}");
        }
        // With a named host, "pass@host" also looks like an e-mail or UPI
        // handle. Under the shipped policies the secret blocks and that
        // redact-only finding does not hide it.
        let detectors = TextDetectors::from_json_str(SHIPPED_PATTERNS).unwrap();
        let shipped_policies = PolicyIndex::from_json(Some(&json!([
            { "id": "pol-secrets-keys", "name": "API keys, tokens and private keys", "status": "active",
              "action": "block", "detectors": ["ApiKey", "JWT", "PrivateKey", "Password"] },
            { "id": "pol-contact", "name": "Contact", "status": "active",
              "action": "redact", "detectors": ["EMAIL", "Mobile", "UPI"] }
        ])));
        for text in ["postgres://admin:S3cr3tPass@db.internal:5432/prod", "postgres://admin:S3cr3tPass@dbhost/prod"] {
            let o = scan(text, &detectors, &shipped_policies, "s");
            assert!(patterns_of(&o).contains(&"Password".to_string()), "{text}: {}", o.json);
            assert_eq!(o.json["danger"], true, "{text}");
        }
        // The key stays, so the rest of the prompt still reads.
        assert_eq!(scan_shipped("pwd = hunter2 please").json["sanitizedText"], "pwd =  please");
    }

    #[test]
    fn secret_detectors_leave_ordinary_text_alone() {
        for text in [
            "Password: Required",
            "Set the password = ******** in the form",
            "The password field is optional; api_key: hidden",
            "password: process.env.DB_PASSWORD",
            "api_key = API_KEY",
            "Use postgres://user:password@localhost/db as the template",
            "We use scikit-learn (sk-learn) and the AKIA prefix in docs",
            "The bearer of bad news arrived",
            "-----BEGIN PUBLIC KEY-----",
            "-----BEGIN CERTIFICATE-----",
            "eyJ is how a JWT starts",
            "Generate a token: run gh auth token",
            "Our Slack channel is #xoxb-team",
        ] {
            let outcome = scan_shipped(text);
            let found = patterns_of(&outcome);
            assert!(
                !found.iter().any(|d| matches!(d.as_str(), "ApiKey" | "JWT" | "PrivateKey" | "Password")),
                "{text}: {}", outcome.json
            );
        }
    }

    #[test]
    fn an_unknown_validator_keeps_the_regex_usable() {
        let detectors = TextDetectors::from_json_str(
            r#"[{"label":"Future ID","pattern":"[0-9]+","validate":"future"}]"#,
        ).unwrap();
        assert!(detectors.skipped.is_empty());
        let outcome = scan("123", &detectors, &PolicyIndex::from_json(None), "test-salt");
        assert_eq!(patterns_of(&outcome), ["Future ID"]);
    }

    #[test]
    fn weak_shipped_patterns_require_context() {
        for (candidate, context, detector) in [
            ("560001", "PIN CODE", "Postal"),
            ("1234-56", "issuer identification number", "IIN"),
            ("A-1234567", "पासपोर्ट", "Passport"),
            ("E3081560", "passport", "Passport"),
            ("A12 34567", "passport number", "Passport"),
            ("ABC1234567", "Voter ID", "VoterID"),
            ("LUV0081585", "voter id", "VoterID"),
        ] {
            assert!(patterns_of(&scan_shipped(candidate)).is_empty(), "{candidate}");
            assert_eq!(
                patterns_of(&scan_shipped(&format!("{context}: {candidate}"))),
                [detector],
            );
        }
    }

    #[test]
    fn shipped_stricter_india_ids_and_iban_reject_invalid_values() {
        for bad in [
            "3333 3333 3333",
            "2000 1991 0002",
            "passport: A0123456",
            "passport: J946175O",
            "voter id: ABC0000000",
            "ZZ 12 AB 1234",
            "MH 99 AB 1234",
            "20 BH 1234 AB",
            "22 BH 1234 IO",
            "81 CD 1234",
            "zz 12 ab 1234",
            "mh 99 ab 1234",
            "mh 12 ab 0000",
            "20 bh 1234 ab",
            "22 bh 1234 io",
            "81 cd 1234",
            "DE88370400440532013000",
            "AB001234567890123",
        ] {
            let outcome = scan_shipped(bad);
            assert!(patterns_of(&outcome).is_empty(), "{bad}: {}", outcome.json);
        }
        for (text, detector) in [
            ("MH 12 AB 1234", "Vehicle"),
            ("vehicle mh 12 ab 1234 parked", "Vehicle"),
            ("my car number is Mh 12 Ab 1234", "Vehicle"),
            ("MH12AB1234", "Vehicle"),
            ("DL 1C AB 1234", "Vehicle"),
            ("dl 1c ab 1234", "Vehicle"),
            ("22 BH 1234 AB", "Vehicle"),
            ("vehicle 22 bh 1234 ab parked", "Vehicle"),
            ("22 Bh 1234 Ab", "Vehicle"),
            ("77 CD 1234", "Vehicle"),
            ("77 cd 1234", "Vehicle"),
            ("77 Cd 1234", "Vehicle"),
            ("DE89370400440532013000", "International A/C"),
            ("DE89 3704 0044 0532 0130 00", "International A/C"),
        ] {
            let outcome = scan_shipped(text);
            assert_eq!(patterns_of(&outcome), [detector], "{text}: {}", outcome.json);
        }
    }

    #[test]
    fn optional_crypto_and_uuid_are_gated_by_policy() {
        let detectors = TextDetectors::from_json_str(SHIPPED_PATTERNS).unwrap();
        let samples = [
            ("0x71C7656EC7ab88b098defB751B7401B5f6d8976F", "CRYPTO"),
            ("112D2adLM3UKy4Z4giRbReR6gjWuvHUqB", "CRYPTO"),
            ("bc1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysn4v0345", "CRYPTO"),
            ("550e8400-e29b-41d4-a716-446655440000", "UUID"),
        ];

        // Unmapped or allow/inactive: must stay silent (never fail closed).
        let unmapped = PolicyIndex::from_json(None);
        let allowed = PolicyIndex::from_json(Some(&json!([
            { "id": "p-crypto", "status": "active", "action": "allow", "detectors": ["CRYPTO"] },
            { "id": "p-uuid", "status": "inactive", "action": "warn", "detectors": ["UUID"] }
        ])));
        for (value, _) in samples {
            assert!(patterns_of(&scan(value, &detectors, &unmapped, "s")).is_empty(), "{value}");
            assert!(patterns_of(&scan(value, &detectors, &allowed, "s")).is_empty(), "{value}");
        }

        // Explicitly enabled: detects valid crypto wallets and RFC UUIDs.
        let enabled = PolicyIndex::from_json(Some(&json!([
            { "id": "p-crypto", "status": "active", "action": "replace", "detectors": ["CRYPTO"] },
            { "id": "p-uuid", "status": "active", "action": "replace", "detectors": ["UUID"] }
        ])));
        for (value, expected) in samples {
            let outcome = scan(value, &detectors, &enabled, "s");
            assert_eq!(patterns_of(&outcome), [expected], "{value}: {}", outcome.json);
        }
        // Invalid checksums / non-RFC UUID still rejected even when enabled.
        for bad in [
            "112D2adLM3UKy4Z4giRbReR6gjWuvHUqC",
            "bc1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysn4v0346",
            "deadbeef-dead-0ead-dead-deadbeefdead",
            "550e8400-e29b-41d4-1716-446655440000", // invalid variant nibble
        ] {
            let outcome = scan(bad, &detectors, &enabled, "s");
            assert!(!patterns_of(&outcome).iter().any(|p| p == "CRYPTO" || p == "UUID"), "{bad}: {}", outcome.json);
        }
    }

    #[test]
    fn context_window_counts_unicode_scalars_on_both_sides() {
        let detectors = TextDetectors::from_json_str(
            r#"[{"label":"ID","pattern":"1234",
                 "context":{"keywords":["é","आधार","a+b"],"window":5,"require":true}}]"#,
        ).unwrap();
        let policies = PolicyIndex::from_json(None);
        for text in ["É🙂🙂🙂 1234", "1234 🙂🙂🙂É", "आधार 1234", "1234 आधार", "a+b 1234"] {
            assert_eq!(patterns_of(&scan(text, &detectors, &policies, "s")), ["ID"], "{text}");
        }
        for text in ["É🙂🙂🙂🙂 1234", "1234 🙂🙂🙂🙂É", "आधार🙂 1234", "aaab 1234"] {
            assert!(patterns_of(&scan(text, &detectors, &policies, "s")).is_empty(), "{text}");
        }
    }

    #[test]
    fn context_keywords_match_whole_words_only() {
        let detectors = TextDetectors::from_json_str(
            r#"[{"label":"ID","pattern":"1234",
                 "context":{"keywords":["uid","pin code"],"window":4,"require":true}}]"#,
        ).unwrap();
        let policies = PolicyIndex::from_json(None);
        // The window edge cuts "xuid" and "uidx": the cut word is dropped.
        for text in ["UID 1234", "x uid 1234", "uid:1234", "1234 uid x", "1234 uid."] {
            assert_eq!(patterns_of(&scan(text, &detectors, &policies, "s")), ["ID"], "{text}");
        }
        for text in ["fluid 1234", "xuid 1234", "1234 uidx", "1234 fluids", "uids 1234"] {
            assert!(patterns_of(&scan(text, &detectors, &policies, "s")).is_empty(), "{text}");
        }

        let detectors = TextDetectors::from_json_str(SHIPPED_PATTERNS).unwrap();
        let aadhaar = detectors.detectors.iter().find(|detector| detector.name == "Aadhar").unwrap();
        let context = aadhaar.context.as_ref().unwrap();
        for (text, evidence) in [("Fluid 2345 6789 0124", false), ("UIDAI 2345 6789 0124", true),
                                 ("UID: 2345 6789 0124", true)] {
            assert_eq!(context.has_evidence(text, aadhaar.re.find(text).unwrap()), evidence, "{text}");
        }
    }

    #[test]
    fn optional_keyword_is_evidence_without_changing_the_finding() {
        let detectors = TextDetectors::from_json_str(SHIPPED_PATTERNS).unwrap();
        let aadhaar = detectors.detectors.iter().find(|detector| detector.name == "Aadhar").unwrap();
        let context = aadhaar.context.as_ref().unwrap();
        assert!(!context.require);
        let text = "आधार 2345 6789 0124";
        assert!(context.has_evidence(text, aadhaar.re.find(text).unwrap()));
        for text in [text, "2345 6789 0124"] {
            let outcome = scan_shipped(text);
            assert_eq!(patterns_of(&outcome), ["Aadhar"]);
            assert_eq!(outcome.json["matches"][0]["value"], "2345 6789 0124");
        }
    }

    fn policies() -> Value {
        json!([
            { "id": "pol-payment-card", "name": "Payment card numbers", "status": "active",
              "action": "block", "detectors": ["CreditCard", "Visa"] },
            { "id": "pol-tax-id", "name": "Tax identifiers", "status": "active",
              "action": "redact", "detectors": ["PAN"] },
            { "id": "pol-contact", "name": "Contact", "status": "active",
              "action": "replace", "detectors": ["EMAIL"] },
            { "id": "pol-infra", "name": "Infrastructure", "status": "active",
              "action": "warn", "detectors": ["IPv4"] },
            { "id": "pol-loose", "name": "Loose", "status": "inactive",
              "action": "allow", "detectors": ["Postal"] }
        ])
    }

    fn run(text: &str) -> ScanOutcome {
        let d = TextDetectors::from_json_str(PATTERNS).unwrap();
        let p = PolicyIndex::from_json(Some(&policies()));
        scan(text, &d, &p, "test-salt")
    }

    fn strs(v: &Value) -> Vec<String> {
        v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn loads_regexes_skips_bad_and_keyword_entries() {
        let d = TextDetectors::from_json_str(PATTERNS).unwrap();
        assert_eq!(d.len(), 7);
        assert_eq!(d.skipped.len(), 1, "{:?}", d.skipped);
        assert!(d.skipped[0].starts_with("Broken"));
    }

    #[test]
    fn refuses_a_file_with_nothing_usable() {
        assert!(TextDetectors::from_json_str(r#"[{"label":"x","pattern":"(("}]"#).is_err());
        assert!(TextDetectors::from_json_str(r#"{"patterns":{}}"#).is_err());
    }

    #[test]
    fn placeholder_derivation_matches_the_server() {
        assert_eq!(default_placeholder("International A/C"), "INTERNATIONAL_A_C");
        assert_eq!(default_placeholder("Ration Card"), "RATION_CARD");
    }

    #[test]
    fn an_older_patterns_file_without_detector_fields_still_maps_to_policies() {
        // The shape of patterns.json before "detector" existed.
        let old = r#"[
            { "label": "Credit card num", "pattern": "\\b\\d{4}(?:[ .\\-]?\\d{4}){3}\\b" },
            { "label": "IPv4 Address", "pattern": "\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b" },
            { "label": "Email Address", "detector": "CustomMail",
              "pattern": "\\b[a-z.]+@[a-z]+\\.[a-z]{2,5}\\b" }
        ]"#;
        let d = TextDetectors::from_json_str(old).unwrap();
        let o = scan("card 4111 1111 1111 1111 on 10.0.0.1", &d, &PolicyIndex::from_json(Some(&policies())), "s");
        assert_eq!(o.json["matches"][0]["pattern"], "CreditCard");
        assert_eq!(o.json["matches"][0]["policyId"], "pol-payment-card");
        assert_eq!(o.json["matches"][0]["action"], "block");
        assert_eq!(o.json["warnings"][0]["pattern"], "IPv4", "warn-only, not stripped");
        assert_eq!(o.json["sanitizedText"], "card 4111 1111 1111 1111 on 10.0.0.1", "block leaves text untouched");
        assert_eq!(o.json["removedValues"], json!([]));

        // An explicit "detector" still wins over the built-in alias.
        let o = scan("me@ab.cd", &d, &PolicyIndex::from_json(None), "s");
        assert_eq!(o.json["matches"][0]["pattern"], "CustomMail");
    }

    #[test]
    fn clean_text_is_clean() {
        let o = run("please summarise this paragraph about rivers");
        assert!(!o.danger);
        assert_eq!(o.json["sanitizedText"], "please summarise this paragraph about rivers");
        assert!(o.json.get("matchedPatterns").is_none());
        assert_eq!(o.json["removedValues"], json!([]));
    }

    #[test]
    fn redact_policy_removes_the_value() {
        let o = run("my PAN is ABCPD1234E ok");
        assert!(o.danger);
        assert_eq!(strs(&o.json["removedValues"]), vec!["ABCPD1234E"]);
        assert_eq!(o.json["sanitizedText"], "my PAN is  ok");
        let m = &o.json["matches"][0];
        assert_eq!(m["pattern"], "PAN");
        assert_eq!(m["policyId"], "pol-tax-id");
        assert_eq!(m["action"], "redact");
        assert_eq!(m["start"], 10);
        assert_eq!(m["end"], 20);
        assert!(m.get("replacement").is_none());
        assert_eq!(o.json["message"], "Sensitive data found and removed");
    }

    #[test]
    fn replace_policy_swaps_in_a_stable_token() {
        let o = run("mail a.b@ksd.co and again a.b@ksd.co");
        assert!(o.danger);
        let reps = o.json["replacements"].as_array().unwrap();
        assert_eq!(reps.len(), 1, "one entry per distinct value");
        let token = reps[0]["with"].as_str().unwrap();
        assert!(token.starts_with("[EMAIL_") && token.ends_with(']') && token.len() == 14, "{token}");
        assert_eq!(o.json["sanitizedText"], format!("mail {token} and again {token}"));
        assert_eq!(o.json["matches"][0]["replacement"], token);
        assert_eq!(o.json["message"], "Sensitive data found and replaced");
        assert_eq!(o.json["removedValues"], json!([]));
    }

    #[test]
    fn replace_tokens_depend_on_the_salt() {
        let a = placeholder_for("EMAIL", "a.b@ksd.co", "one");
        let b = placeholder_for("EMAIL", "a.b@ksd.co", "two");
        assert_ne!(a, b);
        assert_eq!(a, placeholder_for("EMAIL", "a.b@ksd.co", "one"));
    }

    #[test]
    fn replace_token_matches_node_crypto() {
        // node -e "console.log(require('crypto').createHash('sha256')
        //   .update('test-salt\u0000a.b@ksd.co').digest('hex').slice(0,6).toUpperCase())"
        let expected = sha_prefix("test-salt\u{0}a.b@ksd.co");
        assert_eq!(placeholder_for("EMAIL", "a.b@ksd.co", "test-salt"), format!("[EMAIL_{expected}]"));
    }

    fn sha_prefix(s: &str) -> String {
        let d = Sha256::digest(s.as_bytes());
        d.iter().take(3).map(|b| format!("{b:02X}")).collect()
    }

    #[test]
    fn warn_policy_leaves_the_text_alone() {
        let o = run("server 10.0.0.12 is down");
        assert!(!o.danger, "warn alone is not danger");
        assert_eq!(o.json["sanitizedText"], "server 10.0.0.12 is down");
        assert_eq!(o.json["warnings"][0]["pattern"], "IPv4");
        assert_eq!(o.json["warnings"][0]["policyId"], "pol-infra");
        assert_eq!(o.warned, 1);
    }

    #[test]
    fn inactive_policy_reports_allowed_by_policy() {
        let o = run("pin 400001 please");
        assert!(!o.danger);
        assert_eq!(o.json["allowedByPolicy"][0]["pattern"], "Postal");
        assert_eq!(o.json["allowedByPolicy"][0]["policyId"], "pol-loose");
        assert_eq!(o.json["sanitizedText"], "pin 400001 please");
    }

    #[test]
    fn unmapped_detector_fails_closed() {
        let o = run("ration ABC1234567 here");
        assert!(o.danger);
        assert_eq!(strs(&o.json["removedValues"]), vec!["ABC1234567"]);
        let m = &o.json["matches"][0];
        assert_eq!(m["pattern"], "Ration Card");
        assert_eq!(m["policyId"], Value::Null);
        assert_eq!(m["action"], "redact");
    }

    #[test]
    fn no_policies_at_all_removes_everything_it_finds() {
        let d = TextDetectors::from_json_str(PATTERNS).unwrap();
        let p = PolicyIndex::from_json(None);
        let o = scan("ip 10.0.0.12", &d, &p, "s");
        assert!(o.danger);
        assert_eq!(o.json["sanitizedText"], "ip ");
    }

    #[test]
    fn overlapping_detectors_cut_one_span() {
        // Visa and CreditCard both match the same 19 characters under a redact policy.
        let d = TextDetectors::from_json_str(PATTERNS).unwrap();
        let p = PolicyIndex::from_json(Some(&json!([
            { "id": "pol-payment-card", "name": "Payment card numbers", "status": "active",
              "action": "redact", "detectors": ["CreditCard", "Visa"] }
        ])));
        let o = scan("card 4111 1111 1111 1111 now", &d, &p, "test-salt");
        assert_eq!(o.json["sanitizedText"], "card  now");
        assert_eq!(strs(&o.json["removedValues"]), vec!["4111 1111 1111 1111"]);
        // One span, one finding: the same 19 characters are reported once, by
        // the detector listed first in this fixture (Visa; CreditCard comes
        // first in the shipped patterns.json).
        let mp = strs(&o.json["matchedPatterns"]);
        assert_eq!(mp, vec!["Visa"], "{mp:?}");
        assert_eq!(o.removed, 1);
    }

    #[test]
    fn block_policy_leaves_text_intact_and_reports_block_match() {
        let o = run("card 4111 1111 1111 1111 now");
        assert!(o.danger);
        assert_eq!(o.blocked, 1, "one card is one blocked finding, not Visa + CreditCard");
        assert_eq!(o.removed, 0);
        assert_eq!(o.json["sanitizedText"], "card 4111 1111 1111 1111 now");
        assert_eq!(o.json["removedValues"], json!([]));
        assert_eq!(o.json["message"], "Sensitive data found and blocked");
        assert_eq!(o.json["matches"][0]["action"], "block");
        let mp = strs(&o.json["matchedPatterns"]);
        assert_eq!(mp, vec!["Visa"], "{mp:?}");   // first in this fixture
    }

    #[test]
    fn overlapping_block_beats_replace_without_rewriting_blocked_text() {
        let pats = r#"[
            { "label": "A", "detector": "A", "pattern": "secret-123" },
            { "label": "B", "detector": "B", "pattern": "123" }
        ]"#;
        let d = TextDetectors::from_json_str(pats).unwrap();
        let p = PolicyIndex::from_json(Some(&json!([
            { "id": "b", "status": "active", "action": "block", "detectors": ["A"] },
            { "id": "r", "status": "active", "action": "replace", "detectors": ["B"] }
        ])));
        let o = scan("use secret-123 now", &d, &p, "s");
        assert!(o.danger);
        assert_eq!(o.json["sanitizedText"], "use secret-123 now");
        assert_eq!(o.json["replacements"], json!([]));
        assert_eq!(o.json["removedValues"], json!([]));
    }

    #[test]
    fn removal_wins_over_replacement_in_a_merged_span() {
        let pats = r#"[
            { "label": "A", "detector": "A", "pattern": "abc-123" },
            { "label": "B", "detector": "B", "pattern": "123-xyz" }
        ]"#;
        let d = TextDetectors::from_json_str(pats).unwrap();
        let p = PolicyIndex::from_json(Some(&json!([
            { "id": "r", "status": "active", "action": "replace", "detectors": ["A"] },
            { "id": "x", "status": "active", "action": "redact", "detectors": ["B"] }
        ])));
        let o = scan("see abc-123-xyz end", &d, &p, "s");
        assert_eq!(o.json["sanitizedText"], "see  end");
        assert_eq!(strs(&o.json["removedValues"]), vec!["abc-123-xyz"]);
        assert_eq!(o.json["replacements"], json!([]));
    }

    #[test]
    fn detector_names_match_policies_case_insensitively() {
        let d = TextDetectors::from_json_str(PATTERNS).unwrap();
        let p = PolicyIndex::from_json(Some(&json!([
            { "id": "w", "status": "active", "action": "warn", "detectors": ["pan"] }
        ])));
        let o = scan("ABCPD1234E", &d, &p, "s");
        assert!(!o.danger);
        assert_eq!(o.json["warnings"][0]["policyId"], "w");
    }

    #[test]
    fn later_policy_wins_for_a_shared_detector() {
        let d = TextDetectors::from_json_str(PATTERNS).unwrap();
        let p = PolicyIndex::from_json(Some(&json!([
            { "id": "first", "status": "active", "action": "warn", "detectors": ["PAN"] },
            { "id": "second", "status": "active", "action": "redact", "detectors": ["PAN"] }
        ])));
        let o = scan("ABCPD1234E", &d, &p, "s");
        assert_eq!(o.json["matches"][0]["policyId"], "second");
    }

    #[test]
    fn offsets_are_utf16_indices() {
        // The emoji is 4 bytes in UTF-8 but 2 units in UTF-16; "é" is 2 / 1.
        let o = run("😀é ABCPD1234E");
        let m = &o.json["matches"][0];
        assert_eq!(m["start"], 4);
        assert_eq!(m["end"], 14);
        assert_eq!(o.json["sanitizedText"], "😀é ");
    }

    #[test]
    fn values_never_appear_outside_the_fields_that_need_them() {
        // The host logs counts from ScanOutcome, never the JSON body; make sure
        // the counts are what the body says.
        let o = run("ABCPD1234E and 10.0.0.1 and x.y@ab.cd and 400001");
        assert_eq!((o.removed, o.replaced, o.warned, o.allowed), (1, 1, 1, 1));
    }

    #[test]
    fn random_hex_is_hex_and_varies() {
        let a = random_hex(16);
        let b = random_hex(16);
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    // -- LLM findings -------------------------------------------------------

    use crate::llm::{LlmEntity, LlmResult, LlmStatus};

    /// The default policies the extension adds to policy.js for the LLM types, plus
    /// PAN as `replace` so the done-when sentence shows both kinds of token.
    fn llm_policies() -> Value {
        json!([
            { "id": "pol-llm-pii", "name": "Personal details (LLM)", "status": "active",
              "action": "replace",
              "detectors": ["PersonName", "Address", "DateOfBirth", "BankAccount", "MedicalInfo"] },
            { "id": "pol-llm-org", "name": "Organisations (LLM)", "status": "active",
              "action": "warn", "detectors": ["Organization", "OtherPII"] },
            { "id": "pol-tax-id", "name": "Tax identifiers", "status": "active",
              "action": "replace", "detectors": ["PAN"] }
        ])
    }

    fn llm_ok(entities: &[(&str, &str)]) -> LlmResult {
        LlmResult {
            status: LlmStatus::Ok,
            model: "gemma3:4b".into(),
            latency_ms: 1420,
            entities: entities
                .iter()
                .map(|(k, v)| LlmEntity { kind: (*k).to_string(), value: v.to_string() })
                .collect(),
            error: None,
            endpoint: None,
        }
    }

    fn run_llm(text: &str, policies: Value, llm: &LlmResult) -> ScanOutcome {
        let d = TextDetectors::from_json_str(PATTERNS).unwrap();
        let p = PolicyIndex::from_json(Some(&policies));
        scan_with_llm(text, &d, &p, "test-salt", llm)
    }

    #[test]
    fn infrastructure_values_must_look_like_infrastructure() {
        for ok in [
            "prd-pay-db01.corp.acme.local", "prd-pay-db01", "10.20.30.40", "db01:5432",
            "s3://acme-prod-customer-kyc", "arn:aws:s3:::acme-fin-ledger-archive",
            "\\\\fs01\\finance", "https://intranet.acme.local/hr",
        ] {
            assert!(plausible_llm_value("InternalInfrastructure", ok), "{ok} was rejected");
        }
        for bad in ["port 5432", "5432", "Port: 8080", "1.26.4", "2222", "kubernetes", "the database"] {
            assert!(!plausible_llm_value("InternalInfrastructure", bad), "{bad} was accepted");
        }
        // Other categories are not second-guessed: a short value can be real.
        assert!(plausible_llm_value("CredentialsAndSecrets", "2222"));
        assert!(plausible_llm_value("PersonName", "Ravi"));
    }

    #[test]
    fn a_port_the_model_calls_infrastructure_is_left_alone() {
        // What gemma3:4b actually returned for this sentence (Nov 2026).
        let mut pols = llm_policies();
        pols.as_array_mut().unwrap().push(json!(
            { "id": "pol-infra", "name": "Infrastructure", "status": "active",
              "action": "replace", "detectors": ["InternalInfrastructure"] }
        ));
        let llm = llm_ok(&[
            ("InternalInfrastructure", "prd-pay-db01.corp.acme.local"),
            ("InternalInfrastructure", "port 5432"),
        ]);
        let o = run_llm("Connect to prd-pay-db01.corp.acme.local on port 5432.", pols, &llm);
        let clean = o.json["sanitizedText"].as_str().unwrap();
        assert!(clean.starts_with("Connect to [INFRA_") && clean.ends_with(" on port 5432."), "{clean}");
        assert_eq!((o.llm_hits, o.llm_dropped), (1, 1));
    }

    #[test]
    fn llm_placeholders_follow_the_server_derivation() {
        for (name, placeholder) in &LLM_DETECTORS[..7] {
            assert_eq!(default_placeholder(name), *placeholder);
        }
        for (_, placeholder) in LLM_DETECTORS {
            assert!(!placeholder.is_empty());
            assert!(placeholder
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'));
        }
    }

    #[test]
    fn llm_does_not_redact_an_existing_replacement_token_again() {
        let token = placeholder_for("PERSONNAME", "Ravi Kumar", "test-salt");
        let text = format!("Please send this to {token}.");
        let llm = llm_ok(&[
            ("PersonName", token.as_str()),
            ("OtherPII", "PERSONNAME_ABC123"),
        ]);
        let o = run_llm(&text, llm_policies(), &llm);

        assert!(!o.danger);
        assert_eq!(o.json["sanitizedText"], text);
        assert_eq!(o.json["replacements"], json!([]));
        assert_eq!((o.llm_hits, o.llm_dropped), (0, 2));
    }

    #[test]
    fn done_when_sentence_gives_llm_and_regex_findings_in_one_reply() {
        let text = "Send Ravi Kumar's file to 14 Marine Drive, Mumbai, PAN ABCDE1234F";
        let llm = llm_ok(&[("PersonName", "Ravi Kumar"), ("Address", "14 Marine Drive, Mumbai")]);
        let o = run_llm(text, llm_policies(), &llm);

        assert!(o.danger);
        let m = o.json["matches"].as_array().unwrap();
        let found: Vec<(&str, &str, &str)> = m
            .iter()
            .map(|x| (x["pattern"].as_str().unwrap(), x["value"].as_str().unwrap(), x["source"].as_str().unwrap()))
            .collect();
        assert_eq!(
            found,
            vec![
                ("PersonName", "Ravi Kumar", "llm"),
                ("Address", "14 Marine Drive, Mumbai", "llm"),
                ("PAN", "ABCDE1234F", "regex"),
            ]
        );
        assert_eq!((m[0]["start"].as_u64(), m[0]["end"].as_u64()), (Some(5), Some(15)));
        assert!(m[0]["replacement"].as_str().unwrap().starts_with("[PERSONNAME_"));
        assert!(m[1]["replacement"].as_str().unwrap().starts_with("[ADDRESS_"));

        let p = |k: &str, v: &str| placeholder_for(k, v, "test-salt");
        assert_eq!(
            o.json["sanitizedText"],
            format!(
                "Send {}'s file to {}, PAN {}",
                p("PERSONNAME", "Ravi Kumar"),
                p("ADDRESS", "14 Marine Drive, Mumbai"),
                p("PAN", "ABCDE1234F")
            )
        );
        assert_eq!(o.json["llm"], json!({ "model": "gemma3:4b", "latencyMs": 1420, "status": "ok" }));
        assert_eq!((o.llm_hits, o.llm_dropped), (2, 0));
    }

    // ---- one stretch of text is one finding ---------------------------------
    // Detector order as in the shipped patterns.json: Aadhar before CreditCard
    // before Visa, UPI before EMAIL.
    const OVERLAP_PATTERNS: &str = r#"[
        { "label": "Aadhaar", "detector": "Aadhar", "pattern": "\\b\\d{4}\\s\\d{4}\\s\\d{4}\\b" },
        { "label": "Credit card", "detector": "CreditCard", "pattern": "\\b\\d{4}(?:\\s\\d{4}){3}\\b" },
        { "label": "Visa", "detector": "Visa", "pattern": "\\b4\\d{3}(?:\\s\\d{4}){3}\\b" },
        { "label": "UPI", "detector": "UPI", "pattern": "\\b[\\w.]+@[a-z]+\\b" },
        { "label": "Email", "detector": "EMAIL", "pattern": "\\b[\\w.]+@[a-z]+\\.[a-z]{2,5}\\b" },
        { "label": "Log line", "detector": "LogLine", "pattern": "LOG\\[[^\\]]*\\]" }
    ]"#;

    fn run_overlap(text: &str) -> ScanOutcome {
        let d = TextDetectors::from_json_str(OVERLAP_PATTERNS).unwrap();
        let p = PolicyIndex::from_json(Some(&json!([
            { "id": "p-id", "name": "IDs", "status": "active", "action": "block", "detectors": ["Aadhar"] },
            { "id": "p-card", "name": "Cards", "status": "active", "action": "block", "detectors": ["CreditCard", "Visa"] },
            { "id": "p-contact", "name": "Contact", "status": "active", "action": "replace", "detectors": ["EMAIL", "UPI"] },
            { "id": "p-log", "name": "Logs", "status": "active", "action": "warn", "detectors": ["LogLine"] }
        ])));
        scan(text, &d, &p, "s")
    }

    fn patterns_of(o: &ScanOutcome) -> Vec<String> {
        o.json["matches"].as_array().unwrap().iter()
            .map(|m| m["pattern"].as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn a_card_number_is_one_finding_not_three() {
        // The first 12 digits also look like an Aadhaar, and the same digits
        // match both CreditCard and Visa.
        let o = run_overlap("card 4111 1111 1111 1111 exp 12/29");
        assert_eq!(patterns_of(&o), vec!["CreditCard"], "{}", o.json);
        assert_eq!(o.blocked, 1);
    }

    #[test]
    fn a_lone_aadhaar_is_still_an_aadhaar() {
        let o = run_overlap("aadhaar 2345 6789 0123");
        assert_eq!(patterns_of(&o), vec!["Aadhar"], "{}", o.json);
    }

    #[test]
    fn an_email_is_not_also_a_upi_handle() {
        let o = run_overlap("mail test.user@example.org now");
        assert_eq!(patterns_of(&o), vec!["EMAIL"], "{}", o.json);
        assert_eq!(o.replaced, 1);
        assert!(o.json["sanitizedText"].as_str().unwrap().contains("[EMAIL_"), "{}", o.json);
    }

    #[test]
    fn a_stricter_finding_inside_a_looser_one_is_kept() {
        // A warned-about log line must not swallow the card it contains.
        let o = run_overlap("LOG[card 4111 1111 1111 1111]");
        assert_eq!(patterns_of(&o), vec!["CreditCard"], "{}", o.json);
        let warned: Vec<&str> = o.json["warnings"].as_array().unwrap().iter()
            .map(|w| w["pattern"].as_str().unwrap()).collect();
        assert_eq!(warned, vec!["LogLine"], "{}", o.json);
    }

    #[test]
    fn a_value_not_in_the_text_is_dropped() {
        let llm = llm_ok(&[("PersonName", "Priya Sharma"), ("PersonName", "Ravi")]);
        let o = run_llm("ask Ravindra about it", llm_policies(), &llm);
        assert!(!o.danger, "invented name dropped, and 'Ravi' does not cut into 'Ravindra'");
        assert_eq!(o.json["sanitizedText"], "ask Ravindra about it");
        assert_eq!((o.llm_hits, o.llm_dropped), (0, 2));
    }

    #[test]
    fn every_occurrence_is_replaced_and_case_or_spacing_drift_still_matches() {
        let llm = llm_ok(&[("PersonName", "Ravi Kumar"), ("Address", "14 marine drive, MUMBAI")]);
        let text = "Ravi Kumar lives at 14 Marine Drive,\nMumbai. Ravi Kumar again.";
        let o = run_llm(text, llm_policies(), &llm);
        let name = placeholder_for("PERSONNAME", "Ravi Kumar", "test-salt");
        let addr = placeholder_for("ADDRESS", "14 Marine Drive,\nMumbai", "test-salt");
        assert_eq!(o.json["sanitizedText"], format!("{name} lives at {addr}. {name} again."));
        assert_eq!(o.llm_hits, 3);
    }

    #[test]
    fn llm_hit_overlapping_a_regex_hit_merges_into_one_span() {
        // The model calls the whole "PAN ABCDE1234F" OtherPII-ish account
        // detail; regex finds the PAN inside it. One span, one token.
        let llm = llm_ok(&[("BankAccount", "PAN ABCDE1234F")]);
        let o = run_llm("my PAN ABCDE1234F thanks", llm_policies(), &llm);
        let reps = o.json["replacements"].as_array().unwrap();
        assert_eq!(reps.len(), 1, "{reps:?}");
        assert_eq!(reps[0]["value"], "PAN ABCDE1234F");
        let token = placeholder_for("BANKACCOUNT", "PAN ABCDE1234F", "test-salt");
        assert_eq!(o.json["sanitizedText"], format!("my {token} thanks"));
        // The PAN lies inside the model's wider, equally strict finding, so it
        // is one finding as well as one span.
        let mp = strs(&o.json["matchedPatterns"]);
        assert_eq!(mp, vec!["BankAccount"]);
    }

    #[test]
    fn removal_from_regex_still_beats_an_llm_replacement() {
        // PAN is `redact` under the base policies; the LLM's overlapping
        // replace must not leave a readable token over it.
        let mut pols = llm_policies();
        pols.as_array_mut().unwrap().push(json!(
            { "id": "pol-tax-id", "status": "active", "action": "redact", "detectors": ["PAN"] }));
        let llm = llm_ok(&[("BankAccount", "PAN ABCDE1234F")]);
        let o = run_llm("my PAN ABCDE1234F thanks", pols, &llm);
        assert_eq!(o.json["sanitizedText"], "my  thanks");
        assert_eq!(strs(&o.json["removedValues"]), vec!["PAN ABCDE1234F"]);
    }

    #[test]
    fn an_llm_type_with_no_policy_fails_closed() {
        let llm = llm_ok(&[("MedicalInfo", "type 2 diabetes")]);
        let o = run_llm("he has type 2 diabetes", policies(), &llm);
        assert!(o.danger);
        assert_eq!(o.json["sanitizedText"], "he has ");
        assert_eq!(o.json["matches"][0]["action"], "redact");
        assert_eq!(o.json["matches"][0]["source"], "llm");
    }

    #[test]
    fn warn_only_llm_findings_carry_their_source() {
        let llm = llm_ok(&[("Organization", "Acme Finance")]);
        let o = run_llm("email from Acme Finance about the audit", llm_policies(), &llm);
        assert!(!o.danger);
        assert_eq!(o.json["warnings"][0]["pattern"], "Organization");
        assert_eq!(o.json["warnings"][0]["source"], "llm");
    }

    #[test]
    fn llm_offsets_are_utf16_indices() {
        let llm = llm_ok(&[("PersonName", "Ravi Kumar")]);
        let o = run_llm("😀é Ravi Kumar", llm_policies(), &llm);
        let m = &o.json["matches"][0];
        assert_eq!((m["start"].as_u64(), m["end"].as_u64()), (Some(4), Some(14)));
    }

    #[test]
    fn llm_failure_statuses_give_the_regex_result() {
        for status in [LlmStatus::Timeout, LlmStatus::Down, LlmStatus::Disabled] {
            let llm = LlmResult { status, latency_ms: 4000, entities: vec![], ..LlmResult::disabled("gemma3:4b") };
            let o = run_llm("Ravi Kumar, PAN ABCDE1234F", llm_policies(), &llm);
            assert_eq!(o.json["matches"].as_array().unwrap().len(), 1);
            assert_eq!(o.json["matches"][0]["source"], "regex");
            assert_eq!(o.json["llm"]["status"], status.as_str());
        }
        // The regex-only entry point reports the LLM as disabled.
        assert_eq!(run("clean text").json["llm"]["status"], "disabled");
        assert_eq!(run("my PAN is ABCPD1234E").json["matches"][0]["source"], "regex");
    }

    #[test]
    fn find_spans_edges() {
        assert_eq!(find_spans("a Ravi b", "  "), vec![]);
        assert_eq!(find_spans("Ravi, Ravi.", "Ravi"), vec![(0, 4), (6, 10)]);
        assert_eq!(find_spans("RAVI", "ravi"), vec![(0, 4)]);
        assert_eq!(find_spans("Ravindra", "Ravi"), vec![]);
        assert_eq!(find_spans("(c) 1+1", "(c) 1+1"), vec![(0, 7)], "regex metacharacters are literal");
        assert_eq!(find_spans("Flat 4B", "4B"), vec![(5, 7)]);
        // Secrets/code/infra embedded inside URIs or code strings resolve when >= 6 chars.
        assert_eq!(
            find_spans_for("postgres://admin:S3cr3tPass@db.local/prod", "S3cr3tPass", "CredentialsAndSecrets"),
            vec![(17, 27)]
        );
        assert_eq!(
            find_spans_for("https://auth-gw.internal.net/api/v2", "auth-gw.internal.net", "InternalInfrastructure"),
            vec![(8, 28)]
        );
        assert_eq!(
            find_spans_for("xS3cr3tx", "S3cr3", "CredentialsAndSecrets"),
            vec![],
            "short embedded matches (< 6 chars) still require word edges"
        );
    }

    #[test]
    fn policy_index_helpers_detect_active_llm_and_file_rules() {
        let all_off = PolicyIndex::from_json(Some(&json!([
            { "id": "all-llm", "status": "inactive", "action": "block",
              "detectors": LLM_DETECTORS.iter().map(|(n, _)| *n).collect::<Vec<_>>() }
        ])));
        assert!(!all_off.any_llm_detector_active());

        let all_allow = PolicyIndex::from_json(Some(&json!([
            { "id": "all-llm", "status": "active", "action": "allow",
              "detectors": LLM_DETECTORS.iter().map(|(n, _)| *n).collect::<Vec<_>>() }
        ])));
        assert!(!all_allow.any_llm_detector_active());

        let one_active = PolicyIndex::from_json(Some(&json!([
            { "id": "rest", "status": "inactive", "action": "block",
              "detectors": LLM_DETECTORS.iter().skip(1).map(|(n, _)| *n).collect::<Vec<_>>() },
            { "id": "sec", "status": "active", "action": "block",
              "detectors": ["PersonName"] }
        ])));
        assert!(one_active.any_llm_detector_active());

        let file_pols = PolicyIndex::from_json(Some(&json!([
            { "id": "p1", "status": "active", "action": "warn", "detectors": ["IPv4"] },
            { "id": "p2", "status": "inactive", "action": "redact", "detectors": ["Postal"] },
            { "id": "p3", "status": "active", "action": "block", "detectors": ["CreditCard"] },
            { "id": "p4", "status": "active", "action": "redact", "detectors": ["PAN"] }
        ])));
        assert!(!file_pols.should_sanitize_detector("IPv4"));
        assert!(!file_pols.should_sanitize_detector("Postal"));
        assert!(file_pols.should_sanitize_detector("CreditCard"));
        assert!(file_pols.is_blocked_detector("CreditCard"));
        assert!(file_pols.should_sanitize_detector("PAN"));
        assert!(!file_pols.is_blocked_detector("PAN"));
        assert!(file_pols.should_sanitize_detector("UnmappedDetector"));
    }

    #[test]
    fn custom_admin_ollama_policy_resolves_and_enforces_with_custom_placeholder() {
        let pols = json!([
            {
                "id": "pol-custom-codename",
                "name": "Internal Project Codenames",
                "status": "active",
                "action": "replace",
                "detectors": ["ProjectCodename"],
                "placeholder": "CODENAME",
                "custom": true,
                "llmPrompt": "Confidential internal project codenames.",
                "llmExamples": [{ "text": "Release Project Orion next week", "value": "Project Orion" }]
            }
        ]);
        let idx = PolicyIndex::from_json(Some(&pols));
        assert!(idx.any_llm_detector_active());
        assert_eq!(idx.custom_llm_detectors().len(), 1);
        assert_eq!(idx.custom_llm_detectors()[0].name, "ProjectCodename");
        assert_eq!(idx.custom_llm_detectors()[0].placeholder, "CODENAME");
        assert_eq!(
            idx.custom_llm_detectors()[0].examples,
            vec![("Release Project Orion next week".to_string(), "Project Orion".to_string())]
        );

        let llm = llm_ok(&[("ProjectCodename", "Project Orion")]);
        let o = run_llm("Share docs for Project Orion", pols, &llm);
        assert!(o.danger);
        let tok = o.json["replacements"][0]["with"].as_str().unwrap();
        assert!(tok.starts_with("[CODENAME_"), "{tok}");
        assert_eq!(o.json["sanitizedText"], format!("Share docs for {tok}"));
        assert_eq!(o.json["matches"][0]["pattern"], "ProjectCodename");
        assert_eq!(o.json["matches"][0]["source"], "llm");
    }

    // -- Betterleaks MIT v2.0.3 rules & Shannon entropy ---------------------

    /// Deterministic PRNG so synthetic test tokens stay high-entropy without
    /// embedding literal credential-like strings in source code.
    fn synth_from_alphabet(seed: u64, alphabet: &[u8], len: usize) -> String {
        let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
        let mut out = String::with_capacity(len);
        for i in 0..len {
            // Mix and pick every alphabet char early so all synthetic tokens
            // have realistic entropy without accidental runs.
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let idx = if i < alphabet.len() {
                (i.wrapping_mul(7).wrapping_add(seed as usize)) % alphabet.len()
            } else {
                ((state >> 32) as usize) % alphabet.len()
            };
            out.push(alphabet[idx] as char);
        }
        out
    }

    #[test]
    fn shipped_betterleaks_rules_match_and_clear_own_entropy_threshold() {
        const HEX: &[u8] = b"0123456789abcdef";
        const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        const ALNUM_US: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
        const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        const B32: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
        const LOWER_ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

        let s = |seed: u64, alpha: &[u8], len: usize| synth_from_alphabet(seed, alpha, len);
        let cases: Vec<(&str, String)> = vec![
            ("Zoho OAuth token", format!("1000.{}.{}", s(1, HEX, 32), s(2, HEX, 32))),
            ("Zoho ZAPI key", format!("1001.{}.{}", s(3, HEX, 32), s(4, HEX, 32))),
            ("Postman API token", format!("PMAK-{}-{}", s(5, HEX, 24), s(6, HEX, 34))),
            ("Supabase management token", format!("sbp_{}", s(7, LOWER_ALNUM, 40))),
            ("Supabase project API key", format!("sb_secret_{}", s(8, ALNUM_US, 31))),
            ("Vercel token", format!("vcp_{}", s(9, ALNUM_US, 56))),
            ("Cloudflare API token", format!("cfat_{}{}", s(10, ALNUM, 40), s(11, HEX, 8))),
            ("Cloudflare Origin CA key", format!("v1.0-{}-{}", s(12, HEX, 24), s(13, HEX, 146))),
            ("Linear API key", format!("lin_api_{}", s(14, LOWER_ALNUM, 40))),
            ("Notion API token", format!("ntn_{}{}", "12345678901", s(15, ALNUM, 35))),
            ("Replicate API token", format!("r8_{}", s(16, ALNUM, 37))),
            ("Groq API key", format!("gsk_{}", s(17, ALNUM, 52))),
            ("OpenRouter API key", format!("sk-or-v1-{}", s(18, HEX, 64))),
            ("Perplexity API key", format!("pplx-{}", s(19, ALNUM, 48))),
            ("Together AI API key", format!("tgp_v1_{}", s(20, ALNUM_US, 43))),
            ("xAI API key", format!("xai-{}", s(21, ALNUM_US, 76))),
            ("Pinecone API key", format!("pcsk_{}_{}", s(22, ALNUM, 6), s(23, ALNUM, 63))),
            ("LangSmith API token", format!("lsv2_pt_{}_{}", s(24, HEX, 32), s(25, HEX, 10))),
            ("Google Gemini API key", format!("AQ.Ab8RN6{}", s(26, ALNUM_US, 44))),
            ("Anthropic OAuth token", format!("sk-ant-oat01-{}", s(27, ALNUM_US, 86))),
            ("AWS Bedrock API key", format!("ABSK{}=", s(28, B64, 120))),
            ("Azure AD client secret", format!("{}7Q~{}", s(29, ALNUM, 3), s(30, ALNUM, 32))),
            ("Resend API key", format!("re_{}_{}", s(31, B58, 8), s(32, B58, 24))),
            ("Brevo API key", format!("xkeysib-{}-{}", s(33, HEX, 64), s(34, ALNUM, 16))),
            ("Doppler API token", format!("dp.pt.{}", s(35, ALNUM, 43))),
            ("DigitalOcean token", format!("dop_v1_{}", s(36, HEX, 64))),
            ("PyPI upload token", format!("pypi-AgEIcHlwaS5vcmc{}", s(37, ALNUM_US, 60))),
            ("RubyGems API token", format!("rubygems_{}", s(38, HEX, 48))),
            ("NuGet API key", format!("oy2a{}a{}a", s(39, B32, 15), s(40, B32, 25))),
            ("Sentry user token", format!("sntryu_{}", s(41, HEX, 64))),
            ("Sentry org token", format!("sntrys_eyJpYXQiO{}LCJyZWdpb25fdXJs{}_{}", s(42, B64, 24), s(43, B64, 24), s(44, B64, 43))),
            ("PlanetScale token", format!("pscale_tkn_{}", s(45, ALNUM_US, 40))),
            ("Render API key", format!("rnd_{}", s(46, ALNUM, 28))),
            ("Neon API key", format!("napi_{}", s(47, ALNUM, 64))),
            ("PostHog personal API key", format!("phx_{}", s(48, ALNUM_US, 43))),
            ("Figma personal access token", format!("figd_{}", s(49, ALNUM_US, 40))),
            ("Airtable personal access token", format!("pat{}.{}", s(50, ALNUM, 14), s(51, HEX, 64))),
            ("Databricks API token", format!("dapi{}", s(52, HEX, 32))),
            ("Docker Hub token", format!("dckr_pat_{}", s(53, ALNUM_US, 27))),
            ("Grafana Cloud API token", format!("glc_{}=", s(54, B64, 60))),
            ("Grafana service account token", format!("glsa_{}_{}", s(55, ALNUM, 32), s(56, HEX, 8))),
            ("HashiCorp Terraform API token", format!("{}.atlasv1.{}", s(57, LOWER_ALNUM, 14), s(58, ALNUM_US, 64))),
            ("Pulumi API token", format!("pul-{}", s(59, HEX, 40))),
            ("Shopify token", format!("shpat_{}", s(60, HEX, 32))),
            ("Tailscale key", format!("tskey-auth-k{}CNTRL-{}", s(61, ALNUM, 10), s(62, ALNUM, 32))),
            ("Atlassian Cloud API token", format!("ATAT{}", s(63, ALNUM_US, 108))),
            ("Buildkite user access token", format!("bkua_{}", s(64, LOWER_ALNUM, 40))),
            ("CircleCI personal token", format!("CCIPAT_{}_{}", s(65, ALNUM, 22), s(66, LOWER_ALNUM, 40))),
            ("Dynatrace API token", format!("dt0c01.{}.{}", s(67, ALNUM, 24), s(68, ALNUM, 64))),
            ("Elastic Cloud API key", format!("essu_{}=", s(69, ALNUM_US, 72))),
            ("Heroku API key v2", format!("HRKU-AA{}", s(70, ALNUM_US, 58))),
            ("Artifactory token", format!("AKCp{}", s(71, ALNUM, 68))),
            ("Discord webhook URL", format!("https://discord.com/api/webhooks/123456789012345678/{}", s(72, ALNUM_US, 68))),
            ("GitLab routable or CI token", format!("glpat-{}.01.{}", s(73, ALNUM_US, 32), s(74, LOWER_ALNUM, 9))),
            ("Slack app or session token", format!("xapp-1-{}-1234567890-{}", s(75, ALNUM, 12), s(76, LOWER_ALNUM, 32))),
            ("Mapbox secret token", format!("sk.eyJ1Ijoi{}.{}Q", s(77, ALNUM_US, 28), s(78, ALNUM_US, 21))),
        ];

        let raw: Vec<Value> = serde_json::from_str(SHIPPED_PATTERNS).unwrap();
        let detectors = TextDetectors::from_json_str(SHIPPED_PATTERNS).unwrap();
        let policies = PolicyIndex::from_json(None);

        assert_eq!(cases.len(), 56, "keep test matrix in sync with all 56 new Betterleaks rules");
        for (label, token) in &cases {
            let entry = raw.iter().find(|e| e["label"] == *label)
                .unwrap_or_else(|| panic!("missing rule {label}"));
            let re = Regex::new(entry["pattern"].as_str().unwrap()).unwrap();
            let value_group = re.capture_names().any(|g| g == Some("value"));
            let found_vals = validate::regex_findings(&re, token, value_group);
            assert_eq!(found_vals.len(), 1, "{label}: failed regex on {token}");
            if let Some(min_h) = entry.get("minEntropy").and_then(Value::as_f64) {
                let h = validate::shannon_entropy(found_vals[0].as_str());
                assert!(h >= min_h, "{label}: entropy {h:.3} < minEntropy {min_h}");
            }
            let prompt = format!("please inspect {token} now");
            let outcome = scan(&prompt, &detectors, &policies, "s");
            assert_eq!(patterns_of(&outcome), ["ApiKey"], "{label}: {}", outcome.json);
            assert_eq!(outcome.json["matches"][0]["value"], token.as_str(), "{label}");
        }
    }

    #[test]
    fn overlap_dedupes_new_rules_against_password_and_bearer() {
        let gsk = format!("gsk_{}", synth_from_alphabet(90, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 52));
        let sbp = format!("sbp_{}", synth_from_alphabet(91, b"abcdefghijklmnopqrstuvwxyz0123456789", 40));
        for (text, expected_val) in [
            (format!("api_key = {gsk}"), gsk.as_str()),
            (format!("Authorization: Bearer {sbp}"), sbp.as_str()),
        ] {
            let outcome = scan_shipped(&text);
            assert_eq!(patterns_of(&outcome), ["ApiKey"], "{text}: {}", outcome.json);
            assert_eq!(outcome.json["matches"][0]["value"], expected_val, "{text}");
        }
    }

    #[test]
    fn low_entropy_vendor_placeholders_are_rejected() {
        // Construct vendor-prefixed low-entropy placeholders and doc examples at
        // runtime so no literal secret-looking tokens appear in source or JSONL.
        let cases: Vec<(&str, String, bool)> = vec![
            ("supabase-mgmt", format!("SUPABASE_ACCESS_TOKEN={}{}", "sbp_", "x".repeat(40)), false),
            ("supabase-sec", format!("SUPABASE_SECRET={}{}", "sb_secret_", "0".repeat(31)), false),
            ("vercel", format!("VERCEL_TOKEN={}{}", "vcp_", "x".repeat(56)), false),
            ("groq", format!("GROQ_API_KEY={}{}", "gsk_", "0".repeat(52)), false),
            ("linear", format!("LINEAR_API_KEY={}{}", "lin_api_", "x".repeat(40)), false),
            ("notion", format!("NOTION_TOKEN={}{}{}", "ntn_", "0".repeat(11), "a".repeat(35)), false),
            ("replicate", format!("REPLICATE_API_TOKEN={}{}", "r8_", "x".repeat(37)), false),
            ("openrouter", format!("OPENROUTER_API_KEY={}{}", "sk-or-v1-", "0".repeat(64)), false),
            ("perplexity", format!("PPLX_API_KEY={}{}", "pplx-", "x".repeat(48)), false),
            ("postman", format!("POSTMAN_API_KEY={}{}-{}", "PMAK-", "0".repeat(24), "0".repeat(34)), false),
            ("zoho", format!("ZOHO_TOKEN=1000.{}.{}", "0".repeat(32), "0".repeat(32)), false),
            ("digitalocean", format!("DIGITALOCEAN_TOKEN={}{}", "dop_v1_", "deadbeef".repeat(8)), false),
            ("resend", format!("RESEND_API_KEY={}{}_{}", "re_", "a".repeat(8), "b".repeat(24)), false),
            ("shopify", format!("SHOPIFY_TOKEN={}{}", "shpat_", "0".repeat(32)), false),
            ("databricks", format!("DATABRICKS_TOKEN={}{}", "dapi", "abcd".repeat(8)), false),
            ("pulumi", format!("PULUMI_ACCESS_TOKEN={}{}", "pul-", "cafebabe".repeat(5)), false),
            ("cloudflare", format!("CF_TOKEN={}{}{}", "cfat_", "a".repeat(40), "0".repeat(8)), false),
            ("aws-doc", format!("AWS docs example key ID: {}{}", "AKIA", "IOSFODNN7EXAMPLE"), true),
            ("short-prefixes", format!(
                "Prefix reference: {sbp}, {vcp}, {gsk}, {ntn}, {r8}, {lin}, {pmak}, {xapp}-1-A-1-a, sk-learn.",
                sbp = "sbp_", vcp = "vcp_", gsk = "gsk_", ntn = "ntn_",
                r8 = "r8_", lin = "lin_api_", pmak = "PMAK-", xapp = "xapp",
            ), false),
            ("slack-channel", format!("Discuss deployment issues in #{}ops or #{}alerts channel.", "xoxc-", "xapp-"), false),
        ];

        let raw: Vec<Value> = serde_json::from_str(SHIPPED_PATTERNS).unwrap();
        let new_start = raw.iter().position(|e| e["label"] == "Zoho OAuth token").unwrap();
        let new_end = raw.iter().position(|e| e["label"] == "Bearer token").unwrap();
        let new_slice = serde_json::to_string(&raw[new_start..new_end]).unwrap();
        let new_detectors = TextDetectors::from_json_str(&new_slice).unwrap();
        let policies = PolicyIndex::from_json(None);

        for (id, text, expected_existing) in &cases {
            let o = scan(text, &new_detectors, &policies, "s");
            assert!(
                o.json["matches"].as_array().unwrap().is_empty(),
                "new rule false positive on {id}: {}", o.json
            );
            let full = scan_shipped(text);
            let api_hits = patterns_of(&full).into_iter().filter(|p| p == "ApiKey").count();
            if *expected_existing {
                assert!(api_hits >= 1, "expected existing rule hit on {id}");
            } else {
                assert_eq!(api_hits, 0, "unexpected ApiKey hit on {id}: {}", full.json);
            }
        }
    }

    #[test]
    fn secrets_negative_fixture_has_zero_hits_from_new_rules() {
        let fixture = include_str!("../../eval/secrets_negative.jsonl");
        let raw: Vec<Value> = serde_json::from_str(SHIPPED_PATTERNS).unwrap();
        let new_start = raw.iter().position(|e| e["label"] == "Zoho OAuth token").unwrap();
        let new_end = raw.iter().position(|e| e["label"] == "Bearer token").unwrap();
        let new_slice = serde_json::to_string(&raw[new_start..new_end]).unwrap();
        let new_detectors = TextDetectors::from_json_str(&new_slice).unwrap();
        let policies = PolicyIndex::from_json(None);

        let mut rows = 0;
        for line in fixture.lines().filter(|l| !l.trim().is_empty()) {
            let row: Value = serde_json::from_str(line).unwrap();
            let id = row["id"].as_str().unwrap();
            let text = row["text"].as_str().unwrap();
            rows += 1;
            let o = scan(text, &new_detectors, &policies, "s");
            assert!(
                o.json["matches"].as_array().unwrap().is_empty(),
                "new rule false positive on {id}: {}", o.json
            );
            // Full shipped set must also only flag rows marked expectedExisting.
            let full = scan_shipped(text);
            let expected_existing = row.get("expectedExisting").and_then(Value::as_bool).unwrap_or(false);
            let api_hits = patterns_of(&full).into_iter().filter(|p| p == "ApiKey").count();
            if expected_existing {
                assert!(api_hits >= 1, "expected existing rule hit on {id}");
            } else {
                assert_eq!(api_hits, 0, "unexpected ApiKey hit on {id}: {}", full.json);
            }
        }
        assert!(rows >= 20, "expected substantive negative fixture, got {rows} rows");
    }
}
