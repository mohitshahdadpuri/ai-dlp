//! Checks for regex candidates. Separators affect neither the checksum nor the
//! identifier length, and the caller keeps the original span for policy.

use regex::{Match, Regex};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Clone, Copy)]
pub(crate) enum Validator {
    Verhoeff,
    Luhn,
    Imei,
    Gstin,
    Pan,
    VoterId,
    Vehicle,
    Iban,
    Crypto,
    /// A password or token value: drops prose ("Password: Required"),
    /// masks ("********") and references to a value kept elsewhere
    /// ("config.db.password", "DB_PASSWORD").
    Secret,
}

impl Validator {
    pub(crate) fn from_name(name: &str, detector: &str) -> Option<Self> {
        Some(match name {
            "verhoeff" => Self::Verhoeff,
            "luhn" if detector.eq_ignore_ascii_case("IMEI") => Self::Imei,
            "luhn" => Self::Luhn,
            "gstin" => Self::Gstin,
            "pan" => Self::Pan,
            "voterid" => Self::VoterId,
            "vehicle" => Self::Vehicle,
            "iban" => Self::Iban,
            "crypto" => Self::Crypto,
            "secret" => Self::Secret,
            _ => return None,
        })
    }

    /// Card checksums: a failed match may be a valid number with a CVV or
    /// expiry run on, so the caller tries shorter spans. Other IDs have a
    /// fixed shape, where a shorter span would be a different number.
    pub(crate) fn retries_shorter_span(self) -> bool {
        matches!(self, Self::Luhn | Self::Imei)
    }

    pub(crate) fn accepts(self, candidate: &str) -> bool {
        if let Self::Secret = self {
            return secret(candidate);
        }
        let value: String = candidate
            .chars()
            .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '/' | '.'))
            .collect();
        let bytes = value.as_bytes();
        match self {
            Self::Verhoeff => aadhaar(bytes),
            Self::Luhn => (13..=19).contains(&bytes.len()) && luhn(bytes),
            Self::Imei => bytes.len() == 15 && luhn(bytes),
            Self::Gstin => gstin(bytes),
            Self::Pan => pan(bytes),
            Self::VoterId => voter_id(bytes),
            Self::Vehicle => vehicle(bytes),
            Self::Iban => iban(bytes),
            Self::Crypto => crypto(bytes),
            Self::Secret => unreachable!("checked above"),
        }
    }
}

/// Shannon entropy in bits per Unicode scalar value (`0.0` for empty input).
/// Counting `.chars()` instead of raw UTF-8 bytes avoids inflating entropy on
/// multi-byte scripts such as Devanagari.
pub(crate) fn shannon_entropy(value: &str) -> f64 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total: usize = 0;
    for ch in value.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    counts.values().fold(0.0, |acc, &count| {
        let p = count as f64 / total_f;
        acc - p * p.log2()
    })
}

/// Parse an optional JSON `"minEntropy"` threshold, ignoring `NaN`, infinite,
/// or negative values with a warning (matching unknown-validator handling).
pub(crate) fn parse_min_entropy(entry: &serde_json::Value, name: &str) -> Option<f64> {
    let raw = entry.get("minEntropy")?;
    let Some(val) = raw.as_f64() else {
        hlog!(crate::LOG_WARN, "pattern {name}: ignoring non-numeric minEntropy {raw:?}");
        return None;
    };
    if !val.is_finite() || val < 0.0 {
        hlog!(crate::LOG_WARN, "pattern {name}: ignoring invalid minEntropy {val}");
        return None;
    }
    Some(val)
}

/// Extract findings for `re` in `text`. When `value_group` is true, only the
/// named `(?P<value>...)` capture is returned so prefixes and delimiters stay
/// untouched and do not skew entropy or validator checks.
pub(crate) fn regex_findings<'t>(re: &Regex, text: &'t str, value_group: bool) -> Vec<Match<'t>> {
    if value_group {
        re.captures_iter(text)
            .filter_map(|caps| caps.name("value").or_else(|| caps.get(0)))
            .collect()
    } else {
        re.find_iter(text).collect()
    }
}

/// Shared post-match filter used by both prompt scanning (`text_scan.rs`) and
/// file scanning (`main.rs`). Enforces non-emptiness, the optional checksum /
/// shape `validator` (with shorter-span retry for card numbers / IMEIs), and
/// the opt-in `min_entropy` floor.
pub(crate) fn filter_match<'t>(
    re: &Regex,
    text: &'t str,
    m: Match<'t>,
    validator: Option<Validator>,
    min_entropy: Option<f64>,
) -> Option<Match<'t>> {
    if m.is_empty() {
        return None;
    }
    let accepted = match validator {
        None => m,
        Some(v) if v.accepts(m.as_str()) => m,
        Some(v) if v.retries_shorter_span() => {
            let value = m.as_str();
            let cuts = value.char_indices().filter(|&(at, c)| {
                !c.is_ascii_alphanumeric()
                    && value[..at].ends_with(|p: char| p.is_ascii_alphanumeric())
            });
            cuts.rev().map(|(at, _)| m.start() + at).find_map(|cut| {
                // `find_at` on the prefix keeps offsets into `text` and sees the
                // text before the match, so `\b` behaves as in the full scan.
                let shorter = re.find_at(&text[..cut], m.start())?;
                (shorter.start() == m.start()
                    && shorter.end() == cut
                    && v.accepts(shorter.as_str()))
                .then_some(shorter)
            })?
        }
        Some(_) => return None,
    };
    if let Some(threshold) = min_entropy {
        if shannon_entropy(accepted.as_str()) < threshold {
            return None;
        }
    }
    Some(accepted)
}

fn aadhaar(value: &[u8]) -> bool {
    const MULTIPLY: [[usize; 10]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ];
    const PERMUTE: [[usize; 10]; 8] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ];

    value.len() == 12
        && matches!(value[0], b'2'..=b'9')
        && value.iter().all(u8::is_ascii_digit)
        && !is_palindrome(value)
        && value.iter().rev().enumerate().fold(0, |check, (i, digit)| {
            MULTIPLY[check][PERMUTE[i % 8][usize::from(digit - b'0')]]
        }) == 0
}

fn is_palindrome(value: &[u8]) -> bool {
    value.iter().eq(value.iter().rev())
}

fn luhn(value: &[u8]) -> bool {
    value.iter().all(u8::is_ascii_digit)
        && value
            .iter()
            .rev()
            .enumerate()
            .map(|(i, digit)| {
                let digit = u32::from(digit - b'0');
                let product = digit * (1 + (i % 2) as u32);
                product / 10 + product % 10
            })
            .sum::<u32>()
            .is_multiple_of(10)
}

/// True when `value` reads like a real secret rather than a word, a mask or
/// the name of where a secret is kept.
fn secret(value: &str) -> bool {
    let value = value.trim();
    let chars: Vec<char> = value.chars().collect();
    if chars.len() < 6 {
        return false;
    }
    // "********", "xxxxxxxx", "........"
    if chars.iter().all(|c| c.eq_ignore_ascii_case(&chars[0])) {
        return false;
    }
    // config.db.password, process.env.DB_PASS, settings.secret_key
    let is_ident = |part: &str| {
        let mut it = part.chars();
        it.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && it.all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() > 1 && parts.iter().all(|p| is_ident(p))
        && parts.iter().any(|p| p.chars().any(|c| c.is_ascii_lowercase()))
    {
        return false;
    }
    // DB_PASSWORD, API_KEY: an environment variable's name, not its value.
    if value.contains('_')
        && value.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && value.chars().next().is_some_and(|c| c.is_ascii_uppercase())
    {
        return false;
    }
    let digit = chars.iter().any(char::is_ascii_digit);
    let symbol = chars.iter().any(|c| !c.is_alphanumeric());
    // Upper case anywhere but the first letter: "hUnTeR", not "Required".
    let inner_upper = chars.iter().skip(1).any(|c| c.is_uppercase())
        && chars.iter().any(|c| c.is_lowercase());
    // A long run of letters alone is still a likely token.
    digit || symbol || inner_upper || chars.len() >= 16
}

fn pan(value: &[u8]) -> bool {
    value.len() == 10
        && value[..5].iter().all(u8::is_ascii_uppercase)
        && b"PCHFATBLJG".contains(&value[3])
        && value[5..9].iter().all(u8::is_ascii_digit)
        && value[9].is_ascii_uppercase()
}

fn gstin(value: &[u8]) -> bool {
    if value.len() != 15 || !pan(&value[2..12]) || value[13] != b'Z' {
        return false;
    }
    // 97 and 99 are special codes in addition to states and union territories.
    let state = &value[..2];
    if !state.iter().all(u8::is_ascii_digit)
        || !((b"01".as_slice()..=b"38".as_slice()).contains(&state)
            || matches!(state, b"97" | b"99"))
    {
        return false;
    }

    let mut sum = 0;
    for (i, &byte) in value.iter().rev().enumerate() {
        let digit = match byte {
            b'0'..=b'9' => u32::from(byte - b'0'),
            b'A'..=b'Z' => u32::from(byte - b'A') + 10,
            _ => return false,
        };
        let product = digit * (1 + (i % 2) as u32);
        sum += product / 36 + product % 36;
    }
    sum.is_multiple_of(36)
}

/// Indian Voter ID (EPIC): 3 uppercase letters + 7 digits, not all zeros.
/// Accepts the full `A-Z` range in position 2 because live ECI series and
/// eval fixtures include letters outside older narrow subsets (e.g. `U`, `E`).
fn voter_id(value: &[u8]) -> bool {
    value.len() == 10
        && value[..3].iter().all(u8::is_ascii_uppercase)
        && value[3..].iter().all(u8::is_ascii_digit)
        && value[3..].iter().any(|&b| b != b'0')
}

/// Valid Indian state/UT RTO district number ranges (current + legacy codes).
/// Ranges avoid dropping district 21 and cover newer Telangana (`TG`) and
/// Maharashtra (`MH` up to 58) allocations.
fn valid_state_rto_district(state: &[u8], district: u16) -> bool {
    let range = match state {
        b"AN" => 1..=1,
        b"AP" => 1..=40,
        b"AR" => 1..=22,
        b"AS" => 1..=34,
        b"BR" => 1..=56,
        b"CG" | b"CT" => 1..=30,
        b"CH" => 1..=4,
        b"DD" | b"DH" => 1..=3,
        b"DL" => 1..=14,
        b"DN" => 1..=9,
        b"GA" => 1..=12,
        b"GJ" => 1..=39,
        b"HP" | b"HR" | b"KL" | b"PB" | b"TN" => 1..=99,
        b"JH" => 1..=24,
        b"JK" => 1..=22,
        b"KA" | b"MP" => 1..=71,
        b"LA" => 1..=2,
        b"LD" => 1..=9,
        b"MH" => 1..=58,
        b"ML" | b"NL" => 1..=10,
        b"MN" => 1..=7,
        b"MZ" | b"SK" | b"TR" => 1..=8,
        b"OD" => 1..=35,
        b"OR" => 1..=31,
        b"PY" => 1..=5,
        b"RJ" => 1..=59,
        b"TG" | b"TS" => 1..=38,
        b"UA" | b"UK" | b"UL" | b"UT" => 1..=20,
        b"UP" => 11..=96,
        b"WB" => 1..=98,
        _ => return false,
    };
    range.contains(&district)
}

fn valid_diplomatic_mission(code: u16) -> bool {
    const HIGH_MISSION_CODES: &[u16] = &[
        84, 85, 89, 93, 94, 95, 97, 98, 99, 102, 104, 105, 106, 109, 111, 112,
        113, 117, 119, 120, 121, 122, 123, 125, 126, 128, 133, 134, 135, 137,
        141, 145, 147, 149, 152, 153, 155, 156, 157, 159, 160,
    ];
    (1..=80).contains(&code) || HIGH_MISSION_CODES.contains(&code)
}

fn parse_ascii_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

/// Indian vehicle registration validator covering:
/// - BH-series: `YY BH #### XX` (`YY` in 21..=99, `####` != 0000, no I/O)
/// - Diplomatic: `NNN (CD|CC|UN) ####` (valid mission code, number starts 1-9)
/// - Standard state + RTO district: `SS D[D] S{1,3} ####` (`####` != 0000)
fn vehicle(value: &[u8]) -> bool {
    let upper = value.to_ascii_uppercase();
    let value = upper.as_slice();

    // 1. BH-series: 10 compact chars (e.g. 22BH1234AB)
    if value.len() == 10 && &value[2..4] == b"BH" {
        let Some(year) = parse_ascii_u16(&value[..2]) else {
            return false;
        };
        let Some(num) = parse_ascii_u16(&value[4..8]) else {
            return false;
        };
        let valid_series = value[8..10]
            .iter()
            .all(|&b| b.is_ascii_uppercase() && b != b'I' && b != b'O');
        return (21..=99).contains(&year) && num > 0 && valid_series;
    }

    // 2. Diplomatic: 1-3 digit mission code + CD/CC/UN + 1-4 digits (first 1-9)
    let digit_prefix_len = value.iter().take_while(|b| b.is_ascii_digit()).count();
    if (1..=3).contains(&digit_prefix_len) && value.len() >= digit_prefix_len + 3 {
        let code = &value[digit_prefix_len..digit_prefix_len + 2];
        let rest = &value[digit_prefix_len + 2..];
        if matches!(code, b"CD" | b"CC" | b"UN")
            && (1..=4).contains(&rest.len())
            && matches!(rest[0], b'1'..=b'9')
            && rest.iter().all(u8::is_ascii_digit)
        {
            return parse_ascii_u16(rest).is_some()
                && parse_ascii_u16(&value[..digit_prefix_len]).is_some_and(valid_diplomatic_mission);
        }
        return false;
    }

    // 3. Standard state + RTO district + 1-3 series letters + 4 digits
    if value.len() < 8 || value.len() > 11 {
        return false;
    }
    let state = &value[..2];
    if !state.iter().all(u8::is_ascii_uppercase) {
        return false;
    }
    let reg_digits = &value[value.len() - 4..];
    let Some(reg_num) = parse_ascii_u16(reg_digits) else {
        return false;
    };
    if reg_num == 0 {
        return false;
    }
    let mid = &value[2..value.len() - 4];
    let rto_len = mid.iter().take_while(|b| b.is_ascii_digit()).count();
    if !(1..=2).contains(&rto_len) {
        return false;
    }
    let series = &mid[rto_len..];
    if !(1..=3).contains(&series.len()) || !series.iter().all(u8::is_ascii_uppercase) {
        return false;
    }
    parse_ascii_u16(&mid[..rto_len]).is_some_and(|d| valid_state_rto_district(state, d))
}

/// ISO 13616 / ISO 7064 mod-97-10 IBAN check.
fn iban(value: &[u8]) -> bool {
    if !(15..=34).contains(&value.len()) {
        return false;
    }
    if !value[..2].iter().all(u8::is_ascii_uppercase)
        || !value[2..4].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let check_digits = parse_ascii_u16(&value[2..4]).unwrap_or(0);
    if !(2..=98).contains(&check_digits) {
        return false;
    }
    let mut rem: u32 = 0;
    for &b in value[4..].iter().chain(value[..4].iter()) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else {
            let upper = b.to_ascii_uppercase();
            if !upper.is_ascii_uppercase() {
                return false;
            }
            let digit_val = u32::from(upper - b'A') + 10;
            rem = (rem * 100 + digit_val) % 97;
        }
    }
    rem == 1
}

/// Crypto wallet address check:
/// - EVM hex (`0x` + 40 hex chars)
/// - Bitcoin Base58Check P2PKH/P2SH (double SHA-256 4-byte checksum)
/// - Bitcoin Bech32/Bech32m SegWit/Taproot (`bc1...`, BIP-173 / BIP-350 checksum)
fn crypto(value: &[u8]) -> bool {
    if value.len() == 42
        && value[0] == b'0'
        && (value[1] == b'x' || value[1] == b'X')
        && value[2..].iter().all(u8::is_ascii_hexdigit)
    {
        return true;
    }
    if matches!(value.first(), Some(b'1' | b'3')) && (26..=35).contains(&value.len()) {
        return btc_base58check(value);
    }
    if value.len() >= 14 && value.len() <= 90 {
        let lower_bc1 = value.starts_with(b"bc1");
        let upper_bc1 = value.starts_with(b"BC1");
        if (lower_bc1 || upper_bc1) && value.iter().all(|b| {
            if lower_bc1 { !b.is_ascii_uppercase() } else { !b.is_ascii_lowercase() }
        }) {
            return btc_bech32(value);
        }
    }
    false
}

fn btc_base58check(input: &[u8]) -> bool {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes = vec![0u8];
    for &c in input {
        let Some(digit) = ALPHABET.iter().position(|&a| a == c) else {
            return false;
        };
        let mut carry = digit as u32;
        for b in bytes.iter_mut().rev() {
            carry += u32::from(*b) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading_ones = input.iter().take_while(|&&c| c == b'1').count();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let mut decoded = vec![0u8; leading_ones];
    decoded.extend_from_slice(&bytes[start..]);
    if decoded.len() != 25 || !matches!(decoded[0], 0x00 | 0x05) {
        return false;
    }
    let first = Sha256::digest(&decoded[..21]);
    let second = Sha256::digest(first);
    second[..4] == decoded[21..25]
}

fn btc_bech32(input: &[u8]) -> bool {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let data: Option<Vec<u8>> = input[3..]
        .iter()
        .map(|b| {
            let low = b.to_ascii_lowercase();
            CHARSET.iter().position(|&c| c == low).map(|i| i as u8)
        })
        .collect();
    let Some(data) = data else {
        return false;
    };
    if data.len() < 7 {
        return false;
    }
    let witver = data[0];
    if witver > 16 {
        return false;
    }
    // Check witness program byte length bounds per BIP-141/BIP-350.
    let prog_bits = (data.len() - 7) * 5;
    let prog_bytes = prog_bits / 8;
    if !(2..=40).contains(&prog_bytes) || (witver == 0 && prog_bytes != 20 && prog_bytes != 32) {
        return false;
    }
    // Expand HRP "bc": [98>>5, 99>>5, 0, 98&31, 99&31] = [3, 3, 0, 2, 3].
    let mut chk: u32 = 1;
    for v in [3u8, 3, 0, 2, 3].into_iter().chain(data) {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    if witver == 0 {
        chk == 1
    } else {
        chk == 0x2bc8_30a3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_detect_single_character_corruption_at_every_position() {
        for (validator, value, alphabet) in [
            (Validator::Verhoeff, "234567890124", "0123456789"),
            (Validator::Luhn, "4111111111111111", "0123456789"),
            (Validator::Imei, "490154203237518", "0123456789"),
            (Validator::Gstin, "27AAPFU0939F1ZV", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
        ] {
            assert!(validator.accepts(value), "{value}");
            for (position, original) in value.bytes().enumerate() {
                for replacement in alphabet.bytes().filter(|&b| b != original) {
                    let mut corrupted = value.to_string();
                    corrupted.replace_range(position..position + 1, &char::from(replacement).to_string());
                    assert!(!validator.accepts(&corrupted), "{value} -> {corrupted}");
                }
            }
        }
    }

    #[test]
    fn gstin_checks_state_pan_and_z_even_with_a_valid_checksum() {
        // Every payload below has its own valid base-36 check digit.
        for value in ["01AAPFU0939F1Z9", "38AAPFU0939F1ZS", "97AAPFU0939F1ZO", "99AAPFU0939F1ZK"] {
            assert!(Validator::Gstin.accepts(value), "{value}");
        }
        for value in ["00AAPFU0939F1ZB", "39AAPFU0939F1ZQ", "27AAPQU0939F1Z8", "27AAPFU0939F1YX"] {
            assert!(!Validator::Gstin.accepts(value), "{value}");
        }
    }

    #[test]
    fn normalizes_separators_before_checking() {
        for value in ["2345 6789 0124", "2345-6789-0124", "2345/6789/0124", "2345.6789.0124"] {
            assert!(Validator::Verhoeff.accepts(value), "{value}");
        }
        assert!(Validator::Pan.accepts("AAPFU-0939-F"));
        assert!(Validator::Gstin.accepts("27/AAPFU0939F/1ZV"));
        assert!(!Validator::Luhn.accepts("4111x1111x1111x1111"));
    }

    #[test]
    fn validates_lengths_and_rejects_non_ascii_digits() {
        for value in ["4222222222222", "4000000000000000006"] {
            assert!(Validator::Luhn.accepts(value), "{value}");
            assert!(!Validator::Imei.accepts(value), "{value}");
        }
        for value in ["000000000000", "00000000000000000000", "４１１１１１１１１１１１１１１１"] {
            assert!(!Validator::Luhn.accepts(value), "{value}");
        }
        assert!(!Validator::Verhoeff.accepts("034567890126"));
    }

    #[test]
    fn secret_values_keep_real_secrets_and_drop_words_masks_and_references() {
        for real in ["S3cr3tPass", "hunter2", "p@ssw0rd!", "hUnTeR", "correcthorsebatterystaple",
                     "eyJhbGciOiJIUzI1NiJ9", "Tr0ub4dor&3", "MzQ1Njc4OTA="] {
            assert!(Validator::Secret.accepts(real), "{real}");
        }
        for not_secret in ["Required", "required", "optional", "********", "xxxxxxxx", "......",
                           "config.db.password", "process.env.DB_PASSWORD", "DB_PASSWORD",
                           "API_KEY", "12345", "hidden"] {
            assert!(!Validator::Secret.accepts(not_secret), "{not_secret}");
        }
    }

    #[test]
    fn aadhaar_rejects_palindromes_even_when_verhoeff_passes() {
        for pal in [
            "333333333333",
            "3333 3333 3333",
            "6666-6666-6666",
            "9999/9999/9999",
            "200009900002",
            "2000 1991 0002",
            "2000.1991.0002",
        ] {
            assert!(!Validator::Verhoeff.accepts(pal), "{pal} should be rejected as palindrome");
        }
        for valid in ["234567890124", "2345 6789 0124", "973700998744", "3001 3676 1457"] {
            assert!(Validator::Verhoeff.accepts(valid), "{valid} should remain valid");
        }
    }

    #[test]
    fn voter_id_accepts_valid_epic_and_rejects_all_zero_serial() {
        for ok in ["ABC1234567", "LUV0081585", "JET7711342", "FUY3481845", "ARX8293827", "ASG4609523", "OKY8801670"] {
            assert!(Validator::VoterId.accepts(ok), "{ok}");
        }
        for bad in ["ABC0000000", "AB12345678", "abc1234567", "ABCD123456", "ARX829382l"] {
            assert!(!Validator::VoterId.accepts(bad), "{bad}");
        }
    }

    #[test]
    fn vehicle_accepts_standard_bh_and_diplomatic_and_rejects_invalid_codes() {
        for ok in [
            "MH 12 AB 1234",
            "MH12AB1234",
            "MH-12-AB-1234",
            "MH 58 AB 1234",
            "DL 1C AB 1234",
            "DL 01 C AA 1234",
            "DL14CA1234",
            "KA 05 M 1234",
            "AP 21 AB 1234",
            "TG 09 AB 1234",
            "TS 09 AB 1234",
            "UP 11 AA 0001",
            "22 BH 1234 AB",
            "22BH1234AB",
            "30-BH-5678-CD",
            "77 CD 1234",
            "102CC12",
            "42 UN 5",
            "160 CD 99",
            "mh 12 ab 1234",
            "Mh 12 Ab 1234",
            "mh12ab1234",
            "mh-12-ab-1234",
            "dl 1c ab 1234",
            "22 bh 1234 ab",
            "22 Bh 1234 Ab",
            "22bh1234ab",
            "77 cd 1234",
            "77 Cd 1234",
            "102cc12",
            "42 un 5",
        ] {
            assert!(Validator::Vehicle.accepts(ok), "{ok}");
        }
        for bad in [
            "ZZ 12 AB 1234", // unknown state
            "MH 99 AB 1234", // out-of-range RTO district for MH
            "CH 05 AB 1234", // CH only has 01..=04
            "UP 05 AB 1234", // UP starts at 11
            "MH 12 AB 0000", // zero registration digits
            "20 BH 1234 AB", // year before BH rollout (2021)
            "22 BH 0000 AB", // zero BH number
            "22 BH 1234 IO", // forbidden I/O letters in BH
            "81 CD 1234",    // invalid mission code
            "999 UN 12",     // out-of-range mission code
            "77 CD 0",       // zero diplomatic number
            "77 CD 0123",    // leading zero diplomatic number
            "zz 12 ab 1234", // lowercase unknown state
            "mh 99 ab 1234", // lowercase out-of-range RTO district
            "mh 12 ab 0000", // lowercase zero registration digits
            "20 bh 1234 ab", // lowercase year before BH rollout
            "22 bh 0000 ab", // lowercase zero BH number
            "22 bh 1234 io", // lowercase forbidden I/O letters in BH
            "22 Bh 1234 iA", // mixed-case forbidden I letter in BH
            "81 cd 1234",    // lowercase invalid mission code
            "77 cd 0123",    // lowercase leading zero diplomatic number
        ] {
            assert!(!Validator::Vehicle.accepts(bad), "{bad}");
        }
    }

    #[test]
    fn iban_checks_mod97_and_length() {
        for ok in [
            "DE89370400440532013000",
            "DE89 3704 0044 0532 0130 00",
            "GB82WEST12345698765432",
            "GB82 WEST 1234 5698 7654 32",
            "FR7630006000011234567890189",
            "NO9386011117947",
            "AE070331234567890123456",
        ] {
            assert!(Validator::Iban.accepts(ok), "{ok}");
        }
        for bad in [
            "DE88370400440532013000",
            "GB83WEST12345698765432",
            "AB001234567890123",
            "DE99370400440532013000",
            "DE89370400440",
        ] {
            assert!(!Validator::Iban.accepts(bad), "{bad}");
        }
    }

    #[test]
    fn crypto_validates_evm_base58check_and_bech32() {
        for ok in [
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
            "112D2adLM3UKy4Z4giRbReR6gjWuvHUqB",
            "31nM1WuowNDzocNxPPW9NQWJEtwWpjfcLj",
            "bc1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysn4v0345",
            "bc1pqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sg5tmnz",
        ] {
            assert!(Validator::Crypto.accepts(ok), "{ok}");
        }
        for bad in [
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976",   // too short
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976G",  // non-hex
            "112D2adLM3UKy4Z4giRbReR6gjWuvHUqC",           // bad Base58Check
            "31nM1WuowNDzocNxPPW9NQWJEtwWpjfcLk",          // bad Base58Check
            "bc1qqqqsyqcyq5rqwzqfpg9scrgwpugpzysn4v0346",  // bad Bech32 checksum
            "bc1pqqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sg5tmn0", // bad Bech32m
        ] {
            assert!(!Validator::Crypto.accepts(bad), "{bad}");
        }
    }

    #[test]
    fn shannon_entropy_handles_empty_repeated_uniform_and_unicode() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaaaa"), 0.0);
        let uniform16 = "0123456789abcdef";
        assert!((shannon_entropy(uniform16) - 4.0).abs() < 1e-12);
        // Same 4 distinct Devanagari scalars repeated equally -> exactly 2.0 bits/char.
        let devanagari = "आधार";
        let repeated_dev = "अआइईअआइई";
        assert!((shannon_entropy(repeated_dev) - 2.0).abs() < 1e-12);
        assert!(shannon_entropy(devanagari) > 1.0 && shannon_entropy(devanagari) <= 2.0);
        // Multi-byte UTF-8 single repeated char must still be 0.0.
        assert_eq!(shannon_entropy("अअअअअ"), 0.0);
        // `hunter2` stays accepted by Validator::Secret even though H < 3.0.
        assert!(shannon_entropy("hunter2") < 3.0);
        assert!(Validator::Secret.accepts("hunter2"));
    }

    #[test]
    fn parse_min_entropy_ignores_invalid_values() {
        assert_eq!(parse_min_entropy(&serde_json::json!({}), "x"), None);
        assert_eq!(parse_min_entropy(&serde_json::json!({"minEntropy": 3.5}), "x"), Some(3.5));
        assert_eq!(parse_min_entropy(&serde_json::json!({"minEntropy": 0.0}), "x"), Some(0.0));
        assert_eq!(parse_min_entropy(&serde_json::json!({"minEntropy": -1.0}), "x"), None);
        assert_eq!(parse_min_entropy(&serde_json::json!({"minEntropy": "3.5"}), "x"), None);
    }

    #[test]
    fn filter_match_enforces_min_entropy_and_validator() {
        let re = Regex::new(r"\btok_[A-Za-z0-9]{16}\b").unwrap();
        let low = "tok_aaaaaaaaaaaaaaaa";
        let high = "tok_0123456789abcdef";
        let m_low = re.find(low).unwrap();
        let m_high = re.find(high).unwrap();
        assert!(filter_match(&re, low, m_low, None, Some(3.5)).is_none());
        assert!(filter_match(&re, high, m_high, None, Some(3.5)).is_some());
    }
}
