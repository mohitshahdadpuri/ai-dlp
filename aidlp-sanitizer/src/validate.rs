//! Checks for regex candidates. Separators affect neither the checksum nor the
//! identifier length, and the caller keeps the original span for policy.

#[derive(Clone, Copy)]
pub(crate) enum Validator {
    Verhoeff,
    Luhn,
    Imei,
    Gstin,
    Pan,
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
            Self::Secret => unreachable!("checked above"),
        }
    }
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
        && value.iter().rev().enumerate().fold(0, |check, (i, digit)| {
            MULTIPLY[check][PERMUTE[i % 8][usize::from(digit - b'0')]]
        }) == 0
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
}
