//! Secret redaction for machine-originated text.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

/// Placeholder written over detected secrets.
pub const PLACEHOLDER: &str = "[REDACTED]";

const SPECS: &[(&str, &str)] = &[
    (
        r"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        PLACEHOLDER,
    ),
    (
        r"(?i)\b(authorization)\s*[:=]\s*(?:bearer\s+)?[A-Za-z0-9._~+/=-]{12,}",
        "$1: [REDACTED]",
    ),
    (
        r#"(?i)\b(api[_-]?key|secret|token|password|passwd|client[_-]?secret)\b(\s*[:=]\s*)['"]?[^\s'"]{6,}['"]?"#,
        "$1$2[REDACTED]",
    ),
    (r"\bsk-[A-Za-z0-9_-]{20,}\b", PLACEHOLDER),
    (r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", PLACEHOLDER),
    (r"\bAKIA[0-9A-Z]{16}\b", PLACEHOLDER),
    (r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", PLACEHOLDER),
    (r"(?i)\b(https?://[^\s:/@]+:)[^\s@/]+@", "$1[REDACTED]@"),
];

fn patterns() -> &'static Vec<(Regex, &'static str)> {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        SPECS
            .iter()
            .filter_map(|(pattern, replacement)| {
                Regex::new(pattern).ok().map(|regex| (regex, *replacement))
            })
            .collect()
    })
}

/// Redact secrets in a string.
pub fn redact_text(input: &str) -> String {
    let mut text = input.to_owned();
    for (pattern, replacement) in patterns() {
        text = pattern.replace_all(&text, *replacement).into_owned();
    }
    text
}

/// Recursively redact all strings in a JSON value.
pub fn redact_value(value: &mut Value) {
    match value {
        Value::String(text) => *text = redact_text(text),
        Value::Array(items) => items.iter_mut().for_each(redact_value),
        Value::Object(map) => map.values_mut().for_each(redact_value),
        _ => {}
    }
}

/// Truncate every string to `max_bytes`, on a character boundary.
pub fn cap_strings(value: &mut Value, max_bytes: usize) {
    match value {
        Value::String(text) => {
            if text.len() > max_bytes {
                let mut cut = max_bytes;
                while cut > 0 && !text.is_char_boundary(cut) {
                    cut -= 1;
                }
                text.truncate(cut);
                text.push_str("\n[truncated]");
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                cap_strings(item, max_bytes);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                cap_strings(item, max_bytes);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_common_credentials() {
        let text = redact_text(
            "OPENAI=sk-abcdefghijklmnopqrstuvwxyz123456\nAuthorization: Bearer abcdefghijklmnop",
        );
        assert!(!text.contains("sk-abcdefghijklmnopqrstuvwxyz123456"));
        assert!(!text.contains("abcdefghijklmnop"));
        assert!(text.contains(PLACEHOLDER));
    }

    #[test]
    fn masks_private_keys() {
        let text = redact_text(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
        );
        assert_eq!(text, PLACEHOLDER);
    }

    #[test]
    fn value_walk_redacts_nested_strings() {
        let mut value =
            serde_json::json!({"nested": [{"token": "sk-abcdefghijklmnopqrstuvwxyz123456"}]});
        redact_value(&mut value);
        assert!(!value
            .to_string()
            .contains("sk-abcdefghijklmnopqrstuvwxyz123456"));
    }
}
