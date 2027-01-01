//! High-confidence outbound secret detection (Phase 1 DLP).
//!
//! Rules deliberately favour precision over recall: blocking a legitimate
//! request is annoying, but leaking a live credential is worse. Every rule is
//! documented here and covered by unit tests, so the set stays auditable.

/// Names of secret rules matched in `bytes`, in deterministic rule order.
pub fn scan_secrets(bytes: &[u8]) -> Vec<&'static str> {
    let mut found: Vec<&'static str> = Vec::new();
    let mut push = |rule: &'static str| {
        if !found.contains(&rule) {
            found.push(rule);
        }
    };

    if contains_private_key_block(bytes) {
        push("private-key");
    }
    if find_token(bytes, b"sk-", 24, is_url_safe) {
        push("openai-anthropic-key");
    }
    if find_token(bytes, b"AKIA", 16, |b| {
        b.is_ascii_uppercase() || b.is_ascii_digit()
    }) || find_token(bytes, b"ASIA", 16, |b| {
        b.is_ascii_uppercase() || b.is_ascii_digit()
    }) {
        push("aws-access-key-id");
    }
    if ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
        .iter()
        .any(|p| find_token(bytes, p.as_bytes(), 30, is_alnum))
        || find_token(bytes, b"github_pat_", 30, is_url_safe)
    {
        push("github-token");
    }
    if ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"]
        .iter()
        .any(|p| {
            find_token(bytes, p.as_bytes(), 10, |b| {
                b.is_ascii_alphanumeric() || b == b'-'
            })
        })
    {
        push("slack-token");
    }
    if find_token(bytes, b"AIza", 30, is_url_safe) {
        push("google-api-key");
    }
    if find_token(bytes, b"sk_live_", 16, is_alnum) {
        push("stripe-secret-key");
    }

    found
}

fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn is_url_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Find `prefix` followed by at least `min_tail` characters accepted by
/// `is_tail`. The prefix must not be preceded by an identifier character,
/// which avoids false positives such as `task-...` matching `sk-...`.
fn find_token(bytes: &[u8], prefix: &[u8], min_tail: usize, is_tail: impl Fn(u8) -> bool) -> bool {
    if prefix.is_empty() || bytes.len() < prefix.len() + min_tail {
        return false;
    }
    let mut i = 0;
    while i + prefix.len() <= bytes.len() {
        if &bytes[i..i + prefix.len()] == prefix {
            let left_ok = i == 0 || {
                let prev = bytes[i - 1];
                !(prev.is_ascii_alphanumeric() || prev == b'_')
            };
            if left_ok {
                let tail = &bytes[i + prefix.len()..];
                let run = tail.iter().take_while(|&&b| is_tail(b)).count();
                if run >= min_tail {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn contains_private_key_block(bytes: &[u8]) -> bool {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const END: &[u8] = b"PRIVATE KEY-----";
    let mut offset = 0;
    while let Some(pos) = find_subslice(&bytes[offset..], BEGIN) {
        let start = offset + pos;
        let window_end = (start + 80).min(bytes.len());
        if find_subslice(&bytes[start..window_end], END).is_some() {
            return true;
        }
        offset = start + BEGIN.len();
    }
    false
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_high_confidence_secret_patterns() {
        let cases: &[(&[u8], &str)] = &[
            (
                b"Authorization: Bearer sk-proj-abcdefghijklmnopqrstuvwxyz0123456789",
                "openai-anthropic-key",
            ),
            (b"key=AKIAIOSFODNN7EXAMPLE", "aws-access-key-id"),
            (
                b"token ghp_abcdefghijklmnopqrstuvwxyz0123456789",
                "github-token",
            ),
            (
                b"github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz",
                "github-token",
            ),
            (b"xoxb-1234567890-abcdefghijkl", "slack-token"),
            (b"AIzaSyA1234567890abcdefghijklmnopqrstuv", "google-api-key"),
            (b"sk_live_0123456789abcdef", "stripe-secret-key"),
            (b"-----BEGIN RSA PRIVATE KEY-----\nMIIE...", "private-key"),
            (b"-----BEGIN OPENSSH PRIVATE KEY-----", "private-key"),
        ];
        for (input, expected) in cases {
            let found = scan_secrets(input);
            assert!(
                found.contains(expected),
                "expected {expected} in {found:?} for {:?}",
                String::from_utf8_lossy(input)
            );
        }
    }

    #[test]
    fn ignores_benign_lookalikes() {
        let cases: &[&[u8]] = &[
            b"task-abcdefghijklmnopqrstuvwxyz0123456789",
            b"risk-management-framework-documentation",
            b"sk-short",
            b"AKIA123",
            b"ghp_short",
            b"-----BEGIN CERTIFICATE-----",
            b"-----BEGIN PUBLIC KEY-----",
            b"nothing to see here",
        ];
        for input in cases {
            let found = scan_secrets(input);
            assert!(
                found.is_empty(),
                "unexpected {found:?} for {:?}",
                String::from_utf8_lossy(input)
            );
        }
    }

    #[test]
    fn handles_binary_payloads_without_panicking() {
        let bytes: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        let _ = scan_secrets(&bytes);
    }
}
