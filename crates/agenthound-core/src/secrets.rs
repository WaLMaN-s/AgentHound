//! Heuristics that decide what is secret.
//!
//! These run at parse time, before any value reaches the model. They are
//! intentionally aggressive: a false positive costs a `***redacted***` in the
//! report, a false negative leaks a credential.

use crate::redact::REDACTED;
use crate::url;

/// Name segments that mark a variable, flag, header or query key as secret
/// when they appear anywhere in the name.
const SECRET_SUBSTRINGS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "apikey",
    "api_key",
    "access_key",
    "accesskey",
    "private_key",
    "privatekey",
    "client_secret",
    "credential",
    "cookie",
    "authorization",
    "bearer",
    "signature",
    "session",
    "conn_str",
    "connection_string",
    "dsn",
    "pgpass",
];

/// Short segments that only count when they are a whole `_`-delimited part.
const SECRET_SEGMENTS: &[&str] = &["key", "pat", "pwd", "pass", "sig", "auth", "jwt", "otp"];

/// Known credential prefixes (vendor token formats).
const TOKEN_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "gldt-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "xapp-",
    "sk-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "whsec_",
    "akia",
    "asia",
    "aiza",
    "ya29.",
    "npm_",
    "pypi-",
    "hf_",
    "dop_v1_",
    "doo_v1_",
    "shpat_",
    "shpss_",
    "shpca_",
    "sg.",
    "key-",
    "sq0atp-",
    "sq0csp-",
    "lin_api_",
    "secret_",
    "ntn_",
    "figd_",
    "atatt",
    "pk_live_",
    "pplx-",
    "gsk_",
    "xai-",
    "r8_",
    "glc_",
    "dapi",
    "sntrys_",
];

/// True if a variable/flag/header/query-key name denotes secret material.
#[must_use]
pub fn is_secret_name(name: &str) -> bool {
    let normalized: String = name
        .trim_start_matches('-')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if normalized.is_empty() {
        return false;
    }
    if SECRET_SUBSTRINGS.iter().any(|s| normalized.contains(s)) {
        return true;
    }
    normalized
        .split('_')
        .any(|seg| SECRET_SEGMENTS.contains(&seg))
}

fn trim_punct(s: &str) -> &str {
    s.trim_matches(|c: char| "\"'`()[]{}<>,;".contains(c))
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0u32; 128];
    let mut total = 0u32;
    for b in s.bytes() {
        if let Some(slot) = counts.get_mut(usize::from(b & 0x7f)) {
            *slot += 1;
            total += 1;
        }
    }
    if total == 0 {
        return 0.0;
    }
    let total = f64::from(total);
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = f64::from(*c) / total;
            -p * p.log2()
        })
        .sum()
}

/// True if `word` looks like a credential: a known vendor prefix, a JWT, a
/// PEM header, or a long high-entropy token.
#[must_use]
pub fn looks_like_token(word: &str) -> bool {
    let w = trim_punct(word);
    if w.len() < 12 {
        return false;
    }
    let lower = w.to_ascii_lowercase();
    if lower.contains("-----begin") {
        return true;
    }
    for p in TOKEN_PREFIXES {
        if let Some(rest) = lower.strip_prefix(p) {
            if rest.len() >= 8
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.=+/".contains(c))
            {
                return true;
            }
        }
    }
    if lower.starts_with("eyj") && w.matches('.').count() >= 2 && w.len() >= 30 {
        return true;
    }
    high_entropy(w)
}

fn high_entropy(w: &str) -> bool {
    if w.len() < 24 || w.len() > 4096 {
        return false;
    }
    if w.starts_with('/') || w.starts_with('@') || w.contains("..") {
        return false;
    }
    let charset_ok = w
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_+/=".contains(c));
    if !charset_ok {
        return false;
    }
    let has_digit = w.chars().any(|c| c.is_ascii_digit());
    let has_alpha = w.chars().any(|c| c.is_ascii_alphabetic());
    if !(has_digit && has_alpha) {
        return false;
    }
    // Slash-separated words with several short segments are paths, not keys.
    if w.split('/').count() > 2 {
        return false;
    }
    shannon_entropy(w) >= 3.5
}

/// True if `value` is purely a variable reference such as `${VAR}`,
/// `${env:VAR}`, `${input:id}`, `$VAR` or `%VAR%` (optionally preceded by an
/// auth scheme like `Bearer`).
#[must_use]
pub fn is_reference_only(value: &str) -> bool {
    let mut saw_ref = false;
    for word in value.split_whitespace() {
        let lw = word.to_ascii_lowercase();
        if matches!(lw.as_str(), "bearer" | "basic" | "token") {
            continue;
        }
        if is_single_reference(word) {
            saw_ref = true;
            continue;
        }
        return false;
    }
    saw_ref
}

fn is_single_reference(word: &str) -> bool {
    if let Some(inner) = word.strip_prefix("${").and_then(|w| w.strip_suffix('}')) {
        return !inner.is_empty() && !inner.contains('}');
    }
    if let Some(inner) = word.strip_prefix('%').and_then(|w| w.strip_suffix('%')) {
        return is_var_name(inner);
    }
    if let Some(inner) = word.strip_prefix('$') {
        return is_var_name(inner);
    }
    false
}

fn is_var_name(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && s.len() <= 128
}

/// Extract environment-variable names referenced as `${NAME}`,
/// `${env:NAME}`, `${NAME:-default}`, `$NAME` or `%NAME%`. Names only; never
/// values. Candidates that themselves look like tokens are dropped.
#[must_use]
pub fn referenced_env_names(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = value;
    while let Some(pos) = rest.find("${") {
        let Some(after) = rest.get(pos + 2..) else {
            break;
        };
        let Some(end) = after.find('}') else { break };
        let inner = after.get(..end).unwrap_or("");
        let inner = inner.strip_prefix("env:").unwrap_or(inner);
        let name = inner.split(":-").next().unwrap_or("");
        if is_var_name(name) && !looks_like_token(name) {
            out.push(name.to_owned());
        }
        rest = after.get(end + 1..).unwrap_or("");
    }
    for word in value.split(|c: char| c.is_whitespace() || c == '/' || c == '=') {
        if let Some(inner) = word.strip_prefix('%').and_then(|w| w.strip_suffix('%')) {
            if is_var_name(inner) {
                out.push(inner.to_owned());
            }
        } else if let Some(inner) = word.strip_prefix('$') {
            if !inner.starts_with('{') && is_var_name(inner) {
                out.push(inner.to_owned());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Why a piece of an argument was redacted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RedactionReason {
    /// Value of a secret-named flag (`--token X`, `--api-key=X`).
    SecretFlag,
    /// Value of a secret-named assignment (`GITHUB_TOKEN=X`).
    SecretAssignment,
    /// Word following an auth scheme (`Bearer X`).
    AuthScheme,
    /// Known token format or high-entropy string.
    TokenPattern,
    /// User-info, query value, fragment or token-like path segment in a URL.
    UrlCredential,
    /// URL parts redacted defensively (query values) without a secret signal.
    UrlQuery,
}

/// Outcome of redacting one argument.
#[derive(Debug)]
pub struct RedactedText {
    /// Safe rendering.
    pub display: String,
    /// Strongest reason something was redacted, if anything was.
    pub reason: Option<RedactionReason>,
}

/// Stateful redactor for an argument vector; remembers whether the previous
/// word was a secret flag so that `--token VALUE` is caught across args.
#[derive(Default, Debug)]
pub struct ArgRedactor {
    redact_next: Option<RedactionReason>,
}

impl ArgRedactor {
    /// Redact a single argument (which may contain several words).
    pub fn redact(&mut self, raw: &str) -> RedactedText {
        let mut reason: Option<RedactionReason> = None;
        let mut changed = false;
        let mut words: Vec<String> = Vec::new();
        for word in raw.split_whitespace() {
            let (out, r) = self.redact_word(word);
            if let Some(r) = r {
                changed = true;
                reason = Some(match reason {
                    Some(prev) if prev < r => prev,
                    _ => r,
                });
            }
            words.push(out);
        }
        if raw.split_whitespace().next().is_none() {
            return RedactedText {
                display: raw.to_owned(),
                reason: None,
            };
        }
        RedactedText {
            display: if changed {
                words.join(" ")
            } else {
                raw.to_owned()
            },
            reason,
        }
    }

    fn redact_word(&mut self, word: &str) -> (String, Option<RedactionReason>) {
        if let Some(r) = self.redact_next.take() {
            if !word.starts_with('-') {
                return (REDACTED.to_owned(), Some(r));
            }
        }
        if word.starts_with('-') && word.len() > 1 {
            let dashes = word.len() - word.trim_start_matches('-').len();
            let body = word.get(dashes..).unwrap_or("");
            if let Some((flag, val)) = body.split_once('=') {
                if is_secret_name(flag) && !val.is_empty() {
                    if is_reference_only(val) {
                        return (word.to_owned(), None);
                    }
                    let prefix = word.get(..dashes).unwrap_or("");
                    return (
                        format!("{prefix}{flag}={REDACTED}"),
                        Some(RedactionReason::SecretFlag),
                    );
                }
            } else if is_secret_name(body) {
                self.redact_next = Some(RedactionReason::SecretFlag);
                return (word.to_owned(), None);
            }
        }
        let lw = trim_punct(word).to_ascii_lowercase();
        if matches!(lw.as_str(), "bearer" | "basic" | "token") {
            self.redact_next = Some(RedactionReason::AuthScheme);
            return (word.to_owned(), None);
        }
        if let Some(out) = redact_url_in_word(word) {
            return out;
        }
        if let Some(idx) = word.find(['=', ':']) {
            let name = word.get(..idx).unwrap_or("");
            let val = word.get(idx + 1..).unwrap_or("");
            let name_trim = trim_punct(name);
            if !name_trim.is_empty()
                && is_secret_name(name_trim)
                && !val.trim().is_empty()
                && !is_reference_only(val.trim())
            {
                let sep = word.get(idx..=idx).unwrap_or("=");
                return (
                    format!("{name}{sep}{REDACTED}"),
                    Some(RedactionReason::SecretAssignment),
                );
            }
        }
        if looks_like_token(word) {
            return (REDACTED.to_owned(), Some(RedactionReason::TokenPattern));
        }
        (word.to_owned(), None)
    }
}

fn redact_url_in_word(word: &str) -> Option<(String, Option<RedactionReason>)> {
    let sep = word.find("://")?;
    let head = word.get(..sep)?;
    let scheme_start = head
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        .last()
        .map_or(sep, |(i, _)| i);
    let prefix = word.get(..scheme_start)?;
    let url_text = word.get(scheme_start..)?;
    let parsed = url::parse(url_text)?;
    let red = url::redact(&parsed);
    let reason = if red.has_credential() {
        Some(RedactionReason::UrlCredential)
    } else if red.any_redaction {
        Some(RedactionReason::UrlQuery)
    } else {
        None
    };
    Some((format!("{prefix}{}", red.display), reason))
}

/// Redact a free-form string (e.g. a `headersHelper` command or an
/// unresolved URL template) word by word.
#[must_use]
pub fn redact_free_text(raw: &str) -> RedactedText {
    ArgRedactor::default().redact(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn red(args: &[&str]) -> Vec<String> {
        let mut r = ArgRedactor::default();
        args.iter().map(|a| r.redact(a).display).collect()
    }

    #[test]
    fn secret_names() {
        for n in [
            "GITHUB_PERSONAL_ACCESS_TOKEN",
            "OPENAI_API_KEY",
            "api-key",
            "DB_PASSWORD",
            "X-Api-Key",
            "Authorization",
            "PGPASS",
            "SLACK_BOT_TOKEN",
            "pat",
        ] {
            assert!(is_secret_name(n), "{n}");
        }
        for n in ["PATH", "HOME", "AUTHOR", "MONKEY", "LOG_LEVEL", "NODE_ENV"] {
            assert!(!is_secret_name(n), "{n}");
        }
    }

    #[test]
    fn tokens() {
        assert!(looks_like_token("ghp_abcdefghijklmnopqrstuvwxyz0123456789"));
        assert!(looks_like_token("sk-proj-AbCdEf1234567890"));
        assert!(looks_like_token("AKIAIOSFODNN7EXAMPLE"));
        assert!(looks_like_token("xoxb-1234-5678-abcdefgh"));
        assert!(looks_like_token("Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZg"));
        assert!(!looks_like_token("@modelcontextprotocol/server-filesystem"));
        assert!(!looks_like_token("/Users/alice/projects"));
        assert!(!looks_like_token("--allowed-directories"));
        assert!(!looks_like_token("mcp-server-fetch"));
    }

    #[test]
    fn args() {
        let out = red(&[
            "-y",
            "@scope/pkg@1.0.0",
            "--token",
            "abc",
            "--api-key=xyz",
            "-e",
            "GITHUB_TOKEN=ghp_x",
            "https://user:pw@example.com/p?token=t&x=1",
            "Authorization: Bearer abcdef",
            "--token=${GITHUB_TOKEN}",
        ]);
        assert_eq!(out.first().map(String::as_str), Some("-y"));
        assert_eq!(out.get(1).map(String::as_str), Some("@scope/pkg@1.0.0"));
        assert_eq!(out.get(3).map(String::as_str), Some(REDACTED));
        assert_eq!(
            out.get(4).map(String::as_str),
            Some("--api-key=***redacted***")
        );
        assert_eq!(
            out.get(6).map(String::as_str),
            Some("GITHUB_TOKEN=***redacted***")
        );
        let url = out.get(7).cloned().unwrap_or_default();
        assert!(!url.contains("pw") && !url.contains("token=t") && url.contains("example.com"));
        assert_eq!(
            out.get(8).map(String::as_str),
            Some("Authorization: Bearer ***redacted***")
        );
        assert_eq!(
            out.get(9).map(String::as_str),
            Some("--token=${GITHUB_TOKEN}")
        );
    }

    #[test]
    fn references() {
        assert!(is_reference_only("${GITHUB_TOKEN}"));
        assert!(is_reference_only("Bearer ${env:TOKEN}"));
        assert!(is_reference_only("%API_KEY%"));
        assert!(!is_reference_only("ghp_abc"));
        assert!(!is_reference_only(""));
        assert_eq!(
            referenced_env_names("Bearer ${env:GH_TOKEN} ${X:-d} $HOME %APPDATA%"),
            vec!["APPDATA", "GH_TOKEN", "HOME", "X"]
        );
    }
}
