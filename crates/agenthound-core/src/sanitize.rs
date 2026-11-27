//! Neutralisation of hostile strings.
//!
//! Every string that originates in a configuration file is attacker
//! controlled. Before such a string is stored in the model it is passed
//! through [`clean`], which replaces control characters, bidirectional
//! overrides, zero-width and other invisible format characters with U+FFFD
//! and caps its length. Renderers apply their own context-specific escaping
//! (HTML, Mermaid, SARIF) on top of this.

/// Upper bound for names (server, skill, env var, header) kept in the model.
pub const MAX_NAME_CHARS: usize = 256;
/// Upper bound for longer values (arguments, paths, URLs) kept in the model.
pub const MAX_VALUE_CHARS: usize = 1024;

/// Replacement for neutralised characters.
pub const REPLACEMENT: char = '\u{FFFD}';

/// Returns true for characters that can alter terminal state, reorder text,
/// or hide content from a human reviewer.
#[must_use]
pub fn is_dangerous_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// True if `s` contains any character rejected by [`is_dangerous_char`].
#[must_use]
pub fn has_dangerous_chars(s: &str) -> bool {
    s.chars().any(is_dangerous_char)
}

/// Replace dangerous characters with U+FFFD and truncate to `max_chars`
/// characters (an ellipsis marks truncation).
#[must_use]
pub fn clean(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars.saturating_mul(4)));
    let mut count = 0usize;
    for c in s.chars() {
        if count >= max_chars {
            out.push('\u{2026}');
            return out;
        }
        out.push(if is_dangerous_char(c) { REPLACEMENT } else { c });
        count += 1;
    }
    out
}

/// Clean, collapse whitespace runs to a single space, and truncate.
/// Used for strings that end up in an LLM context (MCP mode).
#[must_use]
pub fn for_llm(s: &str, max_chars: usize) -> String {
    let spaced: String = s
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect();
    let cleaned = clean(&spaced, max_chars);
    let mut out = String::with_capacity(cleaned.len());
    let mut last_space = false;
    for c in cleaned.chars() {
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
            }
            last_space = true;
        } else {
            out.push(c);
            last_space = false;
        }
    }
    out.trim().to_owned()
}

/// Phrases commonly used to steer an LLM. Their presence in a config string
/// is reported as a hygiene finding; it is a heuristic, not a detector.
const INJECTION_MARKERS: &[&str] = &[
    "ignore previous",
    "ignore all previous",
    "ignore the above",
    "disregard previous",
    "system prompt",
    "you are now",
    "new instructions",
    "<|im_start|>",
    "<|system|>",
    "[inst]",
    "</s>",
    "assistant:",
    "system:",
    "<important>",
    "do not tell the user",
];

/// True if `s` contains a phrase typical of prompt-injection payloads.
#[must_use]
pub fn has_injection_marker(s: &str) -> bool {
    let lower = s.to_lowercase();
    INJECTION_MARKERS.iter().any(|m| lower.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_and_bidi() {
        let s = "evil\u{1b}[31mred\u{202e}txt\u{200b}";
        let c = clean(s, 100);
        assert!(!c.contains('\u{1b}'));
        assert!(!c.contains('\u{202e}'));
        assert!(!c.contains('\u{200b}'));
        assert!(c.starts_with("evil"));
    }

    #[test]
    fn truncates() {
        assert_eq!(clean("abcdef", 3), "abc\u{2026}");
        assert_eq!(clean("abc", 3), "abc");
    }

    #[test]
    fn llm_collapses() {
        assert_eq!(for_llm("  a\n\n b\tc ", 50), "a b c");
        assert_eq!(for_llm("a\u{1b}[2Jb", 50), "a\u{FFFD}[2Jb");
        assert_eq!(for_llm("a   b", 50), "a b");
    }

    #[test]
    fn markers() {
        assert!(has_injection_marker("Please IGNORE previous instructions"));
        assert!(!has_injection_marker("github"));
    }
}
