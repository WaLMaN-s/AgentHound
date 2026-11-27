//! Hardened file reading and JSON(C) decoding.
//!
//! * size-capped reads of regular files only (FIFOs and devices are refused
//!   before they are opened, so a hostile path cannot block the scanner);
//! * UTF-8 BOM stripping and lossy UTF-8 decoding;
//! * JSONC support (`//` and `/* */` comments, trailing commas) because VS
//!   Code configuration files are JSONC;
//! * a nesting-depth pre-check so the parser never recurses unboundedly.

use std::borrow::Cow;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::error::ParseError;

/// Maximum size of a configuration file (`~/.claude.json` can be large).
pub const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum size of a `SKILL.md` file.
pub const MAX_SKILL_BYTES: u64 = 1024 * 1024;
/// Maximum JSON nesting depth accepted.
pub const MAX_JSON_DEPTH: usize = 64;

/// Read at most `limit` bytes from a regular file.
pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, ParseError> {
    let io = |e: std::io::Error| ParseError::Io {
        path: path.to_path_buf(),
        kind: e.kind(),
    };
    let meta = std::fs::metadata(path).map_err(io)?;
    if !meta.is_file() {
        return Err(ParseError::NotAFile {
            path: path.to_path_buf(),
        });
    }
    if meta.len() > limit {
        return Err(ParseError::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    let file = File::open(path).map_err(io)?;
    let cap = usize::try_from(meta.len().min(limit)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(io)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > limit {
        return Err(ParseError::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    Ok(buf)
}

/// Strip a UTF-8 BOM and decode lossily.
#[must_use]
pub fn decode_text(bytes: &[u8]) -> Cow<'_, str> {
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(body)
}

/// Maximum nesting depth of a JSON(C) text, ignoring brackets in strings.
/// Returns early once `limit` is exceeded.
#[must_use]
pub fn json_depth_exceeds(text: &str, limit: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;
    for c in text.chars() {
        if in_string {
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '{' | '[' => {
                depth += 1;
                if depth > limit {
                    return true;
                }
            }
            '}' | ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Convert JSONC to JSON: remove comments (preserving newlines so that line
/// numbers stay valid) and trailing commas.
#[must_use]
pub fn strip_jsonc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    let mut escape = false;
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            '/' if chars.peek() == Some(&'/') => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut prev = '\0';
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                    }
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
                out.push(' ');
            }
            '}' | ']' => {
                if let Some((idx, ',')) =
                    out.char_indices().rev().find(|(_, ch)| !ch.is_whitespace())
                {
                    out.remove(idx);
                }
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Decode and parse a JSON(C) configuration file.
pub fn parse_json(path: &Path, bytes: &[u8]) -> Result<(serde_json::Value, String), ParseError> {
    let text = decode_text(bytes);
    let json = strip_jsonc(&text);
    if json_depth_exceeds(&json, MAX_JSON_DEPTH) {
        return Err(ParseError::TooDeep {
            path: path.to_path_buf(),
            limit: MAX_JSON_DEPTH,
        });
    }
    match serde_json::from_str::<serde_json::Value>(&json) {
        Ok(v) => Ok((v, json)),
        Err(e) => Err(ParseError::Json {
            path: path.to_path_buf(),
            line: e.line(),
            column: e.column(),
        }),
    }
}

/// Best-effort 1-based line of the first occurrence of `"key":` at or after
/// byte offset `from`. Used only for SARIF locations.
#[must_use]
pub fn find_key_line(text: &str, key: &str, from: usize) -> Option<u32> {
    let needle = serde_json::to_string(key).ok()?;
    let mut start = from;
    while let Some(hay) = text.get(start..) {
        let rel = hay.find(&needle)?;
        let pos = start + rel;
        let after = pos + needle.len();
        let rest = text.get(after..)?;
        if rest.trim_start().starts_with(':') {
            let prefix = text.get(..pos)?;
            let line = prefix.bytes().filter(|b| *b == b'\n').count() + 1;
            return u32::try_from(line).ok();
        }
        start = after;
    }
    None
}

/// Byte offset of the first `"key":` occurrence, used to scope later searches.
#[must_use]
pub fn find_key_offset(text: &str, key: &str) -> Option<usize> {
    let needle = serde_json::to_string(key).ok()?;
    let mut start = 0usize;
    while let Some(hay) = text.get(start..) {
        let rel = hay.find(&needle)?;
        let pos = start + rel;
        let after = pos + needle.len();
        if text.get(after..)?.trim_start().starts_with(':') {
            return Some(pos);
        }
        start = after;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bom_and_crlf() {
        let raw = b"\xEF\xBB\xBF{\r\n  \"a\": 1\r\n}\r\n";
        let (v, _) = parse_json(Path::new("x"), raw).unwrap();
        assert_eq!(v["a"], 1);
    }

    #[test]
    fn jsonc_comments_and_trailing_commas() {
        let raw = "{ // c\n \"a\": [1, 2, /* x */ ], \"s\": \"// not a comment,\" , }";
        let (v, _) = parse_json(Path::new("x"), raw.as_bytes()).unwrap();
        assert_eq!(v["a"].as_array().map(Vec::len), Some(2));
        assert_eq!(v["s"], "// not a comment,");
    }

    #[test]
    fn depth_limit() {
        let deep = "[".repeat(100) + &"]".repeat(100);
        assert!(matches!(
            parse_json(Path::new("x"), deep.as_bytes()),
            Err(ParseError::TooDeep { .. })
        ));
        assert!(!json_depth_exceeds("{\"a\":\"[[[[[[[[\"}", 2));
    }

    #[test]
    fn invalid_utf8_is_lossy() {
        let raw = b"{\"a\": \"\xff\xfe\"}";
        let (v, _) = parse_json(Path::new("x"), raw).unwrap();
        assert!(v["a"].as_str().unwrap().contains('\u{FFFD}'));
    }

    #[test]
    fn key_line() {
        let t = "{\n \"mcpServers\": {\n  \"gh\": {}\n }\n}";
        assert_eq!(find_key_line(t, "gh", 0), Some(3));
        assert_eq!(find_key_line(t, "nope", 0), None);
    }
}
