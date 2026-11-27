//! Stable identifiers.

use sha2::{Digest, Sha256};

/// Lower-case hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest.iter() {
        out.push(hex_digit(b >> 4));
        out.push(hex_digit(b & 0x0f));
    }
    out
}

fn hex_digit(n: u8) -> char {
    char::from_digit(u32::from(n), 16).unwrap_or('0')
}

/// Finding identifier: `AH-` followed by the first 16 hex digits of
/// `sha256(rule_id \n sorted(nodes) joined by \n)`.
#[must_use]
pub fn finding_id(rule_id: &str, nodes: &[String]) -> String {
    let mut sorted: Vec<&str> = nodes.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut material = String::from(rule_id);
    for n in sorted {
        material.push('\n');
        material.push_str(n);
    }
    let hex = sha256_hex(material.as_bytes());
    format!("AH-{}", hex.get(..16).unwrap_or(&hex))
}

/// True if `s` is syntactically a finding identifier.
#[must_use]
pub fn is_finding_id(s: &str) -> bool {
    s.len() == 19
        && s.starts_with("AH-")
        && s.bytes()
            .skip(3)
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_independent() {
        let a = finding_id("AP001", &["b".into(), "a".into()]);
        let b = finding_id("AP001", &["a".into(), "b".into()]);
        assert_eq!(a, b);
        assert!(is_finding_id(&a));
        assert_ne!(a, finding_id("AP002", &["a".into(), "b".into()]));
    }

    #[test]
    fn known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
