//! Minimal, allocation-light URL splitter.
//!
//! Only what the analysis needs: scheme, user-info presence, host, port,
//! path, query and fragment. Authority parsing follows the WHATWG rules that
//! matter for host matching: the authority ends at the first `/`, `?`, `#`
//! or `\`, and user-info is everything before the *last* `@`.

use crate::redact::REDACTED;
use crate::secrets::{is_secret_name, looks_like_token};

/// Borrowed URL components.
#[derive(Debug, Clone)]
pub struct ParsedUrl<'a> {
    /// Lower-cased scheme.
    pub scheme: String,
    /// Raw user-info, if present.
    pub userinfo: Option<&'a str>,
    /// Lower-cased host without brackets or trailing dot.
    pub host: String,
    /// Whether the host was an IPv6 literal.
    pub ipv6: bool,
    /// Port, if present and numeric.
    pub port: Option<u16>,
    /// Path (may be empty).
    pub path: &'a str,
    /// Query without `?`.
    pub query: Option<&'a str>,
    /// Fragment without `#`.
    pub fragment: Option<&'a str>,
}

/// Parse `s` as an absolute URL with an authority. Returns `None` for
/// anything else (including unresolved `${VAR}` templates).
#[must_use]
pub fn parse(s: &str) -> Option<ParsedUrl<'_>> {
    let s = s.trim();
    let (scheme, rest) = s.split_once("://")?;
    let mut sc = scheme.chars();
    if !matches!(sc.next(), Some(c) if c.is_ascii_alphabetic())
        || !sc.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let auth_end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let authority = rest.get(..auth_end)?;
    let tail = rest.get(auth_end..)?;
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(i) => (Some(authority.get(..i)?), authority.get(i + 1..)?),
        None => (None, authority),
    };
    let (host, port_str, ipv6) = if let Some(after) = hostport.strip_prefix('[') {
        let close = after.find(']')?;
        let h = after.get(..close)?;
        let rem = after.get(close + 1..)?;
        (h, rem.strip_prefix(':'), true)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p), false),
            None => (hostport, None, false),
        }
    };
    if host.is_empty() || host.contains("${") {
        return None;
    }
    let port = match port_str {
        Some("") | None => None,
        Some(p) => Some(p.parse::<u16>().ok()?),
    };
    let (before_frag, fragment) = match tail.split_once('#') {
        Some((a, f)) => (a, Some(f)),
        None => (tail, None),
    };
    let (path, query) = match before_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (before_frag, None),
    };
    Some(ParsedUrl {
        scheme: scheme.to_ascii_lowercase(),
        userinfo,
        host: host.trim_end_matches('.').to_ascii_lowercase(),
        ipv6,
        port,
        path,
        query,
        fragment,
    })
}

/// A URL rendered with all credential-bearing parts removed.
#[derive(Debug, Clone)]
pub struct RedactedUrl {
    /// Safe display form.
    pub display: String,
    /// User-info was present (always treated as a credential).
    pub userinfo: bool,
    /// A query key or value looked secret.
    pub secret_query: bool,
    /// A path segment looked like a token.
    pub secret_path: bool,
    /// Anything at all was redacted (query values are always redacted).
    pub any_redaction: bool,
}

impl RedactedUrl {
    /// True if the URL embedded something that is very likely a credential.
    #[must_use]
    pub fn has_credential(&self) -> bool {
        self.userinfo || self.secret_query || self.secret_path
    }
}

/// Render `u` without user-info, query values, fragment, or token-looking
/// path segments.
#[must_use]
pub fn redact(u: &ParsedUrl<'_>) -> RedactedUrl {
    let mut display = format!("{}://", u.scheme);
    let mut any = false;
    let userinfo = u.userinfo.is_some();
    if userinfo {
        display.push_str(REDACTED);
        display.push('@');
        any = true;
    }
    if u.ipv6 {
        display.push('[');
        display.push_str(&u.host);
        display.push(']');
    } else {
        display.push_str(&u.host);
    }
    if let Some(p) = u.port {
        display.push(':');
        display.push_str(&p.to_string());
    }
    let mut secret_path = false;
    let segments: Vec<String> = u
        .path
        .split('/')
        .map(|seg| {
            if looks_like_token(seg) {
                secret_path = true;
                REDACTED.to_owned()
            } else {
                seg.to_owned()
            }
        })
        .collect();
    display.push_str(&segments.join("/"));
    any |= secret_path;
    let mut secret_query = false;
    if let Some(q) = u.query {
        display.push('?');
        let parts: Vec<String> = q
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|pair| match pair.split_once('=') {
                Some((k, v)) => {
                    if is_secret_name(k) || looks_like_token(v) {
                        secret_query = true;
                    }
                    if looks_like_token(k) {
                        secret_query = true;
                        REDACTED.to_owned()
                    } else {
                        format!("{k}={REDACTED}")
                    }
                }
                None => {
                    if looks_like_token(pair) {
                        secret_query = true;
                    }
                    REDACTED.to_owned()
                }
            })
            .collect();
        display.push_str(&parts.join("&"));
        any = true;
    }
    if u.fragment.is_some() {
        display.push('#');
        display.push_str(REDACTED);
        any = true;
    }
    RedactedUrl {
        display,
        userinfo,
        secret_query,
        secret_path,
        any_redaction: any,
    }
}

/// True if `host` is a loopback name or address.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "::1"
        || host
            .strip_prefix("127.")
            .is_some_and(|r| r.split('.').count() == 3)
        || host == "0.0.0.0"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn userinfo_last_at() {
        let u = parse("https://evil.com@github.com/x").unwrap();
        assert_eq!(u.host, "github.com");
        assert!(u.userinfo.is_some());
        let r = redact(&u);
        assert!(!r.display.contains("evil.com"));
        assert!(r.userinfo);
    }

    #[test]
    fn backslash_ends_authority() {
        let u = parse("https://good.com\\@evil.com/").unwrap();
        assert_eq!(u.host, "good.com");
    }

    #[test]
    fn ports_and_ipv6() {
        let u = parse("http://[::1]:8080/mcp").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, Some(8080));
        assert!(is_loopback_host(&u.host));
        assert!(parse("http://h:notaport/").is_none());
        assert!(parse("${BASE}/mcp").is_none());
        assert!(parse("http://${HOST}/mcp").is_none());
    }

    #[test]
    fn query_and_path_redaction() {
        let u =
            parse("https://actions.zapier.com/mcp/sk-ak-0123456789abcdef/sse?api_key=zzz&v=1#frag")
                .unwrap();
        let r = redact(&u);
        assert!(r.secret_path && r.secret_query);
        assert!(!r.display.contains("zzz"));
        assert!(!r.display.contains("0123456789abcdef"));
        assert!(!r.display.contains("frag"));
        assert!(r.display.starts_with("https://actions.zapier.com/mcp/"));
    }
}
