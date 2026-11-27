//! Capability classification ruleset loader, validator, and matcher.

use std::collections::BTreeSet;
use std::path::Path;

use serde::Deserialize;

use crate::error::RulesError;
use crate::model::{
    Capability, CapabilityMatch, Confidence, ServerConfig, SkillConfig, Transport,
};
use crate::textio;

/// Current rules schema version understood by this build.
pub const RULES_SCHEMA_VERSION: u32 = 1;
/// Embedded default ruleset compiled into the binary.
pub const DEFAULT_RULES_TOML: &str = include_str!("../../../rules/capabilities.toml");
/// Maximum size of a custom `--rules` file (2 MiB).
pub const MAX_RULES_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuleset {
    schema_version: u32,
    #[serde(default)]
    rules: Vec<CapabilityRule>,
}

/// A single capability classification rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRule {
    /// Unique rule identifier (e.g. `CAP-PRIV-FS`).
    pub id: String,
    /// Capability granted when any matcher fires.
    pub capability: Capability,
    /// Confidence of matches from this rule.
    pub confidence: Confidence,
    /// Human-readable description.
    #[serde(default)]
    pub description: String,
    /// Server name patterns (exact or `*` glob, case-insensitive).
    #[serde(default)]
    pub server_names: Vec<String>,
    /// Command basename patterns.
    #[serde(default)]
    pub commands: Vec<String>,
    /// npm / PyPI package name patterns.
    #[serde(default)]
    pub packages: Vec<String>,
    /// Remote URL host patterns (supports `*.domain.com` suffix matching).
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Environment variable name patterns (case-insensitive).
    #[serde(default)]
    pub env_vars: Vec<String>,
    /// Known tool name patterns.
    #[serde(default)]
    pub tool_names: Vec<String>,
}

/// Validated capability classification ruleset.
#[derive(Debug, Clone)]
pub struct Ruleset {
    /// Rules schema version.
    pub schema_version: u32,
    /// Validated rules.
    pub rules: Vec<CapabilityRule>,
}

impl Ruleset {
    /// Load and validate the embedded default ruleset.
    pub fn load_embedded() -> Result<Self, RulesError> {
        Self::from_toml_str(DEFAULT_RULES_TOML)
    }

    /// Load and validate a ruleset from a custom TOML file.
    pub fn load_file(path: &Path) -> Result<Self, RulesError> {
        let bytes = textio::read_bounded(path, MAX_RULES_BYTES).map_err(|e| match e {
            crate::error::ParseError::TooLarge { limit, .. } => RulesError::TooLarge { limit },
            crate::error::ParseError::Io { path, kind } => RulesError::Io { path, kind },
            other => RulesError::Invalid(other.to_string()),
        })?;
        let text = String::from_utf8_lossy(&bytes);
        let clean = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
        Self::from_toml_str(clean)
    }

    /// Parse and validate a ruleset from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self, RulesError> {
        let raw: RawRuleset =
            toml::from_str(input).map_err(|e| RulesError::Toml(e.to_string()))?;
        if raw.schema_version != RULES_SCHEMA_VERSION {
            return Err(RulesError::SchemaVersion {
                found: raw.schema_version,
                expected: RULES_SCHEMA_VERSION,
            });
        }
        if raw.rules.is_empty() {
            return Err(RulesError::Invalid(
                "rules list must contain at least one rule".to_owned(),
            ));
        }
        let mut seen_ids = BTreeSet::new();
        for rule in &raw.rules {
            let id = rule.id.trim();
            if id.is_empty() || id.len() > 64 {
                return Err(RulesError::Invalid(format!(
                    "invalid rule id length: {:?}",
                    rule.id
                )));
            }
            if !seen_ids.insert(id.to_owned()) {
                return Err(RulesError::Invalid(format!("duplicate rule id: {id}")));
            }
            let has_any_matcher = !rule.server_names.is_empty()
                || !rule.commands.is_empty()
                || !rule.packages.is_empty()
                || !rule.hosts.is_empty()
                || !rule.env_vars.is_empty()
                || !rule.tool_names.is_empty();
            if !has_any_matcher {
                return Err(RulesError::Invalid(format!(
                    "rule {id} defines no matchers"
                )));
            }
            for pat in rule
                .server_names
                .iter()
                .chain(&rule.commands)
                .chain(&rule.packages)
                .chain(&rule.hosts)
                .chain(&rule.env_vars)
                .chain(&rule.tool_names)
            {
                if pat.trim().is_empty() || pat.len() > 256 {
                    return Err(RulesError::Invalid(format!(
                        "rule {id} contains an empty or oversized pattern"
                    )));
                }
            }
        }
        Ok(Self {
            schema_version: raw.schema_version,
            rules: raw.rules,
        })
    }

    /// Classify an MCP server against all rules.
    #[must_use]
    pub fn classify_server(&self, server: &ServerConfig) -> Vec<CapabilityMatch> {
        let mut matches = Vec::new();
        for rule in &self.rules {
            if let Some(ev) = match_server_rule(rule, server) {
                matches.push(CapabilityMatch {
                    rule_id: rule.id.clone(),
                    capability: rule.capability,
                    confidence: rule.confidence,
                    evidence: ev,
                });
            }
        }
        matches.sort();
        matches.dedup();
        matches
    }

    /// Classify a skill against all rules (via name and `allowed-tools`).
    #[must_use]
    pub fn classify_skill(&self, skill: &SkillConfig) -> Vec<CapabilityMatch> {
        let mut matches = Vec::new();
        for rule in &self.rules {
            if let Some(ev) = match_skill_rule(rule, skill) {
                matches.push(CapabilityMatch {
                    rule_id: rule.id.clone(),
                    capability: rule.capability,
                    confidence: rule.confidence,
                    evidence: ev,
                });
            }
        }
        matches.sort();
        matches.dedup();
        matches
    }
}

fn match_server_rule(rule: &CapabilityRule, server: &ServerConfig) -> Option<String> {
    for pkg in &server.packages {
        if rule
            .packages
            .iter()
            .any(|p| glob_match_ci(p, &pkg.name))
        {
            return Some(format!("package:{}", pkg.name));
        }
    }
    if let Transport::Stdio {
        command_basename, ..
    } = &server.transport
    {
        if rule
            .commands
            .iter()
            .any(|p| glob_match_ci(p, command_basename))
        {
            return Some(format!("command:{command_basename}"));
        }
    }
    if let Transport::Remote {
        host: Some(host), ..
    } = &server.transport
    {
        if rule.hosts.iter().any(|p| host_match(p, host)) {
            return Some(format!("host:{host}"));
        }
    }
    for env in &server.env_var_names {
        if rule.env_vars.iter().any(|p| glob_match_ci(p, env)) {
            return Some(format!("env:{env}"));
        }
    }
    for tool in &server.known_tools {
        if rule.tool_names.iter().any(|p| glob_match_ci(p, tool)) {
            return Some(format!("tool:{tool}"));
        }
    }
    if rule
        .server_names
        .iter()
        .any(|p| server_name_match(p, &server.name))
    {
        return Some(format!("server_name:{}", server.name));
    }
    None
}

fn match_skill_rule(rule: &CapabilityRule, skill: &SkillConfig) -> Option<String> {
    for tool in &skill.allowed_tools {
        // Claude Code tools may carry arguments like `Bash(git:*)` or `mcp__github__get_issue`.
        let base = tool.split('(').next().unwrap_or(tool).trim();
        if rule.tool_names.iter().any(|p| glob_match_ci(p, base)) {
            return Some(format!("allowed_tool:{base}"));
        }
        if let Some(mcp_rest) = base.strip_prefix("mcp__") {
            let parts: Vec<&str> = mcp_rest.split("__").collect();
            if let Some(srv) = parts.first() {
                if rule
                    .server_names
                    .iter()
                    .any(|p| server_name_match(p, srv))
                {
                    return Some(format!("allowed_tool_mcp_server:{srv}"));
                }
            }
            if let Some(t) = parts.get(1) {
                if rule.tool_names.iter().any(|p| glob_match_ci(p, t)) {
                    return Some(format!("allowed_tool_mcp:{t}"));
                }
            }
        }
    }
    if rule
        .server_names
        .iter()
        .any(|p| server_name_match(p, &skill.name))
    {
        return Some(format!("skill_name:{}", skill.name));
    }
    None
}

/// Match a server name against a rule pattern: exact match, glob match, or
/// token-boundary match (split on `-`, `_`, `.`, `/`, whitespace).
fn server_name_match(pattern: &str, name: &str) -> bool {
    if glob_match_ci(pattern, name) {
        return true;
    }
    if pattern.contains('*') || pattern.contains('?') {
        return false;
    }
    let lp = pattern.to_ascii_lowercase();
    let ln = name.to_ascii_lowercase();
    if ln.split(['-', '_', '.', '/', ' ']).any(|tok| tok == lp) {
        return true;
    }
    // Also match compound names like `my-github-mcp` or `githubEnterprise` on prefix/suffix.
    ln.contains(&format!("-{lp}"))
        || ln.contains(&format!("{lp}-"))
        || ln.contains(&format!("_{lp}"))
        || ln.contains(&format!("{lp}_"))
}

fn host_match(pattern: &str, host: &str) -> bool {
    let lp = pattern.to_ascii_lowercase();
    let lh = host.to_ascii_lowercase();
    if let Some(suffix) = lp.strip_prefix("*.") {
        lh == suffix || lh.ends_with(&format!(".{suffix}"))
    } else {
        glob_match_ci(&lp, &lh)
    }
}

/// Case-insensitive glob matcher supporting `*` and `?` without recursion or
/// exponential backtracking.
#[must_use]
pub fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().map(|c| c.to_ascii_lowercase()).collect();
    let t: Vec<char> = text.chars().map(|c| c.to_ascii_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_p: Option<usize> = None;
    let mut star_t = 0usize;

    while ti < t.len() {
        if let (Some(pc), Some(tc)) = (p.get(pi), t.get(ti)) {
            if *pc == '?' || *pc == *tc {
                pi += 1;
                ti += 1;
                continue;
            }
        }
        if p.get(pi) == Some(&'*') {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
            continue;
        }
        if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
            continue;
        }
        return false;
    }
    while p.get(pi) == Some(&'*') {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_rules_are_valid() {
        let rs = Ruleset::load_embedded().expect("embedded rules should load");
        assert_eq!(rs.schema_version, RULES_SCHEMA_VERSION);
        assert!(rs.rules.len() >= 10);
    }

    #[test]
    fn rejects_bad_schema_version() {
        let bad = "schema_version = 99\n[[rules]]\nid='X'\ncapability='code_exec'\nconfidence='high'\ncommands=['sh']\n";
        assert!(matches!(
            Ruleset::from_toml_str(bad),
            Err(RulesError::SchemaVersion {
                found: 99,
                expected: 1
            })
        ));
    }

    #[test]
    fn rejects_empty_matchers() {
        let bad = "schema_version = 1\n[[rules]]\nid='X'\ncapability='code_exec'\nconfidence='high'\n";
        assert!(matches!(Ruleset::from_toml_str(bad), Err(RulesError::Invalid(_))));
    }

    #[test]
    fn glob_and_host_matching() {
        assert!(glob_match_ci("awslabs.*", "awslabs.core-mcp-server"));
        assert!(glob_match_ci("GITHUB_*", "github_token"));
        assert!(!glob_match_ci("bash", "ash"));
        assert!(host_match("*.github.com", "api.github.com"));
        assert!(host_match("*.github.com", "github.com"));
        assert!(!host_match("*.github.com", "evilgithub.com"));
    }
}
