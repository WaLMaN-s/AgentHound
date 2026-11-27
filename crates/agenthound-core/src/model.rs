//! Domain model for AgentHound.
//!
//! All maps are [`BTreeMap`] and all sets are [`BTreeSet`] so serialization and
//! finding order are strictly deterministic.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::redact::Redacted;
use crate::secrets::RedactionReason;

/// Schema version of [`ScanResult`] JSON output.
pub const REPORT_SCHEMA_VERSION: &str = "1.0.0";

/// Supported AI agent client families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ClientKind {
    /// Anthropic Claude Desktop.
    ClaudeDesktop,
    /// Anthropic Claude Code CLI / IDE extension.
    ClaudeCode,
    /// Cursor editor / agent.
    Cursor,
    /// Visual Studio Code (native MCP + Copilot harness).
    Vscode,
    /// Explicit `--config` file whose client could not be inferred from path.
    Explicit,
}

impl ClientKind {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeDesktop => "claude-desktop",
            Self::ClaudeCode => "claude-code",
            Self::Cursor => "cursor",
            Self::Vscode => "vscode",
            Self::Explicit => "explicit",
        }
    }
}

impl fmt::Display for ClientKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration precedence scope within a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// Organization-enforced managed configuration (highest precedence).
    Managed,
    /// Per-project private local configuration (e.g. `~/.claude.json` projects map).
    Local,
    /// Shared repository configuration (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`).
    Project,
    /// User-wide global configuration.
    User,
    /// Explicitly supplied `--config` file.
    Explicit,
}

impl Scope {
    /// Precedence rank (higher number wins on collision within a client).
    #[must_use]
    pub const fn precedence_rank(self) -> u8 {
        match self {
            Self::Managed => 4,
            Self::Local => 3,
            Self::Project => 2,
            Self::User => 1,
            Self::Explicit => 5,
        }
    }

    /// Stable identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::Local => "local",
            Self::Project => "project",
            Self::User => "user",
            Self::Explicit => "explicit",
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kind of discovered configuration artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ConfigKind {
    /// JSON/JSONC MCP server configuration file.
    McpJson,
    /// Agent skill markdown file (`SKILL.md`).
    SkillMarkdown,
}

/// A configuration file discovered on disk (or explicitly provided).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct DiscoveredConfig {
    /// Owning client.
    pub client: ClientKind,
    /// Scope within that client.
    pub scope: Scope,
    /// File format kind.
    pub kind: ConfigKind,
    /// File path (never contains secrets).
    pub path: PathBuf,
    /// Optional project root associated with this config.
    pub project_root: Option<PathBuf>,
    /// Whether the file currently exists on disk.
    pub exists: bool,
}

/// Remote MCP transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum RemoteTransportKind {
    /// Streamable HTTP (`http` or `streamable-http`).
    Http,
    /// Legacy Server-Sent Events (`sse`).
    Sse,
    /// WebSocket (`ws`).
    Ws,
    /// Remote URL without explicit type.
    Unspecified,
}

/// Transport configuration of a parsed MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Transport {
    /// Local subprocess communicating over stdin/stdout.
    Stdio {
        /// Command string (sanitized).
        command: String,
        /// Command basename used for rule matching.
        command_basename: String,
        /// Parsed and redacted arguments.
        args: Vec<ArgEntry>,
        /// Environment variable names and redacted values.
        env: BTreeMap<String, EnvEntry>,
        /// True if an `envFile` property was configured (VS Code).
        has_env_file: bool,
        /// True if editor sandboxing (`sandboxEnabled: true`) was set.
        sandbox_enabled: bool,
    },
    /// Remote endpoint over HTTP, SSE, or WebSocket.
    Remote {
        /// Declared transport variant.
        transport_kind: RemoteTransportKind,
        /// Redacted URL safe for display.
        url_redacted: String,
        /// Lowercased scheme (`http`, `https`, `ws`, `wss`), if parsed.
        scheme: Option<String>,
        /// Lowercased host, if parsed.
        host: Option<String>,
        /// Port, if explicit.
        port: Option<u16>,
        /// True if host is loopback (`localhost`, `127.x`, `::1`).
        is_loopback: bool,
        /// True if user-info, token-like path segment, or secret query was present in the URL.
        url_had_embedded_credential: bool,
        /// Static header entries (values redacted).
        headers: BTreeMap<String, HeaderEntry>,
        /// True if `headersHelper` shell command was configured.
        has_headers_helper: bool,
    },
    /// In-process SDK or malformed server entry missing both command and url.
    Other {
        /// Declared `type` field, if any.
        declared_type: Option<String>,
    },
}

/// A parsed argument entry with secret redaction applied at parse time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ArgEntry {
    /// Redacted, sanitized argument string.
    pub display: String,
    /// Original argument wrapped in `Redacted` (never printed or serialized).
    #[serde(skip)]
    pub raw: Redacted<String>,
    /// Reason something inside this argument was redacted, if any.
    pub redaction_reason: Option<RedactionReason>,
    /// True if this argument looks like an overly broad filesystem root.
    pub broad_fs_root: bool,
}

/// Environment variable entry; the value is always redacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EnvEntry {
    /// Redacted value (`***redacted***`).
    pub value: Redacted<String>,
    /// True when the value was purely a variable reference such as `${VAR}`.
    pub is_reference: bool,
    /// Variable names referenced inside the value (e.g. `${OTHER_VAR}`), never values.
    pub referenced_names: Vec<String>,
    /// True if the literal value is non-empty and not a reference (potential hardcoded secret).
    pub is_literal_value: bool,
}

/// HTTP/WS header entry; the value is always redacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct HeaderEntry {
    /// Redacted value (`***redacted***`).
    pub value: Redacted<String>,
    /// True when the value was purely a variable reference.
    pub is_reference: bool,
    /// Variable names referenced inside the value.
    pub referenced_names: Vec<String>,
    /// True if the literal value is non-empty and not a reference.
    pub is_literal_value: bool,
}

/// Parsed package invocation hint (for npm/PyPI rule matching and pinning hygiene).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct PackageRef {
    /// Launcher (`npx`, `uvx`, `pipx`, `bunx`, `pnpx`, `python`, `node`).
    pub ecosystem: String,
    /// Canonical package name without version tag (e.g., `@scope/pkg`).
    pub name: String,
    /// Explicit version/tag if specified (e.g., `1.2.3`, `latest`).
    pub version: Option<String>,
    /// True if invoked unpinned (`npx -y` without version, or `@latest` / `==*`).
    pub unpinned: bool,
}

/// A parsed MCP server configuration entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ServerConfig {
    /// Stable node identifier (`server:<client>:<scope>:<name>`).
    pub node_id: String,
    /// Sanitized server name.
    pub name: String,
    /// Source file path.
    pub source_path: PathBuf,
    /// Best-effort 1-based line number of the server entry.
    pub source_line: Option<u32>,
    /// Client family.
    pub client: ClientKind,
    /// Configuration scope.
    pub scope: Scope,
    /// Associated project root, if scoped to a project.
    pub project_root: Option<PathBuf>,
    /// Whether the server is disabled in client settings.
    pub disabled: bool,
    /// Transport details.
    pub transport: Transport,
    /// Explicitly allowlisted/configured tool names (`tools` field), if any.
    pub known_tools: Vec<String>,
    /// Package references extracted from command + args.
    pub packages: Vec<PackageRef>,
    /// All environment variable names (declared in `env` + referenced in `command`/`args`/`url`/`headers`).
    pub env_var_names: BTreeSet<String>,
    /// Shell wrapper detected (`sh -c`, `bash -c`, `cmd /c`, `powershell -Command`, etc.).
    pub shell_wrapper: Option<String>,
    /// True if any string in this server entry had dangerous invisible/control characters.
    pub had_dangerous_chars: bool,
    /// True if any string in this server entry matched prompt-injection heuristics.
    pub had_injection_markers: bool,
}

/// A parsed Agent Skill (`SKILL.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SkillConfig {
    /// Stable node identifier (`skill:<client>:<scope>:<name>`).
    pub node_id: String,
    /// Sanitized skill name.
    pub name: String,
    /// Source `SKILL.md` path.
    pub source_path: PathBuf,
    /// Client family.
    pub client: ClientKind,
    /// Configuration scope.
    pub scope: Scope,
    /// Associated project root, if project-scoped.
    pub project_root: Option<PathBuf>,
    /// Pre-approved tools from `allowed-tools` frontmatter.
    pub allowed_tools: Vec<String>,
    /// True if `disable-model-invocation: true` is set.
    pub disable_model_invocation: bool,
    /// True if dangerous invisible/control characters were detected.
    pub had_dangerous_chars: bool,
    /// True if prompt-injection markers were detected in frontmatter/name/description.
    pub had_injection_markers: bool,
}

/// Security-relevant capabilities assignable to a server or skill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Reads sensitive local files, databases, credentials, or private repositories.
    PrivateData,
    /// Ingests untrusted external content (web pages, inbound issues/PRs/emails/messages).
    UntrustedInput,
    /// Sends data to external recipients or endpoints (chat, email, HTTP POST, PR comments).
    ExternalComms,
    /// Executes arbitrary commands, shells, containers, or code.
    CodeExec,
    /// Modifies local filesystem state.
    FsWrite,
}

impl Capability {
    /// Stable identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrivateData => "private_data",
            Self::UntrustedInput => "untrusted_input",
            Self::ExternalComms => "external_comms",
            Self::CodeExec => "code_exec",
            Self::FsWrite => "fs_write",
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classification confidence level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Heuristic or weak signal.
    Low,
    /// Strong single indicator.
    Medium,
    /// Exact known package, command, host, or tool match.
    High,
}

impl Confidence {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single capability match on a server or skill.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CapabilityMatch {
    /// Rule ID from `capabilities.toml`.
    pub rule_id: String,
    /// Matched capability.
    pub capability: Capability,
    /// Confidence of the match.
    pub confidence: Confidence,
    /// Field and value that triggered the match (never contains secrets).
    pub evidence: String,
}

/// Finding severity ordered from lowest to highest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational / needs human review.
    Info,
    /// Low severity hygiene issue.
    Low,
    /// Medium risk path or hygiene issue.
    Medium,
    /// High severity hygiene issue or risk.
    High,
    /// Critical attack path (lethal trifecta or injection-to-RCE).
    Critical,
}

impl Severity {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Finding category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    /// Multi-tool or capability-combination attack path.
    AttackPath,
    /// Configuration security hygiene issue.
    Hygiene,
    /// Unclassified server or skill requiring manual capability review.
    Review,
}

/// A concrete ranked mitigation recommendation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Mitigation {
    /// Priority rank (1 = highest impact / recommended first).
    pub rank: u8,
    /// Short action label (e.g. "Remove tool", "Split contexts").
    pub action: String,
    /// Concrete guidance referencing sanitized node names.
    pub detail: String,
}

/// Source file location for SARIF and operator triage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct FindingLocation {
    /// Config file path.
    pub path: PathBuf,
    /// 1-based line number, if located.
    pub line: Option<u32>,
}

/// An audit finding emitted by AgentHound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Finding {
    /// Deterministic finding ID (`AH-<16 hex chars>`).
    pub id: String,
    /// Rule ID (e.g. `AP001`, `HYG001`, `REV001`).
    pub rule_id: String,
    /// Category.
    pub category: FindingCategory,
    /// Short rule title.
    pub title: String,
    /// Severity level.
    pub severity: Severity,
    /// Overall confidence.
    pub confidence: Confidence,
    /// Context ID where this finding occurs.
    pub context_id: String,
    /// Sorted node IDs involved in this finding.
    pub involved_nodes: Vec<String>,
    /// Concrete directed attack path steps (node -> edge -> node).
    pub path: Vec<String>,
    /// Primary config location(s) associated with the finding.
    pub locations: Vec<FindingLocation>,
    /// Plain-language security explanation.
    pub explanation: String,
    /// Ranked mitigations.
    pub mitigations: Vec<Mitigation>,
}

/// A non-fatal parse or discovery diagnostic recorded during a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ParseDiagnostic {
    /// Path that failed or produced a warning.
    pub path: PathBuf,
    /// Sanitized error message (never echoes config values).
    pub message: String,
}

/// Resolved effective agent context (never merges across different clients).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AgentContext {
    /// Deterministic context identifier (`ctx:<client>:<label>`).
    pub context_id: String,
    /// Client family.
    pub client: ClientKind,
    /// Human-readable scope description (e.g. `"project:/repo"` or `"global"`).
    pub label: String,
    /// Project root if this context is bound to a project.
    pub project_root: Option<PathBuf>,
    /// Effective active servers after applying client precedence rules.
    pub servers: Vec<ServerConfig>,
    /// Effective skills in this context.
    pub skills: Vec<SkillConfig>,
    /// Servers overridden by a higher-precedence scope in the same client.
    pub shadowed_servers: Vec<String>,
    /// Servers explicitly disabled in client configuration.
    pub disabled_servers: Vec<String>,
    /// Capability classifications keyed by `node_id`.
    pub classifications: BTreeMap<String, Vec<CapabilityMatch>>,
}

/// Node kind in the serialized attack graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum GraphNodeKind {
    /// Agent execution context hub.
    Context,
    /// MCP server.
    Server,
    /// Agent skill (`SKILL.md`).
    Skill,
}

/// Serializable node in the attack graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct GraphNode {
    /// Stable node identifier.
    pub id: String,
    /// Display label (sanitized).
    pub label: String,
    /// Node category.
    pub kind: GraphNodeKind,
    /// Owning context ID.
    pub context_id: String,
    /// Capabilities matched on this node.
    pub capabilities: BTreeSet<Capability>,
    /// Highest finding severity involving this node, if any.
    pub max_severity: Option<Severity>,
}

/// Serializable edge in the attack graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct GraphEdge {
    /// Source node ID.
    pub from: String,
    /// Target node ID.
    pub to: String,
    /// Edge label (capability or relationship).
    pub label: String,
}

/// Serializable graph across all analyzed contexts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct AttackGraph {
    /// Graph nodes sorted by `id`.
    pub nodes: Vec<GraphNode>,
    /// Graph edges sorted deterministically.
    pub edges: Vec<GraphEdge>,
}

/// Summary counts by severity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SeveritySummary {
    /// Critical findings count.
    pub critical: usize,
    /// High findings count.
    pub high: usize,
    /// Medium findings count.
    pub medium: usize,
    /// Low findings count.
    pub low: usize,
    /// Info findings count.
    pub info: usize,
    /// Total findings count.
    pub total: usize,
}

impl SeveritySummary {
    /// Count findings by severity.
    #[must_use]
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut s = Self::default();
        for f in findings {
            match f.severity {
                Severity::Critical => s.critical += 1,
                Severity::High => s.high += 1,
                Severity::Medium => s.medium += 1,
                Severity::Low => s.low += 1,
                Severity::Info => s.info += 1,
            }
        }
        s.total = findings.len();
        s
    }
}

/// Complete output of an AgentHound scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ScanResult {
    /// Report JSON schema version.
    pub schema_version: String,
    /// AgentHound crate version.
    pub tool_version: String,
    /// Rules schema version used.
    pub rules_schema_version: u32,
    /// Config files inspected.
    pub configs_scanned: Vec<DiscoveredConfig>,
    /// Non-fatal parse diagnostics.
    pub diagnostics: Vec<ParseDiagnostic>,
    /// Isolated per-client agent contexts analyzed.
    pub contexts: Vec<AgentContext>,
    /// Deterministically sorted findings (highest severity first, then ID).
    pub findings: Vec<Finding>,
    /// Summary counts.
    pub summary: SeveritySummary,
    /// Attack graph for visualization.
    pub graph: AttackGraph,
}
