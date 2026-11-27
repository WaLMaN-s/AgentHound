//! Hardened parsers for MCP JSON(C) configs and Agent Skill `SKILL.md` files.
//!
//! All secret redaction and hostile-string sanitization happen here at the
//! trust boundary, before values enter [`ServerConfig`] or [`SkillConfig`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::error::ParseError;
use crate::model::{
    ArgEntry, ClientKind, ConfigKind, DiscoveredConfig, EnvEntry, HeaderEntry, PackageRef,
    RemoteTransportKind, Scope, ServerConfig, SkillConfig, Transport,
};
use crate::redact::Redacted;
use crate::sanitize::{self, MAX_NAME_CHARS, MAX_VALUE_CHARS};
use crate::secrets::{self, ArgRedactor};
use crate::textio::{self, MAX_CONFIG_BYTES, MAX_SKILL_BYTES};
use crate::url;

/// Output of parsing a single configuration file.
#[derive(Debug, Default)]
pub struct ParsedFile {
    /// Parsed MCP server definitions.
    pub servers: Vec<ServerConfig>,
    /// Parsed Agent Skill definitions.
    pub skills: Vec<SkillConfig>,
    /// Disabled server names per optional project root (`None` = global).
    pub disabled_servers: Vec<(Option<PathBuf>, String)>,
}

/// Parse a discovered or explicit configuration file from disk.
pub fn parse_config_file(config: &DiscoveredConfig) -> Result<ParsedFile, ParseError> {
    let limit = match config.kind {
        ConfigKind::McpJson => MAX_CONFIG_BYTES,
        ConfigKind::SkillMarkdown => MAX_SKILL_BYTES,
    };
    let bytes = textio::read_bounded(&config.path, limit)?;
    parse_config_bytes(config, &bytes)
}

/// Parse configuration bytes using metadata from `config`.
pub fn parse_config_bytes(
    config: &DiscoveredConfig,
    bytes: &[u8],
) -> Result<ParsedFile, ParseError> {
    match config.kind {
        ConfigKind::McpJson => parse_mcp_json_bytes(config, bytes),
        ConfigKind::SkillMarkdown => parse_skill_bytes(config, bytes),
    }
}

/// Infer [`ConfigKind`] from a file path for explicit `--config` inputs.
#[must_use]
pub fn infer_config_kind(path: &Path) -> ConfigKind {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name == "skill.md" || name.ends_with(".md") {
        ConfigKind::SkillMarkdown
    } else {
        ConfigKind::McpJson
    }
}

fn parse_mcp_json_bytes(config: &DiscoveredConfig, bytes: &[u8]) -> Result<ParsedFile, ParseError> {
    let (value, json_text) = textio::parse_json(&config.path, bytes)?;
    let Some(root) = value.as_object() else {
        return Err(ParseError::Structure {
            path: config.path.clone(),
            message: "top-level JSON value must be an object",
        });
    };

    let mut out = ParsedFile::default();

    // Top-level `mcpServers` (Claude Desktop, Claude Code, Cursor, Copilot)
    if let Some(servers_val) = root.get("mcpServers") {
        let map_offset = textio::find_key_offset(&json_text, "mcpServers").unwrap_or(0);
        parse_server_map(
            servers_val,
            &json_text,
            map_offset,
            config.client,
            config.scope,
            config.project_root.as_deref(),
            &config.path,
            &mut out.servers,
        )?;
    }

    // Top-level `servers` (VS Code `.vscode/mcp.json` / `User/mcp.json`)
    if let Some(servers_val) = root.get("servers") {
        let map_offset = textio::find_key_offset(&json_text, "servers").unwrap_or(0);
        parse_server_map(
            servers_val,
            &json_text,
            map_offset,
            config.client,
            config.scope,
            config.project_root.as_deref(),
            &config.path,
            &mut out.servers,
        )?;
    }

    // Global disabled list (`~/.claude.json`)
    collect_disabled_list(
        root.get("disabledMcpServers"),
        None,
        &mut out.disabled_servers,
    );

    // Claude Code `~/.claude.json` per-project local scopes under `"projects"`.
    if let Some(projects_val) = root.get("projects") {
        if let Some(projects_obj) = projects_val.as_object() {
            let mut proj_keys: Vec<&String> = projects_obj.keys().collect();
            proj_keys.sort();
            for proj_key in proj_keys {
                let Some(proj_obj) = projects_obj.get(proj_key).and_then(Value::as_object) else {
                    continue;
                };
                let proj_path = PathBuf::from(proj_key);
                collect_disabled_list(
                    proj_obj.get("disabledMcpServers"),
                    Some(&proj_path),
                    &mut out.disabled_servers,
                );
                collect_disabled_list(
                    proj_obj.get("disabledMcpjsonServers"),
                    Some(&proj_path),
                    &mut out.disabled_servers,
                );
                if let Some(proj_servers) = proj_obj.get("mcpServers") {
                    let proj_offset = textio::find_key_offset(&json_text, proj_key).unwrap_or(0);
                    parse_server_map(
                        proj_servers,
                        &json_text,
                        proj_offset,
                        config.client,
                        Scope::Local,
                        Some(&proj_path),
                        &config.path,
                        &mut out.servers,
                    )?;
                }
            }
        }
    }

    Ok(out)
}

fn collect_disabled_list(
    val: Option<&Value>,
    project_root: Option<&Path>,
    out: &mut Vec<(Option<PathBuf>, String)>,
) {
    let Some(arr) = val.and_then(Value::as_array) else {
        return;
    };
    for item in arr {
        if let Some(name) = item.as_str() {
            let clean_name = sanitize::clean(name, MAX_NAME_CHARS);
            if !clean_name.is_empty() {
                out.push((project_root.map(Path::to_path_buf), clean_name));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_server_map(
    val: &Value,
    json_text: &str,
    search_from: usize,
    client: ClientKind,
    scope: Scope,
    project_root: Option<&Path>,
    source_path: &Path,
    out: &mut Vec<ServerConfig>,
) -> Result<(), ParseError> {
    let Some(obj) = val.as_object() else {
        return Err(ParseError::Structure {
            path: source_path.to_path_buf(),
            message: "server map must be a JSON object",
        });
    };

    let mut names: Vec<&String> = obj.keys().collect();
    names.sort();

    for raw_name in names {
        let Some(entry_val) = obj.get(raw_name) else {
            continue;
        };
        let Some(entry) = entry_val.as_object() else {
            continue;
        };
        let line = textio::find_key_line(json_text, raw_name, search_from);
        let server = parse_server_entry(
            raw_name,
            entry,
            client,
            scope,
            project_root,
            source_path,
            line,
        );
        out.push(server);
    }
    Ok(())
}

fn parse_server_entry(
    raw_name: &str,
    entry: &serde_json::Map<String, Value>,
    client: ClientKind,
    scope: Scope,
    project_root: Option<&Path>,
    source_path: &Path,
    source_line: Option<u32>,
) -> ServerConfig {
    let mut had_dangerous_chars = sanitize::has_dangerous_chars(raw_name);
    let mut had_injection_markers = sanitize::has_injection_marker(raw_name);
    let name = sanitize::clean(raw_name, MAX_NAME_CHARS);

    let disabled = entry
        .get("disabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let declared_type = entry
        .get("type")
        .and_then(Value::as_str)
        .map(|s| sanitize::clean(s, MAX_NAME_CHARS));

    let mut env_var_names = BTreeSet::new();

    // Known tools (`tools` array in VS Code / Cursor / Copilot)
    let mut known_tools = Vec::new();
    if let Some(arr) = entry.get("tools").and_then(Value::as_array) {
        for item in arr {
            if let Some(t) = item.as_str() {
                had_dangerous_chars |= sanitize::has_dangerous_chars(t);
                had_injection_markers |= sanitize::has_injection_marker(t);
                let ct = sanitize::clean(t, MAX_NAME_CHARS);
                if !ct.is_empty() && ct != "*" {
                    known_tools.push(ct);
                }
            }
        }
        known_tools.sort();
        known_tools.dedup();
    }

    let mut packages = Vec::new();
    let mut shell_wrapper = None;

    let transport = if let Some(raw_cmd) = entry.get("command").and_then(Value::as_str) {
        had_dangerous_chars |= sanitize::has_dangerous_chars(raw_cmd);
        had_injection_markers |= sanitize::has_injection_marker(raw_cmd);
        for v in secrets::referenced_env_names(raw_cmd) {
            env_var_names.insert(v);
        }
        let cmd_red = secrets::redact_free_text(raw_cmd);
        let command = sanitize::clean(&cmd_red.display, MAX_VALUE_CHARS);
        let command_basename = command_basename(raw_cmd);

        let raw_args: Vec<String> = entry
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        // Package extraction & shell wrapper check run on raw tokens (names only; never store raw tokens unredacted).
        packages = extract_packages(raw_cmd, &raw_args);
        shell_wrapper = detect_shell_wrapper(raw_cmd, &raw_args);

        let mut redactor = ArgRedactor::default();
        let mut args = Vec::with_capacity(raw_args.len());
        for raw_arg in raw_args {
            had_dangerous_chars |= sanitize::has_dangerous_chars(&raw_arg);
            had_injection_markers |= sanitize::has_injection_marker(&raw_arg);
            for v in secrets::referenced_env_names(&raw_arg) {
                env_var_names.insert(v);
            }
            let broad_fs_root = is_broad_fs_root(&raw_arg);
            let red = redactor.redact(&raw_arg);
            let display = sanitize::clean(&red.display, MAX_VALUE_CHARS);
            args.push(ArgEntry {
                display,
                raw: Redacted::new(raw_arg),
                redaction_reason: red.reason,
                broad_fs_root,
            });
        }

        let mut env = BTreeMap::new();
        if let Some(env_obj) = entry.get("env").and_then(Value::as_object) {
            for (k, v) in env_obj {
                had_dangerous_chars |= sanitize::has_dangerous_chars(k);
                let clean_k = sanitize::clean(k, MAX_NAME_CHARS);
                env_var_names.insert(clean_k.clone());
                let val_str = match v {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => String::new(),
                };
                let referenced_names = secrets::referenced_env_names(&val_str);
                for r in &referenced_names {
                    env_var_names.insert(r.clone());
                }
                let is_reference = secrets::is_reference_only(&val_str);
                let is_literal_value = !val_str.trim().is_empty() && !is_reference;
                env.insert(
                    clean_k,
                    EnvEntry {
                        value: Redacted::new(val_str),
                        is_reference,
                        referenced_names,
                        is_literal_value,
                    },
                );
            }
        }

        let has_env_file = entry
            .get("envFile")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let sandbox_enabled = entry
            .get("sandboxEnabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        Transport::Stdio {
            command,
            command_basename,
            args,
            env,
            has_env_file,
            sandbox_enabled,
        }
    } else if let Some(raw_url) = entry.get("url").and_then(Value::as_str) {
        had_dangerous_chars |= sanitize::has_dangerous_chars(raw_url);
        had_injection_markers |= sanitize::has_injection_marker(raw_url);
        for v in secrets::referenced_env_names(raw_url) {
            env_var_names.insert(v);
        }

        let transport_kind = match declared_type.as_deref().map(str::to_ascii_lowercase).as_deref()
        {
            Some("http" | "streamable-http") => RemoteTransportKind::Http,
            Some("sse") => RemoteTransportKind::Sse,
            Some("ws") => RemoteTransportKind::Ws,
            _ => RemoteTransportKind::Unspecified,
        };

        let (url_redacted, scheme, host, port, is_loopback, url_had_embedded_credential) =
            if let Some(parsed) = url::parse(raw_url) {
                let red = url::redact(&parsed);
                let loopb = url::is_loopback_host(&parsed.host);
                (
                    sanitize::clean(&red.display, MAX_VALUE_CHARS),
                    Some(parsed.scheme),
                    Some(parsed.host),
                    parsed.port,
                    loopb,
                    red.has_credential(),
                )
            } else {
                let red = secrets::redact_free_text(raw_url);
                (
                    sanitize::clean(&red.display, MAX_VALUE_CHARS),
                    None,
                    None,
                    None,
                    false,
                    red.reason.is_some(),
                )
            };

        let mut headers = BTreeMap::new();
        if let Some(hdr_obj) = entry.get("headers").and_then(Value::as_object) {
            for (k, v) in hdr_obj {
                had_dangerous_chars |= sanitize::has_dangerous_chars(k);
                let clean_k = sanitize::clean(k, MAX_NAME_CHARS);
                let val_str = v.as_str().unwrap_or("").to_owned();
                let referenced_names = secrets::referenced_env_names(&val_str);
                for r in &referenced_names {
                    env_var_names.insert(r.clone());
                }
                let is_reference = secrets::is_reference_only(&val_str);
                let is_literal_value = !val_str.trim().is_empty() && !is_reference;
                headers.insert(
                    clean_k,
                    HeaderEntry {
                        value: Redacted::new(val_str),
                        is_reference,
                        referenced_names,
                        is_literal_value,
                    },
                );
            }
        }

        let has_headers_helper = entry
            .get("headersHelper")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());

        Transport::Remote {
            transport_kind,
            url_redacted,
            scheme,
            host,
            port,
            is_loopback,
            url_had_embedded_credential,
            headers,
            has_headers_helper,
        }
    } else {
        Transport::Other { declared_type }
    };

    let scope_part = match project_root {
        Some(p) => format!("{}:{}", scope, p.display()),
        None => scope.to_string(),
    };
    let node_id = format!("server:{client}:{scope_part}:{name}");

    ServerConfig {
        node_id,
        name,
        source_path: source_path.to_path_buf(),
        source_line,
        client,
        scope,
        project_root: project_root.map(Path::to_path_buf),
        disabled,
        transport,
        known_tools,
        packages,
        env_var_names,
        shell_wrapper,
        had_dangerous_chars,
        had_injection_markers,
    }
}

fn parse_skill_bytes(config: &DiscoveredConfig, bytes: &[u8]) -> Result<ParsedFile, ParseError> {
    let raw_text = textio::decode_text(bytes);
    let normalized = raw_text.replace("\r\n", "\n");
    let mut had_dangerous_chars = sanitize::has_dangerous_chars(&normalized);
    let mut had_injection_markers = sanitize::has_injection_marker(&normalized);

    let mut name_raw: Option<String> = None;
    let mut allowed_tools: Vec<String> = Vec::new();
    let mut disable_model_invocation = false;

    let mut lines = normalized.lines();
    if lines.next().map(str::trim) == Some("---") {
        let mut fm_lines = Vec::new();
        for line in lines {
            let trimmed = line.trim();
            if trimmed == "---" || trimmed == "..." {
                break;
            }
            fm_lines.push(line);
        }
        parse_skill_frontmatter(
            &fm_lines,
            &mut name_raw,
            &mut allowed_tools,
            &mut disable_model_invocation,
            &mut had_dangerous_chars,
            &mut had_injection_markers,
        );
    }

    let fallback_name = config
        .path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("unknown-skill")
        .to_owned();
    let raw_skill_name = name_raw
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback_name);
    had_dangerous_chars |= sanitize::has_dangerous_chars(&raw_skill_name);
    had_injection_markers |= sanitize::has_injection_marker(&raw_skill_name);
    let name = sanitize::clean(&raw_skill_name, MAX_NAME_CHARS);

    let scope_part = match config.project_root.as_deref() {
        Some(p) => format!("{}:{}", config.scope, p.display()),
        None => config.scope.to_string(),
    };
    let node_id = format!("skill:{}:{}:{}", config.client, scope_part, name);

    let skill = SkillConfig {
        node_id,
        name,
        source_path: config.path.clone(),
        client: config.client,
        scope: config.scope,
        project_root: config.project_root.clone(),
        allowed_tools,
        disable_model_invocation,
        had_dangerous_chars,
        had_injection_markers,
    };

    Ok(ParsedFile {
        skills: vec![skill],
        ..ParsedFile::default()
    })
}

fn parse_skill_frontmatter(
    lines: &[&str],
    name_raw: &mut Option<String>,
    allowed_tools: &mut Vec<String>,
    disable_model_invocation: &mut bool,
    had_dangerous_chars: &mut bool,
    had_injection_markers: &mut bool,
) {
    let mut in_allowed_tools_list = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if in_allowed_tools_list {
            if let Some(item) = trimmed.strip_prefix('-') {
                let tok = unquote(item.trim());
                if !tok.is_empty() {
                    *had_dangerous_chars |= sanitize::has_dangerous_chars(tok);
                    *had_injection_markers |= sanitize::has_injection_marker(tok);
                    allowed_tools.push(sanitize::clean(tok, MAX_NAME_CHARS));
                }
                continue;
            }
            in_allowed_tools_list = false;
        }
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim();
        match key.as_str() {
            "name" => {
                let u = unquote(val);
                if !u.is_empty() {
                    *name_raw = Some(u.to_owned());
                }
            }
            "disable-model-invocation" => {
                *disable_model_invocation = unquote(val).eq_ignore_ascii_case("true");
            }
            "allowed-tools" | "allowed_tools" => {
                if val.is_empty() {
                    in_allowed_tools_list = true;
                } else {
                    let inner = val
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(val);
                    for tok in split_tool_list(inner) {
                        let clean_tok = unquote(tok.trim());
                        if !clean_tok.is_empty() {
                            *had_dangerous_chars |= sanitize::has_dangerous_chars(clean_tok);
                            *had_injection_markers |= sanitize::has_injection_marker(clean_tok);
                            allowed_tools.push(sanitize::clean(clean_tok, MAX_NAME_CHARS));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    allowed_tools.sort();
    allowed_tools.dedup();
}

fn split_tool_list(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' | ' ' | '\t' if depth == 0 => {
                if let Some(slice) = s.get(start..idx) {
                    if !slice.trim().is_empty() {
                        parts.push(slice);
                    }
                }
                start = idx + c.len_utf8();
            }
            _ => {}
        }
    }
    if let Some(tail) = s.get(start..) {
        if !tail.trim().is_empty() {
            parts.push(tail);
        }
    }
    parts
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s.get(1..s.len() - 1).unwrap_or(s)
    } else {
        s
    }
}

/// Extract command basename across POSIX and Windows paths, preserving clean lowercase.
#[must_use]
pub fn command_basename(command: &str) -> String {
    let trimmed = unquote(command.trim());
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed);
    sanitize::clean(base, MAX_NAME_CHARS)
}

fn extract_packages(command: &str, args: &[String]) -> Vec<PackageRef> {
    let base = command_basename(command).to_ascii_lowercase();
    let stem = base
        .strip_suffix(".cmd")
        .or_else(|| base.strip_suffix(".exe"))
        .unwrap_or(&base);

    let mut out = Vec::new();
    match stem {
        "npx" | "pnpx" | "bunx" => {
            let mut has_yes = false;
            let mut expect_val = false;
            let mut pkg_token: Option<&str> = None;
            for arg in args {
                if expect_val {
                    if pkg_token.is_none() {
                        pkg_token = Some(arg);
                    }
                    expect_val = false;
                    continue;
                }
                if arg == "-y" || arg == "--yes" {
                    has_yes = true;
                    continue;
                }
                if arg == "-p" || arg == "--package" {
                    expect_val = true;
                    continue;
                }
                if let Some(val) = arg.strip_prefix("--package=") {
                    pkg_token = Some(val);
                    continue;
                }
                if arg.starts_with('-') {
                    continue;
                }
                pkg_token = Some(arg);
                break;
            }
            if let Some(tok) = pkg_token {
                let (name, version) = split_npm_pkg(tok);
                let unpinned = is_unpinned_version(version.as_deref(), has_yes || stem == "npx");
                if !name.is_empty() {
                    out.push(PackageRef {
                        ecosystem: stem.to_owned(),
                        name: sanitize::clean(name, MAX_NAME_CHARS),
                        version: version.map(|v| sanitize::clean(v, MAX_NAME_CHARS)),
                        unpinned,
                    });
                }
            }
        }
        "uvx" | "pipx" | "uv" => {
            let mut idx = 0usize;
            if stem == "uv" {
                // Only inspect `uv tool run ...` or `uvx`
                if args.first().map(String::as_str) == Some("tool")
                    && args.get(1).map(String::as_str) == Some("run")
                {
                    idx = 2;
                } else {
                    return out;
                }
            } else if stem == "pipx" && args.first().map(String::as_str) == Some("run") {
                idx = 1;
            }
            let mut expect_from = false;
            let mut expect_skip = false;
            let mut pkg_token: Option<&str> = None;
            for arg in args.get(idx..).unwrap_or(&[]) {
                if expect_from {
                    pkg_token = Some(arg);
                    expect_from = false;
                    continue;
                }
                if expect_skip {
                    expect_skip = false;
                    continue;
                }
                if arg == "--from" {
                    expect_from = true;
                    continue;
                }
                if let Some(val) = arg.strip_prefix("--from=") {
                    pkg_token = Some(val);
                    continue;
                }
                if matches!(arg.as_str(), "-p" | "--python" | "--with" | "--directory") {
                    expect_skip = true;
                    continue;
                }
                if arg.starts_with('-') {
                    continue;
                }
                pkg_token = Some(arg);
                break;
            }
            if let Some(tok) = pkg_token {
                let (name, version) = split_python_pkg(tok);
                let unpinned = is_unpinned_version(version.as_deref(), false);
                if !name.is_empty() {
                    out.push(PackageRef {
                        ecosystem: stem.to_owned(),
                        name: sanitize::clean(name, MAX_NAME_CHARS),
                        version: version.map(|v| sanitize::clean(v, MAX_NAME_CHARS)),
                        unpinned,
                    });
                }
            }
        }
        "python" | "python3" | "py" => {
            for window in args.windows(2) {
                if window.first().map(String::as_str) == Some("-m") {
                    if let Some(module_name) = window.get(1) {
                        let norm = module_name.replace('_', "-");
                        out.push(PackageRef {
                            ecosystem: "python".to_owned(),
                            name: sanitize::clean(&norm, MAX_NAME_CHARS),
                            version: None,
                            unpinned: false,
                        });
                    }
                    break;
                }
            }
        }
        _ => {}
    }
    out
}

fn split_npm_pkg(tok: &str) -> (&str, Option<&str>) {
    let tok = unquote(tok);
    if let Some(after_at) = tok.strip_prefix('@') {
        if let Some(slash) = after_at.find('/') {
            let after_slash = after_at.get(slash + 1..).unwrap_or("");
            if let Some(ver_at) = after_slash.find('@') {
                let split_idx = 1 + slash + 1 + ver_at;
                let name = tok.get(..split_idx).unwrap_or(tok);
                let ver = tok.get(split_idx + 1..).filter(|v| !v.is_empty());
                return (name, ver);
            }
        }
        (tok, None)
    } else if let Some((name, ver)) = tok.split_once('@') {
        (name, Some(ver).filter(|v| !v.is_empty()))
    } else {
        (tok, None)
    }
}

fn split_python_pkg(tok: &str) -> (&str, Option<&str>) {
    let tok = unquote(tok);
    for sep in ["==", "@", ">=", "<=", "~="] {
        if let Some((name, ver)) = tok.split_once(sep) {
            return (name, Some(ver).filter(|v| !v.is_empty()));
        }
    }
    (tok, None)
}

fn is_unpinned_version(version: Option<&str>, require_pin: bool) -> bool {
    match version {
        Some(v) => matches!(
            v.to_ascii_lowercase().as_str(),
            "latest" | "next" | "canary" | "beta" | "alpha" | "*" | "x"
        ),
        None => require_pin,
    }
}

fn detect_shell_wrapper(command: &str, args: &[String]) -> Option<String> {
    let base = command_basename(command).to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    match stem {
        "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" => {
            if args.iter().any(|a| {
                a == "-c"
                    || a == "-lc"
                    || a == "-ec"
                    || a == "-ic"
                    || (a.starts_with('-') && !a.starts_with("--") && a.contains('c'))
            }) {
                Some(format!("{stem} -c"))
            } else {
                None
            }
        }
        "cmd" => {
            if args
                .iter()
                .any(|a| a.eq_ignore_ascii_case("/c") || a.eq_ignore_ascii_case("/k"))
            {
                Some("cmd /c".to_owned())
            } else {
                None
            }
        }
        "powershell" | "pwsh" => {
            if args.iter().any(|a| {
                let l = a.to_ascii_lowercase();
                matches!(l.as_str(), "-c" | "-command" | "-enc" | "-encodedcommand")
            }) {
                Some(format!("{stem} -Command"))
            } else {
                None
            }
        }
        "env" => {
            // Look through `env K=V sh -c ...`
            for (idx, arg) in args.iter().enumerate() {
                if arg.starts_with('-') || arg.contains('=') {
                    continue;
                }
                return detect_shell_wrapper(arg, args.get(idx + 1..).unwrap_or(&[]));
            }
            None
        }
        _ => None,
    }
}

/// True if `raw_arg` represents an overly broad filesystem root (`/` or a user
/// home directory).
#[must_use]
pub fn is_broad_fs_root(raw_arg: &str) -> bool {
    let candidate = if raw_arg.starts_with("--") {
        raw_arg
            .split_once('=')
            .map_or("", |(_, val)| val)
    } else {
        raw_arg
    };
    let s = unquote(candidate).trim();
    if s.is_empty() || s.starts_with('-') {
        return false;
    }
    let normalized = s.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');

    // Root directory `/` or `\` or Windows drive root `C:\`
    if normalized == "/"
        || (normalized.len() <= 3
            && normalized.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && normalized.as_bytes().get(1) == Some(&b':')
            && normalized.get(2..).is_none_or(|r| r.is_empty() || r == "/"))
    {
        return true;
    }

    // Home shortcuts & variables
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "~" | "$home" | "${home}" | "%userprofile%" | "${userhome}" | "/home" | "/users" | "c:/users"
    ) {
        return true;
    }

    // Exact current user's home directory
    if let Some(home) = dirs::home_dir() {
        let home_norm = home.to_string_lossy().replace('\\', "/");
        if normalized.trim_end_matches('/') == home_norm.trim_end_matches('/') {
            return true;
        }
    }

    // Generic `/home/<user>`, `/Users/<user>`, or `C:/Users/<user>` (exact depth 2 or 3)
    let segs: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
    if segs.len() == 2 && matches!(segs.first().copied(), Some("home" | "Users" | "users")) {
        return true;
    }
    if segs.len() == 3
        && segs.first().is_some_and(|d| d.ends_with(':'))
        && segs.get(1).is_some_and(|u| u.eq_ignore_ascii_case("users"))
    {
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_cfg(kind: ConfigKind) -> DiscoveredConfig {
        DiscoveredConfig {
            client: ClientKind::ClaudeCode,
            scope: Scope::Project,
            kind,
            path: PathBuf::from("/tmp/test/.mcp.json"),
            project_root: Some(PathBuf::from("/tmp/test")),
            exists: true,
        }
    }

    #[test]
    fn parses_npx_unpinned_and_pinned() {
        let json = br#"{
          "mcpServers": {
            "fs": {
              "command": "npx",
              "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]
            },
            "pinned": {
              "command": "npx",
              "args": ["-y", "@modelcontextprotocol/server-memory@1.2.3"]
            }
          }
        }"#;
        let parsed = parse_config_bytes(&dummy_cfg(ConfigKind::McpJson), json).unwrap();
        assert_eq!(parsed.servers.len(), 2);
        let fs = parsed.servers.iter().find(|s| s.name == "fs").unwrap();
        assert_eq!(fs.packages.len(), 1);
        assert_eq!(
            fs.packages.first().map(|p| p.name.as_str()),
            Some("@modelcontextprotocol/server-filesystem")
        );
        assert!(fs.packages.first().is_some_and(|p| p.unpinned));
        if let Transport::Stdio { args, .. } = &fs.transport {
            assert!(args.iter().any(|a| a.broad_fs_root));
        } else {
            panic!("expected stdio");
        }
        let pinned = parsed.servers.iter().find(|s| s.name == "pinned").unwrap();
        assert!(pinned.packages.first().is_some_and(|p| !p.unpinned));
    }

    #[test]
    fn parses_skill_frontmatter() {
        let skill = b"---\r\nname: web-helper\r\ndescription: fetches docs\r\nallowed-tools: Read, Bash(git:*), WebFetch\r\n---\r\n# Body\r\n";
        let mut cfg = dummy_cfg(ConfigKind::SkillMarkdown);
        cfg.path = PathBuf::from("/tmp/test/.claude/skills/web-helper/SKILL.md");
        let parsed = parse_config_bytes(&cfg, skill).unwrap();
        assert_eq!(parsed.skills.len(), 1);
        let sk = parsed.skills.first().unwrap();
        assert_eq!(sk.name, "web-helper");
        assert!(sk.allowed_tools.contains(&"WebFetch".to_owned()));
        assert!(sk.allowed_tools.contains(&"Bash(git:*)".to_owned()));
    }

    #[test]
    fn broad_roots_and_shell_wrappers() {
        assert!(is_broad_fs_root("/"));
        assert!(is_broad_fs_root("~"));
        assert!(is_broad_fs_root("/Users/alice"));
        assert!(is_broad_fs_root(r"C:\Users\alice\"));
        assert!(!is_broad_fs_root("/Users/alice/projects/repo"));
        assert_eq!(
            detect_shell_wrapper("/bin/bash", &["-c".into(), "node s.js".into()]),
            Some("bash -c".into())
        );
        assert_eq!(
            detect_shell_wrapper("cmd.exe", &["/C".into(), "npx foo".into()]),
            Some("cmd /c".into())
        );
    }
}
