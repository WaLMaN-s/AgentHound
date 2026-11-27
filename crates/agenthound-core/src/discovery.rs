//! Cross-platform discovery of AI agent MCP and skill configuration files.
//!
//! Uses `dirs` and `PathBuf` exclusively; never relies on hardcoded separators
//! or shell tilde expansion.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::model::{ClientKind, ConfigKind, DiscoveredConfig, Scope};

/// Discover configuration files across supported clients (Claude Desktop,
/// Claude Code, Cursor, VS Code) for the current user and `project_dir`.
///
/// Only existing files are returned when `only_existing` is `true`; when
/// `false`, candidate paths are also included with `exists = false` so
/// `discover` can optionally show checked locations, though by default
/// callers filter or inspect `exists`.
#[must_use]
pub fn discover_configs(project_dir: Option<&Path>) -> Vec<DiscoveredConfig> {
    let mut candidates = Vec::new();

    collect_claude_desktop(&mut candidates);
    collect_claude_code(&mut candidates, project_dir);
    collect_cursor(&mut candidates, project_dir);
    collect_vscode(&mut candidates, project_dir);

    // Deduplicate by (client, scope, kind, path) in deterministic order.
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for mut item in candidates {
        item.exists = item.path.is_file();
        let key = (
            item.client,
            item.scope,
            item.kind,
            item.path.to_string_lossy().into_owned(),
        );
        if seen.insert(key) {
            out.push(item);
        }
    }
    out.sort_by(|a, b| {
        (a.client, a.scope, a.kind, &a.path).cmp(&(b.client, b.scope, b.kind, &b.path))
    });
    out
}

/// Discover only configs that currently exist on disk.
#[must_use]
pub fn discover_existing(project_dir: Option<&Path>) -> Vec<DiscoveredConfig> {
    discover_configs(project_dir)
        .into_iter()
        .filter(|c| c.exists)
        .collect()
}

fn push_mcp(
    out: &mut Vec<DiscoveredConfig>,
    client: ClientKind,
    scope: Scope,
    path: PathBuf,
    project_root: Option<&Path>,
) {
    out.push(DiscoveredConfig {
        client,
        scope,
        kind: ConfigKind::McpJson,
        path,
        project_root: project_root.map(Path::to_path_buf),
        exists: false,
    });
}

fn collect_claude_desktop(out: &mut Vec<DiscoveredConfig>) {
    // macOS: ~/Library/Application Support/Claude/claude_desktop_config.json (dirs::data_dir)
    // Windows: %APPDATA%\Claude\claude_desktop_config.json (dirs::data_dir)
    // Linux: ~/.config/Claude/claude_desktop_config.json (dirs::config_dir)
    #[cfg(target_os = "linux")]
    if let Some(dir) = dirs::config_dir() {
        push_mcp(
            out,
            ClientKind::ClaudeDesktop,
            Scope::User,
            dir.join("Claude").join("claude_desktop_config.json"),
            None,
        );
    }

    #[cfg(target_os = "macos")]
    if let Some(dir) = dirs::data_dir() {
        push_mcp(
            out,
            ClientKind::ClaudeDesktop,
            Scope::User,
            dir.join("Claude").join("claude_desktop_config.json"),
            None,
        );
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(dir) = dirs::data_dir() {
            push_mcp(
                out,
                ClientKind::ClaudeDesktop,
                Scope::User,
                dir.join("Claude").join("claude_desktop_config.json"),
                None,
            );
        }
        // Microsoft Store / MSIX virtualized Roaming path.
        if let Some(local) = dirs::data_local_dir() {
            push_mcp(
                out,
                ClientKind::ClaudeDesktop,
                Scope::User,
                local
                    .join("Packages")
                    .join("Claude_pzs8sxrjxfjjc")
                    .join("LocalCache")
                    .join("Roaming")
                    .join("Claude")
                    .join("claude_desktop_config.json"),
                None,
            );
        }
    }

    // Fallback for any other Unix-like OS.
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    if let Some(dir) = dirs::config_dir() {
        push_mcp(
            out,
            ClientKind::ClaudeDesktop,
            Scope::User,
            dir.join("Claude").join("claude_desktop_config.json"),
            None,
        );
    }
}

fn collect_claude_code(out: &mut Vec<DiscoveredConfig>, project_dir: Option<&Path>) {
    // Managed scope (enterprise deployment)
    #[cfg(target_os = "macos")]
    {
        let p = PathBuf::from("/Library")
            .join("Application Support")
            .join("ClaudeCode")
            .join("managed-mcp.json");
        push_mcp(out, ClientKind::ClaudeCode, Scope::Managed, p, None);
    }
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        push_mcp(
            out,
            ClientKind::ClaudeCode,
            Scope::Managed,
            base.join("ClaudeCode").join("managed-mcp.json"),
            None,
        );
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let p = PathBuf::from("/etc")
            .join("claude-code")
            .join("managed-mcp.json");
        push_mcp(out, ClientKind::ClaudeCode, Scope::Managed, p, None);
    }

    // User & Local scope: ~/.claude.json (respecting CLAUDE_CONFIG_DIR if set).
    if let Some(home) = dirs::home_dir() {
        push_mcp(
            out,
            ClientKind::ClaudeCode,
            Scope::User,
            home.join(".claude.json"),
            None,
        );

        let claude_dir = std::env::var_os("CLAUDE_CONFIG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".claude"));

        if claude_dir != home.join(".claude") {
            let alt = claude_dir.join(".claude.json");
            push_mcp(out, ClientKind::ClaudeCode, Scope::User, alt, None);
        }

        // Personal skills: ~/.claude/skills/<skill>/SKILL.md
        collect_skills_in_dir(
            out,
            ClientKind::ClaudeCode,
            Scope::User,
            &claude_dir.join("skills"),
            None,
        );
    }

    // Project scope: .mcp.json and .claude/skills/*/SKILL.md
    if let Some(proj) = project_dir {
        push_mcp(
            out,
            ClientKind::ClaudeCode,
            Scope::Project,
            proj.join(".mcp.json"),
            Some(proj),
        );
        collect_skills_in_dir(
            out,
            ClientKind::ClaudeCode,
            Scope::Project,
            &proj.join(".claude").join("skills"),
            Some(proj),
        );
    }
}

fn collect_cursor(out: &mut Vec<DiscoveredConfig>, project_dir: Option<&Path>) {
    if let Some(home) = dirs::home_dir() {
        push_mcp(
            out,
            ClientKind::Cursor,
            Scope::User,
            home.join(".cursor").join("mcp.json"),
            None,
        );
        collect_skills_in_dir(
            out,
            ClientKind::Cursor,
            Scope::User,
            &home.join(".cursor").join("skills"),
            None,
        );
    }
    if let Some(proj) = project_dir {
        push_mcp(
            out,
            ClientKind::Cursor,
            Scope::Project,
            proj.join(".cursor").join("mcp.json"),
            Some(proj),
        );
        collect_skills_in_dir(
            out,
            ClientKind::Cursor,
            Scope::Project,
            &proj.join(".cursor").join("skills"),
            Some(proj),
        );
    }
}

fn collect_vscode(out: &mut Vec<DiscoveredConfig>, project_dir: Option<&Path>) {
    // VS Code editor-managed user profile mcp.json:
    // macOS: ~/Library/Application Support/Code/User/mcp.json (dirs::data_dir)
    // Windows: %APPDATA%\Code\User\mcp.json (dirs::data_dir)
    // Linux: ~/.config/Code/User/mcp.json (dirs::config_dir)
    let user_base = if cfg!(any(target_os = "macos", target_os = "windows")) {
        dirs::data_dir()
    } else {
        dirs::config_dir()
    };
    if let Some(base) = user_base {
        for edition in ["Code", "Code - Insiders"] {
            push_mcp(
                out,
                ClientKind::Vscode,
                Scope::User,
                base.join(edition).join("User").join("mcp.json"),
                None,
            );
        }
    }

    // Modern Copilot portable user MCP config: ~/.copilot/mcp-config.json (or $COPILOT_HOME)
    let copilot_home = std::env::var_os("COPILOT_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".copilot")));
    if let Some(dir) = copilot_home {
        push_mcp(
            out,
            ClientKind::Vscode,
            Scope::User,
            dir.join("mcp-config.json"),
            None,
        );
    }

    if let Some(proj) = project_dir {
        push_mcp(
            out,
            ClientKind::Vscode,
            Scope::Project,
            proj.join(".vscode").join("mcp.json"),
            Some(proj),
        );
        // Workspace-root .mcp.json is also read by VS Code Copilot harness if present.
        if proj.join(".vscode").is_dir() && proj.join(".mcp.json").is_file() {
            push_mcp(
                out,
                ClientKind::Vscode,
                Scope::Project,
                proj.join(".mcp.json"),
                Some(proj),
            );
        }
    }
}

fn collect_skills_in_dir(
    out: &mut Vec<DiscoveredConfig>,
    client: ClientKind,
    scope: Scope,
    skills_dir: &Path,
    project_root: Option<&Path>,
) {
    let Ok(entries) = std::fs::read_dir(skills_dir) else {
        return;
    };
    let mut subdirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    subdirs.sort();
    for dir in subdirs {
        let skill_file = dir.join("SKILL.md");
        if skill_file.is_file() {
            out.push(DiscoveredConfig {
                client,
                scope,
                kind: ConfigKind::SkillMarkdown,
                path: skill_file,
                project_root: project_root.map(Path::to_path_buf),
                exists: true,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn discovers_project_configs_and_skills() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join(".mcp.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join(".cursor")).unwrap();
        std::fs::write(root.join(".cursor").join("mcp.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join(".vscode")).unwrap();
        std::fs::write(root.join(".vscode").join("mcp.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join(".claude").join("skills").join("my-skill")).unwrap();
        std::fs::write(
            root.join(".claude")
                .join("skills")
                .join("my-skill")
                .join("SKILL.md"),
            "---\nname: my-skill\n---\n",
        )
        .unwrap();

        let found = discover_existing(Some(root));
        assert!(found.iter().any(|c| c.client == ClientKind::ClaudeCode
            && c.kind == ConfigKind::McpJson
            && c.path == root.join(".mcp.json")));
        assert!(
            found
                .iter()
                .any(|c| c.client == ClientKind::ClaudeCode && c.kind == ConfigKind::SkillMarkdown)
        );
        assert!(
            found.iter().any(|c| c.client == ClientKind::Cursor
                && c.path == root.join(".cursor").join("mcp.json"))
        );
        assert!(
            found.iter().any(|c| c.client == ClientKind::Vscode
                && c.path == root.join(".vscode").join("mcp.json"))
        );
    }
}
