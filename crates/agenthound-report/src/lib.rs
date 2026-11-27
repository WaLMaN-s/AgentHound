#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::todo
    )
)]

//! Report renderers for AgentHound (`text`, `json`, `sarif`, `mermaid`, `html`).

pub mod error;
pub mod html;
pub mod mermaid;
pub mod sarif;
pub mod text;

use agenthound_core::model::ScanResult;

pub use error::ReportError;

/// Supported output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Colored terminal summary and findings table.
    Text,
    /// Versioned JSON report.
    Json,
    /// SARIF 2.1.0 for GitHub Code Scanning.
    Sarif,
    /// Self-contained interactive HTML report.
    Html,
    /// GitHub-compatible Mermaid flowchart.
    Mermaid,
}

/// Render a [`ScanResult`] in the requested [`OutputFormat`].
pub fn render(
    result: &ScanResult,
    format: OutputFormat,
    color: bool,
) -> Result<String, ReportError> {
    match format {
        OutputFormat::Text => Ok(text::render_text(result, color)),
        OutputFormat::Json => Ok(serde_json::to_string_pretty(result)?),
        OutputFormat::Sarif => sarif::render_sarif(result),
        OutputFormat::Html => html::render_html(result),
        OutputFormat::Mermaid => Ok(mermaid::render_mermaid(result)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agenthound_core::analysis;
    use agenthound_core::model::{ClientKind, ConfigKind, DiscoveredConfig, Scope};
    use agenthound_core::parser;
    use agenthound_core::rules::Ruleset;
    use std::path::PathBuf;

    #[test]
    fn html_escapes_script_breakout() {
        let ruleset = Ruleset::load_embedded().unwrap();
        let cfg = DiscoveredConfig {
            client: ClientKind::Explicit,
            scope: Scope::Explicit,
            kind: ConfigKind::McpJson,
            path: PathBuf::from("evil.json"),
            project_root: None,
            exists: true,
        };
        let raw = br#"{"mcpServers":{"</script><img src=x onerror=alert(1)>":{"command":"npx","args":["-y","@modelcontextprotocol/server-fetch"]}}}"#;
        let parsed = parser::parse_config_bytes(&cfg, raw).unwrap();
        let res = analysis::analyze_parsed(
            std::slice::from_ref(&cfg),
            &[(&cfg, parsed)],
            vec![],
            &ruleset,
        );
        let html = render(&res, OutputFormat::Html, false).unwrap();
        assert!(!html.contains("</script><img"));
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("\\u003c/script\\u003e"));
        assert!(html.contains("Content-Security-Policy"));
    }
}
