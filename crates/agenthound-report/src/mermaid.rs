//! Mermaid flowchart renderer suitable for GitHub READMEs.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use agenthound_core::model::{GraphNodeKind, ScanResult, Severity};

/// Render the attack graph as a GitHub-compatible Mermaid `flowchart LR`.
#[must_use]
pub fn render_mermaid(result: &ScanResult) -> String {
    let mut out = String::from("flowchart LR\n");
    if result.graph.nodes.is_empty() {
        out.push_str("  empty[\"No MCP servers or skills discovered\"]\n");
        return out;
    }

    // Assign deterministic short Mermaid node IDs (`n0`, `n1`, ...).
    let mut id_map: BTreeMap<&str, String> = BTreeMap::new();
    for (idx, node) in result.graph.nodes.iter().enumerate() {
        id_map.insert(node.id.as_str(), format!("n{idx}"));
    }

    // Group nodes by context_id in deterministic order.
    let mut by_ctx: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (idx, node) in result.graph.nodes.iter().enumerate() {
        by_ctx.entry(node.context_id.as_str()).or_default().push(idx);
    }

    for (ctx_idx, (ctx_id, node_indices)) in by_ctx.iter().enumerate() {
        let _ = writeln!(
            out,
            "  subgraph ctx{ctx_idx}[\"{}\"]",
            escape_mermaid(ctx_id)
        );
        for &idx in node_indices {
            let Some(node) = result.graph.nodes.get(idx) else {
                continue;
            };
            let Some(mid) = id_map.get(node.id.as_str()) else {
                continue;
            };
            let label = escape_mermaid(&node.label);
            let cls = severity_class(node.max_severity);
            match node.kind {
                GraphNodeKind::Context => {
                    let _ = writeln!(out, "    {mid}([\"{label}\"]):::{cls}");
                }
                GraphNodeKind::Server | GraphNodeKind::Skill => {
                    let caps: Vec<&str> = node
                        .capabilities
                        .iter()
                        .map(|c| c.as_str())
                        .collect();
                    let cap_suffix = if caps.is_empty() {
                        "unclassified".to_owned()
                    } else {
                        caps.join(", ")
                    };
                    let _ = writeln!(
                        out,
                        "    {mid}[\"{label}<br/>({})\"]:::{cls}",
                        escape_mermaid(&cap_suffix)
                    );
                }
            }
        }
        out.push_str("  end\n");
    }

    for edge in &result.graph.edges {
        if let (Some(u), Some(v)) = (
            id_map.get(edge.from.as_str()),
            id_map.get(edge.to.as_str()),
        ) {
            let _ = writeln!(out, "  {u} -->|\"{}\"| {v}", escape_mermaid(&edge.label));
        }
    }

    out.push_str(
        "  classDef critical fill:#7f1d1d,stroke:#ef4444,color:#fef2f2,stroke-width:2px\n",
    );
    out.push_str("  classDef high fill:#7c2d12,stroke:#f97316,color:#fff7ed,stroke-width:2px\n");
    out.push_str("  classDef medium fill:#713f12,stroke:#eab308,color:#fefce8,stroke-width:2px\n");
    out.push_str("  classDef low fill:#1e3a8a,stroke:#3b82f6,color:#eff6ff\n");
    out.push_str("  classDef info fill:#164e63,stroke:#06b6d4,color:#ecfeff\n");
    out.push_str("  classDef clean fill:#14532d,stroke:#22c55e,color:#f0fdf4\n");

    out
}

fn severity_class(sev: Option<Severity>) -> &'static str {
    match sev {
        Some(Severity::Critical) => "critical",
        Some(Severity::High) => "high",
        Some(Severity::Medium) => "medium",
        Some(Severity::Low) => "low",
        Some(Severity::Info) => "info",
        None => "clean",
    }
}

/// Escape config-derived strings so they cannot break out of Mermaid quoted
/// labels or inject Mermaid directives/HTML.
#[must_use]
pub fn escape_mermaid(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("#quot;"),
            '<' => out.push_str("#lt;"),
            '>' => out.push_str("#gt;"),
            '&' => out.push_str("#amp;"),
            ';' => out.push_str("#59;"),
            '[' => out.push_str("#91;"),
            ']' => out.push_str("#93;"),
            '(' => out.push_str("#40;"),
            ')' => out.push_str("#41;"),
            '{' => out.push_str("#123;"),
            '}' => out.push_str("#125;"),
            '`' => out.push('\''),
            '\r' | '\n' => out.push(' '),
            c if c.is_control() => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}
