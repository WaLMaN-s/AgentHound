//! Colored terminal text renderer with cyberpunk ASCII banner and severity table.

use std::fmt::Write as _;

use agenthound_core::model::{ScanResult, Severity};
use anstyle::{AnsiColor, Color, Style};

const BANNER: &str = r#"
    ___                    __  __  __                      __
   /   | ____ ____  ____  / /_/ / / /___  __  ______  ____/ /
  / /| |/ __ `/ _ \/ __ \/ __/ /_/ / __ \/ / / / __ \/ __  / 
 / ___ / /_/ /  __/ / / / /_/ __  / /_/ / /_/ / / / / /_/ /  
/_/  |_\__, /\___/_/ /_/\__/_/ /_/\____/\__,_/_/ /_/\__,_/   
      /____/   [ AI AGENT ATTACK-PATH AUDITOR // OFFLINE ]   
"#;

/// Render a human-readable report. When `color` is `false`, no ANSI escape
/// sequences are emitted.
#[must_use]
pub fn render_text(result: &ScanResult, color: bool) -> String {
    let mut out = String::new();
    let cyan = if color {
        Style::new()
            .fg_color(Some(Color::Ansi(AnsiColor::BrightCyan)))
            .bold()
    } else {
        Style::new()
    };
    let dim = if color {
        Style::new().dimmed()
    } else {
        Style::new()
    };
    let bold = if color {
        Style::new().bold()
    } else {
        Style::new()
    };

    paint(&mut out, cyan, BANNER);
    let _ = writeln!(
        out,
        "{}",
        styled(
            color,
            dim,
            &format!(
                "v{} | rules schema v{} | configs: {} | contexts: {}",
                result.tool_version,
                result.rules_schema_version,
                result.configs_scanned.len(),
                result.contexts.len()
            )
        )
    );
    out.push('\n');

    // Summary severity table
    paint(&mut out, bold, "=== SEVERITY SUMMARY ===\n");
    let rows = [
        (Severity::Critical, result.summary.critical),
        (Severity::High, result.summary.high),
        (Severity::Medium, result.summary.medium),
        (Severity::Low, result.summary.low),
        (Severity::Info, result.summary.info),
    ];
    out.push_str("+------------+-------+\n");
    out.push_str("| SEVERITY   | COUNT |\n");
    out.push_str("+------------+-------+\n");
    for (sev, count) in rows {
        let label = format!("{:<10}", sev.as_str().to_ascii_uppercase());
        let colored_label = styled(color, severity_style(sev), &label);
        let _ = writeln!(out, "| {colored_label} | {count:>5} |");
    }
    out.push_str("+------------+-------+\n");
    let _ = writeln!(out, "Total findings: {}\n", result.summary.total);

    if !result.diagnostics.is_empty() {
        paint(&mut out, bold, "=== PARSE DIAGNOSTICS ===\n");
        for d in &result.diagnostics {
            let _ = writeln!(out, "  [!] {}: {}", d.path.display(), d.message);
        }
        out.push('\n');
    }

    // Contexts overview
    if !result.contexts.is_empty() {
        paint(&mut out, bold, "=== AGENT CONTEXTS ===\n");
        for ctx in &result.contexts {
            let _ = writeln!(
                out,
                "  * {} (servers: {}, skills: {}, shadowed: {}, disabled: {})",
                ctx.context_id,
                ctx.servers.len(),
                ctx.skills.len(),
                ctx.shadowed_servers.len(),
                ctx.disabled_servers.len()
            );
            for srv in &ctx.servers {
                let caps: Vec<String> = ctx
                    .classifications
                    .get(&srv.node_id)
                    .into_iter()
                    .flatten()
                    .map(|m| format!("{}({})", m.capability, m.confidence))
                    .collect();
                let cap_str = if caps.is_empty() {
                    "unclassified".to_owned()
                } else {
                    caps.join(", ")
                };
                let _ = writeln!(out, "      - [server] {} -> [{}]", srv.name, cap_str);
            }
            for sk in &ctx.skills {
                let caps: Vec<String> = ctx
                    .classifications
                    .get(&sk.node_id)
                    .into_iter()
                    .flatten()
                    .map(|m| format!("{}({})", m.capability, m.confidence))
                    .collect();
                let cap_str = if caps.is_empty() {
                    "unclassified".to_owned()
                } else {
                    caps.join(", ")
                };
                let _ = writeln!(out, "      - [skill]  {} -> [{}]", sk.name, cap_str);
            }
        }
        out.push('\n');
    }

    // Findings
    paint(&mut out, bold, "=== FINDINGS ===\n");
    if result.findings.is_empty() {
        out.push_str("  No findings.\n");
        return out;
    }

    for f in &result.findings {
        let sev_tag = format!("[{}]", f.severity.as_str().to_ascii_uppercase());
        let sev_rendered = styled(color, severity_style(f.severity), &sev_tag);
        let _ = writeln!(
            out,
            "{sev_rendered} {} ({}, confidence: {}) — {}",
            f.id, f.rule_id, f.confidence, f.title
        );
        let _ = writeln!(out, "  Context: {}", f.context_id);
        if !f.path.is_empty() {
            let _ = writeln!(out, "  Path:    {}", f.path.join(" -> "));
        }
        for loc in &f.locations {
            match loc.line {
                Some(line) => {
                    let _ = writeln!(out, "  Source:  {}:{}", loc.path.display(), line);
                }
                None => {
                    let _ = writeln!(out, "  Source:  {}", loc.path.display());
                }
            }
        }
        let _ = writeln!(out, "  Detail:  {}", f.explanation);
        if !f.mitigations.is_empty() {
            out.push_str("  Mitigations:\n");
            for m in &f.mitigations {
                let _ = writeln!(out, "    {}. {}: {}", m.rank, m.action, m.detail);
            }
        }
        out.push('\n');
    }

    out
}

fn severity_style(sev: Severity) -> Style {
    match sev {
        Severity::Critical => Style::new()
            .fg_color(Some(Color::Ansi(AnsiColor::BrightRed)))
            .bold(),
        Severity::High => Style::new()
            .fg_color(Some(Color::Ansi(AnsiColor::Red)))
            .bold(),
        Severity::Medium => Style::new()
            .fg_color(Some(Color::Ansi(AnsiColor::Yellow)))
            .bold(),
        Severity::Low => Style::new().fg_color(Some(Color::Ansi(AnsiColor::Blue))),
        Severity::Info => Style::new().fg_color(Some(Color::Ansi(AnsiColor::Cyan))),
    }
}

fn paint(out: &mut String, style: Style, text: &str) {
    let _ = write!(out, "{style}{text}{style:#}");
}

fn styled(color: bool, style: Style, text: &str) -> String {
    if color {
        format!("{style}{text}{style:#}")
    } else {
        text.to_owned()
    }
}
