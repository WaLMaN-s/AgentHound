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

//! AgentHound CLI and MCP server entrypoint.
//!
//! Exit codes:
//! * `0`: clean (no findings at or above `--fail-on`)
//! * `1`: one or more findings at or above `--fail-on`
//! * `2`: operational error (invalid arguments, unreadable config/rules, I/O error)

mod mcp;
mod path_guard;

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use agenthound_core::analysis;
use agenthound_core::discovery;
use agenthound_core::model::{ClientKind, DiscoveredConfig, Scope, Severity};
use agenthound_core::parser;
use agenthound_core::rules::Ruleset;
use agenthound_report::OutputFormat;
use anstream::ColorChoice;
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "agenthound",
    version,
    about = "Offensive-minded, read-only attack-path auditor for AI agent MCP & skill configs"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Discover AI agent MCP and skill configuration files on this host.
    Discover,
    /// Scan discovered or explicit configuration files for attack paths and hygiene issues.
    Scan {
        /// Explicit configuration file path (skips auto-discovery).
        #[arg(long = "config", value_name = "PATH")]
        config: Option<PathBuf>,
        /// Custom capability rules TOML file (overrides embedded ruleset).
        #[arg(long = "rules", value_name = "PATH")]
        rules: Option<PathBuf>,
        /// Output format.
        #[arg(long = "format", value_enum, default_value_t = CliFormat::Text)]
        format: CliFormat,
        /// Write output to FILE instead of stdout.
        #[arg(long = "out", value_name = "FILE")]
        out: Option<PathBuf>,
        /// Exit with code 1 when any finding has severity at or above this threshold.
        #[arg(long = "fail-on", value_enum, default_value_t = FailOn::Medium)]
        fail_on: FailOn,
    },
    /// Run a read-only Model Context Protocol (MCP) server over stdio.
    Mcp {
        /// Additional config files or directories the MCP server is permitted to read.
        #[arg(long = "allow-path", value_name = "PATH")]
        allow_path: Vec<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliFormat {
    Text,
    Json,
    Sarif,
    Html,
    Mermaid,
}

impl From<CliFormat> for OutputFormat {
    fn from(value: CliFormat) -> Self {
        match value {
            CliFormat::Text => Self::Text,
            CliFormat::Json => Self::Json,
            CliFormat::Sarif => Self::Sarif,
            CliFormat::Html => Self::Html,
            CliFormat::Mermaid => Self::Mermaid,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOn {
    Medium,
    High,
    Critical,
}

impl From<FailOn> for Severity {
    fn from(value: FailOn) -> Self {
        match value {
            FailOn::Medium => Self::Medium,
            FailOn::High => Self::High,
            FailOn::Critical => Self::Critical,
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            let mut stderr = anstream::stderr().lock();
            let _ = writeln!(stderr, "agenthound error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Discover => cmd_discover(),
        Commands::Scan {
            config,
            rules,
            format,
            out,
            fail_on,
        } => cmd_scan(config, rules, format, out, fail_on),
        Commands::Mcp { allow_path } => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(mcp::serve_stdio(&allow_path))?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_discover() -> anyhow::Result<ExitCode> {
    let cwd = std::env::current_dir().ok();
    let all = discovery::discover_configs(cwd.as_deref());
    let existing: Vec<&DiscoveredConfig> = all.iter().filter(|c| c.exists).collect();

    let mut stdout = anstream::stdout().lock();
    writeln!(
        stdout,
        "Discovered {} existing config file(s):",
        existing.len()
    )?;
    for cfg in &existing {
        writeln!(
            stdout,
            "  [{}:{}] {}",
            cfg.client,
            cfg.scope,
            cfg.path.display()
        )?;
    }
    if existing.is_empty() {
        writeln!(stdout, "  (none found)")?;
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_scan(
    config: Option<PathBuf>,
    rules: Option<PathBuf>,
    format: CliFormat,
    out: Option<PathBuf>,
    fail_on: FailOn,
) -> anyhow::Result<ExitCode> {
    let ruleset = match rules {
        Some(path) => Ruleset::load_file(&path)?,
        None => Ruleset::load_embedded()?,
    };

    let (configs, explicit_mode) = match config {
        Some(path) => {
            if !path.exists() {
                anyhow::bail!("config file does not exist: {}", path.display());
            }
            let dc = DiscoveredConfig {
                client: ClientKind::Explicit,
                scope: Scope::Explicit,
                kind: parser::infer_config_kind(&path),
                path,
                project_root: None,
                exists: true,
            };
            (vec![dc], true)
        }
        None => {
            let cwd = std::env::current_dir().ok();
            (discovery::discover_existing(cwd.as_deref()), false)
        }
    };

    let result = analysis::analyze_configs(&configs, &ruleset);

    // In explicit --config mode, a failed parse is an operational error (exit 2).
    if explicit_mode
        && !result.diagnostics.is_empty()
        && let Some(diag) = result.diagnostics.first()
    {
        anyhow::bail!("{}: {}", diag.path.display(), diag.message);
    }

    let use_color =
        out.is_none() && anstream::AutoStream::choice(&std::io::stdout()) != ColorChoice::Never;

    let rendered = agenthound_report::render(&result, format.into(), use_color)?;

    match out {
        Some(path) => {
            std::fs::write(&path, rendered.as_bytes())?;
        }
        None => {
            let mut stdout = anstream::stdout().lock();
            stdout.write_all(rendered.as_bytes())?;
            if !rendered.ends_with('\n') {
                writeln!(stdout)?;
            }
        }
    }

    let threshold: Severity = fail_on.into();
    let exceeded = result.findings.iter().any(|f| f.severity >= threshold);
    if exceeded {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}
