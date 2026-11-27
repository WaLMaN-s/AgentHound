use std::path::PathBuf;

use agenthound_core::analysis;
use agenthound_core::model::{ClientKind, ConfigKind, DiscoveredConfig, ScanResult, Scope};
use agenthound_core::rules::Ruleset;
use agenthound_report::OutputFormat;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn scan_fixture(name: &str) -> ScanResult {
    let rel = PathBuf::from("tests").join("fixtures").join(name);
    let abs = repo_root().join(&rel);
    let bytes = std::fs::read(&abs).unwrap();
    let cfg = DiscoveredConfig {
        client: ClientKind::Explicit,
        scope: Scope::Explicit,
        kind: ConfigKind::McpJson,
        path: rel,
        project_root: None,
        exists: true,
    };
    let parsed = agenthound_core::parser::parse_config_bytes(&cfg, &bytes).unwrap();
    let ruleset = Ruleset::load_embedded().unwrap();
    analysis::analyze_parsed(
        std::slice::from_ref(&cfg),
        &[(&cfg, parsed)],
        vec![],
        &ruleset,
    )
}

fn normalize_for_snapshot(s: &str) -> String {
    s.replace("tests\\\\fixtures\\\\", "tests/fixtures/")
        .replace("tests\\fixtures\\", "tests/fixtures/")
}

#[test]
fn snapshot_risky_all_formats() {
    let res = scan_fixture("risky.json");

    let text = normalize_for_snapshot(
        &agenthound_report::render(&res, OutputFormat::Text, false).unwrap(),
    );
    insta::assert_snapshot!("risky_text", text);

    let json = normalize_for_snapshot(
        &agenthound_report::render(&res, OutputFormat::Json, false).unwrap(),
    );
    insta::assert_snapshot!("risky_json", json);

    let sarif = normalize_for_snapshot(
        &agenthound_report::render(&res, OutputFormat::Sarif, false).unwrap(),
    );
    insta::assert_snapshot!("risky_sarif", sarif);

    let mermaid = normalize_for_snapshot(
        &agenthound_report::render(&res, OutputFormat::Mermaid, false).unwrap(),
    );
    insta::assert_snapshot!("risky_mermaid", mermaid);

    let html = normalize_for_snapshot(
        &agenthound_report::render(&res, OutputFormat::Html, false).unwrap(),
    );
    insta::assert_snapshot!("risky_html", html);
}

#[test]
fn snapshot_safe_text_and_json() {
    let res = scan_fixture("safe.json");
    let text = normalize_for_snapshot(
        &agenthound_report::render(&res, OutputFormat::Text, false).unwrap(),
    );
    insta::assert_snapshot!("safe_text", text);

    let json = normalize_for_snapshot(
        &agenthound_report::render(&res, OutputFormat::Json, false).unwrap(),
    );
    insta::assert_snapshot!("safe_json", json);
}

#[test]
fn published_json_schema_is_up_to_date() {
    let schema = schemars::schema_for!(ScanResult);
    let rendered = serde_json::to_string_pretty(&schema).unwrap();
    let schema_path = repo_root().join("schemas/report.schema.json");
    if std::env::var_os("AGENTHOUND_UPDATE_SCHEMA").is_some() {
        if let Some(parent) = schema_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&schema_path, format!("{rendered}\n")).unwrap();
        return;
    }
    let existing = std::fs::read_to_string(&schema_path).unwrap();
    assert_eq!(
        existing.trim(),
        rendered.trim(),
        "schemas/report.schema.json is out of date"
    );
}
