use std::path::PathBuf;

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::tempdir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[allow(deprecated)]
fn agenthound_cmd() -> Command {
    Command::cargo_bin("agenthound").unwrap()
}

#[test]
fn discover_exits_zero() {
    agenthound_cmd().arg("discover").assert().code(0);
}

#[test]
fn safe_config_exits_zero() {
    let fixture = repo_root().join("tests/fixtures/safe.json");
    agenthound_cmd()
        .args(["scan", "--config"])
        .arg(&fixture)
        .assert()
        .code(0)
        .stdout(predicate::str::contains("Total findings: 0"));
}

#[test]
fn risky_config_exits_one_and_never_leaks_secrets() {
    let fixture = repo_root().join("tests/fixtures/risky.json");
    let out = agenthound_cmd()
        .args(["scan", "--config"])
        .arg(&fixture)
        .args(["--fail-on", "critical"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let stdout = String::from_utf8_lossy(&out);
    assert!(stdout.contains("AP001"));
    assert!(stdout.contains("AP002"));
    assert!(!stdout.contains("xoxb-1234567890-abcdef123456"));
    assert!(!stdout.contains("xoxb-super-secret-slack-token-9999"));
    assert!(!stdout.contains("sk-live-secret987654321"));
    assert!(!stdout.contains("ghp_SuperSecretGitHubToken1234567890"));
}

#[test]
fn fail_on_thresholds_work() {
    let fixture = repo_root().join("tests/fixtures/medium_only.json");
    agenthound_cmd()
        .args(["scan", "--config"])
        .arg(&fixture)
        .args(["--fail-on", "high"])
        .assert()
        .code(0);

    agenthound_cmd()
        .args(["scan", "--config"])
        .arg(&fixture)
        .args(["--fail-on", "medium"])
        .assert()
        .code(1);
}

#[test]
fn hostile_config_handles_bom_crlf_invalid_utf8_and_injection() {
    let fixture = repo_root().join("tests/fixtures/hostile.json");
    let out = agenthound_cmd()
        .args(["scan", "--config"])
        .arg(&fixture)
        .args(["--format", "html"])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let html = String::from_utf8_lossy(&out);
    assert!(html.contains("HYG006"));
    assert!(!html.contains("</script><img"));
    assert!(!html.contains("ghp_HostileSecretShouldNeverLeak987654"));
}

#[test]
fn operational_errors_exit_two() {
    let tmp = tempdir().unwrap();

    // Missing config
    agenthound_cmd()
        .args(["scan", "--config"])
        .arg(tmp.path().join("does-not-exist.json"))
        .assert()
        .code(2);

    // Deep JSON nesting
    let deep = repo_root().join("tests/fixtures/hostile_deep.json");
    agenthound_cmd()
        .args(["scan", "--config"])
        .arg(&deep)
        .assert()
        .code(2);

    // Oversized config (>16 MiB)
    let huge_path = tmp.path().join("huge.json");
    let huge = vec![b' '; 17 * 1024 * 1024];
    std::fs::write(&huge_path, huge).unwrap();
    agenthound_cmd()
        .args(["scan", "--config"])
        .arg(&huge_path)
        .assert()
        .code(2);

    // Invalid rules file
    let bad_rules = tmp.path().join("bad_rules.toml");
    std::fs::write(&bad_rules, "schema_version = 999\n").unwrap();
    agenthound_cmd()
        .args(["scan", "--config"])
        .arg(repo_root().join("tests/fixtures/safe.json"))
        .args(["--rules"])
        .arg(&bad_rules)
        .assert()
        .code(2);
}

#[test]
fn writes_out_files_for_all_formats() {
    let tmp = tempdir().unwrap();
    let fixture = repo_root().join("tests/fixtures/risky.json");
    for (fmt, ext) in [
        ("text", "txt"),
        ("json", "json"),
        ("sarif", "sarif"),
        ("html", "html"),
        ("mermaid", "mmd"),
    ] {
        let out_file = tmp.path().join(format!("report.{ext}"));
        agenthound_cmd()
            .args(["scan", "--config"])
            .arg(&fixture)
            .args(["--format", fmt, "--out"])
            .arg(&out_file)
            .assert()
            .code(1);
        let content = std::fs::read_to_string(&out_file).unwrap();
        assert!(!content.is_empty(), "empty output for {fmt}");
        assert!(!content.contains("ghp_SuperSecretGitHubToken1234567890"));
    }
}
