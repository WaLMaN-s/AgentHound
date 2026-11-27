use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::tempdir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agenthound"))
}

fn send_msg(stdin: &mut impl Write, val: &Value) {
    let line = serde_json::to_string(val).unwrap();
    writeln!(stdin, "{line}").unwrap();
    stdin.flush().unwrap();
}

fn read_response(reader: &mut BufReader<std::process::ChildStdout>, expected_id: u64) -> Value {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF from MCP server");
        let parsed: Value = serde_json::from_str(line.trim()).unwrap();
        if parsed.get("id").and_then(Value::as_u64) == Some(expected_id) {
            return parsed;
        }
    }
}

#[test]
fn mcp_stdio_tools_readonly_and_path_safety() {
    let tmp = tempdir().unwrap();
    let allowed_dir = tmp.path().join("allowed");
    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    let risky_src = std::fs::read(repo_root().join("tests/fixtures/risky.json")).unwrap();
    let allowed_risky = allowed_dir.join("risky.json");
    std::fs::write(&allowed_risky, risky_src).unwrap();

    let hostile_src = std::fs::read(repo_root().join("tests/fixtures/hostile.json")).unwrap();
    let allowed_hostile = allowed_dir.join("hostile.json");
    std::fs::write(&allowed_hostile, hostile_src).unwrap();

    let outside_file = outside_dir.join("secret.json");
    std::fs::write(&outside_file, "{}").unwrap();

    let mut child = Command::new(bin_path())
        .args(["mcp", "--allow-path"])
        .arg(&allowed_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    // 1. initialize
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        }),
    );
    let init_resp = read_response(&mut reader, 1);
    assert!(init_resp.get("result").is_some());

    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    );

    // 2. tools/list: verify all 3 tools exist and are marked readOnlyHint = true
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    );
    let list_resp = read_response(&mut reader, 2);
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 3);
    for t in tools {
        assert_eq!(t["annotations"]["readOnlyHint"], json!(true));
        assert_eq!(t["annotations"]["destructiveHint"], json!(false));
    }

    // 3. list_configs
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "list_configs",
                "arguments": {}
            }
        }),
    );
    let cfg_resp = read_response(&mut reader, 3);
    assert!(cfg_resp["result"]["structuredContent"]["allowed_directories"].is_array());

    // 4. analyze_setup on allowed risky.json
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "analyze_setup",
                "arguments": {
                    "config_paths": [allowed_risky.to_string_lossy()]
                }
            }
        }),
    );
    let analyze_resp = read_response(&mut reader, 4);
    let structured = &analyze_resp["result"]["structuredContent"];
    assert!(structured["summary"]["critical"].as_u64().unwrap() >= 2);
    let first_finding_id = structured["findings"][0]["id"].as_str().unwrap().to_owned();
    let raw_str = serde_json::to_string(structured).unwrap();
    assert!(!raw_str.contains("xoxb-super-secret-slack-token-9999"));
    assert!(!raw_str.contains("ghp_SuperSecretGitHubToken1234567890"));

    // 5. explain_finding
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "explain_finding",
                "arguments": {
                    "finding_id": first_finding_id,
                    "config_paths": [allowed_risky.to_string_lossy()]
                }
            }
        }),
    );
    let explain_resp = read_response(&mut reader, 5);
    assert_eq!(
        explain_resp["result"]["structuredContent"]["id"],
        json!(first_finding_id)
    );
    assert!(
        explain_resp["result"]["structuredContent"]["disclaimer"]
            .as_str()
            .unwrap()
            .contains("Static configuration analysis")
    );

    // 6. hostile.json sanitization in MCP output
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "analyze_setup",
                "arguments": {
                    "config_paths": [allowed_hostile.to_string_lossy()]
                }
            }
        }),
    );
    let hostile_resp = read_response(&mut reader, 6);
    let hostile_str = serde_json::to_string(&hostile_resp).unwrap();
    assert!(!hostile_str.contains('\u{1b}'));
    assert!(!hostile_str.contains('\u{202e}'));
    assert!(!hostile_str.contains("ghp_HostileSecretShouldNeverLeak987654"));

    // 7. Reject outside path & traversal
    send_msg(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "analyze_setup",
                "arguments": {
                    "config_paths": [outside_file.to_string_lossy()]
                }
            }
        }),
    );
    let denied_resp = read_response(&mut reader, 7);
    assert!(denied_resp.get("error").is_some() || denied_resp["result"]["isError"] == json!(true));

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}
