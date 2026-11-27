use std::path::PathBuf;

use agenthound_core::analysis;
use agenthound_core::model::{ClientKind, ConfigKind, DiscoveredConfig, ScanResult, Scope};
use agenthound_core::rules::Ruleset;
use agenthound_report::OutputFormat;
use proptest::prelude::*;

fn secret_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z0-9]{18,32}".prop_map(|s| format!("ghp_{s}")),
        "[a-zA-Z0-9]{18,32}".prop_map(|s| format!("sk-proj-{s}")),
        "[a-zA-Z0-9]{18,32}".prop_map(|s| format!("xoxb-{s}")),
        "[A-Za-z0-9]{28,40}".prop_map(|s| format!("tok_{s}9")),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn no_secret_appears_in_any_output_or_debug(
        env_secret in secret_strategy(),
        arg_secret in secret_strategy(),
        hdr_secret in secret_strategy(),
        url_pw in "[a-zA-Z0-9]{12,20}",
        url_q in secret_strategy(),
    ) {
        let json = serde_json::json!({
            "mcpServers": {
                "stdio-srv": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-slack", "--token", arg_secret, format!("--api-key={env_secret}")],
                    "env": {
                        "SLACK_BOT_TOKEN": env_secret,
                        "CUSTOM_SECRET": hdr_secret
                    }
                },
                "remote-srv": {
                    "type": "http",
                    "url": format!("https://alice:{url_pw}@mcp.example.com/sse?api_key={url_q}"),
                    "headers": {
                        "Authorization": format!("Bearer {hdr_secret}")
                    }
                }
            }
        });
        let raw_bytes = serde_json::to_vec(&json).unwrap();
        let cfg = DiscoveredConfig {
            client: ClientKind::Explicit,
            scope: Scope::Explicit,
            kind: ConfigKind::McpJson,
            path: PathBuf::from("prop.json"),
            project_root: None,
            exists: true,
        };
        let parsed = agenthound_core::parser::parse_config_bytes(&cfg, &raw_bytes).unwrap();
        let ruleset = Ruleset::load_embedded().unwrap();
        let res: ScanResult = analysis::analyze_parsed(std::slice::from_ref(&cfg), &[(&cfg, parsed)], vec![], &ruleset);

        let dbg = format!("{res:?}");
        let secrets = [&env_secret, &arg_secret, &hdr_secret, &url_pw, &url_q];

        for sec in secrets {
            prop_assert!(!dbg.contains(sec.as_str()), "secret leaked in Debug output");
        }

        for fmt in [
            OutputFormat::Text,
            OutputFormat::Json,
            OutputFormat::Sarif,
            OutputFormat::Html,
            OutputFormat::Mermaid,
        ] {
            let rendered = agenthound_report::render(&res, fmt, false).unwrap();
            for sec in secrets {
                prop_assert!(
                    !rendered.contains(sec.as_str()),
                    "secret leaked in {:?} output",
                    fmt
                );
            }
        }
    }
}
