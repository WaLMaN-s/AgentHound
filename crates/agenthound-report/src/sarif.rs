//! SARIF 2.1.0 renderer for GitHub Code Scanning integration.

use std::collections::BTreeMap;

use agenthound_core::model::{Finding, ScanResult, Severity};
use serde::Serialize;

use crate::error::ReportError;

const SARIF_SCHEMA: &str = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: &'static str,
    semantic_version: String,
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: String,
    short_description: SarifMessage,
    default_configuration: SarifDefaultConfig,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDefaultConfig {
    level: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    partial_fingerprints: BTreeMap<String, String>,
    properties: SarifProperties,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifProperties {
    finding_id: String,
    severity: String,
    confidence: String,
    context_id: String,
    attack_path: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<SarifRegion>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: u32,
}

/// Render a [`ScanResult`] as SARIF 2.1.0 JSON.
pub fn render_sarif(result: &ScanResult) -> Result<String, ReportError> {
    let mut rules_map: BTreeMap<String, SarifRule> = BTreeMap::new();
    for f in &result.findings {
        rules_map
            .entry(f.rule_id.clone())
            .or_insert_with(|| SarifRule {
                id: f.rule_id.clone(),
                short_description: SarifMessage {
                    text: rule_short_desc(&f.rule_id, f),
                },
                default_configuration: SarifDefaultConfig {
                    level: sarif_level(f.severity),
                },
            });
    }

    let results = result
        .findings
        .iter()
        .map(|f| {
            let locations = f
                .locations
                .iter()
                .map(|loc| {
                    let uri = loc.path.to_string_lossy().replace('\\', "/");
                    SarifLocation {
                        physical_location: SarifPhysicalLocation {
                            artifact_location: SarifArtifactLocation { uri },
                            region: loc
                                .line
                                .filter(|l| *l >= 1)
                                .map(|l| SarifRegion { start_line: l }),
                        },
                    }
                })
                .collect();

            let mut partial_fingerprints = BTreeMap::new();
            partial_fingerprints.insert("agenthoundFindingId".to_owned(), f.id.clone());

            let msg = if f.path.is_empty() {
                format!("{}: {}", f.title, f.explanation)
            } else {
                format!(
                    "{} | Path: {} | {}",
                    f.title,
                    f.path.join(" -> "),
                    f.explanation
                )
            };

            SarifResult {
                rule_id: f.rule_id.clone(),
                level: sarif_level(f.severity),
                message: SarifMessage { text: msg },
                locations,
                partial_fingerprints,
                properties: SarifProperties {
                    finding_id: f.id.clone(),
                    severity: f.severity.as_str().to_owned(),
                    confidence: f.confidence.as_str().to_owned(),
                    context_id: f.context_id.clone(),
                    attack_path: f.path.clone(),
                },
            }
        })
        .collect();

    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "AgentHound",
                    semantic_version: result.tool_version.clone(),
                    information_uri: "https://github.com/agenthound/agenthound",
                    rules: rules_map.into_values().collect(),
                },
            },
            results,
        }],
    };

    Ok(serde_json::to_string_pretty(&log)?)
}

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn rule_short_desc(rule_id: &str, sample: &Finding) -> String {
    match rule_id {
        "AP001" => "Lethal trifecta: untrusted input + private data + external comms".to_owned(),
        "AP002" => "Indirect prompt injection to arbitrary code execution".to_owned(),
        "AP003" => "Private data accessible alongside external communication channel".to_owned(),
        "REV001" => "Unclassified MCP server or skill requires manual review".to_owned(),
        "HYG001" => "Unpinned package execution (npx -y or @latest)".to_owned(),
        "HYG002" => "Remote MCP server configured over plaintext HTTP/WS".to_owned(),
        "HYG003" => "Credentials inline in configuration".to_owned(),
        "HYG004" => "Overly broad filesystem root path".to_owned(),
        "HYG005" => "Shell wrapper launcher used for MCP server".to_owned(),
        "HYG006" => "Hostile control characters or prompt-injection markers in config".to_owned(),
        _ => sample.title.clone(),
    }
}
