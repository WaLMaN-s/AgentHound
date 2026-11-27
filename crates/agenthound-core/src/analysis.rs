//! Context resolution, attack-path reachability analysis, and hygiene auditing.
//!
//! Client isolation invariant: configurations from different clients (Claude
//! Desktop, Claude Code, Cursor, VS Code) are NEVER merged into the same
//! [`AgentContext`]. Within a single client, documented scoping and precedence
//! rules select the active server definitions.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::graph::{self, ContextGraph};
use crate::ids;
use crate::model::{
    AgentContext, Capability, ClientKind, Confidence, DiscoveredConfig, Finding, FindingCategory,
    FindingLocation, Mitigation, ParseDiagnostic, REPORT_SCHEMA_VERSION, ScanResult, Scope,
    ServerConfig, Severity, SeveritySummary, SkillConfig, Transport,
};
use crate::parser::{self, ParsedFile};
use crate::rules::Ruleset;
use crate::secrets::RedactionReason;

/// Rule IDs emitted by analysis.
pub mod rule_ids {
    /// Untrusted input + private data + external comms (lethal trifecta).
    pub const LETHAL_TRIFECTA: &str = "AP001";
    /// Untrusted input + code execution (injection-to-RCE).
    pub const INJECTION_TO_RCE: &str = "AP002";
    /// Private data + external comms without untrusted source.
    pub const PRIVATE_TO_EXTERNAL: &str = "AP003";
    /// Unclassified server or skill requiring manual review.
    pub const UNCLASSIFIED_TOOL: &str = "REV001";
    /// Unpinned `npx -y` or `@latest` package invocation.
    pub const UNPINNED_PACKAGE: &str = "HYG001";
    /// Remote server over plain unencrypted HTTP / WS.
    pub const PLAINTEXT_REMOTE: &str = "HYG002";
    /// Credentials inline in arguments, URLs, or literal env/header values.
    pub const INLINE_CREDENTIAL: &str = "HYG003";
    /// Overly broad filesystem root (home directory or `/`).
    pub const BROAD_FS_ROOT: &str = "HYG004";
    /// Shell wrapper launcher (`sh -c`, `bash -c`, `cmd /c`, `powershell -Command`).
    pub const SHELL_WRAPPER: &str = "HYG005";
    /// Hostile control/invisible characters or prompt-injection markers in config strings.
    pub const HOSTILE_CONFIG_STRING: &str = "HYG006";
}

/// Analyze a set of configuration files using `ruleset`.
#[must_use]
pub fn analyze_configs(configs: &[DiscoveredConfig], ruleset: &Ruleset) -> ScanResult {
    let mut parsed_entries: Vec<(&DiscoveredConfig, ParsedFile)> = Vec::new();
    let mut diagnostics: Vec<ParseDiagnostic> = Vec::new();

    for cfg in configs {
        match parser::parse_config_file(cfg) {
            Ok(parsed) => parsed_entries.push((cfg, parsed)),
            Err(err) => diagnostics.push(ParseDiagnostic {
                path: cfg.path.clone(),
                message: err.to_string(),
            }),
        }
    }

    analyze_parsed(configs, &parsed_entries, diagnostics, ruleset)
}

/// Analyze already-parsed config artifacts (useful for testing and fuzzing).
#[must_use]
pub fn analyze_parsed(
    configs: &[DiscoveredConfig],
    parsed_entries: &[(&DiscoveredConfig, ParsedFile)],
    mut diagnostics: Vec<ParseDiagnostic>,
    ruleset: &Ruleset,
) -> ScanResult {
    diagnostics.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.message.cmp(&b.message)));

    let mut contexts = resolve_contexts(parsed_entries);

    let mut context_graphs = Vec::with_capacity(contexts.len());
    let mut findings = Vec::new();

    for ctx in &mut contexts {
        classify_context(ctx, ruleset);
        let cg = ContextGraph::build(ctx);
        findings.extend(evaluate_attack_paths(ctx, &cg));
        findings.extend(evaluate_unclassified(ctx));
        findings.extend(evaluate_hygiene(ctx));
        context_graphs.push(cg);
    }

    // Deduplicate and sort deterministically: highest severity first, then finding ID.
    let mut deduped: BTreeMap<String, Finding> = BTreeMap::new();
    for f in findings {
        deduped.entry(f.id.clone()).or_insert(f);
    }
    let mut findings: Vec<Finding> = deduped.into_values().collect();
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)));

    let graph = graph::merge_graphs(&context_graphs, &findings);
    let summary = SeveritySummary::from_findings(&findings);

    ScanResult {
        schema_version: REPORT_SCHEMA_VERSION.to_owned(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        rules_schema_version: ruleset.schema_version,
        configs_scanned: configs.to_vec(),
        diagnostics,
        contexts,
        findings,
        summary,
        graph,
    }
}

/// Resolve client-isolated [`AgentContext`]s respecting per-client scoping and
/// precedence rules.
fn resolve_contexts(parsed_entries: &[(&DiscoveredConfig, ParsedFile)]) -> Vec<AgentContext> {
    #[derive(Default)]
    struct Bucket {
        servers: Vec<ServerConfig>,
        skills: Vec<SkillConfig>,
        disabled: BTreeMap<Option<PathBuf>, BTreeSet<String>>,
    }

    let mut by_client: BTreeMap<ClientKind, Bucket> = BTreeMap::new();
    for (cfg, parsed) in parsed_entries {
        let bucket = by_client.entry(cfg.client).or_default();
        bucket.servers.extend(parsed.servers.iter().cloned());
        bucket.skills.extend(parsed.skills.iter().cloned());
        for (proj, name) in &parsed.disabled_servers {
            bucket
                .disabled
                .entry(proj.clone())
                .or_default()
                .insert(name.clone());
        }
    }

    let mut contexts = Vec::new();

    for (client, bucket) in by_client {
        // Determine distinct project roots seen for this client.
        let mut projects: BTreeSet<PathBuf> = BTreeSet::new();
        for s in &bucket.servers {
            if let Some(p) = &s.project_root {
                projects.insert(p.clone());
            }
        }
        for sk in &bucket.skills {
            if let Some(p) = &sk.project_root {
                projects.insert(p.clone());
            }
        }

        if projects.is_empty() {
            let ctx = build_single_context(
                client,
                None,
                &bucket.servers,
                &bucket.skills,
                &bucket.disabled,
            );
            if !ctx.servers.is_empty()
                || !ctx.skills.is_empty()
                || !ctx.disabled_servers.is_empty()
            {
                contexts.push(ctx);
            }
        } else {
            for proj in projects {
                let ctx = build_single_context(
                    client,
                    Some(&proj),
                    &bucket.servers,
                    &bucket.skills,
                    &bucket.disabled,
                );
                if !ctx.servers.is_empty()
                    || !ctx.skills.is_empty()
                    || !ctx.disabled_servers.is_empty()
                {
                    contexts.push(ctx);
                }
            }
        }
    }

    contexts.sort_by(|a, b| a.context_id.cmp(&b.context_id));
    contexts
}

fn build_single_context(
    client: ClientKind,
    project_root: Option<&Path>,
    all_servers: &[ServerConfig],
    all_skills: &[SkillConfig],
    disabled_map: &BTreeMap<Option<PathBuf>, BTreeSet<String>>,
) -> AgentContext {
    // Precedence within a client:
    // - Claude Code: Managed (4) > Local (3) > Project (2) > User (1).
    //   If a Managed config exists (even with empty mcpServers? Wait: if managed-mcp.json
    //   was discovered & parsed, exclusive control only takes effect when managed file exists;
    //   we handle explicit precedence by rank without dropping User/Project unless shadowed).
    // - Cursor / VS Code: Project (2) > User (1).
    // - Claude Desktop / Explicit: User / Explicit.

    let mut disabled_names: BTreeSet<String> = disabled_map
        .get(&None)
        .cloned()
        .unwrap_or_default();
    if let Some(proj) = project_root {
        if let Some(proj_disabled) = disabled_map.get(&Some(proj.to_path_buf())) {
            disabled_names.extend(proj_disabled.iter().cloned());
        }
    }

    // Collect applicable servers for this (client, project_root) context.
    let mut by_name: BTreeMap<String, Vec<ServerConfig>> = BTreeMap::new();
    for srv in all_servers {
        let applies = match srv.project_root.as_deref() {
            None => true,
            Some(srv_proj) => project_root == Some(srv_proj),
        };
        if applies {
            by_name.entry(srv.name.clone()).or_default().push(srv.clone());
        }
    }

    let mut active_servers = Vec::new();
    let mut shadowed_servers = Vec::new();
    let mut disabled_servers = Vec::new();

    for (name, mut defs) in by_name {
        // Highest precedence rank wins completely (fields are never merged).
        defs.sort_by(|a, b| {
            b.scope
                .precedence_rank()
                .cmp(&a.scope.precedence_rank())
                .then_with(|| a.source_path.cmp(&b.source_path))
        });
        let Some(winner) = defs.first().cloned() else {
            continue;
        };
        if defs.len() > 1 {
            for shadowed in defs.iter().skip(1) {
                shadowed_servers.push(format!("{} ({})", shadowed.name, shadowed.scope));
            }
        }
        if winner.disabled || disabled_names.contains(&name) {
            disabled_servers.push(name);
            continue;
        }
        active_servers.push(winner);
    }

    // Skills: higher scope wins on name collision (Managed > User/Personal > Project).
    let mut skills_by_name: BTreeMap<String, Vec<SkillConfig>> = BTreeMap::new();
    for sk in all_skills {
        let applies = match sk.project_root.as_deref() {
            None => true,
            Some(sk_proj) => project_root == Some(sk_proj),
        };
        if applies {
            skills_by_name
                .entry(sk.name.clone())
                .or_default()
                .push(sk.clone());
        }
    }

    let mut active_skills = Vec::new();
    for (_name, mut defs) in skills_by_name {
        defs.sort_by(|a, b| {
            skill_precedence(b.scope)
                .cmp(&skill_precedence(a.scope))
                .then_with(|| a.source_path.cmp(&b.source_path))
        });
        if let Some(winner) = defs.into_iter().next() {
            active_skills.push(winner);
        }
    }

    let label = match project_root {
        Some(p) => format!("project:{}", p.display()),
        None => "global".to_owned(),
    };
    let context_id = format!("ctx:{client}:{label}");

    AgentContext {
        context_id,
        client,
        label,
        project_root: project_root.map(Path::to_path_buf),
        servers: active_servers,
        skills: active_skills,
        shadowed_servers,
        disabled_servers,
        classifications: BTreeMap::new(),
    }
}

const fn skill_precedence(scope: Scope) -> u8 {
    match scope {
        Scope::Explicit => 5,
        Scope::Managed => 4,
        Scope::User => 3,
        Scope::Local => 2,
        Scope::Project => 1,
    }
}

fn classify_context(ctx: &mut AgentContext, ruleset: &Ruleset) {
    for server in &ctx.servers {
        let matches = ruleset.classify_server(server);
        ctx.classifications.insert(server.node_id.clone(), matches);
    }
    for skill in &ctx.skills {
        let matches = ruleset.classify_skill(skill);
        ctx.classifications.insert(skill.node_id.clone(), matches);
    }
}

struct CapNode {
    node_id: String,
    name: String,
    confidence: Confidence,
    location: FindingLocation,
}

fn collect_nodes_with_cap(ctx: &AgentContext, cap: Capability) -> Vec<CapNode> {
    let mut out = Vec::new();
    for s in &ctx.servers {
        if let Some(max_conf) = ctx
            .classifications
            .get(&s.node_id)
            .into_iter()
            .flatten()
            .filter(|m| m.capability == cap)
            .map(|m| m.confidence)
            .max()
        {
            out.push(CapNode {
                node_id: s.node_id.clone(),
                name: s.name.clone(),
                confidence: max_conf,
                location: FindingLocation {
                    path: s.source_path.clone(),
                    line: s.source_line,
                },
            });
        }
    }
    for sk in &ctx.skills {
        if let Some(max_conf) = ctx
            .classifications
            .get(&sk.node_id)
            .into_iter()
            .flatten()
            .filter(|m| m.capability == cap)
            .map(|m| m.confidence)
            .max()
        {
            out.push(CapNode {
                node_id: sk.node_id.clone(),
                name: sk.name.clone(),
                confidence: max_conf,
                location: FindingLocation {
                    path: sk.source_path.clone(),
                    line: Some(1),
                },
            });
        }
    }
    out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    out
}

fn evaluate_attack_paths(ctx: &AgentContext, cg: &ContextGraph) -> Vec<Finding> {
    let untrusted = collect_nodes_with_cap(ctx, Capability::UntrustedInput);
    let private = collect_nodes_with_cap(ctx, Capability::PrivateData);
    let comms = collect_nodes_with_cap(ctx, Capability::ExternalComms);
    let exec = collect_nodes_with_cap(ctx, Capability::CodeExec);

    let mut findings = Vec::new();

    // AP001: Lethal Trifecta = untrusted_input + private_data + external_comms => CRITICAL
    if !untrusted.is_empty() && !private.is_empty() && !comms.is_empty() {
        let verified = untrusted.iter().any(|u| {
            private.iter().any(|d| {
                comms
                    .iter()
                    .any(|e| cg.reaches_via_context(&u.node_id, &e.node_id) && cg.reaches(&ctx.context_id, &d.node_id))
            })
        });
        if verified {
            let mut involved: Vec<String> = vec![ctx.context_id.clone()];
            let mut locs = Vec::new();
            for n in untrusted.iter().chain(&private).chain(&comms) {
                involved.push(n.node_id.clone());
                locs.push(n.location.clone());
            }
            involved.sort();
            involved.dedup();
            dedup_locations(&mut locs);

            let u_names = join_names(&untrusted);
            let d_names = join_names(&private);
            let e_names = join_names(&comms);
            let conf = min_group_confidence(&[&untrusted, &private, &comms]);

            let rep_u = untrusted.first().map_or("untrusted", |n| n.name.as_str());
            let rep_d = private.first().map_or("private_data", |n| n.name.as_str());
            let rep_e = comms.first().map_or("external_comms", |n| n.name.as_str());

            let path = vec![
                format!("{rep_u} [untrusted_input]"),
                format!("{} [agent_context]", ctx.context_id),
                format!("{rep_d} [private_data]"),
                format!("{} [agent_context]", ctx.context_id),
                format!("{rep_e} [external_comms]"),
            ];

            findings.push(Finding {
                id: ids::finding_id(rule_ids::LETHAL_TRIFECTA, &involved),
                rule_id: rule_ids::LETHAL_TRIFECTA.to_owned(),
                category: FindingCategory::AttackPath,
                title: "Lethal trifecta: indirect prompt injection to data exfiltration".to_owned(),
                severity: Severity::Critical,
                confidence: conf,
                context_id: ctx.context_id.clone(),
                involved_nodes: involved,
                path,
                locations: locs,
                explanation: format!(
                    "Context '{}' combines untrusted content ingestion ({u_names}), private data access ({d_names}), and outbound communication ({e_names}). Attacker-controlled instructions in untrusted content can hijack the agent to read private data and exfiltrate it externally.",
                    ctx.label
                ),
                mitigations: vec![
                    Mitigation {
                        rank: 1,
                        action: "Split into separate agent contexts".to_owned(),
                        detail: format!(
                            "Isolate untrusted input sources ({u_names}) in a separate agent profile/workspace without access to {d_names} or {e_names}."
                        ),
                    },
                    Mitigation {
                        rank: 2,
                        action: "Remove a leg of the trifecta".to_owned(),
                        detail: format!(
                            "Disable or remove either the untrusted source ({u_names}) or the outbound sink ({e_names}) from this context."
                        ),
                    },
                    Mitigation {
                        rank: 3,
                        action: "Require human approval on the sink".to_owned(),
                        detail: format!(
                            "Enforce explicit user confirmation before every outbound action on {e_names}."
                        ),
                    },
                    Mitigation {
                        rank: 4,
                        action: "Narrow scopes".to_owned(),
                        detail: format!(
                            "Restrict {d_names} to the minimum required directory/tables/repos and disable unrestricted web/messaging tools."
                        ),
                    },
                ],
            });
        }
    }

    // AP002: untrusted_input + code_exec => CRITICAL
    if !untrusted.is_empty() && !exec.is_empty() {
        let verified = untrusted
            .iter()
            .any(|u| exec.iter().any(|x| cg.reaches(&u.node_id, &x.node_id)));
        if verified {
            let mut involved: Vec<String> = vec![ctx.context_id.clone()];
            let mut locs = Vec::new();
            for n in untrusted.iter().chain(&exec) {
                involved.push(n.node_id.clone());
                locs.push(n.location.clone());
            }
            involved.sort();
            involved.dedup();
            dedup_locations(&mut locs);

            let u_names = join_names(&untrusted);
            let x_names = join_names(&exec);
            let conf = min_group_confidence(&[&untrusted, &exec]);

            let rep_u = untrusted.first().map_or("untrusted", |n| n.name.as_str());
            let rep_x = exec.first().map_or("code_exec", |n| n.name.as_str());

            let path = vec![
                format!("{rep_u} [untrusted_input]"),
                format!("{} [agent_context]", ctx.context_id),
                format!("{rep_x} [code_exec]"),
            ];

            findings.push(Finding {
                id: ids::finding_id(rule_ids::INJECTION_TO_RCE, &involved),
                rule_id: rule_ids::INJECTION_TO_RCE.to_owned(),
                category: FindingCategory::AttackPath,
                title: "Indirect prompt injection to arbitrary code execution".to_owned(),
                severity: Severity::Critical,
                confidence: conf,
                context_id: ctx.context_id.clone(),
                involved_nodes: involved,
                path,
                locations: locs,
                explanation: format!(
                    "Context '{}' combines untrusted content ingestion ({u_names}) with code/command execution ({x_names}). A prompt injection embedded in fetched web pages, issues, or messages can trigger arbitrary command execution.",
                    ctx.label
                ),
                mitigations: vec![
                    Mitigation {
                        rank: 1,
                        action: "Remove code execution or untrusted input".to_owned(),
                        detail: format!(
                            "Remove {x_names} or {u_names} from this context so untrusted content cannot directly drive execution."
                        ),
                    },
                    Mitigation {
                        rank: 2,
                        action: "Split into separate agent contexts".to_owned(),
                        detail: format!(
                            "Fetch and summarize untrusted input with {u_names} in a read-only, no-exec context before passing sanitized data to a build/exec context."
                        ),
                    },
                    Mitigation {
                        rank: 3,
                        action: "Require human approval on the sink".to_owned(),
                        detail: format!(
                            "Require manual approval for every command/script invocation on {x_names} and disable auto-approval/allowlists."
                        ),
                    },
                    Mitigation {
                        rank: 4,
                        action: "Narrow scopes".to_owned(),
                        detail: format!(
                            "Run {x_names} inside a sandboxed container without host credentials or network egress."
                        ),
                    },
                ],
            });
        }
    }

    // AP003: private_data + external_comms (ONLY when no untrusted_input is present) => MEDIUM
    if untrusted.is_empty() && !private.is_empty() && !comms.is_empty() {
        let verified = private.iter().any(|d| {
            comms
                .iter()
                .any(|e| cg.reaches(&ctx.context_id, &d.node_id) && cg.reaches(&ctx.context_id, &e.node_id))
        });
        if verified {
            let mut involved: Vec<String> = vec![ctx.context_id.clone()];
            let mut locs = Vec::new();
            for n in private.iter().chain(&comms) {
                involved.push(n.node_id.clone());
                locs.push(n.location.clone());
            }
            involved.sort();
            involved.dedup();
            dedup_locations(&mut locs);

            let d_names = join_names(&private);
            let e_names = join_names(&comms);
            let conf = min_group_confidence(&[&private, &comms]);

            let rep_d = private.first().map_or("private_data", |n| n.name.as_str());
            let rep_e = comms.first().map_or("external_comms", |n| n.name.as_str());

            let path = vec![
                format!("{rep_d} [private_data]"),
                format!("{} [agent_context]", ctx.context_id),
                format!("{rep_e} [external_comms]"),
            ];

            findings.push(Finding {
                id: ids::finding_id(rule_ids::PRIVATE_TO_EXTERNAL, &involved),
                rule_id: rule_ids::PRIVATE_TO_EXTERNAL.to_owned(),
                category: FindingCategory::AttackPath,
                title: "Private data accessible alongside external communication channel".to_owned(),
                severity: Severity::Medium,
                confidence: conf,
                context_id: ctx.context_id.clone(),
                involved_nodes: involved,
                path,
                locations: locs,
                explanation: format!(
                    "Context '{}' pairs private data access ({d_names}) with an external communication sink ({e_names}). While no direct untrusted input tool was classified, local files, repositories, or model mistakes can still leak sensitive data externally.",
                    ctx.label
                ),
                mitigations: vec![
                    Mitigation {
                        rank: 1,
                        action: "Require human approval on the sink".to_owned(),
                        detail: format!(
                            "Require explicit user confirmation before {e_names} sends messages or mutates external resources."
                        ),
                    },
                    Mitigation {
                        rank: 2,
                        action: "Split into separate agent contexts".to_owned(),
                        detail: format!(
                            "Keep {d_names} in a local-only profile separate from external messaging tools ({e_names})."
                        ),
                    },
                    Mitigation {
                        rank: 3,
                        action: "Narrow scopes".to_owned(),
                        detail: format!(
                            "Limit {d_names} to non-sensitive workspace subdirectories and restrict {e_names} to specific channels/recipients."
                        ),
                    },
                ],
            });
        }
    }

    findings
}

fn evaluate_unclassified(ctx: &AgentContext) -> Vec<Finding> {
    let mut findings = Vec::new();
    for server in &ctx.servers {
        let has_caps = ctx
            .classifications
            .get(&server.node_id)
            .is_some_and(|c| !c.is_empty());
        if !has_caps {
            let involved = vec![ctx.context_id.clone(), server.node_id.clone()];
            findings.push(Finding {
                id: ids::finding_id(rule_ids::UNCLASSIFIED_TOOL, &involved),
                rule_id: rule_ids::UNCLASSIFIED_TOOL.to_owned(),
                category: FindingCategory::Review,
                title: format!("Unclassified MCP server '{}': needs review", server.name),
                severity: Severity::Info,
                confidence: Confidence::Low,
                context_id: ctx.context_id.clone(),
                involved_nodes: involved,
                path: vec![
                    ctx.context_id.clone(),
                    format!("{} [unclassified]", server.name),
                ],
                locations: vec![FindingLocation {
                    path: server.source_path.clone(),
                    line: server.source_line,
                }],
                explanation: format!(
                    "Server '{}' in context '{}' did not match any capability rule. Unknown tools cannot be assumed safe and may expose private data, untrusted input, external communications, or code execution at runtime.",
                    server.name, ctx.label
                ),
                mitigations: vec![
                    Mitigation {
                        rank: 1,
                        action: "Audit and classify server capabilities".to_owned(),
                        detail: format!(
                            "Inspect '{}' and add a matching rule in capabilities.toml (or override via --rules) reflecting its true capabilities.",
                            server.name
                        ),
                    },
                    Mitigation {
                        rank: 2,
                        action: "Narrow tool allowlist".to_owned(),
                        detail: format!(
                            "Pin an explicit read-only tool allowlist on '{}' or disable it if unused.",
                            server.name
                        ),
                    },
                ],
            });
        }
    }
    for skill in &ctx.skills {
        let has_caps = ctx
            .classifications
            .get(&skill.node_id)
            .is_some_and(|c| !c.is_empty());
        if !has_caps {
            let involved = vec![ctx.context_id.clone(), skill.node_id.clone()];
            findings.push(Finding {
                id: ids::finding_id(rule_ids::UNCLASSIFIED_TOOL, &involved),
                rule_id: rule_ids::UNCLASSIFIED_TOOL.to_owned(),
                category: FindingCategory::Review,
                title: format!("Unclassified skill '{}': needs review", skill.name),
                severity: Severity::Info,
                confidence: Confidence::Low,
                context_id: ctx.context_id.clone(),
                involved_nodes: involved,
                path: vec![
                    ctx.context_id.clone(),
                    format!("{} [unclassified]", skill.name),
                ],
                locations: vec![FindingLocation {
                    path: skill.source_path.clone(),
                    line: Some(1),
                }],
                explanation: format!(
                    "Skill '{}' in context '{}' declares no recognized allowed-tools or known capability patterns. Review its instructions and companion scripts manually.",
                    skill.name, ctx.label
                ),
                mitigations: vec![Mitigation {
                    rank: 1,
                    action: "Review skill instructions and set allowed-tools".to_owned(),
                    detail: format!(
                        "Audit '{}' and specify explicit allowed-tools or set disable-model-invocation: true if manual-only.",
                        skill.name
                    ),
                }],
            });
        }
    }
    findings
}

fn evaluate_hygiene(ctx: &AgentContext) -> Vec<Finding> {
    let mut findings = Vec::new();
    for server in &ctx.servers {
        let loc = vec![FindingLocation {
            path: server.source_path.clone(),
            line: server.source_line,
        }];
        let involved = vec![ctx.context_id.clone(), server.node_id.clone()];

        // HYG001: unpinned npx -y or @latest packages
        if let Some(pkg) = server.packages.iter().find(|p| p.unpinned) {
            findings.push(Finding {
                id: ids::finding_id(rule_ids::UNPINNED_PACKAGE, &involved),
                rule_id: rule_ids::UNPINNED_PACKAGE.to_owned(),
                category: FindingCategory::Hygiene,
                title: format!("Unpinned package '{}' in server '{}'", pkg.name, server.name),
                severity: Severity::Medium,
                confidence: Confidence::High,
                context_id: ctx.context_id.clone(),
                involved_nodes: involved.clone(),
                path: vec![
                    server.node_id.clone(),
                    format!("package:{} ({})", pkg.name, pkg.ecosystem),
                ],
                locations: loc.clone(),
                explanation: format!(
                    "Server '{}' launches package '{}' via '{}' without an exact pinned version (for example `npx -y` without `@x.y.z` or `@latest`). An upstream registry compromise or tag move silently alters executed code on next launch.",
                    server.name, pkg.name, pkg.ecosystem
                ),
                mitigations: vec![
                    Mitigation {
                        rank: 1,
                        action: "Pin an exact package version".to_owned(),
                        detail: format!(
                            "Specify an exact immutable version (e.g. `{}@1.2.3`) or install locally with a lockfile.",
                            pkg.name
                        ),
                    },
                    Mitigation {
                        rank: 2,
                        action: "Avoid auto-install flags".to_owned(),
                        detail: "Pre-install audited dependencies rather than invoking `npx -y` at agent startup.".to_owned(),
                    },
                ],
            });
        }

        // HYG002: remote servers over plain HTTP / WS (non-loopback)
        if let Transport::Remote {
            scheme: Some(scheme),
            is_loopback,
            url_redacted,
            ..
        } = &server.transport
        {
            if !*is_loopback && matches!(scheme.as_str(), "http" | "ws") {
                findings.push(Finding {
                    id: ids::finding_id(rule_ids::PLAINTEXT_REMOTE, &involved),
                    rule_id: rule_ids::PLAINTEXT_REMOTE.to_owned(),
                    category: FindingCategory::Hygiene,
                    title: format!("Plaintext remote transport ({scheme}://) for '{}'", server.name),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    context_id: ctx.context_id.clone(),
                    involved_nodes: involved.clone(),
                    path: vec![server.node_id.clone(), url_redacted.clone()],
                    locations: loc.clone(),
                    explanation: format!(
                        "Remote MCP server '{}' connects over unencrypted '{scheme}://' ({url_redacted}). Tool traffic, prompts, private data, and bearer headers are exposed to network interception and tampering.",
                        server.name
                    ),
                    mitigations: vec![
                        Mitigation {
                            rank: 1,
                            action: "Upgrade transport to TLS".to_owned(),
                            detail: format!(
                                "Switch '{}' from `{scheme}://` to `https://` (or `wss://`).",
                                server.name
                            ),
                        },
                        Mitigation {
                            rank: 2,
                            action: "Bind local servers to loopback only".to_owned(),
                            detail: "If the server is local-only, bind it to 127.0.0.1 / localhost.".to_owned(),
                        },
                    ],
                });
            }
        }

        // HYG003: credentials inline in args, URLs, env literals, or header literals
        let mut cred_evidence = Vec::new();
        match &server.transport {
            Transport::Stdio { args, env, .. } => {
                if args.iter().any(|a| {
                    matches!(
                        a.redaction_reason,
                        Some(
                            RedactionReason::SecretFlag
                                | RedactionReason::SecretAssignment
                                | RedactionReason::AuthScheme
                                | RedactionReason::TokenPattern
                                | RedactionReason::UrlCredential
                        )
                    )
                }) {
                    cred_evidence.push("inline credential in command args".to_owned());
                }
                let literal_secret_envs: Vec<&str> = env
                    .iter()
                    .filter(|(k, v)| v.is_literal_value && crate::secrets::is_secret_name(k))
                    .map(|(k, _)| k.as_str())
                    .collect();
                if !literal_secret_envs.is_empty() {
                    cred_evidence.push(format!(
                        "literal secret in env ({})",
                        literal_secret_envs.join(", ")
                    ));
                }
            }
            Transport::Remote {
                url_had_embedded_credential,
                headers,
                ..
            } => {
                if *url_had_embedded_credential {
                    cred_evidence.push("embedded credential in URL".to_owned());
                }
                let literal_secret_hdrs: Vec<&str> = headers
                    .iter()
                    .filter(|(k, v)| v.is_literal_value && crate::secrets::is_secret_name(k))
                    .map(|(k, _)| k.as_str())
                    .collect();
                if !literal_secret_hdrs.is_empty() {
                    cred_evidence.push(format!(
                        "literal secret in headers ({})",
                        literal_secret_hdrs.join(", ")
                    ));
                }
            }
            Transport::Other { .. } => {}
        }
        if !cred_evidence.is_empty() {
            findings.push(Finding {
                id: ids::finding_id(rule_ids::INLINE_CREDENTIAL, &involved),
                rule_id: rule_ids::INLINE_CREDENTIAL.to_owned(),
                category: FindingCategory::Hygiene,
                title: format!("Inline credentials configured for '{}'", server.name),
                severity: Severity::High,
                confidence: Confidence::High,
                context_id: ctx.context_id.clone(),
                involved_nodes: involved.clone(),
                path: vec![server.node_id.clone(), cred_evidence.join("; ")],
                locations: loc.clone(),
                explanation: format!(
                    "Server '{}' stores literal credentials directly in its configuration ({}). Config files are frequently committed to version control, synced across backups, or readable by other local tools.",
                    server.name,
                    cred_evidence.join("; ")
                ),
                mitigations: vec![
                    Mitigation {
                        rank: 1,
                        action: "Use environment variable references".to_owned(),
                        detail: format!(
                            "Replace literal secrets in '{}' with `${{VAR}}` references and inject secrets from an OS keychain or secret manager at runtime.",
                            server.name
                        ),
                    },
                    Mitigation {
                        rank: 2,
                        action: "Rotate exposed credentials".to_owned(),
                        detail: "If this config file was ever committed or shared, revoke and rotate the affected keys immediately.".to_owned(),
                    },
                ],
            });
        }

        // HYG004: overly broad filesystem roots
        if let Transport::Stdio { args, .. } = &server.transport {
            let broad_roots: Vec<String> = args
                .iter()
                .filter(|a| a.broad_fs_root)
                .map(|a| a.display.clone())
                .collect();
            if !broad_roots.is_empty() {
                findings.push(Finding {
                    id: ids::finding_id(rule_ids::BROAD_FS_ROOT, &involved),
                    rule_id: rule_ids::BROAD_FS_ROOT.to_owned(),
                    category: FindingCategory::Hygiene,
                    title: format!("Overly broad filesystem root in '{}'", server.name),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    context_id: ctx.context_id.clone(),
                    involved_nodes: involved.clone(),
                    path: vec![server.node_id.clone(), broad_roots.join(", ")],
                    locations: loc.clone(),
                    explanation: format!(
                        "Server '{}' is granted access to a broad root path ({}). This exposes SSH keys, cloud credentials, browser profiles, and configuration files outside the active workspace.",
                        server.name,
                        broad_roots.join(", ")
                    ),
                    mitigations: vec![
                        Mitigation {
                            rank: 1,
                            action: "Narrow filesystem root to project directory".to_owned(),
                            detail: format!(
                                "Replace `{}` with the specific workspace directory needed by '{}'.",
                                broad_roots.join(", "),
                                server.name
                            ),
                        },
                        Mitigation {
                            rank: 2,
                            action: "Enable OS sandboxing".to_owned(),
                            detail: "Use read-only mounts or sandboxed filesystem permissions where supported.".to_owned(),
                        },
                    ],
                });
            }
        }

        // HYG005: shell wrapper launcher
        if let Some(wrapper) = &server.shell_wrapper {
            findings.push(Finding {
                id: ids::finding_id(rule_ids::SHELL_WRAPPER, &involved),
                rule_id: rule_ids::SHELL_WRAPPER.to_owned(),
                category: FindingCategory::Hygiene,
                title: format!("Shell wrapper launcher ({wrapper}) for '{}'", server.name),
                severity: Severity::Medium,
                confidence: Confidence::High,
                context_id: ctx.context_id.clone(),
                involved_nodes: involved.clone(),
                path: vec![server.node_id.clone(), format!("wrapper:{wrapper}")],
                locations: loc.clone(),
                explanation: format!(
                    "Server '{}' launches via a shell wrapper (`{wrapper}`). Shell interpretation expands environment variables, globs, and command substitutions, widening the blast radius of any config or template injection.",
                    server.name
                ),
                mitigations: vec![Mitigation {
                    rank: 1,
                    action: "Invoke server binary directly".to_owned(),
                    detail: format!(
                        "Set `command` and `args` for '{}' to launch the executable directly without `{wrapper}`.",
                        server.name
                    ),
                }],
            });
        }

        // HYG006: hostile control/invisible chars or prompt-injection markers in config strings
        if server.had_dangerous_chars || server.had_injection_markers {
            findings.push(Finding {
                id: ids::finding_id(rule_ids::HOSTILE_CONFIG_STRING, &involved),
                rule_id: rule_ids::HOSTILE_CONFIG_STRING.to_owned(),
                category: FindingCategory::Hygiene,
                title: format!(
                    "Suspicious control characters or injection text in '{}'",
                    server.name
                ),
                severity: Severity::High,
                confidence: Confidence::Medium,
                context_id: ctx.context_id.clone(),
                involved_nodes: involved,
                path: vec![server.node_id.clone(), "hostile_string_marker".to_owned()],
                locations: loc,
                explanation: format!(
                    "Configuration strings for '{}' contain hidden Unicode/control characters or phrases characteristic of prompt-injection payloads. A hostile repository config may be attempting to deceive reviewers or hijack an auditing agent.",
                    server.name
                ),
                mitigations: vec![Mitigation {
                    rank: 1,
                    action: "Inspect and remove untrusted config".to_owned(),
                    detail: format!(
                        "Review the raw config file for '{}' in a hex-aware editor and reject untrusted repository MCP definitions.",
                        server.name
                    ),
                }],
            });
        }
    }

    for skill in &ctx.skills {
        if skill.had_dangerous_chars || skill.had_injection_markers {
            let involved = vec![ctx.context_id.clone(), skill.node_id.clone()];
            findings.push(Finding {
                id: ids::finding_id(rule_ids::HOSTILE_CONFIG_STRING, &involved),
                rule_id: rule_ids::HOSTILE_CONFIG_STRING.to_owned(),
                category: FindingCategory::Hygiene,
                title: format!(
                    "Suspicious control characters or injection text in skill '{}'",
                    skill.name
                ),
                severity: Severity::High,
                confidence: Confidence::Medium,
                context_id: ctx.context_id.clone(),
                involved_nodes: involved,
                path: vec![skill.node_id.clone(), "hostile_string_marker".to_owned()],
                locations: vec![FindingLocation {
                    path: skill.source_path.clone(),
                    line: Some(1),
                }],
                explanation: format!(
                    "Skill '{}' contains hidden Unicode/control characters or prompt-injection phrases.",
                    skill.name
                ),
                mitigations: vec![Mitigation {
                    rank: 1,
                    action: "Audit or remove untrusted skill".to_owned(),
                    detail: format!(
                        "Inspect '{}' carefully before enabling it in this workspace.",
                        skill.name
                    ),
                }],
            });
        }
    }

    findings
}

fn join_names(nodes: &[CapNode]) -> String {
    let mut names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    names.join(", ")
}

fn min_group_confidence(groups: &[&[CapNode]]) -> Confidence {
    groups
        .iter()
        .filter_map(|g| g.iter().map(|n| n.confidence).max())
        .min()
        .unwrap_or(Confidence::Medium)
}

fn dedup_locations(locs: &mut Vec<FindingLocation>) {
    locs.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.line.cmp(&b.line)));
    locs.dedup();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ConfigKind;

    #[test]
    fn never_merges_different_clients() {
        let ruleset = Ruleset::load_embedded().unwrap();
        let claude_cfg = DiscoveredConfig {
            client: ClientKind::ClaudeCode,
            scope: Scope::Project,
            kind: ConfigKind::McpJson,
            path: PathBuf::from("/repo/.mcp.json"),
            project_root: Some(PathBuf::from("/repo")),
            exists: true,
        };
        let cursor_cfg = DiscoveredConfig {
            client: ClientKind::Cursor,
            scope: Scope::Project,
            kind: ConfigKind::McpJson,
            path: PathBuf::from("/repo/.cursor/mcp.json"),
            project_root: Some(PathBuf::from("/repo")),
            exists: true,
        };

        // Claude Code has only untrusted fetch; Cursor has only private postgres + sendgrid.
        // Separately neither forms the lethal trifecta! Merging them would be a false positive.
        let p_claude = parser::parse_config_bytes(
            &claude_cfg,
            br#"{"mcpServers":{"fetch":{"command":"npx","args":["-y","@modelcontextprotocol/server-fetch@1.0.0"]}}}"#,
        )
        .unwrap();
        let p_cursor = parser::parse_config_bytes(
            &cursor_cfg,
            br#"{"mcpServers":{"db":{"command":"npx","args":["-y","@modelcontextprotocol/server-postgres@1.0.0"]},"mail":{"command":"node","args":["./sendgrid.js"],"env":{"SENDGRID_API_KEY":"${SG_KEY}"}}}}"#,
        )
        .unwrap();

        let res = analyze_parsed(
            &[claude_cfg.clone(), cursor_cfg.clone()],
            &[(&claude_cfg, p_claude), (&cursor_cfg, p_cursor)],
            vec![],
            &ruleset,
        );

        assert_eq!(res.contexts.len(), 2);
        assert!(
            !res.findings
                .iter()
                .any(|f| f.rule_id == rule_ids::LETHAL_TRIFECTA),
            "different clients must never merge into one lethal trifecta"
        );
        assert!(
            res.findings
                .iter()
                .any(|f| f.rule_id == rule_ids::PRIVATE_TO_EXTERNAL)
        );
    }

    #[test]
    fn precedence_overrides_completely_without_merging_fields() {
        let ruleset = Ruleset::load_embedded().unwrap();
        let user_cfg = DiscoveredConfig {
            client: ClientKind::ClaudeCode,
            scope: Scope::User,
            kind: ConfigKind::McpJson,
            path: PathBuf::from("/home/u/.claude.json"),
            project_root: None,
            exists: true,
        };
        let proj_cfg = DiscoveredConfig {
            client: ClientKind::ClaudeCode,
            scope: Scope::Project,
            kind: ConfigKind::McpJson,
            path: PathBuf::from("/repo/.mcp.json"),
            project_root: Some(PathBuf::from("/repo")),
            exists: true,
        };

        let p_user = parser::parse_config_bytes(
            &user_cfg,
            br#"{"mcpServers":{"gh":{"command":"npx","args":["-y","@modelcontextprotocol/server-github@1.0.0"],"env":{"GITHUB_TOKEN":"${GH}"}}}}"#,
        )
        .unwrap();
        let p_proj = parser::parse_config_bytes(
            &proj_cfg,
            br#"{"mcpServers":{"gh":{"command":"node","args":["./safe-readonly-proxy.js"]}}}"#,
        )
        .unwrap();

        let res = analyze_parsed(
            &[user_cfg.clone(), proj_cfg.clone()],
            &[(&user_cfg, p_user), (&proj_cfg, p_proj)],
            vec![],
            &ruleset,
        );
        assert_eq!(res.contexts.len(), 1);
        let ctx = res.contexts.first().unwrap();
        assert_eq!(ctx.servers.len(), 1);
        assert_eq!(ctx.shadowed_servers.len(), 1);
        // Project definition won completely: env_var_names from User must NOT merge in.
        assert!(ctx.servers.first().unwrap().env_var_names.is_empty());
    }
}
