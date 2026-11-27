//! Attack graph construction and reachability over `petgraph`.

use std::collections::{BTreeMap, BTreeSet};

use petgraph::algo::has_path_connecting;
use petgraph::graph::{DiGraph, NodeIndex};

use crate::model::{
    AgentContext, AttackGraph, Capability, Finding, GraphEdge, GraphNode, GraphNodeKind, Severity,
};

/// In-memory `petgraph` representation of a single [`AgentContext`].
#[derive(Debug)]
pub struct ContextGraph {
    /// Directed graph from untrusted sources -> context -> data/sinks.
    pub graph: DiGraph<GraphNode, String>,
    /// Index of the central context hub node.
    pub context_node: NodeIndex,
    /// Map from `node_id` to `NodeIndex`.
    pub node_indices: BTreeMap<String, NodeIndex>,
}

impl ContextGraph {
    /// Build a directed graph for a single isolated agent context.
    #[must_use]
    pub fn build(context: &AgentContext) -> Self {
        let mut graph = DiGraph::new();
        let mut node_indices = BTreeMap::new();

        let ctx_node_data = GraphNode {
            id: context.context_id.clone(),
            label: format!("{} ({})", context.client, context.label),
            kind: GraphNodeKind::Context,
            context_id: context.context_id.clone(),
            capabilities: BTreeSet::new(),
            max_severity: None,
        };
        let context_node = graph.add_node(ctx_node_data);
        node_indices.insert(context.context_id.clone(), context_node);

        let mut add_tool_node = |id: &str, label: &str, kind: GraphNodeKind| {
            let caps: BTreeSet<Capability> = context
                .classifications
                .get(id)
                .into_iter()
                .flatten()
                .map(|m| m.capability)
                .collect();

            let idx = graph.add_node(GraphNode {
                id: id.to_owned(),
                label: label.to_owned(),
                kind,
                context_id: context.context_id.clone(),
                capabilities: caps.clone(),
                max_severity: None,
            });
            node_indices.insert(id.to_owned(), idx);

            // Directed dataflow edges:
            // - UntrustedInput flows INTO the AgentContext.
            // - AgentContext reads PrivateData and invokes sinks (ExternalComms, CodeExec, FsWrite).
            // - Unclassified nodes still connect to the AgentContext for visibility.
            if caps.is_empty() {
                graph.add_edge(idx, context_node, "unclassified".to_owned());
            } else {
                for cap in caps {
                    match cap {
                        Capability::UntrustedInput => {
                            graph.add_edge(idx, context_node, cap.as_str().to_owned());
                        }
                        Capability::PrivateData
                        | Capability::ExternalComms
                        | Capability::CodeExec
                        | Capability::FsWrite => {
                            graph.add_edge(context_node, idx, cap.as_str().to_owned());
                        }
                    }
                }
            }
        };

        for server in &context.servers {
            add_tool_node(&server.node_id, &server.name, GraphNodeKind::Server);
        }
        for skill in &context.skills {
            add_tool_node(&skill.node_id, &skill.name, GraphNodeKind::Skill);
        }

        Self {
            graph,
            context_node,
            node_indices,
        }
    }

    /// True if `source_id` can reach `target_id` in this context's directed graph.
    #[must_use]
    pub fn reaches(&self, source_id: &str, target_id: &str) -> bool {
        let Some(&src) = self.node_indices.get(source_id) else {
            return false;
        };
        let Some(&dst) = self.node_indices.get(target_id) else {
            return false;
        };
        has_path_connecting(&self.graph, src, dst, None)
    }

    /// True if `source_id` reaches the context hub and the context hub reaches `target_id`.
    #[must_use]
    pub fn reaches_via_context(&self, source_id: &str, target_id: &str) -> bool {
        self.reaches(source_id, &self.graph[self.context_node].id)
            && self.reaches(&self.graph[self.context_node].id, target_id)
    }
}

/// Combine all per-context graphs into one deterministic [`AttackGraph`] and
/// annotate each node with the highest severity of any finding involving it.
#[must_use]
pub fn merge_graphs(context_graphs: &[ContextGraph], findings: &[Finding]) -> AttackGraph {
    let mut node_sev: BTreeMap<String, Severity> = BTreeMap::new();
    for f in findings {
        for nid in &f.involved_nodes {
            node_sev
                .entry(nid.clone())
                .and_modify(|s| {
                    if f.severity > *s {
                        *s = f.severity;
                    }
                })
                .or_insert(f.severity);
        }
    }

    let mut nodes_map: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut edges_set: BTreeSet<(String, String, String)> = BTreeSet::new();

    for cg in context_graphs {
        for idx in cg.graph.node_indices() {
            if let Some(node) = cg.graph.node_weight(idx) {
                let mut cloned = node.clone();
                cloned.max_severity = node_sev.get(&cloned.id).copied();
                nodes_map.insert(cloned.id.clone(), cloned);
            }
        }
        for edge_idx in cg.graph.edge_indices() {
            if let Some((u, v)) = cg.graph.edge_endpoints(edge_idx) {
                if let (Some(un), Some(vn), Some(label)) = (
                    cg.graph.node_weight(u),
                    cg.graph.node_weight(v),
                    cg.graph.edge_weight(edge_idx),
                ) {
                    edges_set.insert((un.id.clone(), vn.id.clone(), label.clone()));
                }
            }
        }
    }

    let nodes: Vec<GraphNode> = nodes_map.into_values().collect();
    let edges: Vec<GraphEdge> = edges_set
        .into_iter()
        .map(|(from, to, label)| GraphEdge { from, to, label })
        .collect();

    AttackGraph { nodes, edges }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CapabilityMatch, ClientKind, Confidence};

    #[test]
    fn reachability_from_source_to_sink_via_context() {
        let mut ctx = AgentContext {
            context_id: "ctx:claude-code:test".into(),
            client: ClientKind::ClaudeCode,
            label: "test".into(),
            project_root: None,
            servers: vec![],
            skills: vec![],
            shadowed_servers: vec![],
            disabled_servers: vec![],
            classifications: BTreeMap::new(),
        };
        ctx.classifications.insert(
            "server:fetch".into(),
            vec![CapabilityMatch {
                rule_id: "R1".into(),
                capability: Capability::UntrustedInput,
                confidence: Confidence::High,
                evidence: "package:fetch".into(),
            }],
        );
        ctx.classifications.insert(
            "server:slack".into(),
            vec![CapabilityMatch {
                rule_id: "R2".into(),
                capability: Capability::ExternalComms,
                confidence: Confidence::High,
                evidence: "server_name:slack".into(),
            }],
        );
        // Add dummy servers via node_indices check
        ctx.servers.push(crate::model::ServerConfig {
            node_id: "server:fetch".into(),
            name: "fetch".into(),
            source_path: "a.json".into(),
            source_line: None,
            client: ClientKind::ClaudeCode,
            scope: crate::model::Scope::Project,
            project_root: None,
            disabled: false,
            transport: crate::model::Transport::Other {
                declared_type: None,
            },
            known_tools: vec![],
            packages: vec![],
            env_var_names: BTreeSet::new(),
            shell_wrapper: None,
            had_dangerous_chars: false,
            had_injection_markers: false,
        });
        ctx.servers.push(crate::model::ServerConfig {
            node_id: "server:slack".into(),
            name: "slack".into(),
            source_path: "a.json".into(),
            source_line: None,
            client: ClientKind::ClaudeCode,
            scope: crate::model::Scope::Project,
            project_root: None,
            disabled: false,
            transport: crate::model::Transport::Other {
                declared_type: None,
            },
            known_tools: vec![],
            packages: vec![],
            env_var_names: BTreeSet::new(),
            shell_wrapper: None,
            had_dangerous_chars: false,
            had_injection_markers: false,
        });

        let cg = ContextGraph::build(&ctx);
        assert!(cg.reaches("server:fetch", "server:slack"));
        assert!(!cg.reaches("server:slack", "server:fetch"));
    }
}
