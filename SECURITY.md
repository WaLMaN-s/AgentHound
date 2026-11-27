# Security Policy

## Scope & Guarantees

AgentHound is a defensive, offline, read-only static auditor for AI agent configurations:

* It never executes commands, spawns MCP servers, or makes network connections in core analysis.
* Secrets parsed from environment values, headers, arguments, and URLs are wrapped in `Redacted<T>` at parse time and replaced with `***redacted***` in all outputs, logs, and `Debug` representations.
* All configuration strings are treated as untrusted attacker-controlled input across terminal, JSON, SARIF, Mermaid, HTML, and MCP outputs.
* In MCP server mode (`agenthound mcp`), file access is restricted to startup-discovered configurations and paths explicitly passed via `--allow-path`, verified via canonicalization to block traversal and symlink escapes.

## Non-Goals

* Dynamic runtime inspection, sandboxing, or proxying of live MCP tool traffic.
* Proof of exploitability (findings indicate risky capability combinations and config hygiene issues).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (especially secret redaction bypasses, path-guard escapes, XSS in HTML reports, or parser panics/DoS).

Report vulnerabilities privately via GitHub Security Advisories for this repository, including:

1. Affected version and platform.
2. Minimal reproduction configuration or input bytes.
3. Expected vs. observed behavior.
