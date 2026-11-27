# Architecture

## Workspace Layout

* `crates/agenthound-core` (`agenthound-core`): hardened config discovery, parsing, secret redaction, rule loading, `petgraph` attack-graph construction, and analysis. Pure Rust, `#![forbid(unsafe_code)]`, typed `thiserror` errors.
* `crates/agenthound-report` (`agenthound-report`): deterministic renderers for `text`, `json`, `sarif` (2.1.0), `mermaid`, and self-contained offline `html`.
* `crates/agenthound` (`agenthound`): `clap` CLI and `rmcp` 3.12 read-only stdio MCP server (`anyhow` for top-level binary error handling).
* `rules/capabilities.toml`: embedded default capability classification rules (`schema_version = 1`).
* `schemas/report.schema.json`: published JSON Schema for `ScanResult` (`schema_version = "1.0.0"`).
* `fuzz/`: `cargo-fuzz` targets for MCP JSON, `SKILL.md`, and TOML rules parsers.

## Security Design Decisions

When requirements admitted ambiguity, AgentHound chose the more conservative option:

1. **Zero Execution / Zero Network in Core:** AgentHound only reads regular files (`metadata.is_file()` checked before opening to avoid blocking on FIFOs/devices) bounded by `MAX_CONFIG_BYTES` (16 MiB), `MAX_SKILL_BYTES` (1 MiB), and `MAX_RULES_BYTES` (2 MiB), with `MAX_JSON_DEPTH = 64`.
2. **Parse-Time Secret Redaction (`Redacted<T>`):** Environment variable values, HTTP header values, inline secret flags (`--token`, `--api-key=`), bearer/basic auth tokens, high-entropy strings, known vendor token prefixes, URL userinfo, token-like URL path segments, and URL query values are redacted during parsing. `Redacted<T>` implements `Debug`, `Display`, and `Serialize` as `***redacted***` and offers no public accessor.
3. **Strict Client Context Isolation:** Configurations from different clients (Claude Desktop, Claude Code, Cursor, VS Code, explicit `--config`) are never merged into a single `AgentContext`.
4. **Precedence Without Field Merging:**
   * **Claude Code:** `Managed` (`managed-mcp.json`) > `Local` (`~/.claude.json` under `projects[path].mcpServers`) > `Project` (`.mcp.json`) > `User` (top-level `~/.claude.json` `mcpServers`). When the same server name exists in multiple scopes, the highest-precedence entry wins wholesale; fields are never merged. `disabledMcpServers` and `disabledMcpjsonServers` suppress disabled entries from active attack paths.
   * **Cursor:** `Project` (`.cursor/mcp.json`) overrides `User` (`~/.cursor/mcp.json`) on server name collision.
   * **VS Code:** `Project` (`.vscode/mcp.json`, workspace `.mcp.json`) overrides `User` (`Code/User/mcp.json`, `Code - Insiders/User/mcp.json`, Copilot `~/.copilot/mcp-config.json`), supporting JSONC comments, trailing commas, and both `servers` and `mcpServers` top-level keys.
   * **Claude Desktop:** User-level `claude_desktop_config.json` per OS (`~/Library/Application Support/Claude/`, `%APPDATA%\Claude\` + MSIX `LocalCache\Roaming\Claude\`, `~/.config/Claude/`).
5. **Conservative Exit Threshold:** `scan` defaults `--fail-on` to `medium`, so `INFO` (`REV001` unclassified tools) and `LOW` findings report without failing CI while `MEDIUM`/`HIGH`/`CRITICAL` return exit code `1`.
6. **Hostile Input Hardening:**
   * **HTML:** Strict `Content-Security-Policy` (`default-src 'none'`), report JSON embedded in `<script type="application/json">` with `<`, `>`, `&`, U+2028, and U+2029 escaped as `\uXXXX`, and DOM constructed exclusively via `createElement`/`textContent` (no `innerHTML`).
   * **Mermaid:** Control characters, brackets, quotes, semicolons, and backticks escaped in node and edge labels.
   * **MCP Mode:** Tool outputs pass every config-derived string through `sanitize::for_llm` (control/bidi/zero-width characters replaced with U+FFFD, whitespace collapsed, length capped), return structured JSON rather than raw config blobs, mark all tools `readOnlyHint: true`, and enforce `PathGuard` canonicalization rejecting `..` traversal and symlink escapes outside discovered or `--allow-path` roots.

## Rule Semantics & Adding Rules

Capability rules live in [rules/capabilities.toml](rules/capabilities.toml) and are validated on load:

* `schema_version` must equal `1`.
* Each `[[rules]]` entry requires a unique `id`, `capability` (`private_data`, `untrusted_input`, `external_comms`, `code_exec`, `fs_write`), `confidence` (`high`, `medium`, `low`), and at least one matcher list:
  * `packages`: npm/PyPI package name (version suffixes stripped, e.g. `@scope/pkg`).
  * `commands`: executable basename (`sh`, `docker`, `sqlite3`).
  * `hosts`: remote URL host (`*.github.com`, `mcp.slack.com`).
  * `env_vars`: declared or `${VAR}`-referenced environment variable **names** (never values).
  * `tool_names`: `tools` allowlist entries or skill `allowed-tools`.
  * `server_names`: exact, glob, or token-boundary match on server/skill name.

Attack-path rules combine classified nodes within one `ContextGraph` using `petgraph` directed reachability:

* `AP001` (`CRITICAL`): `untrusted_input` -> `Context` -> `private_data` & `external_comms`
* `AP002` (`CRITICAL`): `untrusted_input` -> `Context` -> `code_exec`
* `AP003` (`MEDIUM`): `private_data` + `external_comms` (only when `untrusted_input` is absent)
* `REV001` (`INFO`): unclassified server or skill
* `HYG001`–`HYG006`: config hygiene checks

To test custom rules without recompiling:

```bash
agenthound scan --rules custom-rules.toml
```
