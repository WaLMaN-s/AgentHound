```text
    ___                    __  __  __                      __
   /   | ____ ____  ____  / /_/ / / /___  __  ______  ____/ /
  / /| |/ __ `/ _ \/ __ \/ __/ /_/ / __ \/ / / / __ \/ __  /
 / ___ / /_/ /  __/ / / / /_/ __  / /_/ / /_/ / / / / /_/ /
/_/  |_\__, /\___/_/ /_/\__/_/ /_/\____/\__,_/_/ /_/\__,_/
      /____/   [ AI AGENT ATTACK-PATH AUDITOR // OFFLINE ]
```

**AgentHound** is a cross-platform, read-only, deterministic attack-path auditor for AI agent setups (MCP servers and Agent Skills) — *BloodHound for AI agents*.

## Threat Model

1. **Lethal trifecta (exfiltration):** A single agent context combining `untrusted_input` + `private_data` + `external_comms` creates a direct indirect-prompt-injection-to-exfiltration path (`AP001`, `CRITICAL`).
2. **Injection-to-RCE:** Combining `untrusted_input` + `code_exec` lets untrusted web pages, issues, or messages trigger arbitrary command execution (`AP002`, `CRITICAL`).
3. **Unintended egress:** Pairing `private_data` + `external_comms` without an explicit untrusted source still exposes sensitive data to model mistakes or local prompt payloads (`AP003`, `MEDIUM`).
4. **Opaque tools:** Unknown or unclassified MCP servers and skills are never assumed safe and are flagged for review (`REV001`, `INFO`).
5. **Configuration hygiene:** Unpinned `npx -y`/`@latest` packages, plaintext `http://`/`ws://` remotes, inline credentials, `/` or home-dir filesystem roots, shell wrappers, and hostile control/injection strings are flagged separately (`HYG001`–`HYG006`).

## Quickstart

Build from source (requires Rust 1.88+):

```bash
cargo build --release --bin agenthound
```

Discover MCP and skill configs on this host (Claude Desktop, Claude Code, Cursor, VS Code):

```bash
agenthound discover
```

Audit discovered configs (or pass an explicit file with `--config`):

```bash
agenthound scan
agenthound scan --config tests/fixtures/risky.json --fail-on critical
agenthound scan --config tests/fixtures/risky.json --format html --out report.html
agenthound scan --config tests/fixtures/risky.json --format mermaid
```

Run as a read-only MCP server over stdio:

```bash
agenthound mcp --allow-path /path/to/workspace
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean (no findings at or above `--fail-on`, default `medium`) |
| `1` | One or more findings at or above `--fail-on` |
| `2` | Operational error (missing file, malformed JSON/TOML, depth/size limit exceeded) |

## Sample Output

Terminal (`--format text`, honors `NO_COLOR` and non-TTY):

```text
+------------+-------+
| SEVERITY   | COUNT |
+------------+-------+
| CRITICAL   |     2 |
| HIGH       |     4 |
| MEDIUM     |     4 |
| LOW        |     0 |
| INFO       |     1 |
+------------+-------+
Total findings: 11

[CRITICAL] AH-3118bc0cbacedc44 (AP001, confidence: high) — Lethal trifecta: indirect prompt injection to data exfiltration
  Context: ctx:explicit:global
  Path:    team-slack [untrusted_input] -> ctx:explicit:global [agent_context] -> local-files [private_data] -> ctx:explicit:global [agent_context] -> team-slack [external_comms]
```

Mermaid (`--format mermaid`) renders directly inside GitHub Markdown:

```mermaid
flowchart LR
  subgraph ctx0["ctx:explicit:global"]
    n0(["explicit #40;global#41;"]):::critical
    n1["local-files<br/>(private_data, fs_write)"]:::critical
    n2["remote-crm<br/>(unclassified)"]:::high
    n3["shell-runner<br/>(code_exec)"]:::critical
    n4["team-slack<br/>(untrusted_input, external_comms)"]:::critical
    n5["web-fetch<br/>(untrusted_input, external_comms)"]:::critical
  end
  n0 -->|"fs_write"| n1
  n0 -->|"private_data"| n1
  n0 -->|"code_exec"| n3
  n0 -->|"external_comms"| n4
  n0 -->|"external_comms"| n5
  n2 -->|"unclassified"| n0
  n4 -->|"untrusted_input"| n0
  n5 -->|"untrusted_input"| n0
```

## SARIF & GitHub Code Scanning

Generate SARIF 2.1.0 (`--format sarif`) and upload it in GitHub Actions:

```yaml
- name: Audit AI agent configs
  run: agenthound scan --format sarif --out agenthound.sarif --fail-on high

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: agenthound.sarif
```

Versioned JSON output (`--format json`) conforms to [schemas/report.schema.json](schemas/report.schema.json).

## Honest Limitations

* **Static configuration analysis cannot observe runtime tool behavior.** AgentHound never spawns, executes, or connects to configured MCP servers or skills.
* **Findings are risk indicators, not proof of exploitability.** A server classified via package name, environment variable names, or remote host may enforce stricter runtime authorization, network egress controls, or human-in-the-loop prompts that are not visible in client JSON files.
* **Custom or wrapper servers need explicit rules.** Unrecognized servers are flagged `INFO` (`REV001`) until classified in [rules/capabilities.toml](rules/capabilities.toml) or via `--rules`.
* **Prompt-injection detection is heuristic.** Control/bidi character detection and phrase matching catch overt config poisoning, not arbitrary natural-language attacks inside tool responses at runtime.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
