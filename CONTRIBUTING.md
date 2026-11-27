# Contributing

Contributions to AgentHound (new capability rules, client config parsers, report improvements, and hardening tests) are welcome.

## Development Checks

Before opening a pull request, run:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```

If you modify `ScanResult` types in `agenthound-core`, regenerate the published JSON Schema and verify snapshots:

```bash
AGENTHOUND_UPDATE_SCHEMA=1 cargo test -p agenthound --test snapshots
```

## Coding Standards

* No `unsafe` code (`#![forbid(unsafe_code)]`).
* No `.unwrap()`, `.expect()`, `panic!()`, indexing/slicing (`[]`), or `todo!()` in non-test library or binary code.
* Never log, print, serialize, or match on environment variable values or credential literals outside `agenthound-core::secrets` / `agenthound-core::url`.
* All new capability rules in `rules/capabilities.toml` must include a clear `description` and accurate `confidence`.
