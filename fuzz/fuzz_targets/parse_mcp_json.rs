#![no_main]

use std::path::PathBuf;

use agenthound_core::model::{ClientKind, ConfigKind, DiscoveredConfig, Scope};
use agenthound_core::parser;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cfg = DiscoveredConfig {
        client: ClientKind::Explicit,
        scope: Scope::Explicit,
        kind: ConfigKind::McpJson,
        path: PathBuf::from("fuzz.json"),
        project_root: None,
        exists: true,
    };
    let _ = parser::parse_config_bytes(&cfg, data);
});
