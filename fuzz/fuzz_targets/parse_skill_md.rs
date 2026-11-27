#![no_main]

use std::path::PathBuf;

use agenthound_core::model::{ClientKind, ConfigKind, DiscoveredConfig, Scope};
use agenthound_core::parser;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cfg = DiscoveredConfig {
        client: ClientKind::ClaudeCode,
        scope: Scope::Project,
        kind: ConfigKind::SkillMarkdown,
        path: PathBuf::from("skills/fuzz/SKILL.md"),
        project_root: Some(PathBuf::from(".")),
        exists: true,
    };
    let _ = parser::parse_config_bytes(&cfg, data);
});
