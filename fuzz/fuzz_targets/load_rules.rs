#![no_main]

use agenthound_core::rules::Ruleset;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = Ruleset::from_toml_str(&text);
});
