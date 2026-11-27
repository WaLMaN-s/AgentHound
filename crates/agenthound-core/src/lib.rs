#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::todo
    )
)]

//! AgentHound core library: config discovery, hardened parsing, secret
//! redaction, capability rules, `petgraph` attack-path analysis, and hygiene
//! checks.

pub mod analysis;
pub mod discovery;
pub mod error;
pub mod graph;
pub mod ids;
pub mod model;
pub mod parser;
pub mod redact;
pub mod rules;
pub mod sanitize;
pub mod secrets;
pub mod textio;
pub mod url;
