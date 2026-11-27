//! Typed errors for the core library.

use std::path::PathBuf;

/// Errors raised while reading or parsing a single configuration source.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// The file could not be read.
    #[error("cannot read {}: {kind}", path.display())]
    Io {
        /// Offending path.
        path: PathBuf,
        /// I/O error kind (the OS message is not echoed).
        kind: std::io::ErrorKind,
    },
    /// The path exists but is not a regular file (FIFO, device, directory).
    #[error("{} is not a regular file", path.display())]
    NotAFile {
        /// Offending path.
        path: PathBuf,
    },
    /// The file exceeds the configured size limit.
    #[error("{} exceeds the maximum size of {limit} bytes", path.display())]
    TooLarge {
        /// Offending path.
        path: PathBuf,
        /// Limit in bytes.
        limit: u64,
    },
    /// The JSON document nests deeper than allowed.
    #[error("{} exceeds the maximum JSON nesting depth of {limit}", path.display())]
    TooDeep {
        /// Offending path.
        path: PathBuf,
        /// Depth limit.
        limit: usize,
    },
    /// The JSON document is syntactically invalid.
    #[error("{} is not valid JSON (line {line}, column {column})", path.display())]
    Json {
        /// Offending path.
        path: PathBuf,
        /// 1-based line.
        line: usize,
        /// 1-based column.
        column: usize,
    },
    /// The document parsed but its top-level shape is unusable.
    #[error("{} has an unexpected structure: {message}", path.display())]
    Structure {
        /// Offending path.
        path: PathBuf,
        /// Fixed, tool-authored description (never config content).
        message: &'static str,
    },
}

/// Errors raised while loading or validating a rules file.
#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    /// The rules file could not be read.
    #[error("cannot read rules file {}: {kind}", path.display())]
    Io {
        /// Offending path.
        path: PathBuf,
        /// I/O error kind.
        kind: std::io::ErrorKind,
    },
    /// The rules file is too large.
    #[error("rules file exceeds the maximum size of {limit} bytes")]
    TooLarge {
        /// Limit in bytes.
        limit: u64,
    },
    /// TOML syntax or type error.
    #[error("rules file is not valid: {0}")]
    Toml(String),
    /// Semantic validation failed.
    #[error("rule validation failed: {0}")]
    Invalid(String),
    /// Unsupported schema version.
    #[error("unsupported rules schema_version {found} (expected {expected})")]
    SchemaVersion {
        /// Version found in the file.
        found: u32,
        /// Version this build understands.
        expected: u32,
    },
}
