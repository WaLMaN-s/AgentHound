//! Typed redaction for secret material.
//!
//! Every value that may carry a credential (environment variable values,
//! header values, secret-looking arguments, URL user-info and query values)
//! is wrapped in [`Redacted`] at parse time. `Redacted` deliberately has no
//! `Deref`, `AsRef`, `Deserialize` or public accessor: `Debug`, `Display` and
//! `Serialize` all print [`REDACTED`]. The only way to read the inner value is
//! the crate-private [`Redacted::expose`], used by parse-time classification
//! (for example "is this a literal or a `${VAR}` reference").

use std::fmt;

use serde::{Serialize, Serializer};

/// The placeholder printed instead of any secret value.
pub const REDACTED: &str = "***redacted***";

/// A value that must never be printed, logged, or serialized.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Redacted<T>(T);

impl<T> Redacted<T> {
    /// Wrap a secret value.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Crate-private access for tests and parse-time checks.
    #[cfg(test)]
    pub(crate) fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T> Serialize for Redacted<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(REDACTED)
    }
}

#[cfg(feature = "schemars")]
impl<T> schemars::JsonSchema for Redacted<T> {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Redacted".into()
    }

    fn inline_schema() -> bool {
        true
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        <String as schemars::JsonSchema>::json_schema(generator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_prints_inner_value() {
        let r = Redacted::new(String::from("ghp_supersecretvalue1234567890"));
        assert_eq!(format!("{r}"), REDACTED);
        assert_eq!(format!("{r:?}"), REDACTED);
        assert_eq!(format!("{r:#?}"), REDACTED);
        let json = serde_json::to_string(&r).unwrap_or_default();
        assert_eq!(json, format!("\"{REDACTED}\""));
        assert_eq!(r.expose(), "ghp_supersecretvalue1234567890");
    }
}
