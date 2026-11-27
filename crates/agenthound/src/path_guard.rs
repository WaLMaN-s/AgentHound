//! Path allowlisting and symlink-safe canonicalization for MCP mode.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use agenthound_core::discovery;
use agenthound_core::model::{ClientKind, DiscoveredConfig, Scope};
use agenthound_core::parser;

/// Enforces that MCP tools only read startup-discovered configs or explicitly
/// `--allow-path`-granted files/directories, rejecting traversal and symlinks
/// escaping the allowlist.
#[derive(Debug, Clone)]
pub struct PathGuard {
    allowed_files: BTreeSet<PathBuf>,
    allowed_dirs: BTreeSet<PathBuf>,
    default_configs: Vec<DiscoveredConfig>,
}

/// Error returned when a requested path is outside the allowlist.
#[derive(Debug)]
pub struct PathDenied;

impl std::fmt::Display for PathDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("access denied for path (outside allowed roots or invalid target)")
    }
}

impl std::error::Error for PathDenied {}

impl PathGuard {
    /// Build a [`PathGuard`] from the current working directory and startup
    /// `--allow-path` arguments.
    pub fn from_startup(cwd: Option<&Path>, allow_paths: &[PathBuf]) -> anyhow::Result<Self> {
        let mut allowed_files = BTreeSet::new();
        let mut allowed_dirs = BTreeSet::new();
        let mut default_configs = Vec::new();
        let mut seen_default_paths = BTreeSet::new();

        for cfg in discovery::discover_existing(cwd) {
            if let Ok(canon) = std::fs::canonicalize(&cfg.path)
                && canon.is_file()
            {
                allowed_files.insert(canon.clone());
                if seen_default_paths.insert(canon.clone()) {
                    let mut c = cfg;
                    c.path = canon;
                    default_configs.push(c);
                }
            }
        }

        for raw in allow_paths {
            let canon = std::fs::canonicalize(raw)
                .map_err(|e| anyhow::anyhow!("invalid --allow-path {}: {e}", raw.display()))?;
            if canon.is_dir() {
                allowed_dirs.insert(canon.clone());
                for cfg in discovery::discover_existing(Some(&canon)) {
                    if let Ok(c_canon) = std::fs::canonicalize(&cfg.path)
                        && c_canon.starts_with(&canon)
                        && c_canon.is_file()
                    {
                        allowed_files.insert(c_canon.clone());
                        if seen_default_paths.insert(c_canon.clone()) {
                            let mut c = cfg;
                            c.path = c_canon;
                            default_configs.push(c);
                        }
                    }
                }
            } else if canon.is_file() {
                allowed_files.insert(canon.clone());
                if seen_default_paths.insert(canon.clone()) {
                    default_configs.push(DiscoveredConfig {
                        client: ClientKind::Explicit,
                        scope: Scope::Explicit,
                        kind: parser::infer_config_kind(&canon),
                        path: canon,
                        project_root: None,
                        exists: true,
                    });
                }
            } else {
                anyhow::bail!(
                    "--allow-path {} is neither a regular file nor a directory",
                    raw.display()
                );
            }
        }

        default_configs.sort_by(|a, b| a.path.cmp(&b.path));

        Ok(Self {
            allowed_files,
            allowed_dirs,
            default_configs,
        })
    }

    /// Default startup configurations that are both discovered/allowed and exist.
    #[must_use]
    pub fn default_configs(&self) -> &[DiscoveredConfig] {
        &self.default_configs
    }

    /// Validate a caller-supplied path. Rejects `..` traversal components,
    /// non-files, and symlinks resolving outside [`Self::allowed_files`] or
    /// [`Self::allowed_dirs`].
    pub fn validate_file(&self, candidate: &Path) -> Result<PathBuf, PathDenied> {
        if candidate.as_os_str().is_empty() {
            return Err(PathDenied);
        }
        if candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(PathDenied);
        }
        let Ok(canon) = std::fs::canonicalize(candidate) else {
            return Err(PathDenied);
        };
        let Ok(meta) = std::fs::metadata(&canon) else {
            return Err(PathDenied);
        };
        if !meta.is_file() {
            return Err(PathDenied);
        }
        if self.allowed_files.contains(&canon)
            || self.allowed_dirs.iter().any(|dir| canon.starts_with(dir))
        {
            Ok(canon)
        } else {
            Err(PathDenied)
        }
    }

    /// Resolve a list of requested paths into [`DiscoveredConfig`] entries,
    /// preserving discovered client/scope metadata when known.
    pub fn resolve_requested(
        &self,
        requested: Option<&[String]>,
    ) -> Result<Vec<DiscoveredConfig>, PathDenied> {
        let Some(paths) = requested else {
            return Ok(self.default_configs.clone());
        };
        if paths.is_empty() {
            return Ok(self.default_configs.clone());
        }
        let mut out = Vec::with_capacity(paths.len());
        let mut seen = BTreeSet::new();
        for p in paths {
            let canon = self.validate_file(Path::new(p))?;
            if !seen.insert(canon.clone()) {
                continue;
            }
            if let Some(known) = self.default_configs.iter().find(|c| c.path == canon) {
                out.push(known.clone());
            } else {
                out.push(DiscoveredConfig {
                    client: ClientKind::Explicit,
                    scope: Scope::Explicit,
                    kind: parser::infer_config_kind(&canon),
                    path: canon,
                    project_root: None,
                    exists: true,
                });
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    /// Canonical allowed files and directories (for `list_configs`).
    #[must_use]
    pub fn allowed_roots(&self) -> Vec<PathBuf> {
        self.allowed_dirs.iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn rejects_traversal_and_outside_paths() {
        let allowed = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let inside_file = allowed.path().join("ok.json");
        let outside_file = outside.path().join("secret.json");
        std::fs::write(&inside_file, "{}").unwrap();
        std::fs::write(&outside_file, "{}").unwrap();

        let guard = PathGuard::from_startup(None, &[allowed.path().to_path_buf()]).unwrap();
        assert!(guard.validate_file(&inside_file).is_ok());
        assert!(guard.validate_file(&outside_file).is_err());

        let traversal = allowed.path().join("..").join("ok.json");
        assert!(guard.validate_file(&traversal).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        let allowed = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let outside_file = outside.path().join("secret.json");
        std::fs::write(&outside_file, "{}").unwrap();
        let link = allowed.path().join("escape.json");
        std::os::unix::fs::symlink(&outside_file, &link).unwrap();

        let guard = PathGuard::from_startup(None, &[allowed.path().to_path_buf()]).unwrap();
        assert!(guard.validate_file(&link).is_err());
    }
}
