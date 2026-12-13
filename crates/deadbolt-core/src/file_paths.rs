use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::DeadboltError;

pub struct FilePathGuard {
    base: PathBuf,
    roots: Vec<PathBuf>,
}

impl FilePathGuard {
    pub fn new(base: &Path, roots: &[PathBuf]) -> Result<Self, DeadboltError> {
        let base = canonical_directory(base)?;
        let roots = if roots.is_empty() {
            vec![base.clone()]
        } else {
            roots
                .iter()
                .map(|root| canonical_directory(root))
                .collect::<Result<Vec<_>, _>>()?
        };
        Ok(Self { base, roots })
    }

    pub fn validate_arguments(&self, arguments: &Value) -> Result<(), DeadboltError> {
        self.validate_value(arguments, false)
    }

    fn validate_value(&self, value: &Value, path_key: bool) -> Result<(), DeadboltError> {
        match value {
            Value::Object(values) => {
                for (key, value) in values {
                    self.validate_value(value, is_path_key(key))?;
                }
            }
            Value::Array(values) => {
                for value in values {
                    self.validate_value(value, path_key)?;
                }
            }
            Value::String(value) if path_key || looks_like_path(value) => {
                self.resolve(value)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn resolve(&self, value: &str) -> Result<PathBuf, DeadboltError> {
        if value.is_empty() || value.contains('\0') {
            return Err(denied("empty or invalid path"));
        }
        let portable = value.replace('\\', "/");
        if portable.split('/').any(|component| component == "..") {
            return Err(denied("parent-directory traversal is not permitted"));
        }
        if portable.starts_with('~') {
            return Err(denied("tilde paths cannot be resolved safely"));
        }
        #[cfg(not(windows))]
        if portable.as_bytes().get(1) == Some(&b':') || value.contains('\\') {
            return Err(denied("foreign-platform path is not permitted"));
        }
        let path = Path::new(value);
        #[cfg(windows)]
        if matches!(path.components().next(), Some(Component::Prefix(_))) && !path.is_absolute() {
            return Err(denied("drive-relative paths are not permitted"));
        }
        if path
            .components()
            .any(|component| component == Component::ParentDir)
        {
            return Err(denied("parent-directory traversal is not permitted"));
        }
        let mut ancestor = if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.base.join(path)
        };
        let mut suffix = Vec::new();
        loop {
            match std::fs::symlink_metadata(&ancestor) {
                Ok(_) => break,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let name = ancestor
                        .file_name()
                        .ok_or_else(|| denied("path has no existing ancestor"))?;
                    suffix.push(name.to_os_string());
                    ancestor = ancestor
                        .parent()
                        .ok_or_else(|| denied("path has no existing ancestor"))?
                        .to_path_buf();
                }
                Err(error) => return Err(denied(format!("could not inspect path: {error}"))),
            }
        }
        let mut resolved = std::fs::canonicalize(&ancestor)
            .map_err(|error| denied(format!("could not resolve path: {error}")))?;
        if !suffix.is_empty() && !resolved.is_dir() {
            return Err(denied("existing path ancestor is not a directory"));
        }
        for component in suffix.iter().rev() {
            resolved.push(component);
        }
        if !self.roots.iter().any(|root| resolved.starts_with(root)) {
            return Err(denied("path is outside the configured allowed roots"));
        }
        Ok(resolved)
    }
}

fn canonical_directory(path: &Path) -> Result<PathBuf, DeadboltError> {
    let path = std::fs::canonicalize(path)
        .map_err(|error| denied(format!("could not resolve allowed directory: {error}")))?;
    if !path.is_dir() {
        return Err(denied(
            "allowed root or working directory is not a directory",
        ));
    }
    Ok(path)
}

fn denied(message: impl Into<String>) -> DeadboltError {
    DeadboltError::PathTraversalDenied(message.into())
}

fn is_path_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "path"
            | "file"
            | "file_path"
            | "filepath"
            | "target"
            | "source"
            | "dest"
            | "destination"
            | "directory"
            | "dir"
            | "filename"
    )
}

fn looks_like_path(value: &str) -> bool {
    value.starts_with(['/', '\\'])
        || value.starts_with("./")
        || value.starts_with("../")
        || value.starts_with(".\\")
        || value.starts_with("..\\")
        || value.starts_with("~/")
        || (value.as_bytes().get(1) == Some(&b':')
            && value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic))
}

#[cfg(test)]
mod tests {
    use super::FilePathGuard;
    use serde_json::json;

    #[test]
    fn validates_nested_paths_and_nonexistent_targets() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let guard = FilePathGuard::new(root.path(), &[])?;
        guard.validate_arguments(&json!({"paths": [{"destination": "new/file"}]}))?;
        assert!(
            guard
                .validate_arguments(&json!({"nested": [{"source": "a/../secret"}]}))
                .is_err()
        );
        assert!(
            guard
                .validate_arguments(&json!({"other": "../secret"}))
                .is_err()
        );
        assert!(guard.validate_arguments(&json!({"path": root.path().parent().ok_or("missing parent")?.to_string_lossy()})).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_escaping_root() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        std::os::unix::fs::symlink(outside.path(), root.path().join("link"))?;
        let guard = FilePathGuard::new(root.path(), &[])?;
        assert!(
            guard
                .validate_arguments(&json!({"path": "link/new"}))
                .is_err()
        );
        Ok(())
    }
}
