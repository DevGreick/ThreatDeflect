use std::path::{Path, PathBuf};

use ignore::WalkBuilder;

use crate::error::AnalyzerError;

const DEFAULT_SKIP_DIRS: &[&str] = &[
    "node_modules", "vendor", "third_party", ".git", "__pycache__",
    "dist", "build", "target", ".tox", ".mypy_cache", ".pytest_cache",
    "venv", ".venv", "env", ".env", "site-packages",
];

const DEFAULT_SKIP_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "ico", "svg", "webp", "bmp",
    "woff", "woff2", "ttf", "eot", "otf",
    "zip", "tar", "gz", "bz2", "xz", "7z", "rar",
    "exe", "dll", "so", "dylib", "o", "a",
    "pyc", "pyo", "class", "jar",
    "pdf", "doc", "docx", "xls", "xlsx",
    "mp3", "mp4", "avi", "mov", "wav",
];

const MAX_FILE_SIZE: u64 = 1_048_576; // 1MB

/// Walks a directory respecting `.gitignore`, `.ignore`, and built-in skip lists.
/// Returns a list of file paths suitable for scanning.
pub fn list_scannable_files(root: &Path) -> Result<Vec<PathBuf>, AnalyzerError> {
    list_scannable_files_with(root, true)
}

pub fn list_scannable_files_with(root: &Path, respect_ignore_files: bool) -> Result<Vec<PathBuf>, AnalyzerError> {
    if !root.is_dir() {
        return Err(AnalyzerError::IoError {
            path: root.to_string_lossy().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "directory not found"),
        });
    }

    let walker = WalkBuilder::new(root)
        .hidden(false)
        .follow_links(false)
        .ignore(respect_ignore_files)
        .parents(respect_ignore_files)
        .git_ignore(respect_ignore_files)
        .git_global(respect_ignore_files)
        .git_exclude(respect_ignore_files)
        .build();

    let skip_dirs: std::collections::HashSet<&str> = DEFAULT_SKIP_DIRS.iter().copied().collect();
    let skip_exts: std::collections::HashSet<&str> = DEFAULT_SKIP_EXTENSIONS.iter().copied().collect();

    let mut files = Vec::new();

    for entry in walker {
        let Ok(entry) = entry else {
            continue;
        };

        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }

        let path = entry.path();

        let relative = path.strip_prefix(root).unwrap_or(path);
        if let Some(parent) = relative.parent() {
            let dominated = parent
                .components()
                .any(|c| skip_dirs.contains(c.as_os_str().to_str().unwrap_or("")));
            if dominated {
                continue;
            }
        }

        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if skip_exts.contains(ext.to_lowercase().as_str()) {
                continue;
            }
        }

        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.len() > MAX_FILE_SIZE {
            continue;
        }

        files.push(path.to_path_buf());
    }

    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_list_files_skips_binaries() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        fs::write(tmp.path().join("config.py"), "secret = 'test'").expect("write");
        fs::write(tmp.path().join("image.png"), [0u8; 100]).expect("write");
        fs::write(tmp.path().join("archive.zip"), [0u8; 100]).expect("write");

        let files = list_scannable_files(tmp.path()).expect("walk");
        let names: Vec<_> = files.iter().filter_map(|p| p.file_name()?.to_str()).collect();
        assert!(names.contains(&"config.py"));
        assert!(!names.contains(&"image.png"));
        assert!(!names.contains(&"archive.zip"));
    }

    #[test]
    fn test_list_files_skips_node_modules() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let nm = tmp.path().join("node_modules").join("pkg");
        fs::create_dir_all(&nm).expect("mkdir");
        fs::write(nm.join("index.js"), "module.exports = {}").expect("write");
        fs::write(tmp.path().join("app.js"), "const x = 1;").expect("write");

        let files = list_scannable_files(tmp.path()).expect("walk");
        let names: Vec<_> = files.iter().filter_map(|p| p.file_name()?.to_str()).collect();
        assert!(names.contains(&"app.js"));
        assert!(!names.contains(&"index.js"));
    }

    #[cfg(unix)]
    #[test]
    fn test_list_files_never_returns_links_or_special_files() {
        let outside = tempfile::tempdir().expect("create tempdir");
        let secret = outside.path().join("credentials.py");
        fs::write(&secret, "aws_secret_access_key = 'x'").expect("write");
        fs::write(outside.path().join("inner.py"), "x = 1").expect("write");

        let tmp = tempfile::tempdir().expect("create tempdir");
        fs::write(tmp.path().join("app.py"), "x = 1").expect("write");
        std::os::unix::fs::symlink(&secret, tmp.path().join("link.py")).expect("symlink");
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("linked_dir")).expect("symlink");
        std::os::unix::fs::symlink("/dev/zero", tmp.path().join("zero.py")).expect("symlink");

        for respect in [true, false] {
            let files = list_scannable_files_with(tmp.path(), respect).expect("walk");
            let names: Vec<_> = files.iter().filter_map(|p| p.file_name()?.to_str()).collect();
            assert_eq!(names, vec!["app.py"]);
        }
    }

    #[test]
    fn test_ignore_files_can_be_disabled() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        fs::create_dir(tmp.path().join(".git")).expect("mkdir");
        fs::write(tmp.path().join(".gitignore"), "evil.js\n").expect("write");
        fs::write(tmp.path().join(".ignore"), "hidden.py\n").expect("write");
        fs::write(tmp.path().join("evil.js"), "eval(atob('x'))").expect("write");
        fs::write(tmp.path().join("hidden.py"), "x = 1").expect("write");
        fs::write(tmp.path().join("app.py"), "x = 1").expect("write");

        let respected = list_scannable_files(tmp.path()).expect("walk");
        assert!(respected.iter().any(|p| p.ends_with("app.py")));
        assert!(!respected.iter().any(|p| p.ends_with("evil.js")));
        assert!(!respected.iter().any(|p| p.ends_with("hidden.py")));

        let everything = list_scannable_files_with(tmp.path(), false).expect("walk");
        assert!(everything.iter().any(|p| p.ends_with("evil.js")));
        assert!(everything.iter().any(|p| p.ends_with("hidden.py")));
    }

    #[test]
    fn test_nonexistent_dir() {
        let result = list_scannable_files(Path::new("/nonexistent/path/abc123"));
        assert!(result.is_err());
    }
}
