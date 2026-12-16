use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ignore::WalkBuilder;

use crate::error::AnalyzerError;

const VCS_DIRS: &[&str] = &[".git", ".hg", ".svn", ".bzr"];

const DEPENDENCY_DIRS: &[&str] = &[
    "node_modules", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages",
];

const VIRTUALENV_DIRS: &[&str] = &["venv", ".venv", "env", ".env", "virtualenv"];

const GENERATED_DIRS: &[&str] = &["vendor", "third_party", "dist", "build", "target"];

const DEFAULT_SKIP_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "ico", "svg", "webp", "bmp",
    "woff", "woff2", "ttf", "eot", "otf",
    "zip", "tar", "gz", "bz2", "xz", "7z", "rar",
    "exe", "dll", "so", "dylib", "o", "a",
    "pyc", "pyo", "class", "jar",
    "pdf", "doc", "docx", "xls", "xlsx",
    "mp3", "mp4", "avi", "mov", "wav",
];

const MAX_FILE_SIZE: u64 = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkOptions {
    pub respect_ignore_files: bool,
    pub scan_generated_dirs: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WalkReport {
    pub files: Vec<PathBuf>,
    pub oversized: Vec<PathBuf>,
    pub skipped_dirs: Vec<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DirVerdict {
    Walk,
    Prune,
    PruneAndRecord,
}

fn dir_verdict(name: &str, path: &Path, scan_generated_dirs: bool) -> DirVerdict {
    if VCS_DIRS.contains(&name) {
        return DirVerdict::Prune;
    }
    if DEPENDENCY_DIRS.contains(&name) {
        return DirVerdict::PruneAndRecord;
    }
    if VIRTUALENV_DIRS.contains(&name) && path.join("pyvenv.cfg").is_file() {
        return DirVerdict::PruneAndRecord;
    }
    if !scan_generated_dirs && GENERATED_DIRS.contains(&name) {
        return DirVerdict::PruneAndRecord;
    }
    DirVerdict::Walk
}

fn has_skipped_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| DEFAULT_SKIP_EXTENSIONS.contains(&extension.to_lowercase().as_str()))
}

fn git_hook_files(root: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(root.join(".git").join("hooks")) else {
        return Vec::new();
    };
    let mut hooks: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter(|entry| entry.metadata().is_ok_and(|meta| meta.len() <= MAX_FILE_SIZE))
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|extension| extension.to_str()) != Some("sample"))
        .collect();
    hooks.sort();
    hooks
}

pub fn list_scannable_files(root: &Path) -> Result<Vec<PathBuf>, AnalyzerError> {
    list_scannable_files_with(root, true)
}

pub fn list_scannable_files_with(root: &Path, respect_ignore_files: bool) -> Result<Vec<PathBuf>, AnalyzerError> {
    let options = WalkOptions {
        respect_ignore_files,
        scan_generated_dirs: false,
    };
    Ok(walk_repository(root, options)?.files)
}

pub fn walk_repository(root: &Path, options: WalkOptions) -> Result<WalkReport, AnalyzerError> {
    if !root.is_dir() {
        return Err(AnalyzerError::IoError {
            path: root.to_string_lossy().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "directory not found"),
        });
    }

    let skipped: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&skipped);
    let scan_generated_dirs = options.scan_generated_dirs;
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .follow_links(false)
        .ignore(options.respect_ignore_files)
        .parents(options.respect_ignore_files)
        .git_ignore(options.respect_ignore_files)
        .git_global(false)
        .git_exclude(options.respect_ignore_files)
        .sort_by_file_name(|left, right| left.cmp(right))
        .filter_entry(move |entry| {
            if entry.depth() == 0 || !entry.file_type().is_some_and(|kind| kind.is_dir()) {
                return true;
            }
            let name = entry.file_name().to_str().unwrap_or("");
            match dir_verdict(name, entry.path(), scan_generated_dirs) {
                DirVerdict::Walk => true,
                DirVerdict::Prune => false,
                DirVerdict::PruneAndRecord => {
                    if let Ok(mut list) = recorder.lock() {
                        list.push(entry.path().to_path_buf());
                    }
                    false
                }
            }
        })
        .build();

    let mut report = WalkReport::default();
    for entry in walker {
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let path = entry.path();
        if has_skipped_extension(path) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.len() > MAX_FILE_SIZE {
            report.oversized.push(path.to_path_buf());
            continue;
        }
        report.files.push(path.to_path_buf());
    }
    report.files.extend(git_hook_files(root));
    report.skipped_dirs = skipped.lock().map(|list| list.clone()).unwrap_or_default();
    report.skipped_dirs.sort();
    Ok(report)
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
    fn test_generated_dirs_are_optional_and_dependency_dirs_are_reported() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        for dir in ["dist", "env", "node_modules/pkg", "venv"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("mkdir");
        }
        fs::write(tmp.path().join("dist/bundle.js"), "x").expect("write");
        fs::write(tmp.path().join("env/setup.sh"), "x").expect("write");
        fs::write(tmp.path().join("node_modules/pkg/index.js"), "x").expect("write");
        fs::write(tmp.path().join("venv/pyvenv.cfg"), "home = /usr").expect("write");
        fs::write(tmp.path().join("venv/activate.sh"), "x").expect("write");
        fs::write(tmp.path().join("big.py"), vec![b'a'; 1_048_577]).expect("write");

        let options = WalkOptions {
            respect_ignore_files: false,
            scan_generated_dirs: true,
        };
        let report = walk_repository(tmp.path(), options).expect("walk");
        let names: Vec<_> = report.files.iter().filter_map(|p| p.file_name()?.to_str()).collect();
        assert_eq!(names, vec!["bundle.js", "setup.sh"]);
        let oversized: Vec<_> = report.oversized.iter().filter_map(|p| p.file_name()?.to_str()).collect();
        assert_eq!(oversized, vec!["big.py"]);
        let skipped: Vec<_> = report.skipped_dirs.iter().filter_map(|p| p.file_name()?.to_str()).collect();
        assert_eq!(skipped, vec!["node_modules", "venv"]);

        let legacy = list_scannable_files_with(tmp.path(), false).expect("walk");
        assert!(!legacy.iter().any(|p| p.ends_with("bundle.js")));
        assert!(legacy.iter().any(|p| p.ends_with("setup.sh")));
    }

    #[test]
    fn test_active_git_hooks_are_listed() {
        let tmp = tempfile::tempdir().expect("create tempdir");
        fs::create_dir_all(tmp.path().join(".git/hooks")).expect("mkdir");
        fs::write(tmp.path().join(".git/config"), "[core]").expect("write");
        fs::write(tmp.path().join(".git/hooks/post-checkout"), "#!/bin/sh").expect("write");
        fs::write(tmp.path().join(".git/hooks/pre-commit.sample"), "#!/bin/sh").expect("write");
        fs::write(tmp.path().join("app.py"), "x = 1").expect("write");

        let files = list_scannable_files(tmp.path()).expect("walk");
        let names: Vec<_> = files.iter().filter_map(|p| p.file_name()?.to_str()).collect();
        assert_eq!(names, vec!["app.py", "post-checkout"]);
    }

    #[test]
    fn test_nonexistent_dir() {
        let result = list_scannable_files(Path::new("/nonexistent/path/abc123"));
        assert!(result.is_err());
    }
}
