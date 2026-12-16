# Rust Engine

ThreatDeflect has a hybrid Rust engine compiled via **Maturin/PyO3** that provides native performance for the heaviest analysis operations.

The engine is published as an independent crate on crates.io: [**threatdeflect-core**](https://crates.io/crates/threatdeflect-core)

---

## What the Rust engine does

| Function | Description |
|----------|-------------|
| Secret detection | Compiles and executes all regex rules from rules.yaml |
| Structural validation | Checks token checksums and JWT structure, and discards published sample keys |
| Confidence scoring | Scores each finding from the rule, the validation result and the file context; placeholders are discarded |
| Entropy calculation | Identifies high-entropy strings (possible secrets) |
| Context analysis | Validates whether suspicious commands are in a safe context (comments, docs) |
| Base64 detection | Finds obfuscated IOCs in Base64 |
| URL extraction | Identifies direct URLs in source code |
| Paste Service C2 | Detects paste service URLs used as C2/staging |
| File listing | Lists the files of a local folder, honouring ignore files and skipping binaries |

---

## Using as a standalone Rust crate (independent from Python)

Add the crate to your project:

```bash
cargo add threatdeflect-core
```

crates.io can be behind this repository. To build against the exact engine shipped with a ThreatDeflect release, use a git dependency pinned to the release tag:

```toml
[dependencies]
threatdeflect-core = { git = "https://github.com/DevGreick/ThreatDeflect", tag = "v3.5.2" }
```

```rust
use threatdeflect_core::SecretAnalyzer;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rules = vec![
        ("AWS Key".to_string(), r"AKIA[0-9A-Z]{16}".to_string()),
        ("GitHub Token".to_string(), r"ghp_[a-zA-Z0-9]{36}".to_string()),
    ];

    let suspicious = vec![
        ("Reverse Shell".to_string(), r"bash\s+-i\s+>&\s+/dev/tcp".to_string()),
    ];

    let analyzer = SecretAnalyzer::new(rules, suspicious)?;
    let result = analyzer.analyze_content(
        concat!("aws_key = \"AKIA", "Z7QM4KXV2HJD5NPR\""),
        "src/config.py",
        "config.py",
    );

    for finding in &result.findings {
        println!(
            "[{:.0}%] {} in {} ({})",
            finding.confidence * 100.0,
            finding.finding_type,
            finding.file,
            finding.file_context.as_str(),
        );
    }

    Ok(())
}
```

```
[90%] AWS Key in src/config.py (Production)
```

The key in the example is assembled with `concat!` so that this page does not carry a string that looks like a real credential. Sample keys published in vendor documentation are recognised by the engine and produce no finding.

Full crate documentation: [docs.rs/threatdeflect-core](https://docs.rs/threatdeflect-core)

---

## The Rust engine is required

The Python package does not work without the `threatdeflect_rs` module, and there is no Python fallback. If the module is missing, importing `threatdeflect.core.repository_analyzer` raises `ImportError` and neither the CLI nor the GUI starts.

The released executables already include the engine. When running from source, compile it as described below.

---

## Compiling for Python

### Requirements

- Rust 1.88 or newer (install via [rustup.rs](https://rustup.rs))
- Maturin (`uv tool install maturin`)
- Python 3.11+ in a virtual environment

### Compilation

```bash
source .venv/bin/activate
maturin develop --release
```

The `maturin develop --release` command compiles the Rust module and installs it directly into the active virtual environment.

!!! warning "Virtual environment required"
    `maturin develop` requires an active virtualenv. It does not work with the system Python.

### Verifying the installation

```python
python -c "import threatdeflect_rs; print('Rust engine available')"
```

---

## Architecture

```
threatdeflect-core/          Pure crate (published on crates.io)
  src/
    lib.rs                   Public re-exports
    analyzer.rs              SecretAnalyzer: orchestrates detection and scoring
    commands.rs              Shell command parsing for download-and-run detection
    confidence.rs            Shannon entropy, base confidence per rule
    context.rs               File classification, comments, IOC filtering
    heuristics.rs            Placeholder, identifier and randomness checks
    validators.rs            Structural validation (checksums, JWT, public sample values)
    walker.rs                File listing that honours ignore files
    types.rs                 Finding, Ioc, AnalysisResult (with zeroize)
    error.rs                 AnalyzerError (thiserror)

rust_core/                   PyO3 wrapper
  src/
    lib.rs                   Converts Rust types -> PyDict/PyList
```

The `RustAnalyzer` class is exposed to Python via PyO3 and provides the main method `process_file_content()` which receives a file's content and returns all findings (secrets, suspicious commands, IOCs, etc.).

The module also exports five functions used by the Python side: `list_files`, `walk_files` (the same listing plus the files left out by size and the dependency folders that were skipped), `is_trusted_installer`, `is_secret_like` and `file_context`.

---

## Memory safety

| Feature | Implementation |
|---------|----------------|
| Secret cleanup | `zeroize` on `Drop` for `Finding` and `Ioc` |
| Safe parsing | `serde(deny_unknown_fields)` on `Finding`, `Ioc` and `AnalysisResult` |
| Error handling | `thiserror` with `Result`, zero `.unwrap()` at runtime |
| Unsafe | Zero `unsafe` blocks |

---

## Rust dependencies

| Crate | Version | Usage |
|-------|---------|-------|
| `regex` | 1.11 | Pattern compilation and execution |
| `base64` | 0.22 | Base64 payload decoding |
| `url` | 2.5 | URL parsing and validation |
| `serde` | 1.0 | Serialization/deserialization of the result types |
| `serde_json` | 1.0 | JSON parsing during structural validation |
| `thiserror` | 2 | Typed errors |
| `zeroize` | 1.8 | Secure sensitive memory cleanup |
| `ignore` | 0.4 | Directory walking that honours ignore files |
| `pyo3` | 0.29 | Python/Rust bridge (wrapper only) |
