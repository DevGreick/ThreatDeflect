# Contributing

## How to contribute

1. Fork the repository
2. Create a branch from `dev`: `git checkout -b feature/new-feature dev`
3. Commit: `git commit -m "feat: add new feature"`
4. Push: `git push origin feature/new-feature`
5. Open a Pull Request targeting the `dev` branch, not `main`

---

## Commit standards

We use [Conventional Commits](https://www.conventionalcommits.org/) in English:

| Prefix | Usage |
|--------|-------|
| `feat:` | New feature |
| `fix:` | Bug fix |
| `docs:` | Documentation change |
| `refactor:` | Refactoring without behavior change |
| `test:` | Adding or fixing tests |
| `build:` | Change in build system or dependencies |
| `ci:` | Change in CI/CD files |

Examples:

```
feat: add Discord webhook detection rule
fix: resolve false positive on JWT detection
docs: update CLI reference with new config commands
```

---

## Development environment

You need Python 3.11+, Git, and the stable Rust toolchain.

```bash
git clone https://github.com/DevGreick/ThreatDeflect.git
cd ThreatDeflect
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements.dev.txt
maturin develop --release
```

The Rust engine is required: the application does not start without it. Run `maturin develop --release` again after changing anything under `threatdeflect-core/` or `rust_core/`.

Run the checks before opening the Pull Request:

```bash
python -m pytest -q tests
cargo test -p threatdeflect-core
cargo clippy --workspace --all-targets -- -D warnings
```

---

## Detection rules

Rules live in `threatdeflect/core/rules.yaml`:

1. Add the rule to `rules` with an `id` and a `pattern`
2. Add the rule `id` to `severity_map` with `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`
3. Add a row for the rule to both languages of the [Rules Engine](rules-engine.md) page
4. Add tests with a value that must be reported and one that must not

A rule has no other fields, apart from the optional `kind: behavior`. A test fails when a rule is missing from the documentation or listed with another severity.

---

## Dependencies

Runtime dependencies are declared in `requirements.txt` and, with the same ranges, in `pyproject.toml`. After changing `requirements.txt` or `requirements.dev.txt`, regenerate the lock file and commit it:

```bash
uv pip compile --universal --generate-hashes --python-version 3.12 requirements.txt requirements.dev.txt -o requirements.lock
```

CI and release builds install only from `requirements.lock`.

---

## Releases

For maintainers: bump `version` in `pyproject.toml` in the commit that gets the tag. The release build fails when the tag `vX.Y.Z` differs from the package version.

---

## Project structure

```
threatdeflect/             # Python application
  cli/main.py              # CLI (Typer)
  ui/main_gui.py           # GUI (PySide6)
  core/engine.py           # Analysis orchestration
  core/repository_analyzer.py  # Repository analyzer
  core/rules.yaml          # Detection rules
  api/api_client.py        # API client
  utils/utils.py           # Utilities
threatdeflect-core/        # Rust engine (published crate)
rust_core/                 # Python bindings for the engine (PyO3)
tests/                     # Python test suite
docs/                      # Documentation pages
```

---

## License

By submitting a Pull Request, you agree that your contributions will be licensed under the same **GPLv3** license as the project.
