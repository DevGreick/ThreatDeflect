# Contributing to ThreatDeflect

Thanks for your interest in contributing! Here's how to get started.

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/YOUR_USER/ThreatDeflect.git`
3. Create a branch from `dev`: `git checkout -b feature/your-feature dev`
4. Make your changes
5. Open a Pull Request targeting the `dev` branch

## Development Setup

### Requirements

- Python 3.11+
- Rust (stable toolchain)
- Git

### Build

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements.dev.txt
maturin develop --release
```

The Rust engine is required: the application does not start without it. Run `maturin develop --release` again after changing anything under `threatdeflect-core/` or `rust_core/`.

### Run Tests

```bash
python -m pytest -q tests
cargo test -p threatdeflect-core
cargo clippy --workspace --all-targets -- -D warnings
```

The test suite does not use your home folder, your keyring, or the network.

## Pull Request Guidelines

- Target the `dev` branch (not `main`)
- Keep PRs focused on a single change
- Follow [Conventional Commits](https://www.conventionalcommits.org/) for commit messages
- Add tests for new detection rules
- Ensure all tests pass before submitting
- Direct pushes to `main` and `dev` are blocked by a CI check (`validate-author`). Always use Pull Requests

## Adding Detection Rules

Rules are defined in `threatdeflect/core/rules.yaml`:

1. Add the rule to `rules` with an `id` and a `pattern`. The pattern must work with the Rust `regex` crate: no lookahead and no lookbehind.
2. Add the rule `id` to `severity_map` with `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`.
3. A rule that describes a behavior instead of a secret, such as a command or a download, also takes `kind: behavior`.
4. Add a row for the rule to `docs/rules-engine.en.md` and `docs/rules-engine.pt.md`. A test fails when a rule is missing from either page or listed with another severity.
5. Add tests with a value that must be reported and one that must not. Build test secrets at runtime instead of writing them as literals.

A rule has no other fields: severity lives only in `severity_map`.

## Documentation

Every page in `docs/` exists as `.en.md` and `.pt.md`, and both must say the same thing. The tests in `tests/test_security.py` compare the pages with the code: rule list, CLI options, exit codes, and internal links.

## Dependencies

Runtime dependencies are declared in `requirements.txt` and, with the same ranges, in `pyproject.toml`. Test and build tools are in `requirements.dev.txt`.

After changing `requirements.txt` or `requirements.dev.txt`, regenerate the lock file and commit it:

```bash
uv pip compile --universal --generate-hashes --python-version 3.12 requirements.txt requirements.dev.txt -o requirements.lock
```

CI and release builds install only from `requirements.lock`.

## Code Style

- Python: PEP 8, type hints required
- Rust: Standard formatting (`cargo fmt`)
- No comments in code, clarity through naming and types

## Project Layout

```
threatdeflect/            Python application
  cli/main.py             CLI (Typer)
  ui/main_gui.py          GUI (PySide6)
  core/engine.py          Analysis orchestration
  core/repository_analyzer.py  Repository analyzer
  core/rules.yaml         Detection rules
  api/api_client.py       API client
threatdeflect-core/       Rust engine (published crate)
rust_core/                Python bindings for the engine (PyO3)
tests/                    Python test suite
docs/                     Documentation pages (English and Portuguese)
website/                  Documentation site builder
```

## Branch Strategy

| Branch | Purpose |
|--------|---------|
| `main` | Production, protected |
| `dev` | Development, accepts PRs |

## Releases

For maintainers: bump `version` in `pyproject.toml` in the commit that gets the tag. The release build fails when the tag `vX.Y.Z` differs from the package version.

## License

By contributing, you agree that your contributions will be licensed under the same GPLv3 license as the project.
