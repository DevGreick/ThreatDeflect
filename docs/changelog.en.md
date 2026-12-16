# Changelog

## v3.5.2 (2026-12-10)

### Detection

- Unencrypted OpenSSH private keys (the default `ssh-keygen` format) and Ed25519 keys in PEM are detected
- In local folders, private keys are also searched in files with any name, such as `.ssh/*.keys` and backups
- Secrets hidden in up to 3 layers of base64 are reported under the secret's own rule, with the value masked
- Unquoted base64 values (`KEY=value` in `.env`, `.properties`, and scripts) are decoded
- Secrets decoded from hex and char code arrays no longer appear in clear text in the report
- Slack and Discord webhooks are handled as secrets, including when hidden in base64
- New **Token in URL** rule: token or password in a URL parameter (`?token=`, `&auth=`), including inside comments
- **Generic API Key** recognizes `key`, `secret`, and `token` alone or combined (`newKey`, `CHALLENGE_KEY`), JSON included, and ignores names that hold no secret (`public_key`, `cache_key`, `NextToken`)
- Values in the `data` field of Kubernetes Secrets are decoded and analyzed; SealedSecrets and ConfigMaps raise no alert
- `Dockerfile.web`, `Containerfile`, and other variants are analyzed
- The same secret repeated across files becomes a single finding listing every location
- Test support files (`testing_utils.py`, `testutil.go`) are weighted as test files
- Cached results from earlier versions are discarded

### Third-party Code

- In local folders, only regular files inside the folder are read; symbolic links and special files are skipped
- New offline mode (`--offline` in the CLI, "Offline mode" checkbox in the GUI): dependencies and URLs are not sent to OSV, VirusTotal, or URLhaus
- Paranoid mode disregards the repository's `.threatdeflectignore` and, in local folders, its `.gitignore`; outside it, the log reports how many files and findings those exclusions hid
- Files with non-UTF-8 names are analyzed
- Files with huge lines no longer stall the analysis

### Reports and Output

- File names and repository text no longer turn into formulas or links in Excel, or formatting in the PDF
- The CLI shows control characters from the repository as text instead of passing them to the terminal
- The cache no longer mixes results from normal and paranoid mode

### Local AI

- The AI no longer discards items: what it judges a false positive goes to review, with the reason
- Text from the repository reaches the AI marked as data, without line breaks and with a length limit

---

## v3.5.1 (2026-12-10)

### Data Removal

- New `threatdeflect config reset` command, to run before uninstalling: deletes the API keys from the keyring, the settings, the cache, and the log; `--yes` (`-y`) skips the confirmation
- The "Remove Keys and Data" button on the General settings tab does the same cleanup from the GUI and closes the program
- Generated reports are not deleted; keys from `THREATDEFLECT_*_API_KEY` stay in the environment, and `config reset` lists the ones still set

### API Keys

- A "Test" button next to each key in Settings checks whether the service accepts the typed key; for VirusTotal it also shows the daily quota
- The status bar shows the VirusTotal daily quota again, which appeared as 0/0
- A key rejected by the service shows as "key rejected" right away, without retries
- A rejected GitLab token is no longer reported as a missing project

### Cancellation

- The Cancel button stops the analysis right away and saves no report or partial cache
- Closing the window during an analysis no longer crashes the program
- Ctrl+C in the CLI exits right away, even on a slow network

---

## v3.4.0 (2026-12-09)

### Accuracy

- Every finding gets a confidence score from 0 to 1, based on context (test or example files, placeholder-looking values, entropy, variable names) and on structural validation of the secret
- At 0.60 or higher it is reported; from 0.30 to 0.60 it is kept for review, on the "Repo - Revisão" sheet of the Excel report and in the GUI "IN REVIEW" counter; below 0.30 it is discarded
- Identical results across runs
- 13 new detection rules, 61 in total

### Paranoid Mode

- `--paranoid` (`-p`) in the CLI and the "Paranoid mode" checkbox in the GUI treat the review band (0.30 to 0.60) as findings: more coverage, and more false positives too. Meant for one-off audits, not for everyday CI

### Repositories

- Local folder scanning from the CLI and the GUI
- A `.threatdeflectignore` file at the repository or folder root lists paths to skip
- `--fail-on` exits with code 2 when there is a finding at or above the given severity
- `--sarif` writes SARIF 2.1.0 output for GitHub code scanning

### Interface

- New dark interface with live status, results table, and severity counters
- Texts that were hard-coded in Portuguese follow the selected language

### Reports

- Reworked XLSX and PDF reports and a summary table in the CLI

### Configuration

- API keys can also come from `THREATDEFLECT_*_API_KEY` environment variables, which take priority over the keyring
- The CLI and the GUI no longer crash when the system keyring is unavailable
- Direct install with `uv tool install git+https://github.com/DevGreick/ThreatDeflect`

---

## v3.3.0 (2026-04-01)

### Accuracy

- OSV queries include the package version, reducing false positive dependency alerts
- Malware (`MAL-*`) is separated from known vulnerabilities (GHSA/CVE) in dependency findings
- Fixed the VirusTotal detection count, which showed N/A in every report type
- IOCs from common hosting, registry, and documentation domains are filtered out

### Reports

- Bilingual AI summary (pt_br / en_us), following the language setting
- PDF executive summary with structured layout and severity colors
- Repository URLs in the Excel report are clickable

### Engine

- Lock file parsers extract the package version (`package-lock.json`, `Cargo.lock`, `Pipfile.lock`, `composer.lock`)
- Dependency deduplication handles the versioned format

---

## v3.2.1 (2026-03-31)

### Security

- Multiple hardening fixes; updating to this version is recommended

### Detection

- NPM hook coverage expanded to dangerous lifecycle scripts
- Detection of remote content piped into a shell in NPM scripts
- Supply chain: lock file parsing (`package-lock.json`, `yarn.lock`, `Pipfile.lock`, `Cargo.lock`, `go.sum`, `Gemfile.lock`, `composer.lock`)

### Usability

- `--version` in the CLI
- Interactive prompt for API keys
- URL validation in `set-ollama`
- First-run wizard in the GUI
- Tooltips on the input fields
- Error messages that point to the next step

---

## v3.2.0 (2026-03-22)

### Published Rust Crate

- Detection engine extracted to independent crate [`threatdeflect-core`](https://crates.io/crates/threatdeflect-core) on crates.io
- Cargo workspace with two crates: `threatdeflect-core` (pure lib) and `rust_core` (PyO3 wrapper)
- Any Rust project can use the detection engine without depending on Python

### Findings Correlation

- New correlation system that cross-references findings in the same file
- `eval` + external URL in the same file = automatically promoted to HIGH
- Obfuscated payload (high entropy) + external URL = promoted to HIGH

### Obfuscation Detection

- **Hidden IOC (Hex)**: detects URLs and secrets hidden in hexadecimal strings (`0x68747470...` or `\x68\x74\x74\x70...`)
- **Hidden IOC (URL Encoded)**: detects connection strings obfuscated with percent-encoding (`postgres%3A%2F%2F...`)
- **Hidden IOC (Char Array)**: detects URLs and secrets hidden in char code arrays (`[104,116,116,112,...]`)

### New Detection Rules

- **Remote Code Loading**: detects fetch + eval/exec patterns (supply chain attack)
- **Paste Service C2**: detects URLs from npoint.io, pastebin.com and 15+ paste services used as C2/staging
- `Suspicious JS Keyword` promoted from LOW to MEDIUM
- `High Entropy String` promoted from LOW to MEDIUM
- Automatic severity boost for HIGH/CRITICAL findings with low Rust confidence

### Memory Safety

- `zeroize` on `Drop` for `Finding` and `Ioc` (secrets cleared from memory)
- `serde(deny_unknown_fields)` on all deserializable types
- `finding_type` now uses the actual rule ID instead of generic "Suspicious Command"

### Documentation

- README updated with crates.io badge and Rust crate usage section
- `rust-engine.md` rewritten with usage example, workspace architecture and security table

---

## v3.1.0 (2026-03-15)

### Detection Engine Rewritten

The detection rules (`rules.yaml`) were completely rewritten with a focus on precision, reducing false positives by ~99%.

- 46 detection rules (14 new), all compatible with the Rust engine
- New rules: AWS Secret Key, Telegram Bot Token, Discord Bot Token, Stripe, Firebase, Azure Storage, DigitalOcean, Supabase, SendGrid, Mailgun, Datadog, NPM Auth Token, PyPI Token, Database Connection String
- New attack rules: Discord Webhook, Slack Webhook, Cloud Metadata SSRF, Crypto Mining, JNDI Injection, Encoded Payload Execution, Docker Socket Mount, SSH Key Injection, Crontab Injection, Sensitive File Access, GCP Service Account Key, Tunnel Service URL, Unsafe Deserialization
- Rules like JWT, Heroku and suspicious commands now require context
- 93 ignored directories, 148 ignored files, 60 sensitive names

### Complete Bilingual CLI

- Help (`--help`) with detailed descriptions and examples for all commands
- Full translation to Portuguese (pt-br) and English (en-us), including internal Typer/Rich labels
- Language switch via `threatdeflect config set-lang pt_br`

### Cross-platform Build

- Standalone executables for Linux, Windows and macOS
- Automated CI/CD pipeline with GitHub Actions (PyInstaller + Maturin/PyO3)
- Rust engine embedded in executables

### Redesigned Interface

- Redesigned dark visual
- Reorganized layout with improved usability

### Documentation

- README completely rewritten
- Full documentation with MkDocs Material

---

## v3.0.0 (2025-12-28)

- Hybrid Rust + Python engine via PyO3/Maturin
- Redesigned GUI with PySide6
- CLI with Typer and Rich
- Ollama integration for local AI
- SQLite cache to optimize API usage
- Reports in Excel and PDF

---

## v2.0.0

- Complete rewrite of the tool
- Added repository analysis
- Multiple intelligence sources (VirusTotal, AbuseIPDB, Shodan, URLHaus, MalwareBazaar)

---

## v1.0.0

- Initial release
- Basic IOC analysis via VirusTotal
