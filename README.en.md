<div align="center">
    <img src="https://github.com/DevGreick/ThreatDeflect/blob/main/threatdeflect-logo.png" alt="ThreatDeflect Logo" width="150"/>
    <h1>ThreatDeflect</h1>
</div>

<div align="center">

🔍 Threat analysis with hybrid Python + Rust engine. Queries IOCs, scans repositories, generates reports and creates summaries with local AI.

<br>

<a href="https://github.com/DevGreick/ThreatDeflect/releases"><strong>📥 Download »</strong></a>&nbsp;&nbsp;|&nbsp;&nbsp;<a href="https://devgreick.github.io/ThreatDeflect/"><strong>📖 Documentation »</strong></a>

<br>
⭐ Star it if it helped you!

<br>

[Português](README.md) | **English**

</div>

<div align="center">
<a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.11+-blue.svg" alt="Python Version"></a>
<a href="https://github.com/DevGreick/ThreatDeflect/blob/master/LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-blue.svg?logo=gnu" alt="License"></a>
<img src="https://img.shields.io/badge/status-active-success.svg" alt="Project Status">
<a href="https://doc.qt.io/qtforpython/"><img src="https://img.shields.io/badge/GUI-PySide6-purple.svg" alt="GUI Framework"></a>
<img src="https://img.shields.io/badge/engine-Rust+Python-orange.svg?logo=rust" alt="Rust Engine">
<a href="https://crates.io/crates/threatdeflect-core"><img src="https://img.shields.io/crates/v/threatdeflect-core.svg?logo=rust&label=crates.io" alt="Crates.io"></a>
</div>

<br>
<div align="center">
<img src="https://github.com/DevGreick/ThreatDeflect/blob/main/demo.gif" alt="ThreatDeflect scanning a repository: findings by severity, with masked evidence" width="900"/>
</div>

---

## What it does

- **IOC analysis** via VirusTotal, AbuseIPDB, Shodan, URLHaus
- **Repository scanning** on GitHub/GitLab and local folders (secrets, backdoors, malicious dependencies)
- **Fewer false positives**: every finding gets a confidence score, and doubtful ones go to review instead of raising an alert
- **CI ready**: `--fail-on` gates the pipeline and `--sarif` sends findings to GitHub code scanning
- **File reputation** by SHA256 hash
- **61 detection rules** for secrets, crypto miners, SSRF, reverse shells and more
- **High-performance Rust engine** via PyO3
- **Local AI** with Ollama (no data leaves your machine)
- **GUI + CLI** bilingual (PT-BR / EN-US)
- **Reports** in Excel and PDF

## Installation

### Option 1 — Standalone binary (no Python needed)

Download the binary from the [Releases](https://github.com/DevGreick/ThreatDeflect/releases) page and run:

**Windows:** double-click `ThreatDeflect-GUI-Windows.exe`

**Linux:**

```bash
chmod +x ThreatDeflect-GUI-Linux
./ThreatDeflect-GUI-Linux
```

To use the CLI from any folder, put its binary on your PATH:

```bash
chmod +x ThreatDeflect-CLI-Linux
sudo mv ThreatDeflect-CLI-Linux /usr/local/bin/threatdeflect
```

**macOS:**

```bash
chmod +x ThreatDeflect-GUI-macOS
xattr -cr ThreatDeflect-GUI-macOS
./ThreatDeflect-GUI-macOS
```

### Option 2 — Direct install (Python 3.11+ and Rust)

Installs the CLI and the GUI as an isolated tool, without cloning the repository:

```bash
uv tool install git+https://github.com/DevGreick/ThreatDeflect
```

With pipx, the command is `pipx install git+https://github.com/DevGreick/ThreatDeflect`. The Rust engine is compiled during installation, so you need [Rust](https://rustup.rs) installed. After that, `threatdeflect` and `threatdeflect-gui` are available in your terminal.

### Option 3 — From source (Python 3.11+ and Rust)

**With uv (recommended):**

```bash
git clone https://github.com/DevGreick/ThreatDeflect.git
cd ThreatDeflect
uv sync
uv run threatdeflect --help
uv run threatdeflect-gui
```

**With pip:**

```bash
git clone https://github.com/DevGreick/ThreatDeflect.git
cd ThreatDeflect
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

On Windows, activate the environment with `.venv\Scripts\activate`.

For advanced topics (Rust engine, custom rules, Ollama), see the **[full documentation](https://devgreick.github.io/ThreatDeflect/)**.

### Uninstall

Before removing the program, delete the API keys and local data:

```bash
threatdeflect config reset
```

In the GUI, use **Remove Keys and Data** under **Settings**, **General** tab. Then delete the executable or run `uv tool uninstall threatdeflect` (or `pipx uninstall threatdeflect`). Excel and PDF reports are not deleted.

If the program is already gone, the keys remain in the system keyring under the name `vtotalscan`. Settings live in `~/.config/ThreatDeflect` (Linux), `~/Library/Application Support/ThreatDeflect` (macOS), or `%APPDATA%\ThreatDeflect` (Windows), and the log in `~/threatdeflect.log`.

## API Configuration

Only **VirusTotal** is required. The others extend analysis coverage.

| Service | Required | Free tier | Where to get |
|---|---|---|---|
| VirusTotal | **Yes** | 500 req/day | [virustotal.com](https://www.virustotal.com) → profile → API Key |
| GitHub | Recommended | 5,000 req/h | [github.com/settings/tokens](https://github.com/settings/tokens) (public read) |
| GitLab | Recommended | — | Settings → Access Tokens → `read_api` |
| AbuseIPDB | Optional | 1,000 checks/day | [abuseipdb.com](https://www.abuseipdb.com) → API |
| Shodan | Optional | Limited | [shodan.io](https://www.shodan.io) → dashboard |
| URLHaus | Optional | Unlimited | Free, no authentication |
| MalwareBazaar | Optional | Unlimited | Free, no authentication |

**Configure via CLI:**

```bash
threatdeflect config set virustotal  YOUR_KEY
threatdeflect config set abuseipdb   YOUR_KEY
threatdeflect config set shodan      YOUR_KEY
threatdeflect config set github      YOUR_TOKEN
threatdeflect config set gitlab      YOUR_TOKEN
```

**Or via GUI:** Settings → "API Keys" tab → paste your keys in the corresponding fields.

Keys are stored in the OS keyring (Windows Credential Locker, macOS Keychain, Linux Secret Service).

## Usage

### Analyze IPs and URLs (IOCs)

A single target, several targets, a list from a file (one target per line), and the same list with a local AI summary:

```bash
threatdeflect ioc 8.8.8.8
threatdeflect ioc 8.8.8.8 1.1.1.1 https://suspicious-domain.com
threatdeflect ioc -f targets.txt -o report.xlsx
threatdeflect ioc -f targets.txt --ai llama3
```

### Check files by hash

```bash
threatdeflect file suspicious.exe
threatdeflect file malware.dll trojan.pdf --ai llama3 -o audit.xlsx
```

> No file is uploaded, verification is done by SHA256 hash only.

### Scan repositories

```bash
threatdeflect repo https://github.com/org/repo
threatdeflect repo https://github.com/org/repo https://gitlab.com/org/repo2 --ai mistral
threatdeflect repo . --fail-on high --sarif threatdeflect.sarif
threatdeflect repo ~/projects/api --paranoid
```

> `--fail-on` exits with code 2 when a finding at or above the given severity exists, ready to gate CI. `--sarif` writes a file for GitHub code scanning. `--paranoid` turns on [paranoid mode](#paranoid-mode).

### Paranoid mode

Every finding gets a confidence score from 0 to 1, based on its context: test or example files, placeholder-looking values, entropy, and variable names.

| Score | Outcome |
|-------|---------|
| 0.60 or higher | Reported: goes into the report, the SARIF file, and `--fail-on` |
| 0.30 to 0.60 | Kept for review: "Repo - Revisão" sheet in the Excel report and **IN REVIEW** counter in the GUI |
| Below 0.30 | Discarded |

Paranoid mode treats the review band as findings. Coverage goes up, and so do false positives. Use it for one-off audits, such as a suspected leak or an old repository, and keep it off in everyday CI. In the CLI it is `--paranoid` (or `-p`); in the GUI, the **Paranoid mode** checkbox on the **Repository Analysis** tab.

### In CI (GitHub Actions)

```yaml
name: ThreatDeflect
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: pipx install git+https://github.com/DevGreick/ThreatDeflect
      - run: threatdeflect repo . --fail-on high --sarif threatdeflect.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: threatdeflect.sarif
```

Scanning a local folder needs no API key. Findings show up in the repository's **Security** tab. On private repositories, SARIF upload requires GitHub Code Security.

### View current settings

```bash
threatdeflect config show
```

## Local AI (optional)

With [Ollama](https://ollama.com) installed, ThreatDeflect generates executive summaries without sending data to the cloud:

```bash
ollama pull llama3
threatdeflect ioc -f targets.txt --ai llama3
```

## Rust Crate (standalone usage)

The detection engine is published as an independent crate on [crates.io](https://crates.io/crates/threatdeflect-core), enabling direct integration in Rust projects without Python:

```toml
[dependencies]
threatdeflect-core = "0.1"
```

```rust
use threatdeflect_core::SecretAnalyzer;

let rules = vec![("AWS Key".to_string(), r"AKIA[0-9A-Z]{16}".to_string())];
let analyzer = SecretAnalyzer::new(rules, vec![])?;
let result = analyzer.analyze_content("key = AKIAIOSFODNN7EXAMPLE1", "config.py", "config.py");
```

Crate documentation: [docs.rs/threatdeflect-core](https://docs.rs/threatdeflect-core)

## License

GPLv3. See [LICENSE](./LICENSE).

<div align="center">
<a href="https://buymeacoffee.com/devgreick" target="_blank">
<img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me a Coffee" width="200">
</a>
</div>
