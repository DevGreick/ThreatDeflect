# ThreatDeflect

Scans repositories, local folders, IPs, URLs, and files for leaked secrets, malicious code, and threat indicators. Every finding gets a confidence score, so the report shows real leaks, not noise.

## Start in three steps

1. Download the executable for your system from the [Releases](https://github.com/DevGreick/ThreatDeflect/releases/latest) page. Platform-specific steps are in [Installation](installation.md).
2. Open the app and enter your **VirusTotal** key on the welcome screen or in **Settings**.
3. Pick the analysis tab and run it. Scanning a local folder needs no API key.

Prefer the terminal? With Python 3.11+ and [Rust](https://rustup.rs) installed:

```bash
uv tool install git+https://github.com/DevGreick/ThreatDeflect
threatdeflect repo .
```

## Three modules

| Module | What it does | Sources and rules |
|---|---|---|
| **Repositories** | Scans GitHub and GitLab repositories and local folders | 61 rules: secrets, malicious dependencies, IOCs, and suspicious patterns |
| **IOCs** | Looks up IPs and URLs in bulk | VirusTotal, AbuseIPDB, Shodan, and URLHaus |
| **Files** | Reputation by SHA256 hash | VirusTotal and MalwareBazaar |

## The confidence score

| Score | Outcome |
|---|---|
| 0.60 or higher | Becomes a finding: goes into the report, the SARIF file, and `--fail-on` |
| 0.30 to 0.60 | Stays in review: the "Repo - Revisão" sheet of the Excel report and the **IN REVIEW** counter in the GUI |
| Below 0.30 | Discarded |

Paranoid mode treats the review band as findings and disregards the repository's own exclusions. In the CLI it is `--paranoid` (see [Finding Confidence](cli-reference.md#finding-confidence)); in the GUI, the [Paranoid mode](gui-guide.md#paranoid-mode) checkbox.

## Highlights

- **GUI and CLI**: the same analysis in the graphical interface or in the terminal.
- **Rust engine**: secret detection runs as native code, bound to Python via PyO3.
- **CI ready**: `--fail-on` gates the pipeline and `--sarif` writes the file for GitHub code scanning. The full example is in [CI Usage](cli-reference.md#ci-usage).
- **Local AI**: executive summaries with Ollama, no data sent to the cloud.
- **Reads, never runs**: nothing from the scanned repository is executed, and offline mode sends no dependencies or URLs to external services. See [Third-Party Code](cli-reference.md#third-party-code).
- **Reports**: Excel and PDF.
- **Protected keys**: stored in the system keyring. Files are never uploaded, only the hash.
- **Bilingual**: Portuguese and English, in the CLI and the GUI.
