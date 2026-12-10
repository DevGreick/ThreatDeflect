# CLI Reference

## General Usage

```bash
threatdeflect [COMMAND] [OPTIONS]
```

To see help for any command:

```bash
threatdeflect --help
threatdeflect repo --help
threatdeflect config --help
```

### Language

The CLI supports Portuguese (BR) and English (US). To switch:

```bash
threatdeflect config set-lang pt_br
threatdeflect config set-lang en_us
```

---

## `threatdeflect ioc`

IOC analysis (IPs, URLs, and domains).

```bash
threatdeflect ioc [TARGETS...] [OPTIONS]
```

| Argument / Option | Description |
|-------------------|-------------|
| `TARGETS` | One or more IPs, URLs, or domains separated by spaces |
| `--file`, `-f` | File with targets, one per line. Can be combined with inline targets |
| `--output`, `-o` | Report path (default: `Analise_IOCs.xlsx`) |
| `--ai` | Ollama model for the summary (e.g., `llama3`, `gpt-oss:20b`) |

### Examples

A single target, several targets with an AI summary, and targets read from a file:

```bash
threatdeflect ioc 8.8.8.8
threatdeflect ioc 8.8.8.8 1.1.1.1 https://evil.com --ai gpt-oss:20b
threatdeflect ioc -f targets.txt -o report.xlsx
```

---

## `threatdeflect file`

File analysis by SHA256 hash. The hash is calculated locally and looked up on VirusTotal and MalwareBazaar. **No files are uploaded.**

```bash
threatdeflect file FILE [FILE...] [OPTIONS]
```

| Argument / Option | Description |
|-------------------|-------------|
| `FILE` | One or more local file paths |
| `--output`, `-o` | Report path (default: `Analise_Arquivos.xlsx`) |
| `--ai` | Ollama model for the summary |

### Examples

```bash
threatdeflect file suspicious.exe
threatdeflect file malware.dll trojan.pdf --ai llama3 -o audit.xlsx
```

---

## `threatdeflect repo`

Scans GitHub and GitLab repositories or local folders. Detects exposed secrets, vulnerable dependencies, IOCs, and suspicious patterns. Remote repositories are read through the API, without cloning.

```bash
threatdeflect repo TARGET [TARGET...] [OPTIONS]
```

| Argument / Option | Description |
|-------------------|-------------|
| `TARGET` | A GitHub or GitLab repository URL, or a local folder path |
| `--output`, `-o` | Report path (default: `Analise_Repositorios.xlsx`) |
| `--ai` | Ollama model for the summary |
| `--paranoid`, `-p` | Also report medium-confidence items as findings, and disregard the repository's own exclusions |
| `--offline` | Skip external services: dependencies and URLs are not sent to OSV, VirusTotal, or URLhaus |
| `--fail-on` | Exit with code 2 when a finding at or above this severity exists: `critical`, `high`, `medium`, `low`, or `none` (default) |
| `--sarif` | Also write findings as SARIF 2.1.0 to this path |

### Finding Confidence

Every finding gets a confidence score from 0 to 1, based on its context: test or example files, placeholder-looking values, entropy, and variable names.

| Score | Outcome |
|-------|---------|
| 0.60 or higher | Reported: goes into the report, the SARIF file, and `--fail-on` |
| 0.30 to 0.60 | Kept for review: the "Repo - Revisão" sheet of the Excel report and the **IN REVIEW** counter in the GUI |
| Below 0.30 | Discarded |

`--paranoid` promotes the review band to findings and disregards exclusions that come from the repository itself: its `.threatdeflectignore` and, for local folders, its `.gitignore`. Without it, the log tells you how many files and findings those exclusions hid. Use it for one-off audits, such as a suspected leak, an old repository, or third-party code. In everyday CI it only adds noise.

### Third-Party Code

ThreatDeflect only reads files. It never runs anything from the repository, never installs dependencies, and never follows symbolic links. For third-party code, prefer the URL, which reads through the API without downloading the repository, and combine `--paranoid` with `--offline`:

```bash
threatdeflect repo https://github.com/org/suspicious-repo --paranoid --offline
```

`--offline` only skips the vulnerable-dependency check and URL reputation; secret and suspicious-pattern detection works the same. Zero findings means no rule fired, not that the code is safe to run.

Antivirus software with real-time protection, such as Microsoft Defender, scans every file a program reads. If the folder holds known malware, it may raise an alert or quarantine the file during the analysis. That is the antivirus doing its job: the file was already on disk, and reading it runs nothing. A quarantined file is left out of the analysis.

### Examples

One repository, two repositories with an AI summary, a local folder in paranoid mode, and a CI scan with SARIF output:

```bash
threatdeflect repo https://github.com/org/repo
threatdeflect repo https://github.com/org/repo1 https://gitlab.com/org/repo2 --ai mistral
threatdeflect repo ~/projects/api --paranoid
threatdeflect repo . --fail-on high --sarif threatdeflect.sarif
```

### CI Usage

With `--fail-on`, the command exits with code 2 when it finds something at or above the chosen severity, which is enough to fail the pipeline. The file written by `--sarif` can be uploaded to GitHub code scanning, and the findings show up in the repository's **Security** tab.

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

Scanning a local folder needs no API key. Installing with `pipx` compiles the Rust engine, and GitHub runners already ship with Rust. On private repositories, SARIF uploads require GitHub Code Security.

---

## `threatdeflect config`

Settings management.

| Subcommand | Description | Example |
|------------|-------------|---------|
| `config set SERVICE KEY` | Sets an API key | `config set virustotal YOUR_KEY` |
| `config set-ollama URL` | Sets the Ollama endpoint | `config set-ollama http://localhost:11434/api/generate` |
| `config set-log-path PATH` | Sets the log file path | `config set-log-path /var/log/td.log` |
| `config set-lang LANG` | Sets the language | `config set-lang en_us` |
| `config show` | Shows settings, API key status, and Ollama models | `config show` |
| `config reset` | Deletes the keyring keys, settings, cache, and log. Use it before uninstalling; `--yes` skips the prompt | `config reset` |

### Available Services

`virustotal` · `abuseipdb` · `urlhaus` · `shodan` · `malwarebazaar` · `github` · `gitlab`

### Initial Setup Example

```bash
threatdeflect config set virustotal YOUR_VT_KEY
threatdeflect config set abuseipdb YOUR_ABUSE_KEY
threatdeflect config set github YOUR_GH_TOKEN
threatdeflect config set-lang en_us
threatdeflect config show
```

!!! info "Security"
    Keys are stored in the operating system's keyring, not in text files.

### Environment Variables

Every key can also come from an environment variable, which takes priority over the keyring. This is the recommended path for CI and containers.

| Service | Variable |
|---------|----------|
| VirusTotal | `THREATDEFLECT_VIRUSTOTAL_API_KEY` |
| AbuseIPDB | `THREATDEFLECT_ABUSEIPDB_API_KEY` |
| URLHaus | `THREATDEFLECT_URLHAUS_API_KEY` |
| Shodan | `THREATDEFLECT_SHODAN_API_KEY` |
| MalwareBazaar | `THREATDEFLECT_MALWAREBAZAAR_API_KEY` |
| GitHub | `THREATDEFLECT_GITHUB_API_KEY` |
| GitLab | `THREATDEFLECT_GITLAB_API_KEY` |

---

## Platform Examples

=== "Linux / macOS"

    ```bash
    threatdeflect ioc 8.8.8.8 --ai llama3
    threatdeflect file ~/Downloads/suspicious.bin
    threatdeflect repo https://github.com/org/repo -o audit.xlsx
    threatdeflect repo ~/projects/api --fail-on high
    ```

=== "Windows (PowerShell)"

    ```powershell
    threatdeflect ioc 8.8.8.8 --ai gpt-oss:20b
    threatdeflect file C:\Users\User\Downloads\suspicious.exe
    threatdeflect repo https://github.com/org/repo -o C:\Users\User\Desktop\report.xlsx
    threatdeflect repo C:\Projects\api --fail-on high
    ```
