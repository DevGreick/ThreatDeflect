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

Running `threatdeflect` without arguments prints the help. `--version` (or `-V`) prints the installed version.

The CLI writes its log to `~/threatdeflect.log`, or to the path set with `config set-log-path`, and prints that path when an analysis fails.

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
| `--file`, `-f` | File with targets, one per line. Can be combined with inline targets. Text after `#` is a comment. The file may be UTF-8, with or without BOM, or UTF-16 with BOM |
| `--output`, `-o` | Report path (default: `Analise_IOCs.xlsx`) |
| `--ai` | Ollama model for the summary (e.g., `llama3`, `gpt-oss:20b`). See [AI Summary](#ai-summary) |

Targets can be pasted the way threat reports write them:

| Form | Example | How it is read |
|------|---------|----------------|
| Defanged | `hxxp://evil[.]com`, `1.2.3[.]4` | Restored before the lookup |
| URL with an IP host | `http://203.0.113.7/a.sh`, `http://[2001:db8::1]/` | Looked up as a URL |
| IP with a port | `203.0.113.7:8080` | Looked up as the IP |

Lines that are not a valid IP, URL, or domain are listed as ignored (the first 20, then a count). The valid targets are analyzed and the report is written, and the command ends with exit code 1. When no line is valid, nothing is analyzed.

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
| `--ai` | Ollama model for the summary. See [AI Summary](#ai-summary) |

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
| `TARGET` | A GitHub or GitLab repository URL, or a local folder path. See [Targets](#targets) |
| `--output`, `-o` | Report path (default: `Analise_Repositorios.xlsx`) |
| `--ai` | Ollama model for the summary. See [AI Summary](#ai-summary) |
| `--paranoid`, `-p` | Also report medium-confidence items as findings, analyze build and third-party folders, and disregard the repository's own exclusions |
| `--offline` | Skip external services: dependencies and URLs are not sent to OSV, VirusTotal, or URLhaus |
| `--fail-on` | Exit with code 2 when a finding at or above this severity exists: `critical`, `high`, `medium`, `low`, or `none` (default) |
| `--sarif` | Also write findings as SARIF 2.1.0 to this path |

`--output` and `--sarif` are checked before the scan starts: missing folders are created, a path that cannot be written stops the run, and the two cannot point to the same file.

### Targets

| Target | How it is read |
|--------|----------------|
| A path that exists as a folder, including a relative one such as `a/b` | Scanned locally |
| `owner/repo`, when no folder with that name exists | Read as `https://github.com/owner/repo` |
| A path starting with `.`, `/`, or `~` | Never sent to GitHub. Rejected when the folder does not exist |
| `https://github.com/org/repo/tree/BRANCH` or `.../tree/BRANCH/FOLDER` | That branch, or only that folder of it |
| `https://gitlab.com/group/subgroup/project` | A project inside subgroups |
| `https://gitlab.com/group/project/-/tree/BRANCH/FOLDER` | That branch, or only that folder of it |

Branch names that contain `/` are not supported in the URL.

An invalid target stops the run before anything is scanned, so a mistyped path is never dropped in silence. A repeated target is scanned once, with a warning.

Remote listings are limited to 5,000 files per repository. Above that, the result carries a note saying how many files were listed, and the rest stays out. When the listing cannot be completed, for example because a folder or a page could not be read, the scan of that repository stops with `Erro ao listar o repositório: Listagem incompleta: ...` instead of analyzing a partial list. Run it again, with a token configured if the cause is the rate limit.

### Finding Confidence

Every finding gets a confidence score from 0 to 1, based on its context: test or example files, placeholder-looking values, entropy, and variable names.

| Score | Outcome |
|-------|---------|
| 0.60 or higher | Reported: goes into the report, the SARIF file, and `--fail-on` |
| 0.30 to 0.60 | Kept for review: the "Repo - Revisão" sheet of the Excel report and the **IN REVIEW** counter in the GUI |
| Below 0.30 | Discarded |

`--paranoid` does three things:

- It promotes the review band to findings.
- It also analyzes build and third-party folders (`dist/`, `build/`, `vendor/`, `third_party/`, and similar) and files named like well-known libraries (`jquery.js`, `*.min.js`).
- It disregards exclusions that come from the repository itself: its `.threatdeflectignore`, the inline suppression markers written in the code and, for local folders, its `.gitignore`.

Installed dependencies and caches, such as `node_modules/`, `site-packages/`, and virtual environments, stay out in every mode. Without `--paranoid`, the [scan notes](#scan-notes) tell you how many files and findings were left out. Use it for one-off audits, such as a suspected leak, an old repository, or third-party code. In everyday CI it only adds noise.

### Scan Notes

Whenever something is left out of the analysis, the result says so. The notes are printed after the summary, saved in the Excel report, and shown in the GUI's **Activity Console**. They are written in Portuguese.

| Note about | What it means |
|------------|---------------|
| Build or third-party folders and known libraries | Files left out in normal mode. `--paranoid` analyzes them |
| Installed dependency folders | `node_modules/` and similar are never analyzed |
| Files above 1 MB | Not analyzed |
| Code extension with binary content | The file has a source extension and is not text. Not analyzed |
| Files that could not be downloaded | Left out of this run and read again in the next one. Use a token if the cause is the rate limit |
| Incomplete listing | The provider listed only part of the repository. The rest stays out |
| `.threatdeflectignore` | Files and findings hidden by the repository's own file. `--paranoid` disregards it |
| Git exclusion rules | Files of a local folder hidden by `.gitignore`. `--paranoid` analyzes all of them |
| Suppression markers | Findings hidden by markers such as `nosec` or `gitleaks:allow` written in the code. `--paranoid` disregards them |
| Files that could not be analyzed | An internal error. The result may be incomplete |
| Offline mode | Dependencies and URLs were not checked on external services |
| Dependencies without an exact version | Only the malicious package check ran for them, because vulnerabilities depend on the version |

When files could not be downloaded or analyzed, or the provider returned an incomplete listing, `repo` prints `Partial analysis` or `Incomplete listing`, still writes the report and the SARIF file, and ends with exit code 1. The SARIF run carries a warning notification.

The rules behind these notes are described in [What is analyzed](rules-engine.md#what-is-analyzed).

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

With or without `--fail-on`, the command exits with code 1 and prints `Analysis incomplete: N of M repository(ies) could not be analysed` when a repository is unreachable, empty, or fails. In that case the SARIF file is not written, so the upload step below only runs when the file exists. The full list is in [Exit Codes](#exit-codes).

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
        if: ${{ always() && hashFiles('threatdeflect.sarif') != '' }}
        with:
          sarif_file: threatdeflect.sarif
```

Scanning a local folder needs no API key. Installing with `pipx` compiles the Rust engine, and GitHub runners already ship with Rust. On private repositories, SARIF uploads require GitHub Code Security.

About the SARIF file:

- When the same secret appears in several files, the file has one result per place, so code scanning shows an alert on each file. The number of SARIF results can be higher than the number of findings in the terminal and in the Excel report.
- Each SARIF rule has a fixed severity. A finding whose severity differs from the default of its type, such as a review item included by `--paranoid`, is reported under a rule ID with the severity as a suffix, for example `generic-api-key-low`.

---

## AI Summary

`--ai MODEL` asks a local Ollama model for an executive summary. The setup is in [Local AI (Ollama)](ai-integration.md).

- The model name may be given without a tag: `llama3` means `llama3:latest`.
- In `ioc` and `file`, the summary is printed in the terminal.
- In `repo`, the summary is printed in the terminal, and the same model writes the "Resumo Executivo" sheet of the Excel report. Without `--ai`, that sheet uses the first model listed by Ollama when an endpoint is configured, and a built-in summary whenever Ollama cannot answer.
- When the summary cannot be produced (endpoint not configured or not local, Ollama not running, model not installed, empty answer), the command prints the reason, lists the installed models, and exits with code 1 after writing the report.

---

## Exit Codes

The same codes apply to every command.

| Code | Meaning |
|------|---------|
| `0` | Every target was analyzed, the report was written, and no `--fail-on` threshold was hit |
| `1` | Error: invalid or missing target, invalid option value, output path not writable, analysis failed, at least one repository, IP, URL, or file could not be analyzed (`Analysis incomplete`), files of a repository were left out or its listing came incomplete (`Partial analysis`, `Incomplete listing`), `ioc` received lines that are not an IP, URL, or domain, nothing valid to analyze, the report or the SARIF file could not be written, or `--ai` was requested and no summary was produced. Also returned by `config` when a value is refused or `config reset` is not confirmed |
| `2` | `repo --fail-on`: a finding at or above the chosen severity exists. It takes precedence over code 1. Also returned for usage errors, such as an unknown option or a missing argument |
| `130` | Interrupted with Ctrl+C |

---

## `threatdeflect config`

Settings management.

| Subcommand | Description | Example |
|------------|-------------|---------|
| `config set SERVICE [KEY]` | Sets an API key. Without `KEY`, the command asks for it with hidden input | `config set virustotal` |
| `config set-ollama URL` | Sets the Ollama endpoint, which must be local (`localhost`, `127.0.0.1`, or `::1`) | `config set-ollama http://localhost:11434/api/generate` |
| `config set-log-path PATH` | Sets the log file path. It must be a file inside your home folder; a folder or a path outside the home is refused | `config set-log-path ~/logs/threatdeflect.log` |
| `config set-lang LANG` | Sets the language | `config set-lang en_us` |
| `config show` | Shows settings, API key status, and Ollama models | `config show` |
| `config reset` | Deletes the keyring keys, settings, cache, and log. Use it before uninstalling; `--yes` (or `-y`) skips the prompt | `config reset` |

### Available Services

`virustotal` · `abuseipdb` · `urlhaus` · `shodan` · `malwarebazaar` · `github` · `gitlab`

### Initial Setup Example

```bash
threatdeflect config set virustotal
threatdeflect config set abuseipdb
threatdeflect config set github
threatdeflect config set-lang en_us
threatdeflect config show
```

Each `config set` asks for the key twice, with hidden input, so the key does not end up in the shell history or in the process list. The key can still be passed as a second argument when a script needs it; for CI and containers, prefer the [environment variables](#environment-variables).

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

### Read-Only Environments

With a read-only or missing home directory, as in some containers and CI runners, the CLI still runs: settings are not saved, and the scan cache is kept in memory for that run only.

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
