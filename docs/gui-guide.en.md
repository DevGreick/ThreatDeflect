# GUI Guide

## Getting Started

```bash
threatdeflect-gui
```

From source, use `uv run threatdeflect-gui`. With `--version` or `-V`, the program prints the installed version and exits without opening the window.

On first launch, the **Welcome to ThreatDeflect** screen asks for the VirusTotal key (required), the GitHub token (recommended), and the Ollama endpoint (optional). You can skip it and configure later.

---

## Overview

| Area | Purpose |
|------|---------|
| **Header** | Status (**READY** or **SCANNING**), **Update Usage** button, and **Settings** button |
| **Analysis tabs** | **IOC Analysis** and **Repository Analysis** |
| **Bottom panel** | **Activity Console**, **Results**, **AI Generated Summary**, and **Updates** |
| **AI bar** | **AI Model** selection and summary buttons |
| **Status bar** | API usage (VirusTotal, Shodan, and GitHub). **Update Usage** refreshes the numbers |

You can drag the divider between the analysis tabs and the bottom panel to give the results more room.

---

## IOC Analysis

Looks up IPs, URLs, and domains across multiple threat intelligence sources.

1. Open the **IOC Analysis** tab
2. Paste the indicators (one per line) or click **Import from File**
3. Click **Analyze Targets**

```
185.172.128.150
https://some-random-domain.net/path
8.8.8.8
```

Indicators can be pasted the way threat reports write them, such as `hxxp://evil[.]com` or `1.2.3[.]4`. An address with a port, such as `203.0.113.7:8080`, is looked up as the IP. Lines that are not a valid IP, URL, or domain are shown in an **Invalid entries** dialog before the analysis starts, written to the log, and left out; the valid ones are analyzed. The accepted forms are listed in the [CLI reference](cli-reference.md#threatdeflect-ioc).

The APIs are queried in parallel and the results go into an Excel report.

### File Reputation Check

In the same tab, click **Check File Reputation**. ThreatDeflect calculates the SHA256 hash locally and looks it up on VirusTotal and MalwareBazaar. **No files are uploaded.**

---

## Repository Analysis

Searches GitHub and GitLab repositories or local folders for secrets, vulnerable dependencies, IOCs, and suspicious patterns.

1. Open the **Repository Analysis** tab
2. Paste the URLs (one per line), click **Import list**, or use **Select folder** to add a local project
3. Click **Analyze Repositories**

```
https://github.com/org/repo
/home/user/projects/api
```

A GitHub address can point to a branch or a folder (`.../tree/BRANCH/FOLDER`), and a GitLab address to a project inside subgroups or to a branch (`.../-/tree/BRANCH`). The accepted forms are listed in [Targets](cli-reference.md#targets).

While the scan runs, the status changes to **SCANNING** and the **Cancel** button stops it.

!!! info "No cloning"
    Remote repositories are read through the API, without cloning. Local folders are read straight from disk and do not use GitHub API quota.

### Paranoid Mode

Every finding gets a confidence score from 0 to 1, based on context: test or example files, placeholder-looking values, entropy and the variable name.

| Score | Result |
|-------|--------|
| 0.60 or higher | Reported: goes into the report, the SARIF file and `--fail-on` |
| 0.30 to 0.60 | Kept for review: the "Repo - Revisão" sheet of the Excel report and the **IN REVIEW** counter |
| Below 0.30 | Discarded |

Check **Paranoid mode**, on the **Repository Analysis** tab, to widen the analysis in three ways:

- The review band is treated as findings. Coverage goes up, and so do false positives
- Build and third-party folders, such as `dist/`, `build/`, and `vendor/`, and files named like well-known libraries (`jquery.js`, `*.min.js`) are analyzed
- The repository's own exclusions are disregarded: its `.threatdeflectignore`, the `.gitignore` of a local folder, and suppression markers written in the code, such as `nosec` or `gitleaks:allow`. In third-party code, those may have been written to hide something

Installed dependencies and caches, such as `node_modules/`, `site-packages/`, and virtual environments, stay out in every mode.

Outside paranoid mode, the result carries a note for everything that was left out, with the number of files or findings and the reason. The notes are in the **Observações** column of the `Repo - Resumo` sheet. The rules are in [What is analyzed](rules-engine.md#what-is-analyzed).

Use paranoid mode for one-off audits, such as a suspected leak, an old repository, or third-party code, and keep it off in everyday CI. In the CLI, the same effect comes from `--paranoid` (or `-p`), described in [Finding Confidence](cli-reference.md#finding-confidence).

### Offline Mode

By default, the analysis queries external services: dependencies go to OSV, and URLs found in the code go to VirusTotal and URLhaus. Check **Offline mode** to keep all of that on your machine. Secret and suspicious-pattern detection works the same; only the vulnerable-dependency check and URL reputation are skipped. The AI summary still works, since it runs on your local Ollama. In the CLI, use `--offline`.

!!! tip "Third-party code"
    ThreatDeflect only reads files. It never runs anything from the repository, never installs dependencies, and never follows symbolic links. For third-party code, prefer pasting the URL, which reads through the API without downloading the repository, and check **Paranoid mode** and **Offline mode**. Zero findings means no rule fired, not that the code is safe to run.

    Antivirus software with real-time protection, such as Microsoft Defender, scans every file a program reads. If the folder holds known malware, it may raise an alert or quarantine the file during the analysis. That is the antivirus doing its job: the file was already on disk, and reading it runs nothing. A quarantined file is left out of the analysis.

---

## Results

When a repository analysis finishes, the **Results** tab opens on its own.

- **Counters** by severity (CRITICAL, HIGH, MEDIUM, LOW), items **IN REVIEW**, and **FILES** analyzed
- **Table** sorted by severity, with type, location (file and line), masked evidence, and confidence
- Hover over the type to see the finding description
- **Scan notes** in a box above the table, whenever something was left out of the analysis. They are the same notes the CLI prints

The table shows up to 1,000 rows. The Excel report has the full list, with review items on a separate sheet.

While several repositories or files are analyzed, the progress bar shows how many are done out of the total. If the analysis finishes and only the report file cannot be written, the **Report not saved** dialog says so and the results stay on screen.

When a repository cannot be read (wrong address, private repository without a token, rate limit, or network failure) or has no file to analyze, the tab shows **NO FILES ANALYZED** in amber, with the repository and the reason. If other repositories of the same run have findings, the list of unread repositories appears above the table. The final dialog then says that the report was saved, but that no files were analyzed in that number of repositories. Zero findings on a repository that was not read does not mean it is clean.

---

## Reports

Every analysis saves an Excel workbook. The sheets depend on what was analyzed:

| Sheet | Contents |
|-------|----------|
| `Resumo Executivo` | The AI summary, when one was requested for a repository analysis |
| `Avisos de Segurança` | Addresses that use visual spoofing. Only present when there is one |
| `Repo - Resumo` | One row per repository: risk score, findings by severity, items in review, files analyzed and ignored, and the scan notes |
| `Repo - Achados` | Reported findings, with file, line, masked evidence, and confidence |
| `Repo - Revisão` | Items in the review band, with the reason |
| `Repo - Dependências` | Packages read from the dependency files |
| `Repo - IOCs Extraídos` | URLs found in the code, with the VirusTotal detections |
| `Relatório de IPs` | Result of each IP |
| `Relatório de URLs` | Result of each URL and domain |
| `Relatório de Arquivos` | Result of each file hash |

The risk score of a repository goes from 0 to 100 and has the same colors in the workbook and in the PDF:

| Score | Band |
|-------|------|
| Above 90 | CRITICAL |
| Above 70 | HIGH |
| Above 40 | MEDIUM |
| 40 or lower | LOW |

The `Avisos de Segurança` sheet names the kind of visual spoofing found in each address:

| Alert | Meaning |
|-------|---------|
| `RTLO` | Text direction control characters, which make a name read differently from what it is |
| `Caractere invisível` | Zero-width characters hidden in the text |
| `Punycode/Cyrillic` | A host written in Punycode (`xn--`) or with letters from another alphabet. Only the host is checked, not the rest of the address |

The PDF uses an embedded font. Characters it cannot draw, such as Chinese, Japanese, Korean, and Indic scripts, appear as codes such as `\u6587`. The Excel workbook shows them as written.

---

## Activity Console

Displays real-time logs. Useful for tracking progress and identifying errors.

---

## AI Summary

Generates executive summaries with local Ollama models.

1. Pick the model in **AI Model** (e.g., `llama3:8b`, `gpt-oss:20b`, `mistral`)
2. Click **Generate Text Summary** or **Generate PDF Summary**

The text shows up in the **AI Generated Summary** tab.

!!! tip "Privacy"
    Summaries are generated locally. No data is sent to cloud services.

---

## Updates

The **Updates** tab checks for a new version and shows the release notes. In the executable, the **Update now** button downloads the new version and restarts the program. When running from source, the **Open on GitHub** button takes you to the release page.

---

## Settings

Click **Settings** in the top-right corner.

### Tabs

| Tab | Contents |
|-----|----------|
| **General** | Log path, language (PT-BR / EN-US), analysis cache cleanup, and **Remove Keys and Data**, which deletes the keys and local data and closes the program |
| **API Keys** | VirusTotal, AbuseIPDB, URLHaus, Shodan, MalwareBazaar, GitHub, and GitLab |
| **Ollama** | Ollama endpoint and connection test |
| **About** | Version, author, and license |

### Language

ThreatDeflect supports Portuguese (BR) and English (US). Switch the language in the **General** tab. The change takes effect the next time the program starts.

### Key Storage

API keys are stored in the operating system's keyring:

- **Windows**: Credential Locker
- **macOS**: Keychain
- **Linux**: Secret Service (GNOME Keyring, KWallet)
