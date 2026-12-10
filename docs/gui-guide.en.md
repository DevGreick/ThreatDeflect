# GUI Guide

## Getting Started

```bash
threatdeflect-gui
```

From source, use `uv run threatdeflect-gui`.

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

Check **Paranoid mode**, on the **Repository Analysis** tab, to treat the review band as findings. Coverage goes up, and so do false positives. It also disregards the repository's own `.threatdeflectignore` and, for local folders, its `.gitignore`: in third-party code, those files may have been written to hide something. Outside paranoid mode, the log tells you how many files and findings those exclusions hid. Use it for one-off audits, such as a suspected leak, an old repository, or third-party code, and keep it off in everyday CI. In the CLI, the same effect comes from `--paranoid` (or `-p`), described in [Finding Confidence](cli-reference.md#finding-confidence).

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

The table shows up to 1,000 rows. The Excel report has the full list, with review items on a separate sheet.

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
