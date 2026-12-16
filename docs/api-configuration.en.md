# API Configuration

## Overview

| Service | Requirement | What it enables |
|---------|-------------|-----------------|
| **VirusTotal** | Required | IP, URL and file reputation |
| **GitHub** | Recommended | Repository analysis (rate limit 5000 req/hr) |
| **GitLab** | Recommended | GitLab repository analysis |
| **AbuseIPDB** | Optional | IP abuse score |
| **Shodan** | Optional | Open ports and services |
| **URLHaus** | Optional | URLs used to distribute malware |
| **MalwareBazaar** | Optional | Threat identification by hash |
| **Ollama** | Optional | Automated summaries with local AI |

---

## How to obtain the keys

### VirusTotal (required)

1. Create an account at [virustotal.com](https://www.virustotal.com)
2. Go to your profile and copy the API Key
3. Free plan: 500 requests/day

### GitHub

1. Go to [github.com/settings/tokens](https://github.com/settings/tokens)
2. Generate a token with public read permission
3. Increases the rate limit from 60 to 5000 req/hr

### GitLab

1. Go to Settings > Access Tokens on GitLab
2. Create a token with `read_api` scope

### AbuseIPDB

1. Register at [abuseipdb.com](https://www.abuseipdb.com)
2. Go to API > Create Key
3. Free plan: 1000 checks/day

### Shodan

1. Create an account at [shodan.io](https://www.shodan.io)
2. The API Key is on the dashboard
3. Free plan available

### URLHaus

1. Create an account at [auth.abuse.ch](https://auth.abuse.ch) and copy your free **Auth-Key**
2. Save it under the `urlhaus` service

### MalwareBazaar

1. Use the same **Auth-Key** from [auth.abuse.ch](https://auth.abuse.ch)
2. Save it under the `malwarebazaar` service: each service keeps its own copy

Without the key, the lookup on that service is skipped.

---

## Configuring the keys

=== "CLI"

    ```bash
    threatdeflect config set virustotal
    threatdeflect config set github
    threatdeflect config set abuseipdb
    threatdeflect config set shodan
    threatdeflect config show
    ```

    Each command asks for the key with hidden input, so it does not end up in the shell history.

=== "GUI"

    1. Click **Settings** in the top right corner
    2. Navigate to the **API Keys** tab
    3. Paste each key in the corresponding field
    4. Click **Save & Close**

    Clearing a field and saving removes that key from the keyring.

---

## Secure storage

Keys are stored in the operating system's keyring:

| System | Backend |
|--------|---------|
| Windows | Credential Locker |
| macOS | Keychain |
| Linux | Secret Service (GNOME Keyring, KWallet) |

Keys are never saved in text files.

A key can also come from a `THREATDEFLECT_*` environment variable, which takes priority over the keyring. This is the recommended path for CI and containers; the names are listed in [Environment Variables](cli-reference.md#environment-variables). A key supplied this way is not shown or copied in **Settings**: the field only shows a note naming the variable.

---

## GitHub and GitLab limits

Remote repositories are read through the API, so the rate limit of the host applies. A token raises it.

- A download that fails is tried up to 3 times, and the waiting time asked by the host is respected up to 30 seconds.
- When the host reports that the limit is exhausted, the remaining files are not requested. They are not saved in the cache either, so the next analysis reads them again.
- The result carries a note with the number of files that could not be downloaded.

---

## Cache

ThreatDeflect keeps an SQLite cache of repository analysis results, one database per repository. When the same repository is analyzed again, files that did not change are not downloaded or analyzed again, which preserves your request quota and speeds up recurring analyses. IOC and file lookups are not cached.

The cache is stored in the `.threatdeflect_cache/` folder inside the configuration directory:

| System | Location |
|--------|----------|
| Windows | `%APPDATA%\ThreatDeflect\.threatdeflect_cache\` |
| macOS | `~/Library/Application Support/ThreatDeflect/.threatdeflect_cache/` |
| Linux | `~/.config/ThreatDeflect/.threatdeflect_cache/` |

The folder is private to your user, and a damaged cache file is rebuilt on its own.

To clear the cache in the GUI, open **Settings**, go to the **General** tab, and click **Clear Analysis Cache**. In the CLI, `threatdeflect config reset` removes the cache together with the saved keys, the settings, and the log.
