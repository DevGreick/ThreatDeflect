# Rules Engine

ThreatDeflect uses the `rules.yaml` file to control the detection logic. This file defines what is analyzed, what is ignored, and how each finding is classified.

---

## rules.yaml structure

The file has 4 main sections:

### 1. `ignore_patterns`

Defines directories and files that are left out of the analysis.

- **directories**: folders such as `node_modules/`, `.venv/`, `dist/`, `vendor/`
- **files**: lock files, configs without secrets, binaries, media, known libraries

Not every folder is treated the same way. See [What is analyzed](#what-is-analyzed).

### 2. `file_scan_targets`

Defines what the scanner should actively look for.

- **interesting_extensions**: extensions that may contain secrets (`.py`, `.js`, `.yml`, `.env`, `.tf`, etc.)
- **dependency_files**: dependency files (`package.json`, `requirements.txt`, `Cargo.toml`, etc.)
- **sensitive_filenames**: files with high probability of containing secrets (`.env`, `credentials.json`, `id_rsa`, etc.)

### 3. `severity_map`

Maps each finding type to a severity level:

| Level | Meaning |
|-------|---------|
| **CRITICAL** | Direct credential leak with a validatable format |
| **HIGH** | Probable credentials or remote execution vectors |
| **MEDIUM** | Requires context to confirm |
| **LOW** | Weak indicators, depend on validation |

### 4. `rules`

List of detection rules, each with an `id` and a `pattern` (regex). A rule may also carry `kind: behavior` (see [Adding custom rules](#adding-custom-rules)).

---

## Severity and confidence

Severity comes from `severity_map` and says how bad the finding is if it is real. Confidence, from 0 to 1, says how likely it is to be real, and decides where the item goes:

| Score | Outcome |
|-------|---------|
| 0.60 or higher | Reported as a finding |
| 0.30 to 0.60 | Kept for review |
| Below 0.30 | Discarded |

Rows marked as review items below start inside the review band: they only become findings in paranoid mode. See [Finding Confidence](cli-reference.md#finding-confidence).

---

## Detection Rules

The tables below list every rule of `rules.yaml` with the severity of `severity_map`.

### Provider credentials

| ID | Severity | What it detects |
|----|----|----|
| Private Key | CRITICAL | RSA, ECDSA, Ed25519, OpenSSH, DSA, and PGP private keys, including base64-encoded ones and, in local scans, files with any name (`.ssh/*.keys`, backups) |
| AWS Key | CRITICAL | Access Key IDs with the prefixes that identify a key (AKIA, ASIA, ABIA, ACCA, A3T). Role, user, and group IDs (AROA, AIDA, AGPA) are not keys and are left out |
| AWS Secret Key | CRITICAL | Secret Access Key assigned to `aws_secret_access_key` or `aws_secret_key` |
| GitHub Token | CRITICAL | Classic tokens `ghp_`, `gho_`, `ghu_`, `ghs_` with a valid checksum |
| GitHub Fine-Grained Token | CRITICAL | Fine-grained tokens `github_pat_` |
| GitLab PAT | CRITICAL | Personal Access Tokens `glpat-` |
| GitLab Service Token | HIGH | Deploy, runner, pipeline trigger, feed, SCIM, OAuth application, CI job, incoming mail, and agent tokens (`gldt-`, `glrt-`, `glptt-`, `glft-`, `glsoat-`, `gloas-`, `glcbt-`, `glimt-`, `glagent-`) |
| Slack Token | CRITICAL | Tokens `xoxb-`, `xoxp-`, and the other `xox` prefixes: the current format with the numeric workspace segments, the legacy format, and rotated tokens |
| Slack App Token | HIGH | App-level tokens `xapp-` |
| Telegram Bot Token | CRITICAL | Bot tokens in numeric:alphanumeric format |
| Discord Bot Token | CRITICAL | Tokens with M/N/O + base64 segments format |
| Stripe API Key | CRITICAL | Live secret keys `sk_live_` |
| Stripe Secret Key | CRITICAL | Live restricted keys `rk_live_` |
| Stripe Webhook Secret | HIGH | Webhook signing secrets `whsec_` |
| Google Cloud API Key | CRITICAL | Keys `AIza...` |
| Google OAuth Client ID | LOW | Client IDs ending in `.apps.googleusercontent.com`. An identifier, not a secret on its own |
| Google OAuth Client Secret | HIGH | Client secrets `GOCSPX-` |
| Firebase Server Key | CRITICAL | Keys `AAAA...` with a long payload |
| Azure Storage Key | CRITICAL | `AccountKey`, `ARM_ACCESS_KEY`, or an Azure storage key name with an 86 to 88 character base64 value |
| DigitalOcean Token | CRITICAL | Tokens `dop_v1_`, `doo_v1_`, and `dor_v1_` |
| Supabase Service Key | CRITICAL | JWT assigned to a Supabase key name or to `service_role_key` |
| SendGrid API Key | HIGH | Keys `SG.` with the two fixed-length segments |
| Mailgun API Key | HIGH | Keys assigned to Mailgun names, in the `key-` format and in the current format of three hex segments |
| Datadog API Key | HIGH | 32 hex characters assigned to `DD_API_KEY` or Datadog names |
| Heroku API Key | HIGH | UUID assigned to `HEROKU_API_KEY` or Heroku names |
| Twilio SID | LOW | Account SIDs `AC` + 32 hex characters. An identifier, not a secret on its own |
| Twilio Auth Token | HIGH | 32 hex characters assigned to `TWILIO_AUTH_TOKEN` or Twilio names |
| NPM Auth Token | CRITICAL | Tokens `npm_` with 36 characters, wherever they appear |
| PyPI Token | CRITICAL | Tokens `pypi-` |
| OpenAI API Key | CRITICAL | Keys `sk-`, including project, service account, and admin keys |
| Anthropic API Key | CRITICAL | Keys `sk-ant-api03-` and `sk-ant-admin01-` |
| Hugging Face Token | CRITICAL | Tokens `hf_` |
| Shopify Token | CRITICAL | Tokens `shpat_`, `shpca_`, `shppa_`, `shpss_` |
| Postman API Key | CRITICAL | Keys `PMAK-` |
| HashiCorp Vault Token | CRITICAL | Service tokens `hvs.` |
| Age Secret Key | CRITICAL | Keys `AGE-SECRET-KEY-1` |
| Doppler Token | CRITICAL | Tokens `dp.pt.`, `dp.st.`, `dp.sa.`, `dp.ct.`, `dp.scim.`, `dp.audit.` |
| Databricks Token | CRITICAL | Tokens `dapi` + 32 hex characters |
| Linear API Key | HIGH | Keys `lin_api_` |
| Grafana Service Account Token | HIGH | Tokens `glsa_` |
| Atlassian API Token | CRITICAL | Tokens `ATATT3` |
| Database Connection String | CRITICAL | URIs `mongodb://`, `postgres://`, `mysql://`, `mariadb://`, `mssql://`, `sqlserver://`, `redis://`, `rediss://`, `amqp://`, and `amqps://` with a password, including driver schemes such as `postgresql+psycopg2://` and URLs with a password and no user |
| GCP Service Account Key | CRITICAL | JSON with `"type": "service_account"` |

### Webhooks

| ID | Severity | What it detects |
|----|----|----|
| Discord Webhook | CRITICAL | Discord webhook URLs |
| Slack Incoming Webhook | CRITICAL | URLs `hooks.slack.com/services/` |

### Context-based credentials

| ID | Severity | What it detects |
|----|----|----|
| Generic API Key | HIGH | Random quoted value assigned to names such as `key`, `secret`, `token`, `api_key`, or `client_secret`, in code, JSON, and YAML |
| Token in URL | HIGH | Token or password in a URL parameter (`?token=`, `&auth=`, `access_token=`), including inside comments |
| Hardcoded Password | HIGH | Literal password assigned to password variables and fields |
| JSON Web Token (JWT) | MEDIUM | JWT assigned to `jwt`, `bearer`, `token`, or `authorization`, or sent in a `Bearer` header |
| Password in URL | MEDIUM | URLs in the form `scheme://user:password@host` with a password of 8 characters or more |

### Download and execution

| ID | Severity | What it detects |
|----|----|----|
| Remote Script Execution | HIGH | Download piped into an interpreter (`curl ... | bash`), `bash <(curl ...)`, `sh -c "$(curl ...)"`, PowerShell cradles (`iex` with `DownloadString`, `iwr ... | iex`), Python `exec(urlopen(...))`, and a download followed by `chmod` and run. The pipe is recognized behind `sudo`, `env`, `timeout`, `nohup`, and similar wrappers, with `$SHELL` as the interpreter, with redirections or a trailing comment, and when the command is split over several lines |
| LOLBin Remote Execution | HIGH | Windows built-in tools used to download and run: `certutil -urlcache`, `bitsadmin /transfer`, `msiexec /i` with a URL, `mshta`, `regsvr32 /i:` with a URL, `rundll32` |
| Encoded Payload Execution | HIGH | Base64 or hex decoded and executed: shell pipes, `exec(b64decode(...))`, `eval(atob(...))`, PHP `eval(base64_decode(...))`, PowerShell `FromBase64String` with `iex` |
| PowerShell Encoded | HIGH | `powershell` or `pwsh` with `-EncodedCommand` (or its short forms) and a base64 payload. Reported as a finding when the payload decodes as UTF-16LE text |
| Remote Code Loading | HIGH | JavaScript or Python that fetches content and hands it to `eval`, `Function`, `exec`, or `child_process` |
| NPM Dangerous Hook | HIGH | Install scripts in `package.json` (`preinstall`, `postinstall`, and similar) that download or execute payloads. The file the hook runs is always inspected |
| Unsafe Deserialization | HIGH | `pickle`, `marshal`, or `dill` loading data from the network or from a request, `yaml.unsafe_load` on remote content, PHP `unserialize` on request parameters |

### Backdoors, persistence, and exfiltration

| ID | Severity | What it detects |
|----|----|----|
| Suspicious Command | HIGH | Reverse shells: `/dev/tcp/`, `nc -e`, `mkfifo` with `nc`, `socat exec:`, and the Python, Perl, Ruby, PHP, Node.js, and PowerShell variants |
| Credential Exfiltration | HIGH | Credential files (`~/.aws/credentials`, SSH keys, `.npmrc`, `.kube/config`, `/etc/shadow`) or the whole environment sent to the network with `curl`, `wget`, `nc`, or an HTTP client |
| SSH Key Injection | HIGH | Writing to the `authorized_keys` file of any user, through redirection or `tee` |
| Sensitive File Access | HIGH | Reading `/etc/shadow`, `sudoers`, `gshadow`, or `master.passwd` |
| Cloud Metadata SSRF | HIGH | Credential endpoints of cloud metadata services (169.254.169.254, `metadata.google.internal`, 100.100.100.200) |
| Crypto Mining | CRITICAL | Stratum protocols, `xmrig` with pool or wallet options, and known mining pools with a port. A pool name without a port or `xmrig` alone is a review item |
| JNDI Injection | CRITICAL | Payloads `${jndi:ldap://...}` (Log4Shell and variants) |
| Paste Service C2 | HIGH | URLs of paste and file drop services (`pastebin.com`, `transfer.sh`, `0x0.st`, and others). A review item |
| Crontab Injection | MEDIUM | Cron entries added through `crontab`, and writes under `/etc/cron.d` and similar folders, which are review items |
| Tunnel Service URL | MEDIUM | ngrok (including its TCP endpoints), Cloudflare Tunnel, localtunnel, serveo, and localhost.run URLs |
| Docker Socket Mount | MEDIUM | Mount of `/var/run/docker.sock` (container escape). A review item |

Secrets hidden in base64 (including layered encoding), hex, or char code arrays are reported under the secret's own rule, with the value masked.

For the download rules, the source decides the outcome. A download piped into a shell from an unknown HTTPS host is a review item. Plain HTTP, a host given as an IP address, or a suspicious top-level domain makes it a finding. Well-known installers are not reported: the URL must be HTTPS, with the exact host and path of the installer and no user information, and every URL of the command must be trusted.

Behavior rules also run on very long lines and inside minified files.

### Built-in detections

These finding types have a severity in `severity_map` but no pattern in `rules`: the engine produces them on its own.

| ID | Severity | What it detects |
|----|----|----|
| Malicious Dependency | CRITICAL | Dependency flagged as malicious in OSV (`MAL-` advisories) |
| Vulnerable Dependency | HIGH | Dependency with a known vulnerability in OSV. Only dependencies with an exact version are checked (a lockfile entry or a `==` pin); for a version range, only the malicious package check runs, and a scan note says how many were left out |
| Secret in Config File | HIGH | Sensitive values in `.env`, `.properties`, YAML, and tfvars, and in the `data` fields of Kubernetes Secrets |
| Sensitive File | HIGH | Committed credential files (`.git-credentials`, `.netrc`, `.npmrc`, `.pypirc`, kubeconfig) and `terraform.tfstate`. Shell and database history files are reported as MEDIUM |
| Hidden IOC (Base64) | HIGH | URLs and IOCs hidden in Base64, up to 3 encoding layers |
| Hidden IOC (Hex) | HIGH | URLs and IOCs hidden in hex strings |
| Hidden IOC (URL Encoded) | HIGH | URLs and IOCs hidden with percent-encoding |
| Hidden IOC (Char Array) | HIGH | URLs and IOCs hidden in char code arrays |
| Trojan Source | HIGH | Bidirectional control characters that reorder the source code on screen |
| Obfuscated JavaScript | MEDIUM | Packed JavaScript (`eval(function(p,a,c,k,e,...`) or 30 or more distinct `_0x` identifiers |
| Invisible Whitespace | MEDIUM | Zero-width character hidden inside an identifier or a string |
| High Entropy String | LOW | Quoted strings of 50 characters or more with entropy above 5.2 (possible secrets) |
| Suspicious JS Keyword | LOW | `eval(`, `document.write(`, `innerHTML =`, and `unescape(` in JavaScript |

A repository that cannot be listed appears in the report as `Scan Error`, with the reason, and is not counted as a finding.

---

## What is analyzed

- Files with one of the `interesting_extensions`, dependency files, and sensitive file names.
- Scripts without an extension that start with a shebang (`#!`), and common script names such as `configure`, `gradlew`, `install`, and `entrypoint`.
- Git hooks: `.husky/`, `.githooks/`, and the active files in `.git/hooks/`.
- Editor and container setup: `.vscode/tasks.json`, devcontainer files, `Dockerfile`, and `Containerfile`.
- The file an npm install hook runs, even inside an ignored folder.
- Sources saved as UTF-16 or as UTF-8 with BOM are decoded before the analysis.

What stays out:

| Left out | Normal mode | Paranoid mode |
|----------|-------------|---------------|
| Build and third-party folders (`dist/`, `build/`, `vendor/`, `third_party/`, `out/`, `release/`, an `env/` folder without `pyvenv.cfg`, and similar) | Not analyzed | Analyzed |
| Files named like well-known libraries (`jquery.js`, `*.min.js`) | Not analyzed | Analyzed |
| Installed dependencies and caches (`node_modules/`, `site-packages/`, real virtual environments, `__pycache__/`) | Not analyzed | Not analyzed |
| Files above 1 MB | Not analyzed | Not analyzed |
| Files with a code extension and binary content | Not analyzed | Not analyzed |

Every time something is left out, the result carries a note saying how many files and why. See [Scan notes](cli-reference.md#scan-notes).

---

## Calibration

### Reducing false positives

If the scanner is generating too much noise in your project:

1. Add specific directories to `ignore_patterns.directories`
2. Add files to `ignore_patterns.files`
3. Adjust rule patterns to require more context

### The `.threatdeflectignore` file

A repository can carry a `.threatdeflectignore` file at its root, one entry per line:

```text
tests/fixtures/*
rule: Tunnel Service URL
fingerprint: 3f9a1c0b7d2e4a56
```

| Entry | Effect |
|-------|--------|
| A path pattern | Files that match are left out. Up to 200 patterns are applied |
| `rule:` followed by a rule ID | Findings of that rule are hidden |
| `fingerprint:` followed by the ID shown in the report | That single finding is hidden |

Text after `#` is a comment. The result notes how many files and findings the file hid, and paranoid mode disregards it.

### Inline suppression markers

A marker on the line of a finding hides it:

`threatdeflect:ignore` · `threatdeflect:allow` · `gitleaks:allow` · `pragma: allowlist secret` · `nosec` · `trufflehog:ignore`

- The marker only counts when it is written inside a comment.
- It only hides secret findings. Behavior findings, such as a reverse shell or a download piped into a shell, are always reported.
- The result notes how many findings were hidden this way.
- Paranoid mode disregards the markers.

### Adding custom rules

To add a new rule:

```yaml
rules:
  - id: My Custom Rule
    pattern: '(?i)(my_pattern)\s*[:=]\s*["''][a-zA-Z0-9]{32}["'']'
```

Then add the severity mapping:

```yaml
severity_map:
  My Custom Rule: HIGH
```

The rule ID decides how the rule is treated:

- A rule whose ID contains `command`, `execution`, `c2`, `loading`, `injection`, `hook`, `mount`, or `deserialization`, or that declares `kind: behavior`, is a behavior rule. It only runs on scripts and on CI and deployment files.
- Any other rule is a secret rule.

A custom rule starts with confidence 0.50, inside the review band: its matches go to the review sheet and become findings in paranoid mode. Inline suppression markers do not apply to custom rules.

!!! warning "Rust Compatibility"
    Patterns must be compatible with the Rust `regex` crate. This means: no lookbehind (`(?<!...)`), no lookahead (`(?!...)`). Use word boundaries (`\b`) as an alternative.
