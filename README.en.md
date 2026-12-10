<div align="center">
    <img src="https://github.com/DevGreick/ThreatDeflect/blob/main/threatdeflect-logo.png" alt="ThreatDeflect Logo" width="150"/>
    <h1>ThreatDeflect</h1>
    <h3>Threat analysis and secret scanning</h3>
</div>

<div align="center">

<a href="https://github.com/DevGreick/ThreatDeflect/releases/latest"><strong>📥 Download »</strong></a>&nbsp;&nbsp;|&nbsp;&nbsp;<a href="https://devgreick.github.io/ThreatDeflect/docs/en/"><strong>Get started »</strong></a>

⭐ Star it if it helped you!

[Português](README.md) | **English**

</div>

<div align="center">
<a href="https://github.com/DevGreick/ThreatDeflect/releases/latest"><img src="https://img.shields.io/github/v/release/DevGreick/ThreatDeflect" alt="Release"></a>
<a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.11+-blue.svg" alt="Python 3.11+"></a>
<a href="https://github.com/DevGreick/ThreatDeflect/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-blue.svg?logo=gnu" alt="GPLv3 License"></a>
<a href="https://crates.io/crates/threatdeflect-core"><img src="https://img.shields.io/crates/v/threatdeflect-core.svg?logo=rust&label=crates.io" alt="Crates.io"></a>
</div>

<br>
<div align="center">
<img src="https://github.com/DevGreick/ThreatDeflect/blob/main/demo.gif" alt="ThreatDeflect scanning a repository: findings by severity, with masked evidence" width="900"/>
</div>

## What it does for you

One key forgotten in a commit is all it takes for someone to get in. ThreatDeflect finds the leak before the wrong person does and shows only what deserves your attention.

- **Finds what leaked:** API keys, tokens and passwords in GitHub and GitLab repositories and local folders, plus suspicious code such as a dangerous npm hook.
- **No flood of false alarms:** every finding gets a confidence score, and doubtful ones go to review instead of becoming alerts.
- **Reports that are safe to share:** evidence comes out masked, without exposing the secret again.
- **Investigates IPs, URLs, hashes and files** on VirusTotal, AbuseIPDB, Shodan and other sources, in a single report.
- **Stops the leak in CI:** fails the pipeline and brings findings into GitHub code scanning.
- **AI that stays with you:** the executive summary comes from Ollama, on your own machine.

## 🚀 Install it in 3 steps

**1️⃣ Download.** Grab `ThreatDeflect-GUI` for your system from [Releases](https://github.com/DevGreick/ThreatDeflect/releases/latest). No Python needed.

**2️⃣ Open.** Double-click and you're set. If your system blocks it the first time, [see how to allow it](https://devgreick.github.io/ThreatDeflect/docs/en/installation/#executables-recommended).

**3️⃣ Analyze.** Pick a folder or paste a repository link, click analyze and see what's leaking. For IPs, URLs and files, save your [free VirusTotal key](https://devgreick.github.io/ThreatDeflect/docs/en/api-configuration/#how-to-obtain-the-keys) under **Settings**.

Have Python 3.11+ and Rust? Install with `uv tool install git+https://github.com/DevGreick/ThreatDeflect` and open it with `threatdeflect-gui`.

## Usage

```bash
threatdeflect repo .
threatdeflect ioc 8.8.8.8
threatdeflect file suspicious.exe
```

## Settings and guides

- [API keys](https://devgreick.github.io/ThreatDeflect/docs/en/api-configuration/): VirusTotal, GitHub, GitLab and the other sources.
- [Paranoid mode](https://devgreick.github.io/ThreatDeflect/docs/en/gui-guide/#paranoid-mode): how the confidence score decides what becomes a finding.
- [CI usage](https://devgreick.github.io/ThreatDeflect/docs/en/cli-reference/#ci-usage): stop leaks in GitHub Actions.
- [Local AI](https://devgreick.github.io/ThreatDeflect/docs/en/ai-integration/): executive summaries with Ollama, with nothing leaving your machine.
- [Show your settings](https://devgreick.github.io/ThreatDeflect/docs/en/cli-reference/#threatdeflect-config): `threatdeflect config show`.
- [GUI guide](https://devgreick.github.io/ThreatDeflect/docs/en/gui-guide/) and [CLI reference](https://devgreick.github.io/ThreatDeflect/docs/en/cli-reference/): everything each screen and each command does.
- [Rust crate](https://devgreick.github.io/ThreatDeflect/docs/en/rust-engine/#using-as-a-standalone-rust-crate-independent-from-python): the detection engine in your own Rust project.
- [Other ways to install](https://devgreick.github.io/ThreatDeflect/docs/en/installation/) and [uninstalling](https://devgreick.github.io/ThreatDeflect/docs/en/installation/#uninstall).

## License

GPLv3. See [LICENSE](LICENSE).

<div align="center">
<a href="https://buymeacoffee.com/devgreick" target="_blank">
<img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me a Coffee" width="200">
</a>
</div>
