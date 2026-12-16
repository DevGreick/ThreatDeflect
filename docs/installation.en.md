# Installation

## Executables (recommended)

Download the executable for your system from the [Releases](https://github.com/DevGreick/ThreatDeflect/releases) page. No Python installation required.

| System | File | How to run |
|--------|------|------------|
| Windows | `ThreatDeflect-GUI-Windows.exe` | Double-click |
| Linux   | `ThreatDeflect-CLI-Linux` | `chmod +x` and run |
| macOS   | `ThreatDeflect-CLI-macOS` | See the instructions below |

### Verify the download

Releases newer than v3.5.2 include a `SHA256SUMS` file with the SHA-256 digest of every executable. Download it to the same folder as the executable and check it:

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

On macOS use `shasum -a 256 --check --ignore-missing SHA256SUMS`. On Windows (PowerShell), compare the output of the command below with the line for your file in `SHA256SUMS`:

```powershell
(Get-FileHash .\ThreatDeflect-GUI-Windows.exe -Algorithm SHA256).Hash.ToLower()
```

A matching digest shows the file is complete and is the one published by the release build. The executables are not digitally signed.

### Windows

**GUI:** download the `.exe` and double-click it.

The first time, Windows may show the **Windows protected your PC** warning, because the executable is not digitally signed. If the file came from the project's Releases page, click **More info** and then **Run anyway**.

**CLI:** to use it in the terminal (CMD or PowerShell):

1. Create a folder, for example `C:\Tools\`
2. Move `ThreatDeflect-CLI-Windows.exe` into that folder
3. Add the folder to the system PATH:
    - Open **Settings > System > About > Advanced system settings**
    - Click **Environment Variables**
    - Under **System variables**, select `Path` and click **Edit**
    - Click **New** and add `C:\Tools\`
    - Click **OK** on every window
4. Open a new terminal and test it:

```powershell
ThreatDeflect-CLI-Windows.exe --help
```

!!! tip "Quick alternative"
    If you don't want to change the PATH, go to the executable's folder and run it directly:
    ```powershell
    cd C:\Users\YourUser\Downloads
    .\ThreatDeflect-CLI-Windows.exe --help
    ```

### Linux

**GUI:** download, make it executable, and run:

```bash
chmod +x ThreatDeflect-GUI-Linux
./ThreatDeflect-GUI-Linux
```

**CLI:** to use it from anywhere in the terminal:

1. Move the executable to a folder in your PATH:

```bash
sudo mv ThreatDeflect-CLI-Linux /usr/local/bin/threatdeflect
sudo chmod +x /usr/local/bin/threatdeflect
```

2. Test it:

```bash
threatdeflect --help
```

!!! tip "Without sudo"
    To install it for your user only:
    ```bash
    mkdir -p ~/.local/bin
    mv ThreatDeflect-CLI-Linux ~/.local/bin/threatdeflect
    chmod +x ~/.local/bin/threatdeflect
    ```
    Make sure `~/.local/bin` is in your PATH. If it isn't, add `export PATH="$HOME/.local/bin:$PATH"` to your `.bashrc` or `.zshrc`.

### macOS

macOS blocks binaries downloaded from the internet. First, remove the block:

```bash
chmod +x ThreatDeflect-GUI-macOS ThreatDeflect-CLI-macOS
xattr -cr ThreatDeflect-GUI-macOS ThreatDeflect-CLI-macOS
```

**GUI:** run it from the terminal:

```bash
./ThreatDeflect-GUI-macOS
```

!!! warning "Finder"
    Finder does not run binaries without the `.app` extension. Always use the terminal.

**CLI:** to use it from anywhere in the terminal:

1. Move the executable to a folder in your PATH:

```bash
sudo mv ThreatDeflect-CLI-macOS /usr/local/bin/threatdeflect
sudo chmod +x /usr/local/bin/threatdeflect
```

2. Test it:

```bash
threatdeflect --help
```

!!! tip "Without sudo"
    ```bash
    mkdir -p ~/.local/bin
    mv ThreatDeflect-CLI-macOS ~/.local/bin/threatdeflect
    chmod +x ~/.local/bin/threatdeflect
    ```
    If needed, add `export PATH="$HOME/.local/bin:$PATH"` to your `.zshrc`.

---

## Direct Install from GitHub

Installs the CLI and the GUI as an isolated tool, without cloning the repository. The Rust engine is compiled during installation, so you need [Rust](https://rustup.rs) installed.

=== "uv"

    ```bash
    uv tool install git+https://github.com/DevGreick/ThreatDeflect
    ```

=== "pipx"

    ```bash
    pipx install git+https://github.com/DevGreick/ThreatDeflect
    ```

After that, `threatdeflect` and `threatdeflect-gui` are available in the terminal.

---

## Source Code

### Requirements

| Mode | Requirements |
|------|--------------|
| **Executable (Release)** | None |
| **Source code or direct install** | Python 3.11+, Git, and Rust 1.88 or newer |
| **Local AI (optional)** | Ollama installed and running |

### With `uv` (recommended)

```bash
git clone https://github.com/DevGreick/ThreatDeflect.git
cd ThreatDeflect
uv sync
uv run threatdeflect --help
uv run threatdeflect-gui
```

### With `pip`

=== "Linux / macOS"

    ```bash
    git clone https://github.com/DevGreick/ThreatDeflect.git
    cd ThreatDeflect
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    pip install -e .
    threatdeflect --help
    ```

=== "Windows (PowerShell)"

    ```powershell
    git clone https://github.com/DevGreick/ThreatDeflect.git
    cd ThreatDeflect
    python -m venv .venv
    .venv\Scripts\activate
    pip install -r requirements.txt
    pip install -e .
    threatdeflect --help
    ```

The GUI opens with `threatdeflect-gui`.

---

## First Use

After installing, configure at least the **VirusTotal** key:

=== "CLI"

    ```bash
    threatdeflect config set virustotal
    threatdeflect config show
    ```

    The command asks for the key with hidden input.

=== "GUI"

    The welcome screen asks for the key on first launch. After that, it lives in **Settings**, on the **API Keys** tab.

See the [API Guide](api-configuration.md) to get your keys.

---

## Uninstall

Before removing the program, delete the API keys and local data:

=== "CLI"

    ```bash
    threatdeflect config reset
    ```

=== "GUI"

    In **Settings**, **General** tab, click **Remove Keys and Data**. The program closes right after.

Then delete the executable or run `uv tool uninstall threatdeflect` (or `pipx uninstall threatdeflect`). Excel and PDF reports are not deleted.

If the program is already gone, remove these by hand:

| Item | Location |
|------|----------|
| API keys | System keyring, under the name `vtotalscan` |
| Settings and cache | `~/.config/ThreatDeflect` (Linux), `~/Library/Application Support/ThreatDeflect` (macOS), `%APPDATA%\ThreatDeflect` (Windows) |
| Log | `~/threatdeflect.log` |
