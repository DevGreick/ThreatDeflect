# Local AI (Ollama)

ThreatDeflect integrates with [Ollama](https://ollama.com) to generate executive summaries and risk analyses using AI models running locally on your machine.

!!! tip "Full privacy"
    No data is sent to cloud services. Everything runs on your machine.

---

## Installing Ollama

=== "Windows"

    Download the installer from [ollama.com](https://ollama.com)

=== "macOS"

    ```bash
    brew install --cask ollama
    ```

=== "Linux"

    ```bash
    curl -fsSL https://ollama.com/install.sh | sh
    ```

### Verifying the installation

```bash
ollama --version
```

### Downloading a model

```bash
ollama pull llama3
```

---

## Recommended models

| Model | Size | Recommended use |
|-------|------|-----------------|
| `llama3:8b` | ~4.7 GB | General use, good speed/quality ratio |
| `gpt-oss:20b` | ~12 GB | More detailed summaries, requires more RAM |
| `mistral` | ~4.1 GB | Fast, good for machines with fewer resources |
| `llama3:70b` | ~40 GB | Best quality, requires a powerful GPU |

Every request asks Ollama for a context window of 8,192 tokens, so that the whole prompt fits. That takes more memory than the default context of Ollama; on a machine with little RAM, prefer the smaller models.

---

## Using in CLI

Add the `--ai` flag followed by the model name:

```bash
# IOC analysis with AI summary
threatdeflect ioc 8.8.8.8 185.172.128.150 --ai llama3

# Repository analysis with AI
threatdeflect repo https://github.com/org/repo --ai gpt-oss:20b

# File analysis with AI
threatdeflect file suspicious.exe --ai mistral
```

The summary is printed in the terminal. In `repo`, the same model also writes the "Resumo Executivo" sheet of the Excel report; in `ioc` and `file`, the report does not carry the summary.

The model name may be given without a tag: `llama3` means `llama3:latest`. When the summary cannot be produced, the command prints the reason, lists the installed models, and exits with code 1 after writing the report. See [AI Summary](cli-reference.md#ai-summary).

---

## Using in GUI

1. Perform an analysis (IOC, Repository or File)
2. Select the model from the **AI Model** list at the bottom
3. Click **Generate Text Summary** or **Generate PDF Summary**

---

## Endpoint configuration

ThreatDeflect has no endpoint configured until you set one. Ollama listens on `http://localhost:11434/api/generate` by default, so set it once:

=== "CLI"

    ```bash
    threatdeflect config set-ollama http://localhost:11434/api/generate
    ```

=== "GUI"

    1. Open **Settings**
    2. Go to the **Ollama** tab
    3. Fill in the endpoint
    4. Click **Test Connection** to verify

The endpoint must be on your own machine: only `localhost`, `127.0.0.1`, and `::1` are accepted, and `config set-ollama` refuses any other host. If your Ollama listens on another port, change only the port. Requests to the local endpoint do not go through the proxy set in `HTTP_PROXY` or `HTTPS_PROXY` and do not follow redirects.

---

## Troubleshooting

### "AI did not return a response"

Check if the model is responding:

```bash
curl http://localhost:11434/api/generate -d '{"model":"llama3:8b","prompt":"test","stream":false}' | jq .response
```

If it returns `null`, the model may be corrupted:

```bash
ollama rm llama3:8b
ollama pull llama3:8b
```

### "Ollama refused the request"

When Ollama itself reports an error, such as a model that does not fit in memory, no summary is produced. The CLI prints `AI summary not generated: Ollama refused the request. Reason:` followed by the message from Ollama and ends with exit code 1, and the report keeps the built-in summary. The GUI shows the same reason instead of a summary. Fix the cause reported in the message and ask for the summary again.

### Ollama is not running

```bash
ollama serve
```

Or start the service:

```bash
sudo systemctl start ollama
```
