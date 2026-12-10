# Referência CLI

## Uso geral

```bash
threatdeflect [COMANDO] [OPÇÕES]
```

Para ver a ajuda de qualquer comando:

```bash
threatdeflect --help
threatdeflect repo --help
threatdeflect config --help
```

### Idioma

A CLI funciona em português (BR) e inglês (US). Para trocar:

```bash
threatdeflect config set-lang pt_br
threatdeflect config set-lang en_us
```

---

## `threatdeflect ioc`

Análise de IOCs (IPs, URLs e domínios).

```bash
threatdeflect ioc [ALVOS...] [OPÇÕES]
```

| Argumento / Opção | Descrição |
|-------------------|-----------|
| `ALVOS` | Um ou mais IPs, URLs ou domínios separados por espaço |
| `--file`, `-f` | Arquivo com alvos, um por linha. Pode ser combinado com alvos na linha de comando |
| `--output`, `-o` | Caminho do relatório (padrão: `Analise_IOCs.xlsx`) |
| `--ai` | Modelo do Ollama para gerar o resumo (ex.: `llama3`, `gpt-oss:20b`) |

### Exemplos

Um alvo, vários alvos com resumo por IA e alvos lidos de um arquivo:

```bash
threatdeflect ioc 8.8.8.8
threatdeflect ioc 8.8.8.8 1.1.1.1 https://evil.com --ai gpt-oss:20b
threatdeflect ioc -f targets.txt -o relatorio.xlsx
```

---

## `threatdeflect file`

Análise de arquivos por hash SHA256. O hash é calculado localmente e consultado no VirusTotal e no MalwareBazaar. **Nenhum arquivo é enviado.**

```bash
threatdeflect file ARQUIVO [ARQUIVO...] [OPÇÕES]
```

| Argumento / Opção | Descrição |
|-------------------|-----------|
| `ARQUIVO` | Um ou mais caminhos de arquivos locais |
| `--output`, `-o` | Caminho do relatório (padrão: `Analise_Arquivos.xlsx`) |
| `--ai` | Modelo do Ollama para gerar o resumo |

### Exemplos

```bash
threatdeflect file suspicious.exe
threatdeflect file malware.dll trojan.pdf --ai llama3 -o audit.xlsx
```

---

## `threatdeflect repo`

Varredura de repositórios GitHub e GitLab ou de pastas locais. Detecta segredos expostos, dependências vulneráveis, IOCs e padrões suspeitos. Repositórios remotos são lidos pela API, sem clonar.

```bash
threatdeflect repo ALVO [ALVO...] [OPÇÕES]
```

| Argumento / Opção | Descrição |
|-------------------|-----------|
| `ALVO` | URL de um repositório GitHub ou GitLab, ou caminho de uma pasta local |
| `--output`, `-o` | Caminho do relatório (padrão: `Analise_Repositorios.xlsx`) |
| `--ai` | Modelo do Ollama para gerar o resumo |
| `--paranoid`, `-p` | Trata como achado também os itens de confiança intermediária e desconsidera as exclusões do próprio repositório |
| `--offline` | Não consulta serviços externos: dependências e URLs não vão para o OSV, o VirusTotal e o URLhaus |
| `--fail-on` | Encerra com código 2 se houver achado desta severidade ou maior: `critical`, `high`, `medium`, `low` ou `none` (padrão) |
| `--sarif` | Grava também os achados em SARIF 2.1.0 neste caminho |

### Confiança dos achados

Cada achado recebe uma nota de confiança de 0 a 1, calculada pelo contexto: arquivo de teste ou de exemplo, valor com cara de placeholder, entropia e nome da variável.

| Nota | Resultado |
|------|-----------|
| 0,60 ou mais | Vira achado: entra no relatório, no SARIF e no `--fail-on` |
| De 0,30 a 0,60 | Fica em revisão: aba "Repo - Revisão" do Excel e contador **EM REVISÃO** na GUI |
| Abaixo de 0,30 | É descartado |

O `--paranoid` promove a faixa de revisão a achado e desconsidera as exclusões que vêm do próprio repositório: o `.threatdeflectignore` e, em pasta local, o `.gitignore`. Sem ele, o log avisa quantos arquivos e achados essas exclusões esconderam. Use em auditorias pontuais, como suspeita de vazamento, repositório antigo ou código de terceiros. No CI do dia a dia, ele só aumenta o ruído.

### Código de terceiros

O ThreatDeflect só lê os arquivos. Ele não executa nada do repositório, não instala dependências e não segue links simbólicos. Para código de terceiros, prefira a URL, que lê pela API sem baixar o repositório, e junte `--paranoid` com `--offline`:

```bash
threatdeflect repo https://github.com/org/repo-suspeito --paranoid --offline
```

O `--offline` deixa de fora só a checagem de dependências vulneráveis e a reputação das URLs; a busca por segredos e padrões suspeitos continua igual. Zero achados quer dizer que nenhuma regra disparou, não que o código é seguro para rodar.

Um antivírus com proteção em tempo real, como o Microsoft Defender, verifica cada arquivo que um programa lê. Se a pasta tiver malware conhecido, ele pode alertar ou pôr o arquivo em quarentena no meio da análise. É o antivírus fazendo o trabalho dele: o arquivo já estava no disco, e a leitura não executa nada. O arquivo em quarentena fica fora da análise.

### Exemplos

Um repositório, dois repositórios com resumo por IA, uma pasta local em modo paranoico e uma varredura para o CI com SARIF:

```bash
threatdeflect repo https://github.com/org/repo
threatdeflect repo https://github.com/org/repo1 https://gitlab.com/org/repo2 --ai mistral
threatdeflect repo ~/projetos/api --paranoid
threatdeflect repo . --fail-on high --sarif threatdeflect.sarif
```

### Uso no CI

Com `--fail-on`, o comando termina com código 2 quando encontra algo da severidade escolhida ou acima, o que basta para falhar o pipeline. O arquivo gerado por `--sarif` pode ser enviado ao GitHub Code Scanning, e os achados aparecem na aba **Security** do repositório.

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

Varrer uma pasta local não exige chave de API. A instalação pelo `pipx` compila o engine em Rust, que já vem nos runners do GitHub. Em repositório privado, o envio do SARIF depende do GitHub Code Security.

---

## `threatdeflect config`

Gerenciamento de configurações.

| Subcomando | Descrição | Exemplo |
|------------|-----------|---------|
| `config set SERVIÇO CHAVE` | Define uma chave de API | `config set virustotal SUA_CHAVE` |
| `config set-ollama URL` | Define o endpoint do Ollama | `config set-ollama http://localhost:11434/api/generate` |
| `config set-log-path CAMINHO` | Define o caminho do log | `config set-log-path /var/log/td.log` |
| `config set-lang IDIOMA` | Define o idioma | `config set-lang en_us` |
| `config show` | Mostra configurações, status das chaves e modelos do Ollama | `config show` |
| `config reset` | Apaga as chaves do keyring, as configurações, o cache e o log. Use antes de desinstalar; `--yes` pula a confirmação | `config reset` |

### Serviços disponíveis

`virustotal` · `abuseipdb` · `urlhaus` · `shodan` · `malwarebazaar` · `github` · `gitlab`

### Exemplo de configuração inicial

```bash
threatdeflect config set virustotal SUA_CHAVE_VT
threatdeflect config set abuseipdb SUA_CHAVE_ABUSE
threatdeflect config set github SEU_TOKEN_GH
threatdeflect config set-lang pt_br
threatdeflect config show
```

!!! info "Segurança"
    As chaves ficam no keyring do sistema operacional, não em arquivos de texto.

### Variáveis de ambiente

Cada chave também pode vir de uma variável de ambiente, que tem prioridade sobre o keyring. É o caminho indicado para CI e containers.

| Serviço | Variável |
|---------|----------|
| VirusTotal | `THREATDEFLECT_VIRUSTOTAL_API_KEY` |
| AbuseIPDB | `THREATDEFLECT_ABUSEIPDB_API_KEY` |
| URLHaus | `THREATDEFLECT_URLHAUS_API_KEY` |
| Shodan | `THREATDEFLECT_SHODAN_API_KEY` |
| MalwareBazaar | `THREATDEFLECT_MALWAREBAZAAR_API_KEY` |
| GitHub | `THREATDEFLECT_GITHUB_API_KEY` |
| GitLab | `THREATDEFLECT_GITLAB_API_KEY` |

---

## Exemplos por plataforma

=== "Linux / macOS"

    ```bash
    threatdeflect ioc 8.8.8.8 --ai llama3
    threatdeflect file ~/Downloads/suspicious.bin
    threatdeflect repo https://github.com/org/repo -o audit.xlsx
    threatdeflect repo ~/projetos/api --fail-on high
    ```

=== "Windows (PowerShell)"

    ```powershell
    threatdeflect ioc 8.8.8.8 --ai gpt-oss:20b
    threatdeflect file C:\Users\User\Downloads\suspicious.exe
    threatdeflect repo https://github.com/org/repo -o C:\Users\User\Desktop\report.xlsx
    threatdeflect repo C:\Projetos\api --fail-on high
    ```
