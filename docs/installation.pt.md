# Instalação

## Executáveis (recomendado)

Baixe o executável para o seu sistema na página de [Releases](https://github.com/DevGreick/ThreatDeflect/releases). Não precisa de Python instalado.

| Sistema | Arquivo | Execução |
|---------|---------|----------|
| Windows | `ThreatDeflect-GUI-Windows.exe` | Duplo clique |
| Linux   | `ThreatDeflect-CLI-Linux` | `chmod +x` e execute |
| macOS   | `ThreatDeflect-CLI-macOS` | Veja as instruções abaixo |

### Verifique o download

As versões posteriores à v3.5.2 incluem um arquivo `SHA256SUMS` com o resumo SHA-256 de cada executável. Baixe esse arquivo para a mesma pasta do executável e confira:

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

No macOS use `shasum -a 256 --check --ignore-missing SHA256SUMS`. No Windows (PowerShell), compare a saída do comando abaixo com a linha do seu arquivo no `SHA256SUMS`:

```powershell
(Get-FileHash .\ThreatDeflect-GUI-Windows.exe -Algorithm SHA256).Hash.ToLower()
```

Se o resumo for igual, o arquivo está completo e é o que a compilação da versão publicou. Os executáveis não têm assinatura digital.

### Windows

**GUI:** baixe o `.exe` e execute com duplo clique.

Na primeira vez, o Windows pode mostrar o aviso **O Windows protegeu o computador**, porque o executável não tem assinatura digital. Se o arquivo veio da página de Releases do projeto, clique em **Mais informações** e depois em **Executar assim mesmo**.

**CLI:** para usar no terminal (CMD ou PowerShell):

1. Crie uma pasta, por exemplo `C:\Tools\`
2. Mova o `ThreatDeflect-CLI-Windows.exe` para essa pasta
3. Adicione a pasta ao PATH do sistema:
    - Abra **Configurações > Sistema > Sobre > Configurações avançadas do sistema**
    - Clique em **Variáveis de Ambiente**
    - Em **Variáveis do sistema**, selecione `Path` e clique em **Editar**
    - Clique em **Novo** e adicione `C:\Tools\`
    - Clique em **OK** em todas as janelas
4. Abra um novo terminal e teste:

```powershell
ThreatDeflect-CLI-Windows.exe --help
```

!!! tip "Alternativa rápida"
    Se não quiser mexer no PATH, entre na pasta do executável e rode direto:
    ```powershell
    cd C:\Users\SeuUsuario\Downloads
    .\ThreatDeflect-CLI-Windows.exe --help
    ```

### Linux

**GUI:** baixe, dê permissão de execução e rode:

```bash
chmod +x ThreatDeflect-GUI-Linux
./ThreatDeflect-GUI-Linux
```

**CLI:** para usar de qualquer lugar no terminal:

1. Mova o executável para uma pasta no PATH:

```bash
sudo mv ThreatDeflect-CLI-Linux /usr/local/bin/threatdeflect
sudo chmod +x /usr/local/bin/threatdeflect
```

2. Teste:

```bash
threatdeflect --help
```

!!! tip "Alternativa sem sudo"
    Para instalar só para o seu usuário:
    ```bash
    mkdir -p ~/.local/bin
    mv ThreatDeflect-CLI-Linux ~/.local/bin/threatdeflect
    chmod +x ~/.local/bin/threatdeflect
    ```
    Confira se `~/.local/bin` está no PATH. Se não estiver, adicione `export PATH="$HOME/.local/bin:$PATH"` ao `.bashrc` ou ao `.zshrc`.

### macOS

O macOS bloqueia binários baixados da internet. Primeiro, remova o bloqueio:

```bash
chmod +x ThreatDeflect-GUI-macOS ThreatDeflect-CLI-macOS
xattr -cr ThreatDeflect-GUI-macOS ThreatDeflect-CLI-macOS
```

**GUI:** execute pelo terminal:

```bash
./ThreatDeflect-GUI-macOS
```

!!! warning "Finder"
    O Finder não executa binários sem a extensão `.app`. Use sempre o terminal.

**CLI:** para usar de qualquer lugar no terminal:

1. Mova o executável para uma pasta no PATH:

```bash
sudo mv ThreatDeflect-CLI-macOS /usr/local/bin/threatdeflect
sudo chmod +x /usr/local/bin/threatdeflect
```

2. Teste:

```bash
threatdeflect --help
```

!!! tip "Alternativa sem sudo"
    ```bash
    mkdir -p ~/.local/bin
    mv ThreatDeflect-CLI-macOS ~/.local/bin/threatdeflect
    chmod +x ~/.local/bin/threatdeflect
    ```
    Se precisar, adicione `export PATH="$HOME/.local/bin:$PATH"` ao `.zshrc`.

---

## Instalação direta do GitHub

Instala a CLI e a GUI como ferramenta isolada, sem clonar o repositório. O engine em Rust é compilado na instalação, então é preciso ter o [Rust](https://rustup.rs) instalado.

=== "uv"

    ```bash
    uv tool install git+https://github.com/DevGreick/ThreatDeflect
    ```

=== "pipx"

    ```bash
    pipx install git+https://github.com/DevGreick/ThreatDeflect
    ```

Depois, `threatdeflect` e `threatdeflect-gui` ficam disponíveis no terminal.

---

## Código-fonte

### Requisitos

| Modo | Requisitos |
|------|-----------|
| **Executável (Release)** | Nenhum |
| **Código-fonte ou instalação direta** | Python 3.11+, Git e Rust 1.88 ou mais recente |
| **IA local (opcional)** | Ollama instalado e em execução |

### Com `uv` (recomendado)

```bash
git clone https://github.com/DevGreick/ThreatDeflect.git
cd ThreatDeflect
uv sync
uv run threatdeflect --help
uv run threatdeflect-gui
```

### Com `pip`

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

A GUI abre com `threatdeflect-gui`.

---

## Primeiro uso

Depois de instalar, configure pelo menos a chave do **VirusTotal**:

=== "CLI"

    ```bash
    threatdeflect config set virustotal
    threatdeflect config show
    ```

    O comando pede a chave com entrada oculta.

=== "GUI"

    Na primeira abertura, a tela de boas-vindas já pede a chave. Depois, ela fica em **Configurações**, na aba **Chaves de API**.

Veja o [Guia de APIs](api-configuration.md) para obter as chaves.

---

## Desinstalação

Antes de remover o programa, apague as chaves de API e os dados locais:

=== "CLI"

    ```bash
    threatdeflect config reset
    ```

=== "GUI"

    Em **Configurações**, aba **Geral**, clique em **Remover Chaves e Dados**. O programa fecha em seguida.

Depois, apague o executável ou rode `uv tool uninstall threatdeflect` (ou `pipx uninstall threatdeflect`). Os relatórios Excel e PDF não são apagados.

Se o programa já foi removido, apague à mão:

| Item | Onde |
|------|------|
| Chaves de API | Keyring do sistema, com o nome `vtotalscan` |
| Configurações e cache | `~/.config/ThreatDeflect` (Linux), `~/Library/Application Support/ThreatDeflect` (macOS), `%APPDATA%\ThreatDeflect` (Windows) |
| Log | `~/threatdeflect.log` |
