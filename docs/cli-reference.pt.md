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

Rodar `threatdeflect` sem argumentos mostra a ajuda. O `--version` (ou `-V`) mostra a versão instalada.

A CLI grava o log em `~/threatdeflect.log`, ou no caminho definido com `config set-log-path`, e mostra esse caminho quando uma análise falha.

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
| `--file`, `-f` | Arquivo com alvos, um por linha. Pode ser combinado com alvos na linha de comando. O texto depois de `#` é comentário. O arquivo pode estar em UTF-8, com ou sem BOM, ou em UTF-16 com BOM |
| `--output`, `-o` | Caminho do relatório (padrão: `Analise_IOCs.xlsx`) |
| `--ai` | Modelo do Ollama para gerar o resumo (ex.: `llama3`, `gpt-oss:20b`). Veja [Resumo por IA](#resumo-por-ia) |

Os alvos podem ser colados do jeito que os relatórios de ameaça escrevem:

| Forma | Exemplo | Como é lido |
|-------|---------|-------------|
| Desarmado (defang) | `hxxp://evil[.]com`, `1.2.3[.]4` | Restaurado antes da consulta |
| URL com host IP | `http://203.0.113.7/a.sh`, `http://[2001:db8::1]/` | Consultado como URL |
| IP com porta | `203.0.113.7:8080` | Consultado como o IP |

As linhas que não são um IP, uma URL ou um domínio válido são listadas como ignoradas (as 20 primeiras e depois a contagem). Os alvos válidos são analisados e o relatório é gravado, e o comando termina com código de saída 1. Quando nenhuma linha é válida, nada é analisado.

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
| `--ai` | Modelo do Ollama para gerar o resumo. Veja [Resumo por IA](#resumo-por-ia) |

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
| `ALVO` | URL de um repositório GitHub ou GitLab, ou caminho de uma pasta local. Veja [Alvos](#alvos) |
| `--output`, `-o` | Caminho do relatório (padrão: `Analise_Repositorios.xlsx`) |
| `--ai` | Modelo do Ollama para gerar o resumo. Veja [Resumo por IA](#resumo-por-ia) |
| `--paranoid`, `-p` | Trata como achado também os itens de confiança intermediária, analisa pastas de build e de terceiros e desconsidera as exclusões do próprio repositório |
| `--offline` | Não consulta serviços externos: dependências e URLs não vão para o OSV, o VirusTotal e o URLhaus |
| `--fail-on` | Encerra com código 2 se houver achado desta severidade ou maior: `critical`, `high`, `medium`, `low` ou `none` (padrão) |
| `--sarif` | Grava também os achados em SARIF 2.1.0 neste caminho |

O `--output` e o `--sarif` são conferidos antes de a análise começar: as pastas que faltam são criadas, um caminho sem permissão de escrita interrompe a execução e os dois não podem apontar para o mesmo arquivo.

### Alvos

| Alvo | Como é lido |
|------|-------------|
| Um caminho que existe como pasta, inclusive relativo, como `a/b` | Analisado localmente |
| `dono/repo`, quando não existe pasta com esse nome | Lido como `https://github.com/dono/repo` |
| Um caminho que começa com `.`, `/` ou `~` | Nunca é enviado ao GitHub. É rejeitado quando a pasta não existe |
| `https://github.com/org/repo/tree/BRANCH` ou `.../tree/BRANCH/PASTA` | Aquela branch, ou só aquela pasta dela |
| `https://gitlab.com/grupo/subgrupo/projeto` | Um projeto dentro de subgrupos |
| `https://gitlab.com/grupo/projeto/-/tree/BRANCH/PASTA` | Aquela branch, ou só aquela pasta dela |

Nomes de branch com `/` não são aceitos na URL.

Um alvo inválido interrompe a execução antes de qualquer análise, então um caminho digitado errado nunca é descartado em silêncio. Um alvo repetido é analisado uma vez só, com um aviso.

A listagem remota é limitada a 5.000 arquivos por repositório. Acima disso, o resultado traz uma nota dizendo quantos arquivos foram listados, e o restante fica de fora. Quando a listagem não pode ser concluída, por exemplo porque uma pasta ou uma página não pôde ser lida, a análise daquele repositório para com `Erro ao listar o repositório: Listagem incompleta: ...` em vez de analisar uma lista parcial. Rode de novo, com um token configurado se a causa for o limite de requisições.

### Confiança dos achados

Cada achado recebe uma nota de confiança de 0 a 1, calculada pelo contexto: arquivo de teste ou de exemplo, valor com cara de placeholder, entropia e nome da variável.

| Nota | Resultado |
|------|-----------|
| 0,60 ou mais | Vira achado: entra no relatório, no SARIF e no `--fail-on` |
| De 0,30 a 0,60 | Fica em revisão: aba "Repo - Revisão" do Excel e contador **EM REVISÃO** na GUI |
| Abaixo de 0,30 | É descartado |

O `--paranoid` faz três coisas:

- Promove a faixa de revisão a achado.
- Analisa também as pastas de build e de terceiros (`dist/`, `build/`, `vendor/`, `third_party/` e similares) e os arquivos com nome de bibliotecas conhecidas (`jquery.js`, `*.min.js`).
- Desconsidera as exclusões que vêm do próprio repositório: o `.threatdeflectignore`, os marcadores de supressão escritos no código e, em pasta local, o `.gitignore`.

Dependências instaladas e caches, como `node_modules/`, `site-packages/` e ambientes virtuais, ficam de fora em qualquer modo. Sem o `--paranoid`, as [notas da análise](#notas-da-analise) dizem quantos arquivos e achados ficaram de fora. Use em auditorias pontuais, como suspeita de vazamento, repositório antigo ou código de terceiros. No CI do dia a dia, ele só aumenta o ruído.

### Notas da análise

Sempre que algo fica fora da análise, o resultado avisa. As notas aparecem depois do resumo, ficam salvas no relatório Excel e são mostradas no **Console de Atividade** da GUI.

| Nota sobre | O que significa |
|------------|-----------------|
| Pastas de build ou de terceiros e bibliotecas conhecidas | Arquivos que ficaram de fora no modo normal. O `--paranoid` analisa esses arquivos |
| Pastas de dependências instaladas | `node_modules/` e similares nunca são analisadas |
| Arquivos acima de 1 MB | Não são analisados |
| Extensão de código com conteúdo binário | O arquivo tem extensão de código-fonte e não é texto. Não é analisado |
| Arquivos que não puderam ser baixados | Ficam fora desta execução e são lidos de novo na próxima. Use um token se a causa for o limite de requisições |
| Listagem incompleta | O provedor listou só parte do repositório. O restante fica de fora |
| `.threatdeflectignore` | Arquivos e achados ocultados pelo arquivo do próprio repositório. O `--paranoid` o desconsidera |
| Regras de exclusão do Git | Arquivos de uma pasta local ocultados pelo `.gitignore`. O `--paranoid` analisa todos |
| Marcadores de supressão | Achados ocultados por marcadores como `nosec` ou `gitleaks:allow` escritos no código. O `--paranoid` os desconsidera |
| Arquivos que não puderam ser analisados | Erro interno. O resultado pode estar incompleto |
| Modo offline | Dependências e URLs não foram consultadas em serviços externos |
| Dependências sem versão exata | Só a verificação de pacote malicioso rodou para elas, porque as vulnerabilidades dependem da versão |

Quando arquivos não puderam ser baixados ou analisados, ou o provedor devolveu uma listagem incompleta, o `repo` mostra `Análise parcial` ou `Listagem incompleta`, grava o relatório e o arquivo SARIF mesmo assim e termina com código de saída 1. A execução no SARIF leva uma notificação de aviso.

As regras por trás dessas notas estão em [O que é analisado](rules-engine.md#o-que-e-analisado).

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

Com ou sem `--fail-on`, o comando termina com código 1 e mostra `Análise incompleta: N de M repositório(s) não foram analisados` quando um repositório está inacessível, vazio ou falha. Nesse caso o arquivo SARIF não é gravado, então o passo de envio abaixo só roda quando o arquivo existe. A lista completa está em [Códigos de saída](#codigos-de-saida).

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

Varrer uma pasta local não exige chave de API. A instalação pelo `pipx` compila o engine em Rust, que já vem nos runners do GitHub. Em repositório privado, o envio do SARIF depende do GitHub Code Security.

Sobre o arquivo SARIF:

- Quando o mesmo segredo aparece em vários arquivos, o SARIF tem um resultado por lugar, então o Code Scanning mostra um alerta em cada arquivo. O número de resultados do SARIF pode ser maior que o número de achados no terminal e no relatório Excel.
- Cada regra do SARIF tem uma severidade fixa. Um achado com severidade diferente do padrão do seu tipo, como um item de revisão incluído pelo `--paranoid`, é reportado com um ID de regra que leva a severidade como sufixo, por exemplo `generic-api-key-low`.

---

## Resumo por IA

O `--ai MODELO` pede um resumo executivo a um modelo local do Ollama. A preparação está em [IA Local (Ollama)](ai-integration.md).

- O nome do modelo pode vir sem tag: `llama3` significa `llama3:latest`.
- Em `ioc` e `file`, o resumo é mostrado no terminal.
- Em `repo`, o resumo é mostrado no terminal, e o mesmo modelo escreve a aba "Resumo Executivo" do relatório Excel. Sem o `--ai`, essa aba usa o primeiro modelo listado pelo Ollama quando há um endpoint configurado, e um resumo embutido sempre que o Ollama não responde.
- Quando o resumo não pode ser gerado (endpoint não configurado ou não local, Ollama parado, modelo não instalado, resposta vazia), o comando mostra o motivo, lista os modelos instalados e termina com código 1 depois de gravar o relatório.

---

## Códigos de saída

Os mesmos códigos valem para todos os comandos.

| Código | Significado |
|--------|-------------|
| `0` | Todos os alvos foram analisados, o relatório foi gravado e nenhum limite do `--fail-on` foi atingido |
| `1` | Erro: alvo inválido ou ausente, valor de opção inválido, caminho de saída sem permissão de escrita, falha na análise, pelo menos um repositório, IP, URL ou arquivo que não pôde ser analisado (`Análise incompleta`), arquivos de um repositório que ficaram de fora ou listagem que veio incompleta (`Análise parcial`, `Listagem incompleta`), linhas do `ioc` que não são IP, URL ou domínio, nada válido para analisar, relatório ou arquivo SARIF que não pôde ser gravado, ou `--ai` pedido sem resumo gerado. Também é o código do `config` quando um valor é recusado ou o `config reset` não é confirmado |
| `2` | `repo --fail-on`: existe achado da severidade escolhida ou acima. Tem prioridade sobre o código 1. Também é o código dos erros de uso, como opção desconhecida ou argumento ausente |
| `130` | Interrompido com Ctrl+C |

---

## `threatdeflect config`

Gerenciamento de configurações.

| Subcomando | Descrição | Exemplo |
|------------|-----------|---------|
| `config set SERVIÇO [CHAVE]` | Define uma chave de API. Sem `CHAVE`, o comando pede a chave com entrada oculta | `config set virustotal` |
| `config set-ollama URL` | Define o endpoint do Ollama, que precisa ser local (`localhost`, `127.0.0.1` ou `::1`) | `config set-ollama http://localhost:11434/api/generate` |
| `config set-log-path CAMINHO` | Define o caminho do arquivo de log. Precisa ser um arquivo dentro da sua pasta pessoal; uma pasta ou um caminho fora dela é recusado | `config set-log-path ~/logs/threatdeflect.log` |
| `config set-lang IDIOMA` | Define o idioma | `config set-lang en_us` |
| `config show` | Mostra configurações, status das chaves e modelos do Ollama | `config show` |
| `config reset` | Apaga as chaves do keyring, as configurações, o cache e o log. Use antes de desinstalar; `--yes` (ou `-y`) pula a confirmação | `config reset` |

### Serviços disponíveis

`virustotal` · `abuseipdb` · `urlhaus` · `shodan` · `malwarebazaar` · `github` · `gitlab`

### Exemplo de configuração inicial

```bash
threatdeflect config set virustotal
threatdeflect config set abuseipdb
threatdeflect config set github
threatdeflect config set-lang pt_br
threatdeflect config show
```

Cada `config set` pede a chave duas vezes, com entrada oculta, então a chave não fica no histórico do shell nem na lista de processos. A chave ainda pode ser passada como segundo argumento quando um script precisa; em CI e containers, prefira as [variáveis de ambiente](#variaveis-de-ambiente).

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

### Ambientes somente leitura

Com a pasta pessoal ausente ou somente leitura, como em alguns containers e runners de CI, a CLI continua funcionando: as configurações não são salvas e o cache da análise fica só em memória durante aquela execução.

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
