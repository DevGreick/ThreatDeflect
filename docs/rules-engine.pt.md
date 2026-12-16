# Rules Engine

O ThreatDeflect usa o arquivo `rules.yaml` para controlar a lógica de detecção. Esse arquivo define o que é analisado, o que é ignorado e como cada achado é classificado.

---

## Estrutura do rules.yaml

O arquivo possui 4 seções principais:

### 1. `ignore_patterns`

Define diretórios e arquivos que ficam fora da análise.

- **directories**: pastas como `node_modules/`, `.venv/`, `dist/`, `vendor/`
- **files**: lock files, configs sem segredos, binários, mídia, bibliotecas conhecidas

Nem toda pasta é tratada do mesmo jeito. Veja [O que é analisado](#o-que-e-analisado).

### 2. `file_scan_targets`

Define o que o scanner deve procurar ativamente.

- **interesting_extensions**: extensões que podem conter segredos (`.py`, `.js`, `.yml`, `.env`, `.tf`, etc.)
- **dependency_files**: arquivos de dependência (`package.json`, `requirements.txt`, `Cargo.toml`, etc.)
- **sensitive_filenames**: arquivos com alta probabilidade de conter segredos (`.env`, `credentials.json`, `id_rsa`, etc.)

### 3. `severity_map`

Mapeia cada tipo de achado para um nível de severidade:

| Nível | Significado |
|-------|-------------|
| **CRITICAL** | Vazamento direto de credenciais com formato validável |
| **HIGH** | Credenciais prováveis ou vetores de execução remota |
| **MEDIUM** | Requer contexto para confirmar |
| **LOW** | Indicadores fracos, dependem de validação |

### 4. `rules`

Lista de regras de detecção, cada uma com um `id` e um `pattern` (regex). Uma regra também pode trazer `kind: behavior` (veja [Adicionando regras customizadas](#adicionando-regras-customizadas)).

---

## Severidade e confiança

A severidade vem do `severity_map` e diz o quanto o achado é grave se for real. A confiança, de 0 a 1, diz a chance de ele ser real e decide para onde o item vai:

| Nota | Resultado |
|-------|-----------|
| 0,60 ou mais | Reportado como achado |
| De 0,30 a 0,60 | Fica em revisão |
| Abaixo de 0,30 | Descartado |

As linhas marcadas como item de revisão abaixo já nascem dentro da faixa de revisão: só viram achado no modo paranoico. Veja [Confiança dos Achados](cli-reference.md#confianca-dos-achados).

---

## Regras de Detecção

As tabelas abaixo listam todas as regras do `rules.yaml` com a severidade do `severity_map`.

### Credenciais de provedores

| ID | Severidade | O que detecta |
|----|----|----|
| Private Key | CRITICAL | Chaves privadas RSA, ECDSA, Ed25519, OpenSSH, DSA e PGP, inclusive codificadas em base64 e, em análises locais, em arquivos com qualquer nome (`.ssh/*.keys`, backups) |
| AWS Key | CRITICAL | Access Key IDs com os prefixos que identificam uma chave (AKIA, ASIA, ABIA, ACCA, A3T). IDs de role, usuário e grupo (AROA, AIDA, AGPA) não são chaves e ficam de fora |
| AWS Secret Key | CRITICAL | Secret Access Key atribuída a `aws_secret_access_key` ou `aws_secret_key` |
| GitHub Token | CRITICAL | Tokens clássicos `ghp_`, `gho_`, `ghu_`, `ghs_` com checksum válido |
| GitHub Fine-Grained Token | CRITICAL | Tokens fine-grained `github_pat_` |
| GitLab PAT | CRITICAL | Personal Access Tokens `glpat-` |
| GitLab Service Token | HIGH | Tokens de deploy, runner, gatilho de pipeline, feed, SCIM, aplicação OAuth, job de CI, e-mail de entrada e agente (`gldt-`, `glrt-`, `glptt-`, `glft-`, `glsoat-`, `gloas-`, `glcbt-`, `glimt-`, `glagent-`) |
| Slack Token | CRITICAL | Tokens `xoxb-`, `xoxp-` e os demais prefixos `xox`: o formato atual com os segmentos numéricos do workspace, o formato legado e os tokens rotacionados |
| Slack App Token | HIGH | Tokens de aplicativo `xapp-` |
| Telegram Bot Token | CRITICAL | Tokens de bot no formato numérico:alfanumérico |
| Discord Bot Token | CRITICAL | Tokens no formato M/N/O + segmentos base64 |
| Stripe API Key | CRITICAL | Chaves secretas de produção `sk_live_` |
| Stripe Secret Key | CRITICAL | Chaves restritas de produção `rk_live_` |
| Stripe Webhook Secret | HIGH | Segredos de assinatura de webhook `whsec_` |
| Google Cloud API Key | CRITICAL | Chaves `AIza...` |
| Google OAuth Client ID | LOW | Client IDs terminados em `.apps.googleusercontent.com`. É um identificador, não um segredo por si só |
| Google OAuth Client Secret | HIGH | Client secrets `GOCSPX-` |
| Firebase Server Key | CRITICAL | Chaves `AAAA...` com payload longo |
| Azure Storage Key | CRITICAL | `AccountKey`, `ARM_ACCESS_KEY` ou nome de chave de storage do Azure com valor base64 de 86 a 88 caracteres |
| DigitalOcean Token | CRITICAL | Tokens `dop_v1_`, `doo_v1_` e `dor_v1_` |
| Supabase Service Key | CRITICAL | JWT atribuído a um nome de chave do Supabase ou a `service_role_key` |
| SendGrid API Key | HIGH | Chaves `SG.` com os dois segmentos de tamanho fixo |
| Mailgun API Key | HIGH | Chaves atribuídas a nomes do Mailgun, no formato `key-` e no formato atual de três segmentos hexadecimais |
| Datadog API Key | HIGH | 32 caracteres hexadecimais atribuídos a `DD_API_KEY` ou a nomes do Datadog |
| Heroku API Key | HIGH | UUID atribuído a `HEROKU_API_KEY` ou a nomes do Heroku |
| Twilio SID | LOW | Account SIDs `AC` + 32 caracteres hexadecimais. É um identificador, não um segredo por si só |
| Twilio Auth Token | HIGH | 32 caracteres hexadecimais atribuídos a `TWILIO_AUTH_TOKEN` ou a nomes do Twilio |
| NPM Auth Token | CRITICAL | Tokens `npm_` com 36 caracteres, onde quer que apareçam |
| PyPI Token | CRITICAL | Tokens `pypi-` |
| OpenAI API Key | CRITICAL | Chaves `sk-`, incluindo as de projeto, de conta de serviço e de administração |
| Anthropic API Key | CRITICAL | Chaves `sk-ant-api03-` e `sk-ant-admin01-` |
| Hugging Face Token | CRITICAL | Tokens `hf_` |
| Shopify Token | CRITICAL | Tokens `shpat_`, `shpca_`, `shppa_`, `shpss_` |
| Postman API Key | CRITICAL | Chaves `PMAK-` |
| HashiCorp Vault Token | CRITICAL | Tokens de serviço `hvs.` |
| Age Secret Key | CRITICAL | Chaves `AGE-SECRET-KEY-1` |
| Doppler Token | CRITICAL | Tokens `dp.pt.`, `dp.st.`, `dp.sa.`, `dp.ct.`, `dp.scim.`, `dp.audit.` |
| Databricks Token | CRITICAL | Tokens `dapi` + 32 caracteres hexadecimais |
| Linear API Key | HIGH | Chaves `lin_api_` |
| Grafana Service Account Token | HIGH | Tokens `glsa_` |
| Atlassian API Token | CRITICAL | Tokens `ATATT3` |
| Database Connection String | CRITICAL | URIs `mongodb://`, `postgres://`, `mysql://`, `mariadb://`, `mssql://`, `sqlserver://`, `redis://`, `rediss://`, `amqp://` e `amqps://` com senha, incluindo esquemas com driver como `postgresql+psycopg2://` e URLs com senha e sem usuário |
| GCP Service Account Key | CRITICAL | JSON com `"type": "service_account"` |

### Webhooks

| ID | Severidade | O que detecta |
|----|----|----|
| Discord Webhook | CRITICAL | URLs de webhook do Discord |
| Slack Incoming Webhook | CRITICAL | URLs `hooks.slack.com/services/` |

### Credenciais por contexto

| ID | Severidade | O que detecta |
|----|----|----|
| Generic API Key | HIGH | Valor aleatório entre aspas atribuído a nomes como `key`, `secret`, `token`, `api_key` ou `client_secret`, em código, JSON e YAML |
| Token in URL | HIGH | Token ou senha em parâmetro de URL (`?token=`, `&auth=`, `access_token=`), inclusive dentro de comentários |
| Hardcoded Password | HIGH | Senha literal atribuída a variáveis e campos de senha |
| JSON Web Token (JWT) | MEDIUM | JWT atribuído a `jwt`, `bearer`, `token` ou `authorization`, ou enviado em um cabeçalho `Bearer` |
| Password in URL | MEDIUM | URLs no formato `esquema://usuario:senha@host` com senha de 8 caracteres ou mais |

### Download e execução

| ID | Severidade | O que detecta |
|----|----|----|
| Remote Script Execution | HIGH | Download encadeado em um interpretador (`curl ... | bash`), `bash <(curl ...)`, `sh -c "$(curl ...)"`, cradles de PowerShell (`iex` com `DownloadString`, `iwr ... | iex`), `exec(urlopen(...))` em Python e download seguido de `chmod` e execução. O encadeamento é reconhecido atrás de `sudo`, `env`, `timeout`, `nohup` e comandos parecidos, com `$SHELL` como interpretador, com redirecionamentos ou comentário no fim da linha e quando o comando está quebrado em várias linhas |
| LOLBin Remote Execution | HIGH | Ferramentas nativas do Windows usadas para baixar e executar: `certutil -urlcache`, `bitsadmin /transfer`, `msiexec /i` com URL, `mshta`, `regsvr32 /i:` com URL, `rundll32` |
| Encoded Payload Execution | HIGH | Base64 ou hex decodificado e executado: pipes de shell, `exec(b64decode(...))`, `eval(atob(...))`, `eval(base64_decode(...))` em PHP, `FromBase64String` com `iex` em PowerShell |
| PowerShell Encoded | HIGH | `powershell` ou `pwsh` com `-EncodedCommand` (ou as formas curtas) e payload base64. Vira achado quando o payload decodifica como texto UTF-16LE |
| Remote Code Loading | HIGH | JavaScript ou Python que busca conteúdo e o entrega a `eval`, `Function`, `exec` ou `child_process` |
| NPM Dangerous Hook | HIGH | Scripts de instalação no `package.json` (`preinstall`, `postinstall` e similares) que baixam ou executam payloads. O arquivo que o hook executa é sempre inspecionado |
| Unsafe Deserialization | HIGH | `pickle`, `marshal` ou `dill` carregando dados da rede ou de uma requisição, `yaml.unsafe_load` em conteúdo remoto, `unserialize` do PHP em parâmetros da requisição |

### Backdoors, persistência e exfiltração

| ID | Severidade | O que detecta |
|----|----|----|
| Suspicious Command | HIGH | Reverse shells: `/dev/tcp/`, `nc -e`, `mkfifo` com `nc`, `socat exec:` e as variantes em Python, Perl, Ruby, PHP, Node.js e PowerShell |
| Credential Exfiltration | HIGH | Arquivos de credenciais (`~/.aws/credentials`, chaves SSH, `.npmrc`, `.kube/config`, `/etc/shadow`) ou o ambiente inteiro enviados para a rede com `curl`, `wget`, `nc` ou um cliente HTTP |
| SSH Key Injection | HIGH | Escrita no arquivo `authorized_keys` de qualquer usuário, por redirecionamento ou `tee` |
| Sensitive File Access | HIGH | Leitura de `/etc/shadow`, `sudoers`, `gshadow` ou `master.passwd` |
| Cloud Metadata SSRF | HIGH | Endpoints de credenciais dos serviços de metadados de nuvem (169.254.169.254, `metadata.google.internal`, 100.100.100.200) |
| Crypto Mining | CRITICAL | Protocolos stratum, `xmrig` com opções de pool ou carteira e pools de mineração conhecidos com porta. Nome de pool sem porta ou `xmrig` sozinho é item de revisão |
| JNDI Injection | CRITICAL | Payloads `${jndi:ldap://...}` (Log4Shell e variantes) |
| Paste Service C2 | HIGH | URLs de serviços de paste e de envio de arquivos (`pastebin.com`, `transfer.sh`, `0x0.st` e outros). É item de revisão |
| Crontab Injection | MEDIUM | Entradas de cron adicionadas pelo `crontab` e escritas em `/etc/cron.d` e pastas similares, que são itens de revisão |
| Tunnel Service URL | MEDIUM | URLs de ngrok (incluindo os endpoints TCP), Cloudflare Tunnel, localtunnel, serveo e localhost.run |
| Docker Socket Mount | MEDIUM | Montagem de `/var/run/docker.sock` (escape de container). É item de revisão |

Segredos escondidos em base64 (inclusive em camadas), hex ou arrays de char codes são reportados com a regra do próprio segredo, com o valor mascarado.

Nas regras de download, a origem decide o resultado. Um download encadeado em um shell a partir de um host HTTPS desconhecido é item de revisão. HTTP sem TLS, host informado como endereço IP ou domínio de topo suspeito tornam o item um achado. Instaladores conhecidos não são reportados: a URL precisa ser HTTPS, com o host e o caminho exatos do instalador e sem dados de usuário, e todas as URLs do comando precisam ser confiáveis.

As regras de comportamento também rodam em linhas muito longas e dentro de arquivos minificados.

### Detecções embutidas

Estes tipos de achado têm severidade no `severity_map`, mas não têm pattern em `rules`: o engine os produz por conta própria.

| ID | Severidade | O que detecta |
|----|----|----|
| Malicious Dependency | CRITICAL | Dependência marcada como maliciosa no OSV (avisos `MAL-`) |
| Vulnerable Dependency | HIGH | Dependência com vulnerabilidade conhecida no OSV. Só dependências com versão exata são verificadas (entrada de lockfile ou fixação com `==`); para um intervalo de versões roda apenas a verificação de pacote malicioso, e uma observação da análise diz quantas ficaram de fora |
| Secret in Config File | HIGH | Valores sensíveis em `.env`, `.properties`, YAML e tfvars, e nos campos `data` de Secrets do Kubernetes |
| Sensitive File | HIGH | Arquivos de credenciais versionados (`.git-credentials`, `.netrc`, `.npmrc`, `.pypirc`, kubeconfig) e `terraform.tfstate`. Arquivos de histórico de shell e de banco são reportados como MEDIUM |
| Hidden IOC (Base64) | HIGH | URLs e IOCs escondidos em Base64, em até 3 camadas de codificação |
| Hidden IOC (Hex) | HIGH | URLs e IOCs escondidos em strings hexadecimais |
| Hidden IOC (URL Encoded) | HIGH | URLs e IOCs escondidos com percent-encoding |
| Hidden IOC (Char Array) | HIGH | URLs e IOCs escondidos em arrays de char codes |
| Trojan Source | HIGH | Caracteres de controle bidirecional que reordenam o código na tela |
| Obfuscated JavaScript | MEDIUM | JavaScript empacotado (`eval(function(p,a,c,k,e,...`) ou 30 ou mais identificadores `_0x` distintos |
| Invisible Whitespace | MEDIUM | Caractere de largura zero escondido dentro de um identificador ou de uma string |
| High Entropy String | LOW | Strings entre aspas com 50 caracteres ou mais e entropia acima de 5,2 (possíveis segredos) |
| Suspicious JS Keyword | LOW | `eval(`, `document.write(`, `innerHTML =` e `unescape(` em JavaScript |

Um repositório que não pôde ser listado aparece no relatório como `Scan Error`, com o motivo, e não conta como achado.

---

## O que é analisado

- Arquivos com uma das `interesting_extensions`, arquivos de dependência e nomes de arquivo sensíveis.
- Scripts sem extensão que começam com shebang (`#!`) e nomes comuns de script, como `configure`, `gradlew`, `install` e `entrypoint`.
- Hooks do Git: `.husky/`, `.githooks/` e os arquivos ativos de `.git/hooks/`.
- Configuração de editor e de container: `.vscode/tasks.json`, arquivos de devcontainer, `Dockerfile` e `Containerfile`.
- O arquivo que um hook de instalação do npm executa, mesmo dentro de uma pasta ignorada.
- Fontes salvos em UTF-16 ou em UTF-8 com BOM são decodificados antes da análise.

O que fica de fora:

| Fica de fora | Modo normal | Modo paranoico |
|--------------|-------------|----------------|
| Pastas de build e de terceiros (`dist/`, `build/`, `vendor/`, `third_party/`, `out/`, `release/`, uma pasta `env/` sem `pyvenv.cfg` e similares) | Não analisado | Analisado |
| Arquivos com nome de bibliotecas conhecidas (`jquery.js`, `*.min.js`) | Não analisado | Analisado |
| Dependências instaladas e caches (`node_modules/`, `site-packages/`, ambientes virtuais de verdade, `__pycache__/`) | Não analisado | Não analisado |
| Arquivos acima de 1 MB | Não analisado | Não analisado |
| Arquivos com extensão de código e conteúdo binário | Não analisado | Não analisado |

Sempre que algo fica de fora, o resultado traz uma nota dizendo quantos arquivos e por quê. Veja [Notas da análise](cli-reference.md#notas-da-analise).

---

## Calibragem

### Reduzindo falsos positivos

Se o scanner está gerando muito ruído no seu projeto:

1. Adicione diretórios específicos em `ignore_patterns.directories`
2. Adicione arquivos em `ignore_patterns.files`
3. Ajuste os patterns das regras para exigir mais contexto

### O arquivo `.threatdeflectignore`

Um repositório pode ter um arquivo `.threatdeflectignore` na raiz, com uma entrada por linha:

```text
tests/fixtures/*
rule: Tunnel Service URL
fingerprint: 3f9a1c0b7d2e4a56
```

| Entrada | Efeito |
|---------|--------|
| Um padrão de caminho | Os arquivos que casam ficam de fora. Até 200 padrões são aplicados |
| `rule:` seguido do ID de uma regra | Os achados dessa regra são ocultados |
| `fingerprint:` seguido do ID mostrado no relatório | Aquele achado específico é ocultado |

O texto depois de `#` é comentário. O resultado informa quantos arquivos e achados o arquivo ocultou, e o modo paranoico o desconsidera.

### Marcadores de supressão no código

Um marcador na linha do achado faz com que ele seja ocultado:

`threatdeflect:ignore` · `threatdeflect:allow` · `gitleaks:allow` · `pragma: allowlist secret` · `nosec` · `trufflehog:ignore`

- O marcador só vale quando está escrito dentro de um comentário.
- Ele só oculta achados de segredo. Achados de comportamento, como um reverse shell ou um download encadeado em um shell, são sempre reportados.
- O resultado informa quantos achados foram ocultados assim.
- O modo paranoico desconsidera os marcadores.

### Adicionando regras customizadas

Para adicionar uma nova regra:

```yaml
rules:
  - id: Minha Regra Custom
    pattern: '(?i)(meu_padrao)\s*[:=]\s*["''][a-zA-Z0-9]{32}["'']'
```

Depois adicione o mapeamento de severidade:

```yaml
severity_map:
  Minha Regra Custom: HIGH
```

O ID da regra decide como ela é tratada:

- Uma regra cujo ID contém `command`, `execution`, `c2`, `loading`, `injection`, `hook`, `mount` ou `deserialization`, ou que declara `kind: behavior`, é uma regra de comportamento. Ela só roda em scripts e em arquivos de CI e de deploy.
- Qualquer outra regra é uma regra de segredo.

Uma regra customizada começa com confiança 0,50, dentro da faixa de revisão: o que ela encontra vai para a aba de revisão e vira achado no modo paranoico. Os marcadores de supressão não valem para regras customizadas.

!!! warning "Compatibilidade Rust"
    Os patterns devem ser compatíveis com o crate `regex` do Rust. Isso significa: sem lookbehind (`(?<!...)`), sem lookahead (`(?!...)`). Use word boundaries (`\b`) como alternativa.
