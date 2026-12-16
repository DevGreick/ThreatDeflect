# Changelog

## v3.6.0 (2026-12-16)

### Detecção

- Seis regras novas: Credential Exfiltration, LOLBin Remote Execution, Slack App Token, GitLab Service Token, Stripe Webhook Secret e Google OAuth Client Secret (68 regras no total)
- Mais formatos de segredo reconhecidos: token `npm_` em qualquer lugar, JWT em cabeçalho `Bearer`, tokens `xoxe-` do Slack, chave atual do Mailgun, tokens `doo_v1_` e `dor_v1_` da DigitalOcean, webhooks do Discord em `ptb.` e com versão de API, e URLs de banco só com senha, com driver (`postgresql+psycopg2://`) ou em `mariadb`, `sqlserver`, `rediss` e `amqps`
- Mais comandos suspeitos reconhecidos: JNDI ofuscado (`${${lower:j}ndi:`), `pwsh` com comando codificado, payload decodificado com `openssl` ou `xxd` e executado, chave SSH gravada com `tee` e túneis `tcp://` do ngrok
- IDs de role, usuário e grupo da AWS (AROA, AIDA, AGPA) não são mais reportados como chave, e tokens do Telegram e do PyPI só são reportados no formato emitido pelo serviço
- Download encadeado em um interpretador é reconhecido atrás de `sudo`, `env`, `timeout` e comandos parecidos, com `$SHELL`, com redirecionamento ou comentário no fim da linha e com o comando quebrado em várias linhas
- As regras de comportamento (shell reverso, download e execução, acesso a arquivos sensíveis) valem também para Go, Java e outros códigos compilados
- Marcadores como `nosec` e `gitleaks:allow` não escondem mais comandos suspeitos; os segredos que eles escondem são contados nas observações da análise e aparecem no modo paranoico
- Nome de pool de mineração sem porta e `xmrig` sozinho vão para a revisão em vez de virar achado
- A nota de risco nunca passa da faixa da severidade mais alta encontrada no repositório
- Dependências: vulnerabilidade só é consultada para versão exata (lockfile ou `==`); intervalos de versão recebem só a verificação de pacote malicioso; o `yarn.lock` do Yarn 2 ou mais novo é lido
- Resultados em cache de versões anteriores são descartados

### Análise de Repositórios

- GitLab: projetos em subgrupos, branch escolhida e arquivos com caracteres especiais no caminho são analisados
- GitHub: a análise de uma branch baixa os arquivos da própria branch
- Arquivo que falhou no download não fica mais em cache como limpo e é lido de novo na análise seguinte
- Listagem incompleta, arquivos que ficaram de fora e repositórios que não puderam ser lidos aparecem nas observações, nos relatórios e no SARIF
- Caminho local nunca é enviado ao GitHub, e pasta que não existe é recusada
- O modo paranoico analisa também pastas geradas e de terceiros
- O cache de análise é acessível só pelo próprio usuário e é refeito quando está danificado

### CLI

- Códigos de saída iguais em `ioc`, `file` e `repo`: 1 para erro ou análise incompleta, 2 para `--fail-on` e 130 para Ctrl+C
- `repo` termina com código 1 quando um repositório não pôde ser analisado, quando arquivos ficaram de fora ou quando a listagem veio incompleta
- `ioc` lista as linhas que não são IP nem URL, analisa as demais e termina com código 1
- Indicadores com IP na URL, IPv6, punycode e formato defanged (`hxxp://`, `[.]`) são aceitos, e a lista de alvos pode estar em UTF-16 ou UTF-8 com BOM
- Os caminhos do relatório e do SARIF são conferidos antes da análise
- A CLI funciona com terminal fora de UTF-8, com a pasta pessoal somente leitura e com `settings.ini` danificado
- Sem argumentos, a CLI mostra a ajuda; sem idioma escolhido, segue o idioma do sistema

### GUI

- Configurações, atualização, diálogos de análise e barra de progresso seguem o idioma escolhido
- A aba Resultados mostra as observações da análise e os repositórios que não puderam ser lidos
- Linhas que não são IP nem URL são listadas antes da análise, e o diálogo final avisa quando algum item não pôde ser analisado
- Quando só o arquivo do relatório não pode ser gravado, os resultados continuam na tela
- A barra de progresso mostra quantos repositórios ou arquivos já foram analisados
- A janela fecha sem erro com tarefas em andamento
- Limpar o campo de uma chave remove a chave do keyring
- Atualização automática: no Windows, espera o programa fechar e aceita pastas com parênteses e outros caracteres especiais; no Linux e no macOS, o script passa a ser executável
- O executável da GUI responde a `--version`

### IA Local

- Só endpoint local do Ollama é aceito, e os pedidos não passam por proxy do sistema
- Falha do modelo é mostrada com o motivo em vez de ser gravada como resumo, e o relatório fica com o resumo padrão
- O resumo informa quais repositórios e consultas falharam e é conferido contra os indicadores da análise
- Nomes de modelo sem tag são aceitos
- O prompt tem tamanho fixo e cada pedido usa um contexto de 8192 tokens

### Relatórios e Saída

- Repositório que não pôde ser analisado aparece como "Não analisado" na planilha e no PDF, em vez de limpo
- O PDF traz as tabelas de IPs, URLs e arquivos e as observações de cada repositório
- Alvo desconhecido no VirusTotal aparece como "Não encontrado", não como zero detecções
- SARIF: todas as ocorrências de um segredo repetido, severidade fixa por regra e aviso quando arquivos ficaram de fora
- O PDF é gerado mesmo com célula maior que a página e com caracteres que a fonte não tem
- URLs com caracteres invisíveis, controles de direção de texto ou domínio em outro alfabeto recebem alerta no relatório

### Releases

- Cada release traz o arquivo `SHA256SUMS` com o resumo SHA-256 de cada executável

## v3.5.2 (2026-12-10)

### Detecção

- Chaves privadas OpenSSH sem senha (formato padrão do `ssh-keygen`) e chaves Ed25519 em PEM são detectadas
- Em pastas locais, chaves privadas são procuradas também em arquivos de qualquer nome, como `.ssh/*.keys` e backups
- Segredos escondidos em até 3 camadas de base64 são reportados pela regra do próprio segredo, com o valor mascarado
- Valores em base64 sem aspas (`CHAVE=valor` em `.env`, `.properties` e scripts) são decodificados
- Segredos decodificados de hex e de arrays de char codes não aparecem mais em texto claro no relatório
- Webhooks do Slack e do Discord são tratados como segredo, inclusive quando escondidos em base64
- Nova regra **Token in URL**: token ou senha em parâmetro de URL (`?token=`, `&auth=`), inclusive em comentários
- **Generic API Key** reconhece `key`, `secret` e `token` sozinhos ou compostos (`newKey`, `CHALLENGE_KEY`), também em JSON, e ignora nomes que não guardam segredo (`public_key`, `cache_key`, `NextToken`)
- Valores do campo `data` de Secrets do Kubernetes são decodificados e analisados; SealedSecrets e ConfigMaps não geram alerta
- `Dockerfile.web`, `Containerfile` e outras variantes são analisados
- O mesmo segredo repetido em vários arquivos vira um achado só, com todas as ocorrências
- Arquivos de apoio a testes (`testing_utils.py`, `testutil.go`) recebem o peso de arquivo de teste
- Resultados em cache de versões anteriores são descartados

### Código de Terceiros

- Em pastas locais, só arquivos comuns dentro da pasta são lidos; links simbólicos e arquivos especiais ficam de fora
- Novo modo offline (`--offline` na CLI, caixa "Modo offline" na GUI): dependências e URLs não são enviadas ao OSV, ao VirusTotal e ao URLhaus
- O modo paranoico desconsidera o `.threatdeflectignore` do repositório e, em pastas locais, o `.gitignore`; fora dele, o log informa quantos arquivos e achados essas exclusões esconderam
- Arquivos com nome fora do UTF-8 são analisados
- Arquivos com linhas enormes não travam mais a análise

### Relatórios e Saída

- Nomes de arquivo e textos do repositório não viram fórmula nem link no Excel, nem formatação no PDF
- A CLI mostra caracteres de controle vindos do repositório como texto, sem repassá-los ao terminal
- O cache não mistura mais resultados do modo normal e do paranoico

### IA Local

- A IA não descarta mais itens: o que ela julga falso positivo vai para a revisão, com o motivo
- O texto que vem do repositório chega à IA marcado como dado, sem quebra de linha e com tamanho limitado

---

## v3.5.1 (2026-12-10)

### Remoção de Dados

- Novo comando `threatdeflect config reset`, para rodar antes de desinstalar: apaga as chaves de API do keyring, as configurações, o cache e o log; `--yes` (`-y`) pula a confirmação
- O botão "Remover Chaves e Dados" na aba Geral das configurações faz a mesma limpeza pela GUI e fecha o programa
- Os relatórios gerados não são apagados; chaves vindas de `THREATDEFLECT_*_API_KEY` continuam no ambiente, e o `config reset` avisa quais estão definidas

### Chaves de API

- O botão "Testar" ao lado de cada chave nas configurações confere se o serviço aceita a chave digitada; no VirusTotal, mostra também a cota do dia
- A barra de status voltou a mostrar a cota diária do VirusTotal, que aparecia como 0/0
- Chave recusada pelo serviço aparece como "chave recusada" na hora, sem novas tentativas
- Token do GitLab recusado não aparece mais como projeto não encontrado

### Cancelamento

- O botão Cancelar interrompe a análise na hora e não salva relatório nem cache parcial
- Fechar a janela durante uma análise não derruba mais o programa
- Ctrl+C na CLI encerra na hora, mesmo com a rede lenta

---

## v3.4.0 (2026-12-09)

### Precisão

- Cada achado recebe uma nota de confiança de 0 a 1, calculada pelo contexto (arquivo de teste ou de exemplo, valor com cara de placeholder, entropia, nome da variável) e pela validação estrutural do segredo
- Com 0,60 ou mais vira achado; de 0,30 a 0,60 fica em revisão, na aba "Repo - Revisão" do Excel e no contador "EM REVISÃO" da GUI; abaixo de 0,30 é descartado
- Resultados idênticos entre execuções
- 13 regras de detecção novas, 61 no total

### Modo Paranoico

- `--paranoid` (`-p`) na CLI e a caixa "Modo paranoico" na GUI tratam a faixa de revisão (0,30 a 0,60) como achado: mais cobertura, e também mais falso positivo. Feito para auditorias pontuais, não para o CI do dia a dia

### Repositórios

- Varredura de pastas locais pela CLI e pela GUI
- Um arquivo `.threatdeflectignore` na raiz do repositório ou da pasta define caminhos a ignorar
- `--fail-on` encerra com código 2 quando há achado da severidade informada ou maior
- `--sarif` gera saída SARIF 2.1.0 para o GitHub Code Scanning

### Interface

- Nova interface escura com status ao vivo, tabela de resultados e contadores por severidade
- Textos que estavam fixos em português seguem o idioma escolhido

### Relatórios

- Relatórios XLSX e PDF reformulados e tabela de resumo na CLI

### Configuração

- Chaves de API também podem vir das variáveis de ambiente `THREATDEFLECT_*_API_KEY`, com prioridade sobre o keyring
- A CLI e a GUI não quebram mais quando o keyring do sistema está indisponível
- Instalação direta com `uv tool install git+https://github.com/DevGreick/ThreatDeflect`

---

## v3.3.0 (2026-04-01)

### Precisão

- Consultas ao OSV incluem a versão do pacote, reduzindo falsos positivos em dependências
- Malware (`MAL-*`) fica separado de vulnerabilidades conhecidas (GHSA/CVE) nos achados de dependências
- Corrigida a contagem de detecções do VirusTotal, que aparecia como N/A em todos os relatórios
- IOCs de domínios comuns de hospedagem, registros de pacotes e documentação são filtrados

### Relatórios

- Resumo por IA bilíngue (pt_br / en_us), conforme o idioma configurado
- Resumo executivo em PDF com layout estruturado e cores por severidade
- URLs de repositórios no Excel são clicáveis

### Engine

- Parsers de lock files extraem a versão dos pacotes (`package-lock.json`, `Cargo.lock`, `Pipfile.lock`, `composer.lock`)
- A deduplicação de dependências trata o formato com versão

---

## v3.2.1 (2026-03-31)

### Segurança

- Múltiplas correções de hardening; recomendamos atualizar para esta versão

### Detecção

- Cobertura de hooks do NPM ampliada para lifecycle scripts perigosos
- Detecção de conteúdo remoto enviado por pipe para um shell em scripts do NPM
- Supply chain: leitura de lock files (`package-lock.json`, `yarn.lock`, `Pipfile.lock`, `Cargo.lock`, `go.sum`, `Gemfile.lock`, `composer.lock`)

### Usabilidade

- `--version` na CLI
- Prompt interativo para chaves de API
- Validação de URL no `set-ollama`
- Assistente de primeira execução na GUI
- Tooltips nos campos de entrada
- Mensagens de erro que indicam o próximo passo

---

## v3.2.0 (2026-03-22)

### Crate Rust Publicada

- Detection engine extraído para crate independente [`threatdeflect-core`](https://crates.io/crates/threatdeflect-core) no crates.io
- Cargo workspace com dois crates: `threatdeflect-core` (lib pura) e `rust_core` (wrapper PyO3)
- Qualquer projeto Rust pode usar o detection engine sem depender do Python

### Correlação de Findings

- Novo sistema de correlação que cruza findings no mesmo arquivo
- `eval` + URL externa no mesmo arquivo = promovido para HIGH automaticamente
- Payload ofuscado (alta entropia) + URL externa = promovido para HIGH

### Detecção de Ofuscação

- **Hidden IOC (Hex)**: detecta URLs e secrets escondidos em strings hexadecimais (`0x68747470...` ou `\x68\x74\x74\x70...`)
- **Hidden IOC (URL Encoded)**: detecta connection strings ofuscadas com percent-encoding (`postgres%3A%2F%2F...`)
- **Hidden IOC (Char Array)**: detecta URLs e secrets escondidos em arrays de char codes (`[104,116,116,112,...]`)

### Novas Regras de Detecção

- **Remote Code Loading**: detecta padrões de fetch + eval/exec (supply chain attack)
- **Paste Service C2**: detecta URLs de npoint.io, pastebin.com e 15+ serviços de paste usados como C2/staging
- `Suspicious JS Keyword` promovido de LOW para MEDIUM
- `High Entropy String` promovido de LOW para MEDIUM
- Severity boost automático para findings HIGH/CRITICAL com confidence baixa do Rust

### Segurança de Memória

- `zeroize` no `Drop` de `Finding` e `Ioc` (secrets limpos da memória)
- `serde(deny_unknown_fields)` em todos os tipos desserializáveis
- `finding_type` agora usa o ID real da regra em vez de "Suspicious Command" genérico

### Documentação

- README atualizado com badge crates.io e seção de uso da crate Rust
- `rust-engine.md` reescrito com exemplo de uso, arquitetura do workspace e tabela de segurança

---

## v3.1.0 (2026-03-15)

### Detection Engine Reescrito

As regras de detecção (`rules.yaml`) foram completamente reescritas com foco em precisão, reduzindo falsos positivos em ~99%.

- 46 regras de detecção (14 novas), todas compatíveis com o Rust engine
- Novas regras: AWS Secret Key, Telegram Bot Token, Discord Bot Token, Stripe, Firebase, Azure Storage, DigitalOcean, Supabase, SendGrid, Mailgun, Datadog, NPM Auth Token, PyPI Token, Database Connection String
- Novas regras de ataque: Discord Webhook, Slack Webhook, Cloud Metadata SSRF, Crypto Mining, JNDI Injection, Encoded Payload Execution, Docker Socket Mount, SSH Key Injection, Crontab Injection, Sensitive File Access, GCP Service Account Key, Tunnel Service URL, Unsafe Deserialization
- Regras como JWT, Heroku e comandos suspeitos agora exigem contexto
- 93 diretórios ignorados, 148 arquivos ignorados, 60 nomes sensíveis

### CLI Completo e Bilíngue

- Help (`--help`) com descrições detalhadas e exemplos para todos os comandos
- Tradução completa para Português (pt-br) e Inglês (en-us), incluindo labels internos do Typer/Rich
- Troca de idioma via `threatdeflect config set-lang pt_br`

### Build Multiplataforma

- Executáveis standalone para Linux, Windows e macOS
- Pipeline CI/CD automatizado com GitHub Actions (PyInstaller + Maturin/PyO3)
- Rust engine embutido nos executáveis

### Interface Renovada

- Visual dark redesenhado
- Layout reorganizado com melhor usabilidade

### Documentação

- README completamente reescrito
- Documentação completa com MkDocs Material

---

## v3.0.0 (2025-12-28)

- Hybrid Rust + Python engine via PyO3/Maturin
- Interface GUI redesenhada com PySide6
- CLI com Typer e Rich
- Integração com Ollama para IA local
- Cache SQLite para otimizar uso de APIs
- Relatórios em Excel e PDF

---

## v2.0.0

- Reescrita completa da ferramenta
- Adição de análise de repositórios
- Múltiplas fontes de inteligência (VirusTotal, AbuseIPDB, Shodan, URLHaus, MalwareBazaar)

---

## v1.0.0

- Release inicial
- Análise básica de IOCs via VirusTotal
