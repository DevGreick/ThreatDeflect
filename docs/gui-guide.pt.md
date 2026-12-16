# Guia da GUI

## Iniciando

```bash
threatdeflect-gui
```

Pelo código-fonte, use `uv run threatdeflect-gui`. Com `--version` ou `-V`, o programa mostra a versão instalada e sai sem abrir a janela.

Na primeira execução, a tela **Bem-vindo ao ThreatDeflect** pede a chave do VirusTotal (obrigatória), o token do GitHub (recomendado) e o endpoint do Ollama (opcional). Dá para pular e configurar depois.

---

## Visão geral

| Área | Função |
|------|--------|
| **Cabeçalho** | Status (**PRONTO** ou **ANALISANDO**), botão **Atualizar Uso** e botão **Configurações** |
| **Abas de análise** | **Análise de IOCs** e **Análise de Repositórios** |
| **Painel inferior** | **Console de Atividade**, **Resultados**, **Resumo Gerado por IA** e **Atualizações** |
| **Barra de IA** | Escolha do **Modelo IA** e botões de resumo |
| **Barra de status** | Uso das APIs (VirusTotal, Shodan e GitHub). **Atualizar Uso** recarrega os números |

A divisão entre as abas de análise e o painel inferior pode ser arrastada para dar mais espaço aos resultados.

---

## Análise de IOCs

Consulta IPs, URLs e domínios em várias fontes de inteligência.

1. Abra a aba **Análise de IOCs**
2. Cole os indicadores (um por linha) ou clique em **Importar de Arquivo**
3. Clique em **Analisar Alvos**

```
185.172.128.150
https://some-random-domain.net/path
8.8.8.8
```

Os indicadores podem ser colados do jeito que os relatórios de ameaças escrevem, como `hxxp://evil[.]com` ou `1.2.3[.]4`. Um endereço com porta, como `203.0.113.7:8080`, é consultado como o IP. Linhas que não são um IP, uma URL ou um domínio válido aparecem em um diálogo **Entradas inválidas** antes de a análise começar, são registradas no log e ficam de fora; as válidas são analisadas. As formas aceitas estão na [referência da CLI](cli-reference.md#threatdeflect-ioc).

As APIs são consultadas em paralelo e o resultado sai num relatório Excel.

### Verificação de arquivos

Na mesma aba, clique em **Verificar Reputação de Arquivo**. O ThreatDeflect calcula o hash SHA256 localmente e consulta o VirusTotal e o MalwareBazaar. **Nenhum arquivo é enviado.**

---

## Análise de Repositórios

Procura segredos, dependências vulneráveis, IOCs e padrões suspeitos em repositórios GitHub e GitLab ou em pastas locais.

1. Abra a aba **Análise de Repositórios**
2. Cole as URLs (uma por linha), clique em **Importar lista** ou use **Selecionar pasta** para incluir um projeto local
3. Clique em **Analisar Repositórios**

```
https://github.com/org/repo
/home/usuario/projetos/api
```

Um endereço do GitHub pode apontar para uma branch ou uma pasta (`.../tree/BRANCH/PASTA`), e um do GitLab para um projeto dentro de subgrupos ou para uma branch (`.../-/tree/BRANCH`). As formas aceitas estão em [Alvos](cli-reference.md#alvos).

Durante a análise, o status muda para **ANALISANDO** e o botão **Cancelar** interrompe a varredura.

!!! info "Sem clone"
    Repositórios remotos são lidos pela API, sem clonar. Pastas locais são lidas direto do disco e não consomem cota da API do GitHub.

### Modo paranoico

Cada achado recebe uma nota de confiança de 0 a 1, calculada pelo contexto: arquivo de teste ou de exemplo, valor com cara de placeholder, entropia e nome da variável.

| Nota | Resultado |
|------|-----------|
| 0,60 ou mais | Vira achado: entra no relatório, no SARIF e no `--fail-on` |
| De 0,30 a 0,60 | Fica em revisão: aba "Repo - Revisão" do Excel e contador **EM REVISÃO** |
| Abaixo de 0,30 | É descartado |

Marque **Modo paranoico**, na aba **Análise de Repositórios**, para ampliar a análise de três formas:

- A faixa de revisão é tratada como achado. A cobertura aumenta, e o falso positivo também
- Pastas de build e de terceiros, como `dist/`, `build/` e `vendor/`, e arquivos com nome de biblioteca conhecida (`jquery.js`, `*.min.js`) são analisados
- As exclusões do próprio repositório são desconsideradas: o `.threatdeflectignore`, o `.gitignore` de uma pasta local e os marcadores de supressão escritos no código, como `nosec` ou `gitleaks:allow`. Em código de terceiros, eles podem ter sido escritos para esconder alguma coisa

Dependências instaladas e caches, como `node_modules/`, `site-packages/` e ambientes virtuais, ficam de fora em qualquer modo.

Fora do modo paranoico, o resultado traz uma nota para tudo que ficou de fora, com a quantidade de arquivos ou achados e o motivo. As notas ficam na coluna **Observações** da aba `Repo - Resumo`. As regras estão em [O que é analisado](rules-engine.md#o-que-e-analisado).

Use o modo paranoico em auditorias pontuais, como suspeita de vazamento, repositório antigo ou código de terceiros, e deixe desligado no CI do dia a dia. Na CLI, o mesmo efeito vem do `--paranoid` (ou `-p`), descrito em [Confiança dos achados](cli-reference.md#confianca-dos-achados).

### Modo offline

Por padrão, a análise consulta serviços externos: as dependências vão para o OSV, e as URLs achadas no código vão para o VirusTotal e o URLhaus. Marque **Modo offline** para não mandar nada disso para fora. A busca por segredos e padrões suspeitos continua igual; só ficam de fora a checagem de dependências vulneráveis e a reputação das URLs. O resumo por IA continua disponível, porque roda no Ollama da sua máquina. Na CLI, use `--offline`.

!!! tip "Código de terceiros"
    O ThreatDeflect só lê os arquivos. Ele não executa nada do repositório, não instala dependências e não segue links simbólicos. Para código de terceiros, prefira colar a URL, que lê pela API sem baixar o repositório, e marque **Modo paranoico** e **Modo offline**. Zero achados quer dizer que nenhuma regra disparou, não que o código é seguro para rodar.

    Um antivírus com proteção em tempo real, como o Microsoft Defender, verifica cada arquivo que um programa lê. Se a pasta tiver malware conhecido, ele pode alertar ou pôr o arquivo em quarentena no meio da análise. É o antivírus fazendo o trabalho dele: o arquivo já estava no disco, e a leitura não executa nada. O arquivo em quarentena fica fora da análise.

---

## Resultados

Ao fim da análise de repositórios, a aba **Resultados** abre sozinha.

- **Contadores** por severidade (CRITICAL, HIGH, MEDIUM, LOW), itens **EM REVISÃO** e **ARQUIVOS** analisados
- **Tabela** ordenada por severidade, com tipo, local (arquivo e linha), evidência mascarada e confiança
- Passe o mouse sobre o tipo para ver a descrição do achado
- **Observações da análise** em uma caixa acima da tabela, sempre que algo ficou fora da análise. São as mesmas notas que a CLI mostra

A tabela mostra até 1.000 linhas. O relatório Excel traz a lista completa, com os itens em revisão numa aba separada.

Enquanto vários repositórios ou arquivos são analisados, a barra de progresso mostra quantos já foram feitos do total. Se a análise termina e só o arquivo do relatório não pode ser gravado, o diálogo **Relatório não gravado** avisa e os resultados continuam na tela.

Quando um repositório não pode ser lido (endereço errado, repositório privado sem token, limite de requisições ou falha de rede) ou não tem arquivo para analisar, a aba mostra **NENHUM ARQUIVO ANALISADO** em âmbar, com o repositório e o motivo. Se outros repositórios da mesma análise tiverem achados, a lista dos que não foram lidos aparece acima da tabela. O aviso final informa que o relatório foi salvo, mas que nenhum arquivo foi analisado nessa quantidade de repositórios. Zero achados em um repositório que não foi lido não quer dizer que ele está limpo.

---

## Relatórios

Toda análise salva uma planilha Excel. As abas dependem do que foi analisado:

| Aba | Conteúdo |
|-----|----------|
| `Resumo Executivo` | O resumo da IA, quando pedido em uma análise de repositórios |
| `Avisos de Segurança` | Endereços que usam disfarce visual. Só existe quando há algum |
| `Repo - Resumo` | Uma linha por repositório: nota de risco, achados por severidade, itens em revisão, arquivos analisados e ignorados e as notas da análise |
| `Repo - Achados` | Achados reportados, com arquivo, linha, evidência mascarada e confiança |
| `Repo - Revisão` | Itens da faixa de revisão, com o motivo |
| `Repo - Dependências` | Pacotes lidos dos arquivos de dependências |
| `Repo - IOCs Extraídos` | URLs encontradas no código, com as detecções do VirusTotal |
| `Relatório de IPs` | Resultado de cada IP |
| `Relatório de URLs` | Resultado de cada URL e domínio |
| `Relatório de Arquivos` | Resultado de cada hash de arquivo |

A nota de risco de um repositório vai de 0 a 100 e tem as mesmas cores na planilha e no PDF:

| Nota | Faixa |
|------|-------|
| Acima de 90 | CRITICAL |
| Acima de 70 | HIGH |
| Acima de 40 | MEDIUM |
| 40 ou menos | LOW |

A aba `Avisos de Segurança` informa o tipo de disfarce visual encontrado em cada endereço:

| Alerta | Significado |
|--------|-------------|
| `RTLO` | Caracteres de controle de direção do texto, que fazem um nome ser lido diferente do que ele é |
| `Caractere invisível` | Caracteres de largura zero escondidos no texto |
| `Punycode/Cyrillic` | Host escrito em Punycode (`xn--`) ou com letras de outro alfabeto. Só o host é conferido, não o resto do endereço |

O PDF usa uma fonte embutida. Caracteres que ela não desenha, como os de chinês, japonês, coreano e das escritas da Índia, aparecem como códigos do tipo `\u6587`. A planilha Excel mostra esses caracteres como foram escritos.

---

## Console de Atividade

Mostra os logs em tempo real. Útil para acompanhar o progresso e identificar erros.

---

## Resumo por IA

Gera resumos executivos com modelos locais do Ollama.

1. Escolha o modelo em **Modelo IA** (ex.: `llama3:8b`, `gpt-oss:20b`, `mistral`)
2. Clique em **Gerar Resumo em Texto** ou **Gerar Resumo em PDF**

O texto aparece na aba **Resumo Gerado por IA**.

!!! tip "Privacidade"
    Os resumos são gerados localmente. Nenhum dado é enviado para serviços de nuvem.

---

## Atualizações

A aba **Atualizações** verifica se há versão nova e mostra as notas de release. No executável, o botão **Atualizar agora** baixa a nova versão e reinicia o programa. Rodando pelo código-fonte, o botão **Abrir no GitHub** leva à página da versão.

---

## Configurações

Clique em **Configurações**, no canto superior direito.

### Abas

| Aba | Conteúdo |
|-----|----------|
| **Geral** | Caminho dos logs, idioma (PT-BR / EN-US), limpeza do cache de análise e **Remover Chaves e Dados**, que apaga as chaves e os dados locais e fecha o programa |
| **Chaves de API** | VirusTotal, AbuseIPDB, URLHaus, Shodan, MalwareBazaar, GitHub e GitLab |
| **Ollama** | Endpoint do Ollama e teste de conexão |
| **Sobre** | Versão, autor e licença |

### Idioma

O ThreatDeflect funciona em português (BR) e inglês (US). Troque o idioma na aba **Geral**. A troca vale a partir da próxima vez que o programa for aberto.

### Armazenamento de chaves

As chaves de API ficam no keyring do sistema operacional:

- **Windows**: Credential Locker
- **macOS**: Keychain
- **Linux**: Secret Service (GNOME Keyring, KWallet)
