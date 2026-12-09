# Guia da GUI

## Iniciando

```bash
threatdeflect-gui
```

Pelo código-fonte, use `uv run threatdeflect-gui`.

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

Durante a análise, o status muda para **ANALISANDO** e o botão **Cancelar** interrompe a varredura.

!!! info "Sem clone"
    Repositórios remotos são lidos pela API, sem clonar. Pastas locais são lidas direto do disco e não consomem cota da API do GitHub.

### Modo paranoico

Cada achado recebe uma nota de confiança de 0 a 1. Com 0,60 ou mais, vira achado. Entre 0,30 e 0,60, fica em revisão. Abaixo disso, é descartado.

Marque **Modo paranoico** para tratar a faixa de revisão como achado. A cobertura aumenta, e o falso positivo também. Serve para auditorias pontuais, como suspeita de vazamento ou repositório antigo.

---

## Resultados

Ao fim da análise de repositórios, a aba **Resultados** abre sozinha.

- **Contadores** por severidade (CRITICAL, HIGH, MEDIUM, LOW), itens **EM REVISÃO** e **ARQUIVOS** analisados
- **Tabela** ordenada por severidade, com tipo, local (arquivo e linha), evidência mascarada e confiança
- Passe o mouse sobre o tipo para ver a descrição do achado

A tabela mostra até 1.000 linhas. O relatório Excel traz a lista completa, com os itens em revisão numa aba separada.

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
