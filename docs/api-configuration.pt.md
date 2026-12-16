# Configuração de APIs

## Visão geral

| Serviço | Necessidade | O que habilita |
|---------|-------------|----------------|
| **VirusTotal** | Obrigatória | Reputação de IPs, URLs e arquivos |
| **GitHub** | Recomendada | Análise de repositórios (rate limit 5000 req/hr) |
| **GitLab** | Recomendada | Análise de repositórios GitLab |
| **AbuseIPDB** | Opcional | Score de abuso de IPs |
| **Shodan** | Opcional | Portas abertas e serviços |
| **URLHaus** | Opcional | URLs usadas para distribuir malware |
| **MalwareBazaar** | Opcional | Identificação de ameaças por hash |
| **Ollama** | Opcional | Resumos automáticos com IA local |

---

## Como obter as chaves

### VirusTotal (obrigatória)

1. Crie uma conta em [virustotal.com](https://www.virustotal.com)
2. Acesse seu perfil e copie a API Key
3. Plano gratuito: 500 requisições/dia

### GitHub

1. Acesse [github.com/settings/tokens](https://github.com/settings/tokens)
2. Gere um token com permissão de leitura pública
3. Aumenta o rate limit de 60 para 5000 req/hr

### GitLab

1. Acesse Settings > Access Tokens no GitLab
2. Crie um token com scope `read_api`

### AbuseIPDB

1. Registre-se em [abuseipdb.com](https://www.abuseipdb.com)
2. Acesse API > Create Key
3. Plano gratuito: 1000 checks/dia

### Shodan

1. Crie conta em [shodan.io](https://www.shodan.io)
2. A API Key está no dashboard
3. Plano gratuito disponível

### URLHaus

1. Crie uma conta em [auth.abuse.ch](https://auth.abuse.ch) e copie a sua **Auth-Key** gratuita
2. Salve a chave no serviço `urlhaus`

### MalwareBazaar

1. Use a mesma **Auth-Key** de [auth.abuse.ch](https://auth.abuse.ch)
2. Salve a chave no serviço `malwarebazaar`: cada serviço guarda a sua cópia

Sem a chave, a consulta naquele serviço é pulada.

---

## Configurando as chaves

=== "CLI"

    ```bash
    threatdeflect config set virustotal
    threatdeflect config set github
    threatdeflect config set abuseipdb
    threatdeflect config set shodan
    threatdeflect config show
    ```

    Cada comando pede a chave com entrada oculta, então ela não fica no histórico do shell.

=== "GUI"

    1. Clique em **Configurações** no canto superior direito
    2. Navegue até a aba **Chaves de API**
    3. Cole cada chave no campo correspondente
    4. Clique em **Salvar e Fechar**

    Limpar um campo e salvar remove aquela chave do keyring.

---

## Armazenamento seguro

As chaves são armazenadas no keyring do sistema operacional:

| Sistema | Backend |
|---------|---------|
| Windows | Credential Locker |
| macOS | Keychain |
| Linux | Secret Service (GNOME Keyring, KWallet) |

As chaves nunca são salvas em arquivos de texto.

Uma chave também pode vir de uma variável de ambiente `THREATDEFLECT_*`, que tem prioridade sobre o keyring. É o caminho indicado para CI e containers; os nomes estão em [Variáveis de ambiente](cli-reference.md#variaveis-de-ambiente). Uma chave informada assim não é mostrada nem copiada em **Configurações**: o campo só mostra um aviso com o nome da variável.

---

## Limites do GitHub e do GitLab

Repositórios remotos são lidos pela API, então vale o limite de requisições do host. Um token aumenta esse limite.

- Um download que falha é tentado até 3 vezes, e o tempo de espera pedido pelo host é respeitado até 30 segundos.
- Quando o host informa que o limite acabou, os arquivos restantes não são pedidos. Eles também não são salvos no cache, então a próxima análise lê esses arquivos de novo.
- O resultado traz uma nota com o número de arquivos que não puderam ser baixados.

---

## Cache

O ThreatDeflect mantém um cache SQLite dos resultados da análise de repositórios, com um banco por repositório. Quando o mesmo repositório é analisado de novo, os arquivos que não mudaram não são baixados nem analisados outra vez, o que preserva sua cota de requisições e acelera análises recorrentes. As consultas de IOCs e de arquivos não usam cache.

O cache fica na pasta `.threatdeflect_cache/` dentro do diretório de configuração:

| Sistema | Local |
|---------|-------|
| Windows | `%APPDATA%\ThreatDeflect\.threatdeflect_cache\` |
| macOS | `~/Library/Application Support/ThreatDeflect/.threatdeflect_cache/` |
| Linux | `~/.config/ThreatDeflect/.threatdeflect_cache/` |

A pasta é privada do seu usuário, e um arquivo de cache danificado é refeito sozinho.

Para limpar o cache na GUI, abra **Configurações**, vá até a aba **Geral** e clique em **Limpar Cache de Análise**. Na CLI, `threatdeflect config reset` remove o cache junto com as chaves salvas, as configurações e o log.
