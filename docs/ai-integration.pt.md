# IA Local (Ollama)

O ThreatDeflect integra com o [Ollama](https://ollama.com) para gerar resumos executivos e análises de risco usando modelos de IA rodando localmente na sua máquina.

!!! tip "Privacidade total"
    Nenhum dado e enviado para serviços de nuvem. Tudo roda na sua máquina.

---

## Instalação do Ollama

=== "Windows"

    Baixe o instalador em [ollama.com](https://ollama.com)

=== "macOS"

    ```bash
    brew install --cask ollama
    ```

=== "Linux"

    ```bash
    curl -fsSL https://ollama.com/install.sh | sh
    ```

### Verificando a instalação

```bash
ollama --version
```

### Baixando um modelo

```bash
ollama pull llama3
```

---

## Modelos recomendados

| Modelo | Tamanho | Uso recomendado |
|--------|---------|-----------------|
| `llama3:8b` | ~4.7 GB | Uso geral, boa relação velocidade/qualidade |
| `gpt-oss:20b` | ~12 GB | Resumos mais detalhados, requer mais RAM |
| `mistral` | ~4.1 GB | Rápido, bom para máquinas com menos recursos |
| `llama3:70b` | ~40 GB | Melhor qualidade, requer GPU potente |

---

## Usando no CLI

Adicione a flag `--ai` seguida do nome do modelo:

```bash
# Analise de IOCs com resumo por IA
threatdeflect ioc 8.8.8.8 185.172.128.150 --ai llama3

# Analise de repositorio com IA
threatdeflect repo https://github.com/org/repo --ai gpt-oss:20b

# Analise de arquivos com IA
threatdeflect file suspicious.exe --ai mistral
```

O resumo e incluído automaticamente no relatório Excel gerado.

---

## Usando na GUI

1. Realize uma analise (IOC, Repositório ou Arquivo)
2. Selecione o modelo na lista **Modelo IA** na parte inferior
3. Clique em **Gerar Resumo em Texto** ou **Gerar Resumo em PDF**

---

## Configuração do endpoint

Por padrão, o Ollama roda em `http://localhost:11434/api/generate`.

Para alterar:

=== "CLI"

    ```bash
    threatdeflect config set-ollama http://seu-servidor:11434/api/generate
    ```

=== "GUI"

    1. Abra **Configurações**
    2. Va na aba **Ollama**
    3. Altere o endpoint
    4. Clique em **Testar Conexão** para verificar

---

## Solução de problemas

### "A IA não retornou uma resposta"

Verifique se o modelo esta respondendo:

```bash
curl http://localhost:11434/api/generate -d '{"model":"llama3:8b","prompt":"test","stream":false}' | jq .response
```

Se retornar `null`, o modelo pode estar corrompido:

```bash
ollama rm llama3:8b
ollama pull llama3:8b
```

### Ollama não esta rodando

```bash
ollama serve
```

Ou inicie o serviço:

```bash
sudo systemctl start ollama
```
