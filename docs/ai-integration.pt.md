# IA Local (Ollama)

O ThreatDeflect integra com o [Ollama](https://ollama.com) para gerar resumos executivos e análises de risco usando modelos de IA rodando localmente na sua máquina.

!!! tip "Privacidade total"
    Nenhum dado é enviado para serviços de nuvem. Tudo roda na sua máquina.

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

Cada pedido solicita ao Ollama uma janela de contexto de 8.192 tokens, para que o prompt inteiro caiba. Isso usa mais memória que o contexto padrão do Ollama; em máquina com pouca RAM, prefira os modelos menores.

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

O resumo é mostrado no terminal. Em `repo`, o mesmo modelo também escreve a aba "Resumo Executivo" do relatório Excel; em `ioc` e `file`, o relatório não leva o resumo.

O nome do modelo pode vir sem tag: `llama3` significa `llama3:latest`. Quando o resumo não pode ser gerado, o comando mostra o motivo, lista os modelos instalados e termina com código 1 depois de gravar o relatório. Veja [Resumo por IA](cli-reference.md#resumo-por-ia).

---

## Usando na GUI

1. Faça uma análise (IOC, Repositório ou Arquivo)
2. Selecione o modelo na lista **Modelo IA** na parte inferior
3. Clique em **Gerar Resumo em Texto** ou **Gerar Resumo em PDF**

---

## Configuração do endpoint

O ThreatDeflect não tem endpoint configurado até você definir um. O Ollama atende em `http://localhost:11434/api/generate` por padrão, então configure uma vez:

=== "CLI"

    ```bash
    threatdeflect config set-ollama http://localhost:11434/api/generate
    ```

=== "GUI"

    1. Abra **Configurações**
    2. Vá na aba **Ollama**
    3. Preencha o endpoint
    4. Clique em **Testar Conexão** para verificar

O endpoint precisa estar na sua própria máquina: só `localhost`, `127.0.0.1` e `::1` são aceitos, e o `config set-ollama` recusa qualquer outro host. Se o seu Ollama atende em outra porta, troque só a porta. As requisições ao endpoint local não passam pelo proxy definido em `HTTP_PROXY` ou `HTTPS_PROXY` e não seguem redirecionamentos.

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

### "O Ollama recusou o pedido"

Quando o próprio Ollama informa um erro, como um modelo que não cabe na memória, nenhum resumo é gerado. A CLI mostra `Resumo de IA não gerado: o Ollama recusou o pedido. Motivo:` seguido da mensagem do Ollama e termina com código de saída 1, e o relatório fica com o resumo padrão. A GUI mostra o mesmo motivo no lugar do resumo. Corrija a causa indicada na mensagem e peça o resumo de novo.

### Ollama não está rodando

```bash
ollama serve
```

Ou inicie o serviço:

```bash
sudo systemctl start ollama
```
