# Rust Engine

O ThreatDeflect possui um hybrid engine em Rust compilado via **Maturin/PyO3** que oferece performance nativa para as operações mais pesadas da análise.

O engine é publicado como crate independente no crates.io: [**threatdeflect-core**](https://crates.io/crates/threatdeflect-core)

---

## O que o Rust engine faz

| Função | Descrição |
|--------|-----------|
| Detecção de segredos | Compila e executa todas as regras regex do rules.yaml |
| Validação estrutural | Confere checksums de tokens e a estrutura de JWTs, e descarta chaves de exemplo publicadas |
| Confidence scoring | Pontua cada achado pela regra, pelo resultado da validação e pelo contexto do arquivo; placeholders são descartados |
| Cálculo de entropia | Identifica strings de alta entropia (possíveis segredos) |
| Análise de contexto | Valida se comandos suspeitos estão em contexto seguro (comentários, docs) |
| Detecção de Base64 | Encontra IOCs ofuscados em Base64 |
| Extração de URLs | Identifica URLs diretas em código-fonte |
| Paste Service C2 | Detecta URLs de serviços de paste usados como C2/staging |
| Listagem de arquivos | Lista os arquivos de uma pasta local, respeitando arquivos de ignore e pulando binários |

---

## Usando como crate Rust (independente do Python)

Adicione a crate ao seu projeto:

```bash
cargo add threatdeflect-core
```

O crates.io pode estar atrás deste repositório. Para compilar com o engine exato de uma versão do ThreatDeflect, use uma dependência git presa à tag da versão:

```toml
[dependencies]
threatdeflect-core = { git = "https://github.com/DevGreick/ThreatDeflect", tag = "v3.5.2" }
```

```rust
use threatdeflect_core::SecretAnalyzer;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rules = vec![
        ("AWS Key".to_string(), r"AKIA[0-9A-Z]{16}".to_string()),
        ("GitHub Token".to_string(), r"ghp_[a-zA-Z0-9]{36}".to_string()),
    ];

    let suspicious = vec![
        ("Reverse Shell".to_string(), r"bash\s+-i\s+>&\s+/dev/tcp".to_string()),
    ];

    let analyzer = SecretAnalyzer::new(rules, suspicious)?;
    let result = analyzer.analyze_content(
        concat!("aws_key = \"AKIA", "Z7QM4KXV2HJD5NPR\""),
        "src/config.py",
        "config.py",
    );

    for finding in &result.findings {
        println!(
            "[{:.0}%] {} in {} ({})",
            finding.confidence * 100.0,
            finding.finding_type,
            finding.file,
            finding.file_context.as_str(),
        );
    }

    Ok(())
}
```

```
[90%] AWS Key in src/config.py (Production)
```

A chave do exemplo é montada com `concat!` para que esta página não carregue uma string com cara de credencial real. Chaves de exemplo publicadas na documentação dos fornecedores são reconhecidas pelo engine e não geram achado.

Documentação completa da crate: [docs.rs/threatdeflect-core](https://docs.rs/threatdeflect-core)

---

## O Rust engine é obrigatório

O pacote Python não funciona sem o módulo `threatdeflect_rs`, e não existe alternativa em Python. Se o módulo estiver ausente, a importação de `threatdeflect.core.repository_analyzer` lança `ImportError` e nem a CLI nem a GUI iniciam.

Os executáveis publicados já incluem o engine. Para rodar a partir do código-fonte, compile como descrito abaixo.

---

## Compilando para Python

### Requisitos

- Rust 1.88 ou mais recente (instale via [rustup.rs](https://rustup.rs))
- Maturin (`uv tool install maturin`)
- Python 3.11+ em ambiente virtual

### Compilação

```bash
source .venv/bin/activate
maturin develop --release
```

O comando `maturin develop --release` compila o módulo Rust e instala diretamente no ambiente virtual ativo.

!!! warning "Ambiente virtual obrigatório"
    O `maturin develop` exige um virtualenv ativo. Não funciona com o Python do sistema.

### Verificando a instalação

```python
python -c "import threatdeflect_rs; print('Rust engine disponível')"
```

---

## Arquitetura

```
threatdeflect-core/          Crate pura (publicada no crates.io)
  src/
    lib.rs                   Re-exports públicos
    analyzer.rs              SecretAnalyzer: orquestra detecção e pontuação
    commands.rs              Leitura de comandos de shell para detectar download seguido de execução
    confidence.rs            Entropia de Shannon, confiança base por regra
    context.rs               Classificação de arquivo, comentários, filtro de IOCs
    heuristics.rs            Checagens de placeholder, identificador e aleatoriedade
    validators.rs            Validação estrutural (checksums, JWT, valores públicos de exemplo)
    walker.rs                Listagem de arquivos que respeita arquivos de ignore
    types.rs                 Finding, Ioc, AnalysisResult (com zeroize)
    error.rs                 AnalyzerError (thiserror)

rust_core/                   Wrapper PyO3
  src/
    lib.rs                   Converte tipos Rust -> PyDict/PyList
```

A classe `RustAnalyzer` é exposta para Python via PyO3 e disponibiliza o método principal `process_file_content()` que recebe o conteúdo de um arquivo e retorna todos os achados (segredos, comandos suspeitos, IOCs, etc.).

O módulo também exporta cinco funções usadas pelo lado Python: `list_files`, `walk_files` (a mesma listagem, mais os arquivos deixados de fora pelo tamanho e as pastas de dependências que foram puladas), `is_trusted_installer`, `is_secret_like` e `file_context`.

---

## Segurança de memória

| Recurso | Implementação |
|---------|---------------|
| Limpeza de secrets | `zeroize` no `Drop` de `Finding` e `Ioc` |
| Parsing seguro | `serde(deny_unknown_fields)` em `Finding`, `Ioc` e `AnalysisResult` |
| Error handling | `thiserror` com `Result`, zero `.unwrap()` em runtime |
| Unsafe | Zero blocos `unsafe` |

---

## Dependências Rust

| Crate | Versão | Uso |
|-------|--------|-----|
| `regex` | 1.11 | Compilação e execução de patterns |
| `base64` | 0.22 | Decodificação de payloads Base64 |
| `url` | 2.5 | Parsing e validação de URLs |
| `serde` | 1.0 | Serialização/desserialização dos tipos de resultado |
| `serde_json` | 1.0 | Leitura de JSON durante a validação estrutural |
| `thiserror` | 2 | Erros tipados |
| `zeroize` | 1.8 | Limpeza segura de memória sensível |
| `ignore` | 0.4 | Varredura de diretórios que respeita arquivos de ignore |
| `pyo3` | 0.29 | Bridge Python/Rust (apenas no wrapper) |
