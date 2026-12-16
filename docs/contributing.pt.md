# Contribuição

## Como contribuir

1. Faça um fork do repositório
2. Crie uma branch a partir da `dev`: `git checkout -b feature/nova-feature dev`
3. Commit: `git commit -m "feat: add new feature"`
4. Push: `git push origin feature/nova-feature`
5. Abra um Pull Request para a branch `dev`, não para a `main`

---

## Padrões de commit

Usamos [Conventional Commits](https://www.conventionalcommits.org/) em inglês:

| Prefixo | Uso |
|---------|-----|
| `feat:` | Nova funcionalidade |
| `fix:` | Correção de bug |
| `docs:` | Alteração na documentação |
| `refactor:` | Refatoração sem mudança de comportamento |
| `test:` | Adição ou correção de testes |
| `build:` | Mudança no sistema de build ou dependências |
| `ci:` | Mudança nos arquivos de CI/CD |

Exemplos:

```
feat: add Discord webhook detection rule
fix: resolve false positive on JWT detection
docs: update CLI reference with new config commands
```

---

## Ambiente de desenvolvimento

Você precisa de Python 3.11+, Git e do toolchain estável do Rust.

```bash
git clone https://github.com/DevGreick/ThreatDeflect.git
cd ThreatDeflect
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements.dev.txt
maturin develop --release
```

O Rust engine é obrigatório: a aplicação não inicia sem ele. Rode `maturin develop --release` de novo depois de mudar qualquer coisa em `threatdeflect-core/` ou `rust_core/`.

Rode as verificações antes de abrir o Pull Request:

```bash
python -m pytest -q tests
cargo test -p threatdeflect-core
cargo clippy --workspace --all-targets -- -D warnings
```

---

## Regras de detecção

As regras ficam em `threatdeflect/core/rules.yaml`:

1. Adicione a regra em `rules` com um `id` e um `pattern`
2. Adicione o `id` da regra ao `severity_map` com `CRITICAL`, `HIGH`, `MEDIUM` ou `LOW`
3. Adicione uma linha para a regra nos dois idiomas da página [Rules Engine](rules-engine.md)
4. Adicione testes com um valor que deve ser reportado e um que não deve

Uma regra não tem outros campos, além do `kind: behavior` opcional. Um teste falha quando uma regra falta na documentação ou aparece com outra severidade.

---

## Dependências

As dependências de execução são declaradas no `requirements.txt` e, com as mesmas faixas, no `pyproject.toml`. Depois de mudar o `requirements.txt` ou o `requirements.dev.txt`, gere o lock de novo e faça o commit:

```bash
uv pip compile --universal --generate-hashes --python-version 3.12 requirements.txt requirements.dev.txt -o requirements.lock
```

O CI e os builds de release instalam só a partir do `requirements.lock`.

---

## Releases

Para mantenedores: atualize `version` no `pyproject.toml` no commit que recebe a tag. O build de release falha quando a tag `vX.Y.Z` é diferente da versão do pacote.

---

## Estrutura do projeto

```
threatdeflect/             # Aplicação Python
  cli/main.py              # CLI (Typer)
  ui/main_gui.py           # GUI (PySide6)
  core/engine.py           # Orquestração da análise
  core/repository_analyzer.py  # Analisador de repositórios
  core/rules.yaml          # Regras de detecção
  api/api_client.py        # Cliente de APIs
  utils/utils.py           # Utilidades
threatdeflect-core/        # Rust engine (crate publicado)
rust_core/                 # Bindings Python do engine (PyO3)
tests/                     # Suíte de testes Python
docs/                      # Páginas da documentação
```

---

## Licença

Ao submeter um Pull Request, você concorda que suas contribuições serão licenciadas sob a mesma licença **GPLv3** do projeto.
