# Contribuição

## Como contribuir

1. Faca um fork do repositório
2. Crie uma branch: `git checkout -b feature/nova-feature`
3. Commit: `git commit -m "feat: add nova feature"`
4. Push: `git push origin feature/nova-feature`
5. Abra um Pull Request

---

## Padrões de commit

Usamos [Conventional Commits](https://www.conventionalcommits.org/) em inglês:

| Prefixo | Uso |
|---------|-----|
| `feat:` | Nova funcionalidade |
| `fix:` | Correção de bug |
| `docs:` | Alteração na documentação |
| `refactor:` | Refatoracao sem mudança de comportamento |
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

```bash
git clone https://github.com/DevGreick/ThreatDeflect.git
cd ThreatDeflect

# Setup com uv
uv sync
uv run threatdeflect --help
uv run threatdeflect-gui

# Rust engine (opcional)
pip install maturin
maturin develop --release
```

---

## Estrutura do projeto

```
threatdeflect/
  cli/main.py              # CLI (Typer)
  ui/main_gui.py           # GUI (PySide6)
  core/engine.py           # Analysis engine
  core/repository_analyzer.py  # Analisador de repositorios
  core/rules.yaml          # Regras de deteccao
  api/api_client.py        # Cliente de APIs
  utils/utils.py           # Utilidades
rust_core/
  src/lib.rs               # Rust engine (PyO3)
  Cargo.toml               # Config Rust
```

---

## Licença

Ao submeter um Pull Request, você concorda que suas contribuições serão licenciadas sob a mesma licença **GPLv3** do projeto.
