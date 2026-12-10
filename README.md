<div align="center">
    <img src="https://github.com/DevGreick/ThreatDeflect/blob/main/threatdeflect-logo.png" alt="ThreatDeflect Logo" width="150"/>
    <h1>ThreatDeflect</h1>
    <h3>Análise de ameaças e varredura de segredos</h3>
</div>

<div align="center">

<a href="https://github.com/DevGreick/ThreatDeflect/releases/latest"><strong>📥 Baixar »</strong></a>&nbsp;&nbsp;|&nbsp;&nbsp;<a href="https://devgreick.github.io/ThreatDeflect/docs/"><strong>Começar »</strong></a>

⭐ Dê uma estrela se te ajudou!

**Português** | [English](README.en.md)

</div>

<div align="center">
<a href="https://github.com/DevGreick/ThreatDeflect/releases/latest"><img src="https://img.shields.io/github/v/release/DevGreick/ThreatDeflect?label=vers%C3%A3o" alt="Versão"></a>
<a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.11+-blue.svg" alt="Python 3.11+"></a>
<a href="https://github.com/DevGreick/ThreatDeflect/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-blue.svg?logo=gnu" alt="Licença GPLv3"></a>
<a href="https://crates.io/crates/threatdeflect-core"><img src="https://img.shields.io/crates/v/threatdeflect-core.svg?logo=rust&label=crates.io" alt="Crates.io"></a>
</div>

<br>
<div align="center">
<img src="https://github.com/DevGreick/ThreatDeflect/blob/main/demo.gif" alt="ThreatDeflect varrendo um repositório: achados por severidade, com a evidência mascarada" width="900"/>
</div>

## O que ele faz por você

Basta uma chave esquecida num commit para alguém entrar. O ThreatDeflect acha o que vazou antes de quem não devia e mostra só o que merece sua atenção.

- **Acha o que vazou:** chaves de API, tokens e senhas em repositórios do GitHub, do GitLab e em pastas locais, além de código suspeito, como hook perigoso no npm.
- **Sem enxurrada de alarme falso:** cada achado ganha uma nota de confiança, e o duvidoso vai para revisão em vez de virar alerta.
- **Relatório seguro para circular:** a evidência sai mascarada, sem expor o segredo de novo.
- **Investiga IPs, URLs, hashes e arquivos** no VirusTotal, AbuseIPDB, Shodan e outras fontes, num relatório só.
- **Barra o vazamento no CI:** quebra o pipeline e leva os achados para o GitHub Code Scanning.
- **IA que fica com você:** o resumo executivo sai do Ollama, na sua máquina.

## 🚀 Faça a instalação em 3 passos

**1️⃣ Baixe.** Pegue o `ThreatDeflect-GUI` do seu sistema em [Releases](https://github.com/DevGreick/ThreatDeflect/releases/latest). Não precisa de Python.

**2️⃣ Abra.** Dois cliques e pronto. Se o sistema bloquear na primeira vez, [veja como liberar](https://devgreick.github.io/ThreatDeflect/docs/installation/#executaveis-recomendado).

**3️⃣ Analise.** Escolha uma pasta ou cole o link de um repositório, clique em analisar e veja o que está vazando. Para IPs, URLs e arquivos, salve sua [chave grátis do VirusTotal](https://devgreick.github.io/ThreatDeflect/docs/api-configuration/#como-obter-as-chaves) em **Configurações**.

Tem Python 3.11+ e Rust? Instale com `uv tool install git+https://github.com/DevGreick/ThreatDeflect` e abra com `threatdeflect-gui`.

## Uso

```bash
threatdeflect repo .
threatdeflect ioc 8.8.8.8
threatdeflect file suspeito.exe
```

## Configuração e guias

- [Chaves de API](https://devgreick.github.io/ThreatDeflect/docs/api-configuration/): VirusTotal, GitHub, GitLab e as outras fontes.
- [Modo paranoico](https://devgreick.github.io/ThreatDeflect/docs/gui-guide/#modo-paranoico): como a nota de confiança decide o que vira achado.
- [Uso no CI](https://devgreick.github.io/ThreatDeflect/docs/cli-reference/#uso-no-ci): barre o vazamento no GitHub Actions.
- [IA local](https://devgreick.github.io/ThreatDeflect/docs/ai-integration/): resumo executivo com Ollama, sem nada sair da sua máquina.
- [Ver as configurações](https://devgreick.github.io/ThreatDeflect/docs/cli-reference/#threatdeflect-config): `threatdeflect config show`.
- [Manual da GUI](https://devgreick.github.io/ThreatDeflect/docs/gui-guide/) e [referência da CLI](https://devgreick.github.io/ThreatDeflect/docs/cli-reference/): tudo o que cada tela e cada comando fazem.
- [Crate Rust](https://devgreick.github.io/ThreatDeflect/docs/rust-engine/#usando-como-crate-rust-independente-do-python): o engine de detecção no seu projeto Rust.
- [Outras formas de instalar](https://devgreick.github.io/ThreatDeflect/docs/installation/) e [desinstalação](https://devgreick.github.io/ThreatDeflect/docs/installation/#desinstalacao).

## Licença

GPLv3. Veja [LICENSE](LICENSE).

<div align="center">
<a href="https://buymeacoffee.com/devgreick" target="_blank">
<img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me a Coffee" width="200">
</a>
</div>
