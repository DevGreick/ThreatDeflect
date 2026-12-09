<div align="center" class="td-hero">
  <img src="https://raw.githubusercontent.com/DevGreick/ThreatDeflect/main/threatdeflect-logo.png" alt="ThreatDeflect Logo" width="150" class="td-logo-main"/>
  <h1 class="td-title-animated">ThreatDeflect</h1>
</div>

<div align="center" markdown>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.11+-blue.svg" alt="Python"></a>
  <a href="https://github.com/DevGreick/ThreatDeflect/blob/master/LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-blue.svg?logo=gnu" alt="License"></a>
  <img src="https://img.shields.io/badge/status-active-success.svg" alt="Status">
  <a href="https://doc.qt.io/qtforpython/"><img src="https://img.shields.io/badge/GUI-PySide6-purple.svg" alt="GUI"></a>
  <img src="https://img.shields.io/badge/engine-Rust+Python-orange.svg?logo=rust" alt="Engine">
</div>

<p align="center" class="td-tagline"><strong>Ferramenta de análise de ameaças com engine híbrido Python + Rust que automatiza a consulta de IOCs, repositórios e arquivos em várias fontes, gera relatórios e cria resumos com IA local.</strong></p>

<div align="center">
  <img src="https://raw.githubusercontent.com/DevGreick/ThreatDeflect/main/Abertura.png" alt="Screenshot" width="700"/>
</div>

---

## Comece em 30 segundos

**1.** Baixe o executável para o seu sistema na página de [Releases](https://github.com/DevGreick/ThreatDeflect/releases)

**2.** Execute o arquivo (veja a [Instalação](installation.md) para as instruções de cada plataforma)

**3.** Informe a chave do **VirusTotal** na tela de boas-vindas ou em **Configurações** e comece a analisar

---

## O que o ThreatDeflect faz?

### Três módulos de análise

| Módulo | O que faz | Fontes consultadas |
|--------|-----------|--------------------|
| **IOCs** | Consulta em massa de IPs e URLs | VirusTotal, AbuseIPDB, Shodan, URLHaus |
| **Repositórios** | Varredura de repositórios GitHub/GitLab e de pastas locais | Segredos, dependências, IOCs, padrões suspeitos |
| **Arquivos** | Reputação por hash SHA256 | VirusTotal, MalwareBazaar |

### Destaques

- **Interface dupla**: GUI completa (PySide6) e CLI robusta (Typer/Rich)
- **Engine híbrido Rust + Python**: detecção de segredos com performance nativa via PyO3
- **Menos falso positivo**: cada achado recebe uma nota de confiança, e o que é duvidoso vai para revisão em vez de virar alerta
- **Pronto para CI**: `--fail-on` barra o pipeline e `--sarif` envia os achados ao GitHub Code Scanning
- **IA local**: resumos executivos com Ollama, sem enviar dados para a nuvem
- **Bilíngue**: português (BR) e inglês, configurável pela CLI ou pela GUI
- **Relatórios**: Excel (.xlsx) e PDF com dados detalhados
- **Segurança**: chaves no keyring do sistema operacional; arquivos nunca são enviados, só os hashes
- **61 regras de detecção**: chaves AWS, tokens GitHub, webhooks Discord, reverse shells, crypto miners e mais

---

## Navegação

| Página | Descrição |
|--------|-----------|
| [Instalação](installation.md) | Executáveis, instalação direta, uv e código-fonte |
| [Guia da GUI](gui-guide.md) | Como usar a interface gráfica |
| [Referência CLI](cli-reference.md) | Todos os comandos, com exemplos e uso no CI |
| [Rules Engine](rules-engine.md) | rules.yaml, calibragem e lista de regras |
| [Rust Engine](rust-engine.md) | Compilação e funcionamento do engine híbrido |
| [APIs](api-configuration.md) | Como configurar VirusTotal, Shodan e as demais |
| [IA Local](ai-integration.md) | Setup do Ollama e modelos recomendados |
| [Contribuição](contributing.md) | Como contribuir com o projeto |
| [Changelog](changelog.md) | Histórico de versões |
