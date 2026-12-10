# ThreatDeflect

Varre repositórios, pastas locais, IPs, URLs e arquivos atrás de segredos vazados, código malicioso e indicadores de ameaça. Cada achado sai com uma nota de confiança, para o relatório trazer vazamento de verdade, não ruído.

## Comece em três passos

1. Baixe o executável do seu sistema na página de [Releases](https://github.com/DevGreick/ThreatDeflect/releases/latest). As instruções de cada plataforma estão em [Instalação](installation.md).
2. Abra o programa e informe a chave do **VirusTotal** na tela de boas-vindas ou em **Configurações**.
3. Escolha a aba da análise e rode. A varredura de pasta local não precisa de chave de API.

Prefere o terminal? Com Python 3.11+ e [Rust](https://rustup.rs) instalados:

```bash
uv tool install git+https://github.com/DevGreick/ThreatDeflect
threatdeflect repo .
```

## Três módulos

| Módulo | O que faz | Fontes e regras |
|---|---|---|
| **Repositórios** | Varre repositórios GitHub e GitLab e pastas locais | 61 regras: segredos, dependências maliciosas, IOCs e padrões suspeitos |
| **IOCs** | Consulta IPs e URLs em lote | VirusTotal, AbuseIPDB, Shodan e URLHaus |
| **Arquivos** | Reputação por hash SHA256 | VirusTotal e MalwareBazaar |

## A nota de confiança

| Nota | Destino |
|---|---|
| 0,60 ou mais | Vira achado: entra no relatório, no SARIF e no `--fail-on` |
| De 0,30 a 0,60 | Fica em revisão: aba "Repo - Revisão" do Excel e contador **EM REVISÃO** na GUI |
| Abaixo de 0,30 | É descartado |

O modo paranoico trata a faixa de revisão como achado e desconsidera as exclusões do próprio repositório. Na CLI, é o `--paranoid` (veja [Confiança dos achados](cli-reference.md#confianca-dos-achados)); na GUI, a caixa [Modo paranoico](gui-guide.md#modo-paranoico).

## Destaques

- **GUI e CLI**: a mesma análise na interface gráfica ou no terminal.
- **Engine em Rust**: a detecção de segredos roda em código nativo, ligado ao Python via PyO3.
- **Pronto para CI**: `--fail-on` barra o pipeline e `--sarif` gera o arquivo para o GitHub Code Scanning. O exemplo completo está em [Uso no CI](cli-reference.md#uso-no-ci).
- **IA local**: resumo executivo com Ollama, sem mandar dados para a nuvem.
- **Só lê, nunca executa**: nada do repositório analisado é executado, e o modo offline não manda dependências nem URLs para serviços externos. Veja [Código de terceiros](cli-reference.md#codigo-de-terceiros).
- **Relatórios**: Excel e PDF.
- **Chaves protegidas**: ficam no keyring do sistema. Arquivos nunca são enviados, só o hash.
- **Bilíngue**: português e inglês, na CLI e na GUI.
