from pathlib import Path
from typing import Any, Dict, List

import pytest
from reportlab.platypus import Paragraph, Table

from threatdeflect.core import report_generator
from threatdeflect.core.report_generator import ReportGenerator

IP: Dict[str, Any] = {"203.0.113.9": {"virustotal": {"data": {"attributes": {"last_analysis_stats": {"malicious": 4}, "as_owner": "Example Net"}}}}}
URL: Dict[str, Any] = {"https://a.example/x": {"urlhaus": {"query_status": "ok", "url_status": "online"}}}
FILE: Dict[str, Any] = {"a" * 64: {"filename": "sample.bin", "malwarebazaar": {"query_status": "ok", "data": [{"signature": "Emotet"}]}}}
REPO: List[Dict[str, Any]] = [
    {"url": "https://github.com/test/repo", "risk_score": 75, "findings": [{"severity": "HIGH", "type": "Generic API Key", "description": "Possível chave", "file": "config.py"}]}
]


def _story_text(monkeypatch: pytest.MonkeyPatch, generator: ReportGenerator) -> str:
    captured: List[Any] = []

    def capture(self: Any, flowables: List[Any], **kwargs: Any) -> None:
        captured.extend(flowables)

    monkeypatch.setattr(report_generator.SimpleDocTemplate, "build", capture)
    generator.generate_pdf_summary("unused.pdf", "Resumo")
    parts: List[str] = []
    for item in captured:
        if isinstance(item, Paragraph):
            parts.append(item.getPlainText())
        elif isinstance(item, Table):
            parts.extend(cell.getPlainText() for row in item._cellvalues for cell in row if isinstance(cell, Paragraph))
    return "\n".join(parts)


def test_pdf_keeps_ioc_tables_next_to_repository_results(monkeypatch: pytest.MonkeyPatch) -> None:
    text = _story_text(monkeypatch, ReportGenerator(ip_results=IP, url_results=URL, file_results=FILE, repo_results=REPO))
    for expected in (
        "Achados de Segurança por Repositório", "config.py",
        "IPs Analisados", "203[.]0[.]113[.]9", "Example Net",
        "URLs Analisadas", "hxxps://a[.]example/x",
        "Arquivos Analisados", "sample[.]bin", "Emotet",
    ):
        assert expected in text
    assert "Repositórios, IOCs / Arquivos" in text


def test_pdf_with_only_repositories_has_no_ioc_tables(monkeypatch: pytest.MonkeyPatch) -> None:
    text = _story_text(monkeypatch, ReportGenerator(repo_results=REPO))
    assert "Achados de Segurança por Repositório" in text
    assert "IPs Analisados" not in text and "URLs Analisadas" not in text and "Arquivos Analisados" not in text
    assert "Repositórios" in text and "IOCs / Arquivos" not in text


def test_pdf_with_only_iocs_has_no_repository_table(monkeypatch: pytest.MonkeyPatch) -> None:
    text = _story_text(monkeypatch, ReportGenerator(ip_results=IP))
    assert "IPs Analisados" in text and "IOCs / Arquivos" in text
    assert "Achados de Segurança por Repositório" not in text


def test_combined_pdf_is_written(tmp_path: Path) -> None:
    output = tmp_path / "combined.pdf"
    ReportGenerator(ip_results=IP, url_results=URL, file_results=FILE, repo_results=REPO).generate_pdf_summary(str(output), "Resumo")
    assert output.read_bytes().startswith(b"%PDF")
