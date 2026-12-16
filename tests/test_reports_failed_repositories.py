from pathlib import Path
from typing import Any, Dict, List

import pytest

from test_reports_pdf_sections import _story_text
from test_reports_robustness import _rows
from threatdeflect.core import engine
from threatdeflect.core.report_generator import ReportGenerator

CLEAN_URL = "https://github.com/org/clean"
EMPTY_URL = "https://github.com/org/empty"
CRASHED_URL = "https://github.com/org/crashed"
DENIED_URL = "https://github.com/org/denied"
EMPTY_REASON = "Repositório vazio ou inacessível."
CRASH_REASON = "Falha inesperada na análise (TypeError)"
NOT_ANALYSED = "Não analisado"
NO_FINDINGS = "Nenhum achado"

CLEAN: Dict[str, Any] = {
    "url": CLEAN_URL, "risk_score": 0, "findings": [], "review": [], "notes": [],
    "stats": {"files_listed": 3, "files_inspected": 3, "files_failed": 0, "files_ignored": 0},
}
EMPTY: Dict[str, Any] = {
    "url": EMPTY_URL, "risk_score": 0, "findings": [], "review": [], "notes": [EMPTY_REASON], "error": EMPTY_REASON,
}
DENIED: Dict[str, Any] = {
    "url": DENIED_URL, "risk_score": 0, "review": [], "notes": [], "error": "HTTP 403",
    "findings": [
        {"severity": "INFO", "description": "Erro ao listar o repositório: HTTP 403", "file": DENIED_URL, "type": "Scan Error"}
    ],
}


def _repositories() -> List[Dict[str, Any]]:
    return [CLEAN, EMPTY, engine._failed_repository(CRASHED_URL, CRASH_REASON), DENIED]


def _by_repository(rows: List[List[Any]]) -> Dict[str, List[Any]]:
    return {row[0]: row for row in rows[1:]}


def test_workbook_summary_does_not_give_a_risk_score_to_a_repository_it_did_not_analyse(tmp_path: Path) -> None:
    output = tmp_path / "report.xlsx"
    ReportGenerator(repo_results=_repositories()).generate_excel(str(output))
    rows = _by_repository(_rows(output, "Repo - Resumo"))

    assert rows[CLEAN_URL][1] == "0/100"
    assert rows[CLEAN_URL][2:6] == [0, 0, 0, 0]
    for url, reason in ((EMPTY_URL, EMPTY_REASON), (CRASHED_URL, CRASH_REASON), (DENIED_URL, "HTTP 403")):
        assert rows[url][1] == NOT_ANALYSED
        assert rows[url][2:7] == ["-"] * 5
        assert reason in rows[url][9]


def test_workbook_findings_sheet_does_not_call_a_failed_repository_clean(tmp_path: Path) -> None:
    output = tmp_path / "report.xlsx"
    ReportGenerator(repo_results=_repositories()).generate_excel(str(output))
    rows = _by_repository(_rows(output, "Repo - Achados"))

    assert rows[CLEAN_URL][1] == NO_FINDINGS
    assert rows[EMPTY_URL][1] == NOT_ANALYSED
    assert EMPTY_REASON in rows[EMPTY_URL][7]
    assert rows[CRASHED_URL][1] == NOT_ANALYSED
    assert CRASH_REASON in rows[CRASHED_URL][7]
    assert rows[DENIED_URL][3] == "Scan Error"


def test_pdf_does_not_call_a_failed_repository_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    clean = _story_text(monkeypatch, ReportGenerator(repo_results=[CLEAN]))
    failed = _story_text(monkeypatch, ReportGenerator(repo_results=_repositories()[1:]))

    assert NO_FINDINGS in clean and "0/100" in clean and NOT_ANALYSED not in clean
    assert NO_FINDINGS not in failed
    assert "0/100" not in failed
    assert f"{NOT_ANALYSED}: {EMPTY_REASON}" in failed
    assert f"{NOT_ANALYSED}: {CRASH_REASON}" in failed
    assert "HTTP 403" in failed


def test_pdf_counts_neither_scan_errors_nor_failed_repositories_as_results(monkeypatch: pytest.MonkeyPatch) -> None:
    text = _story_text(monkeypatch, ReportGenerator(repo_results=_repositories()))

    assert "0 (0 críticos)" in text
    assert "Repositórios não analisados:" in text
    assert "3 de 4" in text


def test_pdf_with_failed_repositories_is_written(tmp_path: Path) -> None:
    output = tmp_path / "report.pdf"

    ReportGenerator(repo_results=_repositories()).generate_pdf_summary(str(output), "Resumo")

    assert output.stat().st_size > 0


PARTIAL_URL = "https://github.com/org/partial"
DOWNLOAD_NOTE = "2 arquivos não puderam ser baixados e ficaram fora da análise: src/a.py, src/b.py."
LISTING_NOTE = "Listagem incompleta: só 5000 arquivos de 9000 foram listados pelo provedor. O restante ficou fora da análise."
PARTIAL: Dict[str, Any] = {
    "url": PARTIAL_URL, "risk_score": 10, "review": [], "notes": [DOWNLOAD_NOTE, LISTING_NOTE],
    "findings": [{"severity": "LOW", "type": "Generic API Key", "description": "Possível chave", "file": "config.py"}],
    "stats": {"files_listed": 5000, "files_inspected": 4998, "files_failed": 2, "files_ignored": 0},
}


def test_pdf_lists_the_notes_of_each_repository(monkeypatch: pytest.MonkeyPatch) -> None:
    text = _story_text(monkeypatch, ReportGenerator(repo_results=[CLEAN, PARTIAL, EMPTY, DENIED]))

    assert "Observações da Análise" in text
    assert DOWNLOAD_NOTE in text
    assert LISTING_NOTE in text
    assert EMPTY_REASON in text
    assert f"{NOT_ANALYSED}: HTTP 403" in text


def test_pdf_without_notes_has_no_notes_section(monkeypatch: pytest.MonkeyPatch) -> None:
    text = _story_text(monkeypatch, ReportGenerator(repo_results=[CLEAN]))

    assert "Observações da Análise" not in text


def test_pdf_with_notes_is_written(tmp_path: Path) -> None:
    output = tmp_path / "report.pdf"
    long_note = "Arquivos ignorados: " + ", ".join(f"pasta/arquivo_{index}.bin" for index in range(400)) + "."
    noisy = dict(PARTIAL, notes=[DOWNLOAD_NOTE, long_note, "<b>&amp; nota com marcação"])

    ReportGenerator(repo_results=[noisy]).generate_pdf_summary(str(output), "Resumo")

    assert output.stat().st_size > 0
