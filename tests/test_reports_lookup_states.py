from pathlib import Path
from typing import Any, Dict, List

import pytest

from test_reports_pdf_sections import _story_text
from test_reports_robustness import _rows
from threatdeflect.core import prompt_builder
from threatdeflect.core.report_generator import ReportGenerator

UNKNOWN_TO_VT: Dict[str, Any] = {"error": "Not Found"}
UNKNOWN_IP_TO_VT: Dict[str, Any] = {"error": "Not Found", "data": {"attributes": {"stats": {"malicious": 0}}}}
LABEL = "Não encontrado"
URL = "https://unknown.example/x"
FILE_HASH = "ab" * 32


def _workbook_rows(tmp_path: Path, sheet: str, **results: Any) -> List[List[Any]]:
    output = tmp_path / "report.xlsx"
    ReportGenerator(**results).generate_excel(str(output))
    return _rows(output, sheet)


def _repository(reputation: Any) -> Dict[str, Any]:
    ioc: Dict[str, Any] = {"ioc": URL, "source_file": "app.py"}
    if reputation is not None:
        ioc["reputation"] = reputation
    return {"url": "https://github.com/org/app", "risk_score": 0, "findings": [], "extracted_iocs": [ioc]}


@pytest.mark.parametrize(
    ("virustotal", "expected"),
    [(UNKNOWN_TO_VT, LABEL), (None, "Falha"), ({"error": "Client Error 403"}, "Falha")],
)
def test_url_sheet_tells_an_unknown_url_from_a_failed_lookup(tmp_path: Path, virustotal: Any, expected: str) -> None:
    rows = _workbook_rows(tmp_path, "Relatório de URLs", url_results={URL: {"virustotal": virustotal}})

    assert rows[1][2] == expected


@pytest.mark.parametrize(
    ("virustotal", "expected"),
    [(UNKNOWN_IP_TO_VT, LABEL), (None, "Falha"), ({"error": "Client Error 403"}, "Falha")],
)
def test_ip_sheet_tells_an_unknown_ip_from_a_failed_lookup(tmp_path: Path, virustotal: Any, expected: str) -> None:
    rows = _workbook_rows(tmp_path, "Relatório de IPs", ip_results={"203.0.113.9": {"virustotal": virustotal}})

    assert rows[1][3] == expected


@pytest.mark.parametrize(
    ("reputation", "expected"),
    [
        ({"virustotal": UNKNOWN_TO_VT}, LABEL),
        ({"virustotal": {"error": "Ignorado (Limite de Performance)"}}, "N/A"),
        (None, "N/A"),
        ({"virustotal": {"data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}}}, 0),
    ],
)
def test_extracted_ioc_sheet_tells_an_unknown_url_from_zero_detections(
    tmp_path: Path, reputation: Any, expected: Any
) -> None:
    rows = _workbook_rows(tmp_path, "Repo - IOCs Extraídos", repo_results=[_repository(reputation)])

    assert rows[1][3] == expected


def test_pdf_tables_show_unknown_targets_as_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    unknown_url = _story_text(monkeypatch, ReportGenerator(url_results={URL: {"virustotal": UNKNOWN_TO_VT}}))
    unknown_file = _story_text(
        monkeypatch, ReportGenerator(file_results={FILE_HASH: {"filename": "a.bin", "virustotal": UNKNOWN_TO_VT}})
    )
    unknown_ip = _story_text(monkeypatch, ReportGenerator(ip_results={"203.0.113.9": {"virustotal": UNKNOWN_IP_TO_VT}}))
    failed_url = _story_text(monkeypatch, ReportGenerator(url_results={URL: {"virustotal": None}}))

    assert LABEL in unknown_url
    assert LABEL in unknown_file
    assert LABEL in unknown_ip
    assert LABEL not in failed_url


def test_pdf_with_unknown_targets_is_written(tmp_path: Path) -> None:
    output = tmp_path / "report.pdf"
    generator = ReportGenerator(
        ip_results={"203.0.113.9": {"virustotal": UNKNOWN_IP_TO_VT}},
        url_results={URL: {"virustotal": UNKNOWN_TO_VT}},
        file_results={FILE_HASH: {"filename": "a.bin", "virustotal": UNKNOWN_TO_VT}},
    )

    generator.generate_pdf_summary(str(output), "Resumo")

    assert output.stat().st_size > 0


def test_prompt_does_not_present_an_unknown_target_as_zero_detections(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(prompt_builder, "_get_lang", lambda: "pt_br")
    data: Dict[str, Any] = {
        "repositories": [_repository({"virustotal": UNKNOWN_TO_VT}), _repository(None)],
        "urls": {URL: {"virustotal": UNKNOWN_TO_VT}},
        "files": {FILE_HASH: {"filename": "a.bin", "virustotal": UNKNOWN_TO_VT}},
    }

    prompt = prompt_builder.build_dossier_prompt(data)
    lines = [line for line in prompt.splitlines() if "VT:" in line]

    assert len(lines) == 4
    assert not any("VT: 0" in line for line in lines)
    assert sum(prompt_builder.VT_UNKNOWN in line for line in lines) == 3
    assert sum("VT: N/A" in line for line in lines) == 1
