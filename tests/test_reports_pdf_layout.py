from pathlib import Path
from typing import Any, Dict

import pytest

from threatdeflect.core.report_generator import ReportGenerator


def _repo(**finding: Any) -> Dict[str, Any]:
    base = {"severity": "HIGH", "type": "Generic API Key", "description": "Possível chave de API", "file": "config.py", "line": 3, "evidence": "key = ****"}
    return {"url": "https://github.com/test/repo", "risk_score": 75, "findings": [dict(base, **finding)]}


def _pdf(tmp_path: Path, generator: ReportGenerator, summary: str = "Resumo") -> Path:
    output = tmp_path / "report.pdf"
    generator.generate_pdf_summary(str(output), summary)
    assert output.read_bytes().startswith(b"%PDF")
    return output


@pytest.mark.parametrize(
    "finding",
    [
        {"file": "/".join(["d" * 240] * 6) + "/token.txt"},
        {"description": "script " + "palavra " * 600},
        {"description": "x" * 5000},
        {"evidence": "e" * 9000},
        {"type": "T" * 4000},
    ],
    ids=["deep-path", "long-description", "unbroken-word", "long-evidence", "long-type"],
)
def test_pdf_repo_table_accepts_cells_taller_than_a_page(tmp_path: Path, finding: Dict[str, Any]) -> None:
    _pdf(tmp_path, ReportGenerator(repo_results=[_repo(**finding)]))


def test_pdf_repo_table_accepts_a_very_long_repository_name(tmp_path: Path) -> None:
    repo = _repo()
    repo["url"] = "/home/user/" + "r" * 6000
    _pdf(tmp_path, ReportGenerator(repo_results=[repo]))


def test_pdf_ioc_tables_accept_cells_taller_than_a_page(tmp_path: Path) -> None:
    generator = ReportGenerator(
        ip_results={"203.0.113.9": {"virustotal": {"data": {"attributes": {"as_owner": "o" * 9000}}}}},
        url_results={"https://a.example/" + "p" * 20000: {"urlhaus": {"url_status": "s" * 4000}}},
        file_results={"a" * 64: {"filename": "f" * 9000, "malwarebazaar": {"data": [{"signature": "m" * 9000}]}}},
    )
    _pdf(tmp_path, generator)


def test_pdf_summary_table_accepts_a_cell_taller_than_a_page(tmp_path: Path) -> None:
    summary = "| Risco | Detalhe |\n|---|---|\n| HIGH | " + "texto " * 1000 + " |\n"
    _pdf(tmp_path, ReportGenerator(), summary)


def test_pdf_summary_table_accepts_more_columns_than_fit(tmp_path: Path) -> None:
    header = "| " + " | ".join(f"Coluna{index}" for index in range(40)) + " |"
    divider = "|" + "---|" * 40
    row = "| " + " | ".join(f"valor{index}" for index in range(40)) + " |"
    _pdf(tmp_path, ReportGenerator(), "\n".join([header, divider, row]))


def test_pdf_summary_accepts_a_very_long_line(tmp_path: Path) -> None:
    _pdf(tmp_path, ReportGenerator(), "## Resumo\n" + "y" * 20000)


def _table_text(generator: ReportGenerator) -> str:
    _, font_name_bold, styles = generator._setup_pdf_styles()
    table = generator._build_repo_table_story(styles, font_name_bold)[2]
    return "\n".join(cell.getPlainText() for row in table._cellvalues for cell in row)


def test_pdf_repo_table_keeps_long_values_whole() -> None:
    description = "script " + "n" * 3038
    path = "/".join(["d" * 240] * 6) + "/token.txt"
    text = _table_text(ReportGenerator(repo_results=[_repo(description=description, file=path)]))
    assert description in text
    assert f"{path}:3" in text


def test_pdf_repo_table_shortens_enormous_values_in_the_middle() -> None:
    text = _table_text(ReportGenerator(repo_results=[_repo(description="inicio" + "z" * 300000 + "fim")]))
    assert len(text) < 20000
    assert "inicio" in text and "…" in text and "fim" in text


def test_pdf_summary_wide_table_keeps_every_value_as_text() -> None:
    generator = ReportGenerator()
    _, _, styles = generator._setup_pdf_styles()
    header = "| " + " | ".join(f"Coluna{index}" for index in range(40)) + " |"
    row = "| " + " | ".join(f"valor{index}" for index in range(40)) + " |"
    story = generator._build_ai_summary_story("\n".join([header, "|" + "---|" * 40, row]), styles)
    text = "\n".join(item.getPlainText() for item in story if hasattr(item, "getPlainText"))
    assert all(f"Coluna{index}" in text and f"valor{index}" in text for index in range(40))


CJK_NAME: str = chr(0x6587) + chr(0x4EF6)
HANGUL: str = chr(0xD55C)
DEVANAGARI: str = chr(0x0915)


def test_pdf_shows_characters_the_font_lacks_as_visible_codes() -> None:
    path = f"docs/{CJK_NAME}-{HANGUL}-{DEVANAGARI}.py"
    text = _table_text(ReportGenerator(repo_results=[_repo(file=path, description="Descrição com acentuação é ç ã")]))
    assert "docs/\\u6587\\u4ef6-\\ud55c-\\u0915.py:3" in text
    assert CJK_NAME not in text
    assert "Descrição com acentuação é ç ã" in text


def test_pdf_keeps_characters_the_font_has() -> None:
    cyrillic = "".join(chr(code) for code in (0x43F, 0x440, 0x438))
    sample = f"{cyrillic} {chr(0x26A0)}{chr(0xFE0F)} {chr(0x2022)} {chr(0x2026)} café"
    text = _table_text(ReportGenerator(repo_results=[_repo(description=sample)]))
    assert sample in text


def test_pdf_summary_shows_characters_the_font_lacks_as_visible_codes(tmp_path: Path) -> None:
    generator = ReportGenerator()
    _, _, styles = generator._setup_pdf_styles()
    story = generator._build_ai_summary_story(f"Arquivo {CJK_NAME} suspeito", styles)
    assert story[0].getPlainText() == "Arquivo \\u6587\\u4ef6 suspeito"
    _pdf(tmp_path, ReportGenerator(repo_results=[_repo(file=f"{CJK_NAME}.py")]), f"Arquivo {CJK_NAME}")
