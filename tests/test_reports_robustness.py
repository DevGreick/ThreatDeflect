import re
import zipfile
from pathlib import Path
from typing import Any, Dict, List
from xml.etree import ElementTree

import pytest

from threatdeflect.core.report_generator import ReportGenerator

ODD_VALUES: List[Any] = [None, "7", "n/a", ["x"], {"k": "v"}, 3.0, float("nan"), True]
ODD_IDS: List[str] = ["null", "digits", "text", "list", "dict", "float", "nan", "bool"]
MAIN_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
REL_NS = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"


def _column_index(reference: str) -> int:
    letters = re.match(r"[A-Z]+", reference).group(0)
    index = 0
    for letter in letters:
        index = index * 26 + ord(letter) - ord("A") + 1
    return index - 1


def _sheet_names(path: Path) -> List[str]:
    with zipfile.ZipFile(path) as archive:
        root = ElementTree.fromstring(archive.read("xl/workbook.xml"))
    return [sheet.get("name") for sheet in root.iter(f"{MAIN_NS}sheet")]


def _rows(path: Path, sheet: str) -> List[List[Any]]:
    with zipfile.ZipFile(path) as archive:
        workbook = ElementTree.fromstring(archive.read("xl/workbook.xml"))
        relations = ElementTree.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
        targets = {rel.get("Id"): rel.get("Target") for rel in relations}
        relation_id = next(node.get(f"{REL_NS}id") for node in workbook.iter(f"{MAIN_NS}sheet") if node.get("name") == sheet)
        strings: List[str] = []
        if "xl/sharedStrings.xml" in archive.namelist():
            shared = ElementTree.fromstring(archive.read("xl/sharedStrings.xml"))
            strings = ["".join(text.text or "" for text in item.iter(f"{MAIN_NS}t")) for item in shared.iter(f"{MAIN_NS}si")]
        sheet_root = ElementTree.fromstring(archive.read(f"xl/{targets[relation_id]}"))
    rows: List[List[Any]] = []
    for row in sheet_root.iter(f"{MAIN_NS}row"):
        values: List[Any] = []
        for cell in row.iter(f"{MAIN_NS}c"):
            index = _column_index(cell.get("r"))
            values.extend([None] * (index + 1 - len(values)))
            node = cell.find(f"{MAIN_NS}v")
            if node is None or node.text is None:
                continue
            if cell.get("t") == "s":
                values[index] = strings[int(node.text)]
            elif cell.get("t") in ("str", "b"):
                values[index] = node.text
            else:
                number = float(node.text)
                values[index] = int(number) if number.is_integer() else number
        rows.append(values)
    return rows


def _vt(malicious: Any, **attributes: Any) -> Dict[str, Any]:
    return {"data": {"attributes": {"last_analysis_stats": {"malicious": malicious}, **attributes}}}


def test_excel_url_sheet_accepts_urlhaus_without_tags(tmp_path: Path) -> None:
    target = "https://a.example/x"
    results = {target: {"virustotal": _vt(3), "urlhaus": {"query_status": "ok", "url_status": "online", "tags": None}}}
    output = tmp_path / "urls.xlsx"
    ReportGenerator(url_results=results).generate_excel(str(output))
    row = _rows(output, "Relatório de URLs")[1]
    assert row[2] == 3
    assert row[3] == "online"
    assert row[4] == "N/A"


@pytest.mark.parametrize("odd", ODD_VALUES, ids=ODD_IDS)
def test_excel_ip_sheet_survives_odd_api_fields(tmp_path: Path, odd: Any) -> None:
    results = {
        "203.0.113.9": {
            "virustotal": _vt(odd, as_owner=odd),
            "abuseipdb": {"data": {"abuseConfidenceScore": odd, "countryCode": odd}},
            "shodan": {"ports": odd, "org": odd, "hostnames": odd, "vulns": odd},
        },
        "203.0.113.10": {"virustotal": odd, "abuseipdb": odd, "shodan": odd},
    }
    output = tmp_path / "ips.xlsx"
    ReportGenerator(ip_results=results).generate_excel(str(output))
    rows = _rows(output, "Relatório de IPs")
    assert len(rows) == 3
    assert rows[1][0] == "203[.]0[.]113[.]9"
    assert rows[2][0] == "203[.]0[.]113[.]10"


@pytest.mark.parametrize("odd", ODD_VALUES, ids=ODD_IDS)
def test_excel_url_sheet_survives_odd_api_fields(tmp_path: Path, odd: Any) -> None:
    results = {
        "https://a.example/x": {
            "virustotal": {"data": {"id": odd, "attributes": {"last_analysis_stats": {"malicious": odd}}}},
            "urlhaus": {"query_status": "ok", "url_status": odd, "tags": odd},
        },
        "https://b.example/y": {"virustotal": odd, "urlhaus": odd},
    }
    output = tmp_path / "urls.xlsx"
    ReportGenerator(url_results=results).generate_excel(str(output))
    rows = _rows(output, "Relatório de URLs")
    assert len(rows) == 3
    assert rows[1][0] == "hxxps://a[.]example/x"
    assert rows[2][0] == "hxxps://b[.]example/y"


@pytest.mark.parametrize("odd", ODD_VALUES, ids=ODD_IDS)
def test_excel_file_sheet_survives_odd_api_fields(tmp_path: Path, odd: Any) -> None:
    results = {
        "a" * 64: {
            "filename": "sample.bin",
            "virustotal": _vt(odd, trid=[{"file_type": odd}], size=odd),
            "malwarebazaar": {"query_status": "ok", "data": [{"signature": odd}]},
        },
        "b" * 64: {"filename": "other.bin", "virustotal": odd, "malwarebazaar": odd},
    }
    output = tmp_path / "files.xlsx"
    ReportGenerator(file_results=results).generate_excel(str(output))
    rows = _rows(output, "Relatório de Arquivos")
    assert len(rows) == 3
    assert rows[1][0] == "sample.bin"
    assert rows[2][0] == "other.bin"


@pytest.mark.parametrize("odd", ODD_VALUES, ids=ODD_IDS)
def test_excel_repo_ioc_sheet_survives_odd_reputation(tmp_path: Path, odd: Any) -> None:
    repo = {
        "url": "https://github.com/test/repo",
        "risk_score": 10,
        "findings": [],
        "extracted_iocs": [
            {"ioc": "https://c.example/z", "source_file": "main.py", "reputation": {"virustotal": _vt(odd)}},
            {"ioc": "https://d.example/w", "source_file": "main.py", "reputation": odd},
        ],
    }
    output = tmp_path / "repo.xlsx"
    ReportGenerator(repo_results=[repo]).generate_excel(str(output))
    rows = _rows(output, "Repo - IOCs Extraídos")
    assert len(rows) == 3
    assert rows[1][1] == "hxxps://c[.]example/z"


def test_excel_numeric_strings_keep_their_meaning(tmp_path: Path) -> None:
    results = {
        "203.0.113.9": {
            "virustotal": _vt("4"),
            "abuseipdb": {"data": {"abuseConfidenceScore": "95", "countryCode": "BR"}},
            "shodan": {"ports": [22, "443"], "org": "Example", "hostnames": ["h.example", 7], "vulns": ["CVE-2024-0001", 5]},
        }
    }
    output = tmp_path / "ips.xlsx"
    ReportGenerator(ip_results=results).generate_excel(str(output))
    row = _rows(output, "Relatório de IPs")[1]
    assert row[3] == 4
    assert row[4] == 95
    assert row[7] == "22, 443"
    assert row[9] == "h[.]example, 7"
    assert row[10] == "CVE-2024-0001, 5"


@pytest.mark.parametrize("odd", ODD_VALUES, ids=ODD_IDS)
def test_pdf_ioc_tables_survive_odd_api_fields(tmp_path: Path, odd: Any) -> None:
    generator = ReportGenerator(
        ip_results={"203.0.113.9": {"virustotal": _vt(odd, as_owner=odd), "abuseipdb": {"data": {"abuseConfidenceScore": odd, "countryCode": odd}}}},
        url_results={"https://a.example/x": {"virustotal": _vt(odd), "urlhaus": {"query_status": "ok", "url_status": odd, "tags": odd}}},
        file_results={"a" * 64: {"filename": "sample.bin", "virustotal": _vt(odd), "malwarebazaar": {"query_status": "ok", "data": [{"signature": odd}]}}},
    )
    output = tmp_path / "odd.pdf"
    generator.generate_pdf_summary(str(output), "Resumo")
    assert output.read_bytes().startswith(b"%PDF")


LONE_SURROGATE: str = chr(0xD800)


def _repo_with_lone_surrogate() -> Dict[str, Any]:
    return {
        "url": "https://github.com/test/repo",
        "risk_score": 80,
        "findings": [
            {
                "severity": "HIGH",
                "type": "Remote Code Loading",
                "description": f"script post{LONE_SURROGATE}install",
                "file": f"pkg{LONE_SURROGATE}/package.json",
                "line": 1,
                "evidence": f"curl{LONE_SURROGATE}",
                "locations": [f"pkg{LONE_SURROGATE}/package.json:1"],
            }
        ],
        "review": [{"type": "Generic", "file": f"a{LONE_SURROGATE}.js", "reason": f"low{LONE_SURROGATE}"}],
        "notes": [f"nota{LONE_SURROGATE}"],
        "dependencies": {f"package{LONE_SURROGATE}.json": [f"left{LONE_SURROGATE}pad", {"name": f"x{LONE_SURROGATE}", "version": "1.0"}]},
        "extracted_iocs": [{"ioc": f"https://e.example/{LONE_SURROGATE}", "source_file": f"m{LONE_SURROGATE}.py"}],
    }


def test_excel_report_survives_lone_surrogates(tmp_path: Path) -> None:
    output = tmp_path / "surrogate.xlsx"
    generator = ReportGenerator(
        repo_results=[_repo_with_lone_surrogate()],
        ip_results={"203.0.113.9": {"virustotal": _vt(1, as_owner=f"AS{LONE_SURROGATE}")}},
        executive_summary=f"Resumo{LONE_SURROGATE}",
    )
    generator.generate_excel(str(output))
    findings = _rows(output, "Repo - Achados")
    assert len(findings) == 2
    assert findings[1][3] == "Remote Code Loading"
    assert "post" in findings[1][7] and "install" in findings[1][7]
    assert "left" in _rows(output, "Repo - Dependências")[1][2]


def test_pdf_report_survives_lone_surrogates(tmp_path: Path) -> None:
    output = tmp_path / "surrogate.pdf"
    ReportGenerator(repo_results=[_repo_with_lone_surrogate()]).generate_pdf_summary(str(output), f"Resumo{LONE_SURROGATE}")
    assert output.read_bytes().startswith(b"%PDF")


def test_excel_keeps_a_repository_name_longer_than_the_hyperlink_limit(tmp_path: Path, recwarn: pytest.WarningsRecorder) -> None:
    url = "https://example.com/org/" + "r" * 2300
    repo = {"url": url, "risk_score": 10, "findings": [], "dependencies": {"requirements.txt": ["requests"]}}
    output = tmp_path / "long-repo.xlsx"
    ReportGenerator(repo_results=[repo]).generate_excel(str(output))
    assert _rows(output, "Repo - Resumo")[1][0] == url
    assert _rows(output, "Repo - Achados")[1][0] == url
    assert _rows(output, "Repo - Dependências")[1][0] == url
    assert len(recwarn) == 0


def test_excel_keeps_the_lookup_link_of_a_very_long_url(tmp_path: Path, recwarn: pytest.WarningsRecorder) -> None:
    target = "https://a.example/" + "p" * 2820
    output = tmp_path / "long-url.xlsx"
    ReportGenerator(url_results={target: {}}).generate_excel(str(output))
    link = _rows(output, "Relatório de URLs")[1][1]
    assert link.startswith("https://www.virustotal.com/gui/search/") and len(link) > 2820
    assert len(recwarn) == 0


def test_excel_keeps_the_repository_column_past_the_hyperlink_count_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recwarn: pytest.WarningsRecorder
) -> None:
    from threatdeflect.core import report_generator

    monkeypatch.setattr(report_generator, "EXCEL_URLS_PER_SHEET", 3)
    url = "https://github.com/test/repo"
    repo = {"url": url, "risk_score": 10, "findings": [], "dependencies": {"requirements.txt": [f"package{index}" for index in range(8)]}}
    output = tmp_path / "many-links.xlsx"
    ReportGenerator(repo_results=[repo]).generate_excel(str(output))
    rows = _rows(output, "Repo - Dependências")
    assert [row[0] for row in rows[1:]] == [url] * 8
    assert len(recwarn) == 0


def _fill_color(path: Path, sheet: str, reference: str) -> str:
    with zipfile.ZipFile(path) as archive:
        workbook = ElementTree.fromstring(archive.read("xl/workbook.xml"))
        relations = ElementTree.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
        targets = {rel.get("Id"): rel.get("Target") for rel in relations}
        relation_id = next(node.get(f"{REL_NS}id") for node in workbook.iter(f"{MAIN_NS}sheet") if node.get("name") == sheet)
        sheet_root = ElementTree.fromstring(archive.read(f"xl/{targets[relation_id]}"))
        styles = ElementTree.fromstring(archive.read("xl/styles.xml"))
    cell = next(node for node in sheet_root.iter(f"{MAIN_NS}c") if node.get("r") == reference)
    cell_format = list(styles.find(f"{MAIN_NS}cellXfs"))[int(cell.get("s", "0"))]
    fill = list(styles.find(f"{MAIN_NS}fills"))[int(cell_format.get("fillId", "0"))]
    color = fill.find(f"{MAIN_NS}patternFill/{MAIN_NS}fgColor")
    return "" if color is None else color.get("rgb", "")[-6:]


RISK_CASES: List[tuple] = [(100, "CRITICAL"), (91, "CRITICAL"), (90, "HIGH"), (75, "HIGH"), (71, "HIGH"), (70, "MEDIUM"), (45, "MEDIUM"), (41, "MEDIUM"), (40, "LOW"), (20, "LOW"), (0, "LOW")]
WORKBOOK_FILLS: Dict[str, str] = {"CRITICAL": "FF0000", "HIGH": "FFC7CE", "MEDIUM": "FFEB9C", "LOW": ""}


@pytest.mark.parametrize(("score", "band"), RISK_CASES)
def test_risk_score_has_the_same_band_in_the_workbook_and_in_the_pdf(tmp_path: Path, score: int, band: str) -> None:
    from threatdeflect.core.report_generator import risk_band

    assert risk_band(score) == band
    generator = ReportGenerator(repo_results=[{"url": "https://github.com/test/repo", "risk_score": score, "findings": []}])
    output = tmp_path / "risk.xlsx"
    generator.generate_excel(str(output))
    assert _fill_color(output, "Repo - Resumo", "B2") == WORKBOOK_FILLS[band]
    _, font_name_bold, styles = generator._setup_pdf_styles()
    table = generator._build_repo_table_story(styles, font_name_bold)[2]
    risk_cell = table._cellvalues[1][1]
    assert risk_cell.frags[0].textColor.hexval() == ReportGenerator.SEVERITY_COLORS[band].hexval()


def test_risk_band_accepts_missing_scores(tmp_path: Path) -> None:
    from threatdeflect.core.report_generator import risk_band

    assert risk_band(None) == "LOW" and risk_band("95") == "CRITICAL" and risk_band("n/a") == "LOW"
    generator = ReportGenerator(repo_results=[{"url": "https://github.com/test/repo", "risk_score": None, "findings": []}])
    generator.generate_excel(str(tmp_path / "none.xlsx"))
    generator.generate_pdf_summary(str(tmp_path / "none.pdf"), "Resumo")
