from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple
from unittest.mock import MagicMock

import pytest

from threatdeflect.core import engine
from threatdeflect.core.engine import AnalysisError, ReportWriteError

REPO = "https://github.com/org/app"
PREVIOUS_REPORT = b"previous complete report"


class StubAnalyzer:
    def __init__(self, repo_url: str, *args: Any, **kwargs: Any) -> None:
        self.repo_url = repo_url

    def run_analysis(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        findings = [{"severity": "HIGH", "type": "GitHub Token", "file": "a.py", "description": "token"}]
        return {"url": self.repo_url, "risk_score": 80, "findings": findings, "review": [], "notes": []}, {}


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    client = MagicMock()
    client.get_local_models.return_value = ["Erro: Endpoint não configurado"]
    client.check_ip_multi.return_value = {"virustotal": {}}
    client.check_file_multi.return_value = {"virustotal": {}}
    cache = MagicMock()
    cache.get_cached_results.return_value = {}
    monkeypatch.setattr(engine, "ApiClient", lambda: client)
    monkeypatch.setattr(engine, "CacheManager", lambda url: cache)
    monkeypatch.setattr(engine, "RepositoryAnalyzer", StubAnalyzer)
    return client


def failing_writer(self: Any, path: str) -> None:
    Path(path).write_bytes(b"half a workbook")
    raise OSError("cell could not be written")


def run_ioc(tmp_path: Path, report: Path) -> Dict[str, Any]:
    return engine.run_ioc_analysis("8.8.8.8", report)


def run_file(tmp_path: Path, report: Path) -> Dict[str, Any]:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"threatdeflect")
    return engine.run_file_analysis([str(sample)], report)


def run_repo(tmp_path: Path, report: Path) -> Dict[str, Any]:
    return engine.run_repo_analysis([REPO], report, offline=True)


RUNNERS: List[Tuple[Callable[[Path, Path], Dict[str, Any]], str]] = [
    (run_ioc, "ips"), (run_file, "files"), (run_repo, "repositories"),
]


@pytest.mark.parametrize(("runner", "group"), RUNNERS)
def test_failed_report_keeps_the_previous_file_and_hands_back_the_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, api: MagicMock,
    runner: Callable[[Path, Path], Dict[str, Any]], group: str,
) -> None:
    monkeypatch.setattr("threatdeflect.core.report_generator.ReportGenerator.generate_excel", failing_writer)
    output = tmp_path / "out"
    output.mkdir()
    report = output / "report.xlsx"
    report.write_bytes(PREVIOUS_REPORT)

    with pytest.raises(ReportWriteError) as raised:
        runner(tmp_path, report)

    assert isinstance(raised.value, AnalysisError)
    assert raised.value.results[group]
    assert report.read_bytes() == PREVIOUS_REPORT
    assert [entry.name for entry in output.iterdir()] == ["report.xlsx"]


@pytest.mark.parametrize(("runner", "group"), RUNNERS)
def test_successful_report_replaces_the_file_and_leaves_nothing_else(
    tmp_path: Path, api: MagicMock, runner: Callable[[Path, Path], Dict[str, Any]], group: str
) -> None:
    output = tmp_path / "out"
    output.mkdir()
    report = output / "report.xlsx"
    report.write_bytes(PREVIOUS_REPORT)

    results = runner(tmp_path, report)

    assert results[group]
    assert report.read_bytes()[:2] == b"PK"
    assert [entry.name for entry in output.iterdir()] == ["report.xlsx"]


def test_missing_output_folder_still_hands_back_the_results(tmp_path: Path, api: MagicMock) -> None:
    with pytest.raises(ReportWriteError) as raised:
        run_repo(tmp_path, tmp_path / "missing" / "sub" / "report.xlsx")

    assert raised.value.results["repositories"][0]["findings"][0]["severity"] == "HIGH"
