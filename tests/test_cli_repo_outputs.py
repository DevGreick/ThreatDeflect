from pathlib import Path
from typing import Any, Dict, List

import pytest
from typer.testing import CliRunner

from threatdeflect.cli import main as cli
from threatdeflect.ui.translations import T

WIDE = {"COLUMNS": "400"}


@pytest.fixture
def scanned(monkeypatch: pytest.MonkeyPatch) -> List[List[str]]:
    calls: List[List[str]] = []

    def run(urls: List[str], *args: Any, **kwargs: Any) -> Dict[str, Any]:
        calls.append(list(urls))
        finding = {"type": "GitHub Token", "severity": "HIGH", "file": "a.py", "line": 1, "evidence": "ghp_[40]"}
        repositories = [{"url": url, "findings": [finding], "review": [], "notes": []} for url in urls]
        return {"repositories": repositories, "executive_summary": ""}

    monkeypatch.setattr(cli.engine, "run_repo_analysis", run)
    return calls


@pytest.fixture
def project(tmp_path: Path) -> Path:
    folder = tmp_path / "project"
    folder.mkdir()
    return folder


def blocked_path(tmp_path: Path, name: str) -> Path:
    blocker = tmp_path / "blocker"
    blocker.write_text("not a folder", encoding="utf-8")
    return blocker / name


def test_unwritable_report_path_is_refused_before_scanning(tmp_path: Path, project: Path, scanned: List[List[str]]) -> None:
    report = blocked_path(tmp_path, "out.xlsx")

    outcome = CliRunner().invoke(cli.app, ["repo", str(project), "-o", str(report)], env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert scanned == []
    assert T("cli_error_cannot_write_to", file=str(report)) in outcome.output


def test_unwritable_sarif_path_is_refused_before_scanning(tmp_path: Path, project: Path, scanned: List[List[str]]) -> None:
    sarif = blocked_path(tmp_path, "scan.sarif")

    outcome = CliRunner().invoke(
        cli.app, ["repo", str(project), "-o", str(tmp_path / "r.xlsx"), "--sarif", str(sarif), "--fail-on", "high"], env=WIDE
    )

    assert outcome.exit_code == 1, outcome.output
    assert scanned == []
    assert T("cli_error_cannot_write_to", file=str(sarif)) in outcome.output


def test_missing_output_folders_are_created_and_the_gate_still_applies(
    tmp_path: Path, project: Path, scanned: List[List[str]]
) -> None:
    report = tmp_path / "reports" / "2026" / "audit.xlsx"
    sarif = tmp_path / "sarif" / "nested" / "scan.sarif"

    outcome = CliRunner().invoke(
        cli.app, ["repo", str(project), "-o", str(report), "--sarif", str(sarif), "--fail-on", "high"], env=WIDE
    )

    assert outcome.exit_code == 2, outcome.output
    assert len(scanned) == 1
    assert report.parent.is_dir()
    assert sarif.exists()


def test_sarif_and_report_cannot_be_the_same_file(tmp_path: Path, project: Path, scanned: List[List[str]]) -> None:
    same = tmp_path / "same.xlsx"

    outcome = CliRunner().invoke(
        cli.app, ["repo", str(project), "-o", str(same), "--sarif", str(tmp_path / "." / "same.xlsx")], env=WIDE
    )

    assert outcome.exit_code == 1, outcome.output
    assert scanned == []
    assert T("cli_error_sarif_same_as_output", file=str(same)) in outcome.output
    assert not same.exists()


def test_ioc_and_file_refuse_a_report_path_under_a_regular_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: List[str] = []
    monkeypatch.setattr(cli.engine, "run_ioc_analysis", lambda *a, **k: calls.append("ioc"))
    monkeypatch.setattr(cli.engine, "run_file_analysis", lambda *a, **k: calls.append("file"))
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"threatdeflect")
    report = blocked_path(tmp_path, "out.xlsx")

    ioc = CliRunner().invoke(cli.app, ["ioc", "8.8.8.8", "-o", str(report)], env=WIDE)
    file = CliRunner().invoke(cli.app, ["file", str(sample), "-o", str(report)], env=WIDE)

    assert ioc.exit_code == 1, ioc.output
    assert file.exit_code == 1, file.output
    assert calls == []


def report_failure(*args: Any, **kwargs: Any) -> Dict[str, Any]:
    finding = {"type": "GitHub Token", "severity": "HIGH", "file": "a.py", "line": 1, "evidence": "ghp_[40]"}
    repositories = [{"url": "https://github.com/org/app", "findings": [finding], "review": [], "notes": []}]
    raise cli.engine.ReportWriteError({"repositories": repositories, "executive_summary": ""})


@pytest.mark.parametrize(("fail_on", "expected_exit"), [("high", 2), ("none", 1)])
def test_report_that_cannot_be_written_still_shows_findings_and_applies_the_gate(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch, fail_on: str, expected_exit: int
) -> None:
    monkeypatch.setattr(cli.engine, "run_repo_analysis", report_failure)
    report = tmp_path / "r.xlsx"
    sarif = tmp_path / "scan.sarif"

    outcome = CliRunner().invoke(
        cli.app, ["repo", str(project), "-o", str(report), "--sarif", str(sarif), "--fail-on", fail_on], env=WIDE
    )

    assert outcome.exit_code == expected_exit, outcome.output
    assert T("cli_report_write_failed", file=str(report)) in outcome.output
    assert T("cli_report_saved_to") not in outcome.output
    assert T("cli_analysis_success") not in outcome.output
    assert "GitHub Token" in outcome.output
    assert sarif.exists()


def test_ioc_report_that_cannot_be_written_exits_with_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def failure(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        raise cli.engine.ReportWriteError({"ips": {"8.8.8.8": {}}, "urls": {}})

    monkeypatch.setattr(cli.engine, "run_ioc_analysis", failure)
    report = tmp_path / "r.xlsx"

    outcome = CliRunner().invoke(cli.app, ["ioc", "8.8.8.8", "-o", str(report)], env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_report_write_failed", file=str(report)) in outcome.output
    assert T("cli_report_saved_to") not in outcome.output


@pytest.mark.parametrize("error", [OSError("disk full"), ValueError("unsupported text"), UnicodeEncodeError("utf-8", "x", 0, 1, "surrogates")])
def test_sarif_that_cannot_be_written_is_reported_without_a_traceback(
    tmp_path: Path, project: Path, scanned: List[List[str]], monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    def failing_write(*args: Any, **kwargs: Any) -> Path:
        raise error

    monkeypatch.setattr(cli, "write_sarif", failing_write)

    outcome = CliRunner().invoke(
        cli.app, ["repo", str(project), "-o", str(tmp_path / "r.xlsx"), "--sarif", str(tmp_path / "scan.sarif")], env=WIDE
    )

    assert outcome.exit_code == 1, outcome.output
    assert isinstance(outcome.exception, SystemExit)
    assert T("cli_sarif_write_failed", error=str(error)) in outcome.output
    assert T("cli_sarif_saved_to") not in outcome.output
