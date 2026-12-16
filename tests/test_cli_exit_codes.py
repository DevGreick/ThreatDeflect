from pathlib import Path
from typing import Any, Dict, List

import pytest
from typer.testing import CliRunner

from threatdeflect.cli import main as cli
from threatdeflect.ui.translations import T


def repository(url: str, findings: List[Dict[str, Any]], error: str = "") -> Dict[str, Any]:
    result: Dict[str, Any] = {"url": url, "risk_score": 0, "findings": findings, "review": [], "notes": []}
    if error:
        result["error"] = error
    return result


def finding(severity: str) -> Dict[str, Any]:
    return {"type": "GitHub Token", "severity": severity, "file": "deploy.py", "line": 4, "evidence": "ghp_[40]"}


def project_dir(tmp_path: Path, name: str = "project") -> Path:
    project = tmp_path / name
    project.mkdir()
    return project


def flat(output: str) -> str:
    return " ".join(output.split())


def stub_repo_engine(monkeypatch: pytest.MonkeyPatch, repositories: List[Dict[str, Any]]) -> None:
    results = {"repositories": repositories, "executive_summary": ""}
    monkeypatch.setattr(cli.engine, "run_repo_analysis", lambda *args, **kwargs: results)


def test_repo_scan_with_every_target_analysed_exits_zero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = project_dir(tmp_path)
    stub_repo_engine(monkeypatch, [repository(str(project), [])])

    outcome = CliRunner().invoke(cli.app, ["repo", str(project), "-o", str(tmp_path / "r.xlsx"), "--fail-on", "low"])

    assert outcome.exit_code == 0, outcome.output
    assert T("cli_analysis_success") in outcome.output
    assert T("cli_repo_no_findings") in outcome.output


@pytest.mark.parametrize("fail_on", ["none", "low"])
def test_repo_that_could_not_be_analysed_fails_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_on: str
) -> None:
    project = project_dir(tmp_path)
    stub_repo_engine(monkeypatch, [repository(str(project), [], error="HTTP 403")])

    outcome = CliRunner().invoke(
        cli.app, ["repo", str(project), "-o", str(tmp_path / "r.xlsx"), "--fail-on", fail_on]
    )

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_analysis_success") not in outcome.output
    assert T("cli_repo_no_findings") not in outcome.output
    assert T("cli_repo_not_analysed", count=1, total=1) in outcome.output
    assert "HTTP 403" in flat(outcome.output)


def test_repo_missing_from_the_results_fails_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = project_dir(tmp_path)
    stub_repo_engine(monkeypatch, [])

    outcome = CliRunner().invoke(cli.app, ["repo", str(project), "-o", str(tmp_path / "r.xlsx")])

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_analysis_success") not in outcome.output
    assert T("cli_repo_not_analysed", count=1, total=1) in outcome.output


def test_one_failed_repo_does_not_hide_the_findings_of_the_other(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = project_dir(tmp_path, "first")
    second = project_dir(tmp_path, "second")
    stub_repo_engine(monkeypatch, [
        repository(str(first), [finding("HIGH")]),
        repository(str(second), [], error="TypeError"),
    ])
    report = str(tmp_path / "r.xlsx")

    gated = CliRunner().invoke(cli.app, ["repo", str(first), str(second), "-o", report, "--fail-on", "high"])
    ungated = CliRunner().invoke(cli.app, ["repo", str(first), str(second), "-o", report, "--fail-on", "critical"])

    assert gated.exit_code == 2, gated.output
    assert T("cli_repo_not_analysed", count=1, total=2) in gated.output
    assert "GitHub Token" in gated.output
    assert ungated.exit_code == 1, ungated.output
    assert T("cli_analysis_success") not in ungated.output


def test_sarif_is_not_written_for_an_incomplete_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = project_dir(tmp_path)
    sarif_path = tmp_path / "scan.sarif"
    stub_repo_engine(monkeypatch, [repository(str(project), [], error="HTTP 404")])

    outcome = CliRunner().invoke(
        cli.app, ["repo", str(project), "-o", str(tmp_path / "r.xlsx"), "--sarif", str(sarif_path)]
    )

    assert outcome.exit_code == 1, outcome.output
    assert not sarif_path.exists()
    assert T("cli_sarif_skipped_incomplete") in outcome.output


def test_ioc_target_that_could_not_be_checked_fails_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    results = {"ips": {"8.8.8.8": {"virustotal": {}}, "1.1.1.1": {"error": "RuntimeError"}}, "urls": {}}
    monkeypatch.setattr(cli.engine, "run_ioc_analysis", lambda *args, **kwargs: results)

    outcome = CliRunner().invoke(cli.app, ["ioc", "8.8.8.8", "1.1.1.1", "-o", str(tmp_path / "r.xlsx")])

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_analysis_success") not in outcome.output
    assert T("cli_targets_not_analysed", count=1, total=2) in outcome.output
    assert "1.1.1.1: RuntimeError" in flat(outcome.output)


def test_file_that_could_not_be_checked_fails_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"threatdeflect")
    results = {"files": {"ab" * 32: {"error": "RuntimeError", "filename": "sample.bin"}}}
    monkeypatch.setattr(cli.engine, "run_file_analysis", lambda *args, **kwargs: results)

    outcome = CliRunner().invoke(cli.app, ["file", str(sample), "-o", str(tmp_path / "r.xlsx")])

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_analysis_success") not in outcome.output
    assert T("cli_targets_not_analysed", count=1, total=1) in outcome.output
    assert "sample.bin: RuntimeError" in flat(outcome.output)


def test_ioc_and_file_runs_without_failures_exit_zero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"threatdeflect")
    monkeypatch.setattr(cli.engine, "run_ioc_analysis", lambda *a, **k: {"ips": {"8.8.8.8": {"virustotal": {}}}, "urls": {}})
    monkeypatch.setattr(cli.engine, "run_file_analysis", lambda *a, **k: {"files": {"ab" * 32: {"filename": "sample.bin"}}})

    ioc = CliRunner().invoke(cli.app, ["ioc", "8.8.8.8", "-o", str(tmp_path / "i.xlsx")])
    file = CliRunner().invoke(cli.app, ["file", str(sample), "-o", str(tmp_path / "f.xlsx")])

    assert ioc.exit_code == 0, ioc.output
    assert file.exit_code == 0, file.output
    assert T("cli_analysis_success") in ioc.output
    assert T("cli_analysis_success") in file.output


def test_ioc_with_nothing_valid_to_analyse_exits_with_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def nothing_valid(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        raise cli.NoValidTargetsError("Nenhum alvo válido.")

    monkeypatch.setattr(cli.engine, "run_ioc_analysis", nothing_valid)

    outcome = CliRunner().invoke(cli.app, ["ioc", "not_a_target", "10.0.0.300", "-o", str(tmp_path / "r.xlsx")])

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_warning_no_valid_targets") in flat(outcome.output)


def test_file_with_nothing_valid_to_analyse_exits_with_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def nothing_valid(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        raise cli.NoValidTargetsError("Sem hashes validos.")

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"threatdeflect")
    monkeypatch.setattr(cli.engine, "run_file_analysis", nothing_valid)

    outcome = CliRunner().invoke(cli.app, ["file", str(sample), "-o", str(tmp_path / "r.xlsx")])

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_warning_no_valid_files") in flat(outcome.output)


@pytest.mark.parametrize(("fail_on", "expected_exit"), [("high", 2), ("critical", 1), ("none", 1)])
def test_sarif_write_failure_does_not_hide_the_fail_on_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_on: str, expected_exit: int
) -> None:
    def unwritable(*args: Any, **kwargs: Any) -> None:
        raise OSError("disk full")

    project = project_dir(tmp_path)
    stub_repo_engine(monkeypatch, [repository(str(project), [finding("HIGH")])])
    monkeypatch.setattr(cli, "write_sarif", unwritable)

    outcome = CliRunner().invoke(cli.app, [
        "repo", str(project), "-o", str(tmp_path / "r.xlsx"), "--sarif", str(tmp_path / "s.sarif"), "--fail-on", fail_on,
    ])

    assert outcome.exit_code == expected_exit, outcome.output
    assert "disk full" in flat(outcome.output)


def test_unknown_option_is_a_usage_error(tmp_path: Path) -> None:
    outcome = CliRunner().invoke(cli.app, ["repo", str(tmp_path), "--fial-on", "high"])

    assert outcome.exit_code == 2, outcome.output


def test_invalid_fail_on_value_is_an_error_and_not_a_finding(tmp_path: Path) -> None:
    outcome = CliRunner().invoke(cli.app, ["repo", str(tmp_path), "--fail-on", "urgent"])

    assert outcome.exit_code == 1, outcome.output


def test_analysis_error_exits_with_an_error_for_every_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        raise cli.AnalysisError("Falha na análise.")

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"threatdeflect")
    project = project_dir(tmp_path)
    for name in ("run_ioc_analysis", "run_file_analysis", "run_repo_analysis"):
        monkeypatch.setattr(cli.engine, name, broken)
    report = str(tmp_path / "r.xlsx")

    outcomes = [
        CliRunner().invoke(cli.app, ["ioc", "8.8.8.8", "-o", report]),
        CliRunner().invoke(cli.app, ["file", str(sample), "-o", report]),
        CliRunner().invoke(cli.app, ["repo", str(project), "-o", report, "--fail-on", "low"]),
    ]

    for outcome in outcomes:
        assert outcome.exit_code == 1, outcome.output
        assert T("cli_analysis_failed") in flat(outcome.output)
        assert T("cli_analysis_success") not in outcome.output


def test_ioc_without_any_target_exits_with_an_error() -> None:
    outcome = CliRunner().invoke(cli.app, ["ioc"])

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_error_no_targets") in flat(outcome.output)


def test_file_that_does_not_exist_exits_with_an_error(tmp_path: Path) -> None:
    outcome = CliRunner().invoke(cli.app, ["file", str(tmp_path / "missing.bin")])

    assert outcome.exit_code == 1, outcome.output


@pytest.mark.parametrize(("fail_on", "expected_exit"), [("critical", 0), ("high", 2), ("medium", 2), ("low", 2), ("none", 0)])
def test_fail_on_threshold_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_on: str, expected_exit: int) -> None:
    project = project_dir(tmp_path)
    stub_repo_engine(monkeypatch, [repository(str(project), [finding("HIGH")])])

    outcome = CliRunner().invoke(cli.app, ["repo", str(project), "-o", str(tmp_path / "r.xlsx"), "--fail-on", fail_on])

    assert outcome.exit_code == expected_exit, outcome.output


def test_scan_with_an_incomplete_listing_is_not_reported_as_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = project_dir(tmp_path)
    result = repository(str(project), [])
    result["stats"] = {"files_listed": 5000, "files_inspected": 5000, "files_failed": 0, "listing_truncated": True}
    stub_repo_engine(monkeypatch, [result])

    outcome = CliRunner().invoke(
        cli.app, ["repo", str(project), "-o", str(tmp_path / "r.xlsx")], env={"COLUMNS": "400"}
    )

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_repo_listing_truncated", count=1) in flat(outcome.output)
    assert T("cli_analysis_success") not in outcome.output
    assert T("cli_repo_no_findings") not in outcome.output


DOWNLOAD_NOTE = "2 arquivos não puderam ser baixados e ficaram fora da análise: src/a.py, src/b.py."


def partial_repository(url: str, findings: List[Dict[str, Any]], files_failed: Any = 2) -> Dict[str, Any]:
    result = repository(url, findings)
    result["notes"] = [DOWNLOAD_NOTE]
    result["stats"] = {"files_listed": 10, "files_inspected": 8, "files_failed": files_failed, "files_ignored": 0}
    return result


@pytest.mark.parametrize("fail_on", ["none", "low"])
def test_scan_that_left_files_out_is_not_reported_as_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_on: str
) -> None:
    project = project_dir(tmp_path)
    stub_repo_engine(monkeypatch, [partial_repository(str(project), [])])

    outcome = CliRunner().invoke(
        cli.app, ["repo", str(project), "-o", str(tmp_path / "r.xlsx"), "--fail-on", fail_on], env={"COLUMNS": "400"}
    )

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_repo_partially_analysed", count=2) in flat(outcome.output)
    assert DOWNLOAD_NOTE in flat(outcome.output)
    assert T("cli_analysis_success") not in outcome.output
    assert T("cli_repo_no_findings") not in outcome.output
    assert T("cli_report_saved_to") in outcome.output


def test_scan_that_left_files_out_still_applies_the_gate_and_writes_sarif(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = project_dir(tmp_path)
    sarif_path = tmp_path / "scan.sarif"
    stub_repo_engine(monkeypatch, [partial_repository(str(project), [finding("HIGH")])])

    outcome = CliRunner().invoke(
        cli.app,
        ["repo", str(project), "-o", str(tmp_path / "r.xlsx"), "--fail-on", "high", "--sarif", str(sarif_path)],
        env={"COLUMNS": "400"},
    )

    assert outcome.exit_code == 2, outcome.output
    assert T("cli_repo_partially_analysed", count=2) in flat(outcome.output)
    assert "GitHub Token" in outcome.output
    assert '"warning"' in sarif_path.read_text(encoding="utf-8")


@pytest.mark.parametrize("files_failed", [0, None, "x", False])
def test_scan_without_usable_failure_count_is_treated_as_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files_failed: Any
) -> None:
    project = project_dir(tmp_path)
    stub_repo_engine(monkeypatch, [partial_repository(str(project), [], files_failed)])

    outcome = CliRunner().invoke(cli.app, ["repo", str(project), "-o", str(tmp_path / "r.xlsx")])

    assert outcome.exit_code == 0, outcome.output
    assert T("cli_analysis_success") in outcome.output
