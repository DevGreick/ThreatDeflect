from pathlib import Path
from typing import Any, Dict, List

import pytest
from typer.testing import CliRunner

from threatdeflect.cli import main as cli


def command_args(command: str, tmp_path: Path) -> List[str]:
    report = str(tmp_path / "report.xlsx")
    if command == "ioc":
        targets = tmp_path / "targets.txt"
        targets.write_text("8.8.8.8\n", encoding="utf-8")
        return ["ioc", "--file", str(targets), "-o", report]
    if command == "file":
        sample = tmp_path / "sample.bin"
        sample.write_bytes(b"threatdeflect")
        return ["file", str(sample), "-o", report]
    project = tmp_path / "project"
    project.mkdir()
    return ["repo", str(project), "-o", report]


@pytest.fixture
def engines(monkeypatch: pytest.MonkeyPatch) -> None:
    def repo_scan(urls: List[str], *args: Any, **kwargs: Any) -> Dict[str, Any]:
        return {"repositories": [{"url": urls[0], "findings": [], "review": [], "notes": []}], "executive_summary": ""}

    monkeypatch.setattr(cli.engine, "run_repo_analysis", repo_scan)
    monkeypatch.setattr(cli.engine, "run_ioc_analysis", lambda *a, **k: {"ips": {"8.8.8.8": {}}, "urls": {}})
    monkeypatch.setattr(cli.engine, "run_file_analysis", lambda *a, **k: {"files": {"ab" * 32: {"filename": "s.bin"}}})


@pytest.mark.parametrize("charset", ["cp1252", "ascii"])
@pytest.mark.parametrize("command", ["ioc", "file", "repo"])
def test_output_stream_with_a_legacy_encoding_does_not_crash(
    tmp_path: Path, engines: None, command: str, charset: str
) -> None:
    outcome = CliRunner(charset=charset).invoke(cli.app, command_args(command, tmp_path))

    assert outcome.exception is None, repr(outcome.exception)
    assert outcome.exit_code == 0, outcome.output


def test_utf8_output_keeps_its_symbols(tmp_path: Path, engines: None) -> None:
    outcome = CliRunner().invoke(cli.app, command_args("repo", tmp_path))

    assert outcome.exit_code == 0, outcome.output
    assert "\U0001f4e6" in outcome.output
