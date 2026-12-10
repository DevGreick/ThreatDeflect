from pathlib import Path
from typing import Any, List

import pytest
from typer.testing import CliRunner

from threatdeflect.cli import main as cli
from threatdeflect.ui.translations import T


def _interrupt(*args: Any, **kwargs: Any) -> Any:
    raise KeyboardInterrupt


def _command_args(command: str, tmp_path: Path) -> List[str]:
    report = str(tmp_path / "report.xlsx")
    if command == "ioc":
        return ["ioc", "8.8.8.8", "-o", report]
    if command == "file":
        sample = tmp_path / "sample.bin"
        sample.write_bytes(b"threatdeflect")
        return ["file", str(sample), "-o", report]
    project = tmp_path / "project"
    project.mkdir()
    return ["repo", str(project), "-o", report]


@pytest.mark.parametrize(
    ("command", "engine_function"),
    [("ioc", "run_ioc_analysis"), ("file", "run_file_analysis"), ("repo", "run_repo_analysis")],
)
def test_ctrl_c_ends_the_cli_at_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, engine_function: str
) -> None:
    exit_codes: List[int] = []

    def fake_terminate(code: int) -> None:
        exit_codes.append(code)
        raise SystemExit(code)

    monkeypatch.setattr(cli, "_terminate", fake_terminate)
    monkeypatch.setattr(cli.engine, engine_function, _interrupt)

    outcome = CliRunner().invoke(cli.app, _command_args(command, tmp_path))

    assert outcome.exit_code == 130, outcome.output
    assert exit_codes == [130]
    assert T("cli_analysis_cancelled") in outcome.output
    assert T("cli_analysis_failed") not in outcome.output
