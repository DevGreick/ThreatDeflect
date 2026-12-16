from pathlib import Path
from typing import Any, Dict, List

import pytest
from typer.testing import CliRunner

from threatdeflect.cli import main as cli
from threatdeflect.core.engine import AiSummaryError
from threatdeflect.ui.translations import T

WIDE = {"COLUMNS": "400"}


def command_args(command: str, tmp_path: Path) -> List[str]:
    report = str(tmp_path / "report.xlsx")
    if command == "ioc":
        return ["ioc", "8.8.8.8", "-o", report, "--ai", "llama3"]
    if command == "file":
        sample = tmp_path / "sample.bin"
        sample.write_bytes(b"threatdeflect")
        return ["file", str(sample), "-o", report, "--ai", "llama3"]
    project = tmp_path / "project"
    project.mkdir()
    return ["repo", str(project), "-o", report, "--ai", "llama3"]


def stub_analysis(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repo: Dict[str, Any] = {"url": str(tmp_path / "project"), "findings": [], "review": [], "notes": []}
    monkeypatch.setattr(cli.engine, "run_ioc_analysis", lambda *a, **k: {"ips": {"8.8.8.8": {}}, "urls": {}})
    monkeypatch.setattr(cli.engine, "run_file_analysis", lambda *a, **k: {"files": {"ab" * 32: {"filename": "sample.bin"}}})
    monkeypatch.setattr(cli.engine, "run_repo_analysis", lambda *a, **k: {"repositories": [repo], "executive_summary": ""})


@pytest.mark.parametrize("command", ["ioc", "file", "repo"])
def test_summary_that_could_not_be_generated_fails_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    def unreachable(*args: Any, **kwargs: Any) -> str:
        raise AiSummaryError("unreachable")

    stub_analysis(monkeypatch, tmp_path)
    monkeypatch.setattr(cli.engine, "generate_ai_summary", unreachable)

    outcome = CliRunner().invoke(cli.app, command_args(command, tmp_path), env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_ai_error_unreachable") in outcome.output
    assert T("cli_summary_title", model="llama3") not in outcome.output


def test_missing_model_lists_the_installed_models(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(*args: Any, **kwargs: Any) -> str:
        raise AiSummaryError("model_missing", ["llama3.1:8b", "mistral:latest"])

    stub_analysis(monkeypatch, tmp_path)
    monkeypatch.setattr(cli.engine, "generate_ai_summary", missing)

    outcome = CliRunner().invoke(cli.app, command_args("ioc", tmp_path), env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_ai_error_model_missing", model="llama3", models="llama3.1:8b, mistral:latest") in outcome.output


@pytest.mark.parametrize("command", ["ioc", "file", "repo"])
def test_generated_summary_is_printed_and_the_run_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    stub_analysis(monkeypatch, tmp_path)
    monkeypatch.setattr(cli.engine, "generate_ai_summary", lambda *a, **k: "Nenhum risco relevante.")

    outcome = CliRunner().invoke(cli.app, command_args(command, tmp_path), env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    assert "Nenhum risco relevante." in outcome.output
    assert T("cli_summary_title", model="llama3") in outcome.output


def test_repo_passes_the_requested_model_to_the_report_summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: List[Any] = []

    def scan(urls: List[str], *args: Any, **kwargs: Any) -> Dict[str, Any]:
        seen.append(kwargs.get("ai_model"))
        return {"repositories": [{"url": urls[0], "findings": [], "review": [], "notes": []}], "executive_summary": ""}

    monkeypatch.setattr(cli.engine, "run_repo_analysis", scan)
    monkeypatch.setattr(cli.engine, "generate_ai_summary", lambda *a, **k: "Resumo.")
    project = tmp_path / "project"
    project.mkdir()

    with_model = CliRunner().invoke(cli.app, ["repo", str(project), "-o", str(tmp_path / "a.xlsx"), "--ai", "mistral"])
    without_model = CliRunner().invoke(cli.app, ["repo", str(project), "-o", str(tmp_path / "b.xlsx")])

    assert with_model.exit_code == 0, with_model.output
    assert without_model.exit_code == 0, without_model.output
    assert seen == ["mistral", None]


def test_links_in_the_model_answer_show_their_real_target(monkeypatch: pytest.MonkeyPatch) -> None:
    from io import StringIO

    from rich.console import Console

    answer = "Rotacione o token em [https://github.com/settings/tokens](https://evil.example/login)."
    screen = StringIO()
    monkeypatch.setattr(cli, "console", Console(file=screen, force_terminal=True, width=200))
    monkeypatch.setattr(cli.engine, "generate_ai_summary", lambda *a, **k: answer)

    assert cli._print_ai_summary({"ips": {"8.8.8.8": {}}}, "llama3") is True

    rendered = screen.getvalue()
    assert "\x1b]8;" not in rendered
    assert "https://evil.example/login" in rendered


def test_request_refused_by_the_model_server_shows_its_reason(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refused(*args: Any, **kwargs: Any) -> str:
        raise AiSummaryError("refused", detail="[bold]model requires more system memory")

    stub_analysis(monkeypatch, tmp_path)
    monkeypatch.setattr(cli.engine, "generate_ai_summary", refused)

    outcome = CliRunner().invoke(cli.app, command_args("ioc", tmp_path), env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_ai_error_refused", reason="[bold]model requires more system memory") in outcome.output
    assert T("cli_summary_title", model="llama3") not in outcome.output
