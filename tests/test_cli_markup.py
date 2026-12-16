from pathlib import Path
from typing import Any, Dict, List

import pytest
from typer.testing import CliRunner

from threatdeflect.cli import main as cli
from threatdeflect.ui.translations import T

WIDE = {"COLUMNS": "400"}


class FakeModels:
    def get_local_models(self) -> List[str]:
        return ["llama3:latest"]


@pytest.fixture
def engines(monkeypatch: pytest.MonkeyPatch) -> None:
    def repo_scan(urls: List[str], *args: Any, **kwargs: Any) -> Dict[str, Any]:
        repositories = [{"url": url, "findings": [], "review": [], "notes": []} for url in urls]
        return {"repositories": repositories, "executive_summary": ""}

    monkeypatch.setattr(cli.engine, "run_repo_analysis", repo_scan)
    monkeypatch.setattr(cli.engine, "run_ioc_analysis", lambda *a, **k: {"ips": {"8.8.8.8": {}}, "urls": {}})
    monkeypatch.setattr(cli.engine, "run_file_analysis", lambda *a, **k: {"files": {"ab" * 32: {"filename": "s.bin"}}})
    monkeypatch.setattr(cli.engine, "generate_ai_summary", lambda *a, **k: "Resumo pronto.")


@pytest.fixture
def settings_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "settings.ini"
    monkeypatch.setattr(cli, "get_config_path", lambda: path)
    monkeypatch.setattr(cli, "ApiClient", FakeModels)
    return path


def run(args: List[str]) -> Any:
    outcome = CliRunner().invoke(cli.app, args, env=WIDE)
    assert outcome.exception is None or isinstance(outcome.exception, SystemExit), repr(outcome.exception)
    return outcome


def test_repo_report_path_with_brackets(tmp_path: Path, engines: None) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    report = tmp_path / "out[final].xlsx"
    sarif = tmp_path / "scan[1].sarif"

    outcome = run(["repo", str(project), "-o", str(report), "--sarif", str(sarif), "--fail-on", "low"])

    assert outcome.exit_code == 0, outcome.output
    assert "out[final].xlsx" in outcome.output
    assert sarif.exists()


def test_working_directory_with_brackets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, engines: None) -> None:
    workdir = tmp_path / "[2026] audits"
    (workdir / "proj").mkdir(parents=True)
    monkeypatch.chdir(workdir)

    repo = run(["repo", "./proj", "-o", "out.xlsx", "--ai", "[/x]"])
    ioc = run(["ioc", "8.8.8.8", "-o", "ioc.xlsx", "--ai", "[/x]"])

    assert repo.exit_code == 0, repo.output
    assert ioc.exit_code == 0, ioc.output
    assert T("cli_summary_title", model="[/x]") in repo.output


def test_ioc_and_file_report_paths_with_brackets(tmp_path: Path, engines: None) -> None:
    sample = tmp_path / "s[1].bin"
    sample.write_bytes(b"threatdeflect")

    ioc = run(["ioc", "8.8.8.8", "-o", str(tmp_path / "ioc[1].xlsx")])
    file = run(["file", str(sample), "-o", str(tmp_path / "file[1].xlsx")])

    assert ioc.exit_code == 0, ioc.output
    assert file.exit_code == 0, file.output
    assert "ioc[1].xlsx" in ioc.output
    assert "file[1].xlsx" in file.output


def test_targets_file_name_with_brackets(tmp_path: Path, engines: None) -> None:
    targets = tmp_path / "[x]list.txt"
    targets.write_text("8.8.8.8\n", encoding="utf-8")

    outcome = run(["ioc", "--file", str(targets), "-o", str(tmp_path / "r.xlsx")])

    assert outcome.exit_code == 0, outcome.output
    assert "[x]list.txt" in outcome.output


@pytest.mark.parametrize(
    "args",
    [
        ["file", "[/x]"],
        ["repo", ".", "--fail-on", "[/x]"],
        ["config", "set", "[/x]", "value"],
        ["config", "set-lang", "[/x]"],
    ],
)
def test_rejected_value_with_markup_is_printed_literally(args: List[str], settings_file: Path) -> None:
    outcome = run(args)

    assert outcome.exit_code == 1, outcome.output
    assert "[/x]" in outcome.output


def test_config_show_prints_stored_values_literally(settings_file: Path) -> None:
    settings_file.write_text(
        "[General]\nlog_path = /srv/[red]logs/td.log\nlanguage = en_us\n[AI]\nendpoint = http://[fe80::1]:11434/api/generate\n",
        encoding="utf-8",
    )

    outcome = run(["config", "show"])

    assert outcome.exit_code == 0, outcome.output
    assert "/srv/[red]logs/td.log" in outcome.output
    assert "http://[fe80::1]:11434/api/generate" in outcome.output
