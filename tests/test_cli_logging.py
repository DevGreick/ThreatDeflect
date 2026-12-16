import configparser
import logging
from pathlib import Path
from typing import Any, Iterator, List

import pytest
from typer.testing import CliRunner

from threatdeflect.cli import main as cli
from threatdeflect.core.engine import AnalysisError
from threatdeflect.ui.translations import T

WIDE = {"COLUMNS": "400"}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.setenv("USERPROFILE", str(home_dir))
    monkeypatch.setattr(cli, "get_config_path", lambda: home_dir / "settings.ini")
    monkeypatch.setattr(cli, "get_log_path", lambda: home_dir / "threatdeflect.log")
    root_logger = logging.getLogger()
    level = root_logger.level
    yield home_dir
    for handler in [h for h in root_logger.handlers if h.get_name() == cli.CLI_LOG_HANDLER]:
        root_logger.removeHandler(handler)
        handler.close()
    root_logger.setLevel(level)


def stored_log_path(home: Path) -> str:
    config = configparser.ConfigParser()
    config.read(home / "settings.ini")
    return config.get("General", "log_path", fallback="")


def test_failed_analysis_leaves_its_cause_in_the_log_file(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def failing(*args: Any, **kwargs: Any) -> Any:
        logging.error("workbook could not be created")
        raise AnalysisError("Falha na análise.")

    monkeypatch.setattr(cli.engine, "run_repo_analysis", failing)
    project = home / "project"
    project.mkdir()

    outcome = CliRunner().invoke(cli.app, ["repo", str(project), "-o", str(home / "r.xlsx")], env=WIDE)

    log_file = home / "threatdeflect.log"
    assert outcome.exit_code == 1, outcome.output
    assert "workbook could not be created" in log_file.read_text(encoding="utf-8")
    assert str(log_file) in outcome.output


def test_commands_that_log_nothing_create_no_log_file(home: Path) -> None:
    outcome = CliRunner().invoke(cli.app, ["config", "set-lang", "klingon"], env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert not (home / "threatdeflect.log").exists()


def test_log_handler_does_not_outlive_the_command(home: Path) -> None:
    for _ in range(3):
        CliRunner().invoke(cli.app, ["config", "set-lang", "klingon"], env=WIDE)

    named: List[logging.Handler] = [h for h in logging.getLogger().handlers if h.get_name() == cli.CLI_LOG_HANDLER]
    assert named == []


def test_set_log_path_accepts_a_file_inside_the_home(home: Path) -> None:
    target = home / "logs" / "td.log"

    outcome = CliRunner().invoke(cli.app, ["config", "set-log-path", str(target)], env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    assert stored_log_path(home) == str(target.resolve())


def test_set_log_path_refuses_a_directory(home: Path) -> None:
    target = home / "logs"
    target.mkdir()

    outcome = CliRunner().invoke(cli.app, ["config", "set-log-path", str(target)], env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_error_log_path_is_directory", path=str(target)) in outcome.output
    assert stored_log_path(home) == ""


def test_set_log_path_refuses_a_path_outside_the_home(home: Path, tmp_path: Path) -> None:
    target = tmp_path / "elsewhere" / "nested" / "td.log"

    outcome = CliRunner().invoke(cli.app, ["config", "set-log-path", str(target)], env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_error_log_path_outside_home", path=str(target)) in outcome.output
    assert not (tmp_path / "elsewhere").exists()
    assert stored_log_path(home) == ""


def test_help_example_uses_a_path_the_application_accepts() -> None:
    assert "/var/logs/threatdeflect.log" not in cli.config_examples
