import configparser
import json
import re
from pathlib import Path
from typing import List

import pytest
from typer.testing import CliRunner

from threatdeflect.cli import main as cli
from threatdeflect.ui.translations import T
from threatdeflect.utils.utils import resource_path

WIDE = {"COLUMNS": "400"}
LOCAL_ENDPOINT = "http://localhost:11434/api/generate"


@pytest.fixture
def settings_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "settings.ini"
    monkeypatch.setattr(cli, "get_config_path", lambda: path)
    monkeypatch.setattr(cli, "get_secret", lambda name: None)
    return path


def stored_endpoint(settings_file: Path) -> str:
    config = configparser.ConfigParser()
    config.read(settings_file)
    return config.get("AI", "endpoint", fallback="")


def stub_models(monkeypatch: pytest.MonkeyPatch, listing: List[str]) -> None:
    class FakeClient:
        def get_local_models(self) -> List[str]:
            return listing

    monkeypatch.setattr(cli, "ApiClient", FakeClient)


@pytest.mark.parametrize(
    "endpoint", [LOCAL_ENDPOINT, "http://127.0.0.1:11434/api/generate", "http://[::1]:11434/api/generate"]
)
def test_set_ollama_accepts_local_endpoints(settings_file: Path, endpoint: str) -> None:
    outcome = CliRunner().invoke(cli.app, ["config", "set-ollama", endpoint], env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    assert stored_endpoint(settings_file) == endpoint


@pytest.mark.parametrize(
    "endpoint",
    ["http://192.168.50.10:11434/api/generate", "http://ollama.internal:11434/api/generate", "https://localhost.example.com/api/generate"],
)
def test_set_ollama_refuses_hosts_the_client_would_reject(settings_file: Path, endpoint: str) -> None:
    outcome = CliRunner().invoke(cli.app, ["config", "set-ollama", endpoint], env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert T("cli_error_ollama_not_local") in outcome.output
    assert stored_endpoint(settings_file) == ""


@pytest.mark.parametrize(
    ("listing", "status_key"),
    [
        (["Erro: Endpoint não configurado"], "cli_ollama_endpoint_missing"),
        (["Erro: Endpoint deve ser localhost"], "cli_ollama_endpoint_not_local"),
        (["Ollama não encontrado"], "cli_ollama_no_models"),
        ([], "cli_ollama_no_models"),
    ],
)
def test_config_show_explains_why_no_models_are_listed(
    settings_file: Path, monkeypatch: pytest.MonkeyPatch, listing: List[str], status_key: str
) -> None:
    stub_models(monkeypatch, listing)

    outcome = CliRunner().invoke(cli.app, ["config", "show"], env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    assert T(status_key) in outcome.output
    for sentinel in listing:
        assert sentinel not in outcome.output


def test_config_show_lists_installed_models(settings_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stub_models(monkeypatch, ["llama3:latest", "mistral:7b"])

    outcome = CliRunner().invoke(cli.app, ["config", "show"], env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    assert "llama3:latest, mistral:7b" in outcome.output


@pytest.mark.parametrize("language", ["pt_br", "en_us"])
def test_log_path_example_shown_in_the_help_is_accepted(
    settings_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, language: str
) -> None:
    texts = json.loads(Path(resource_path(f"lang/{language}.json")).read_text(encoding="utf-8"))
    example = re.search(r"[~/][^\s()]*threatdeflect\.log", texts["cli_config_set_log_path_arg_path_help"])
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))

    assert example is not None
    outcome = CliRunner().invoke(cli.app, ["config", "set-log-path", example.group()], env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    stored = configparser.ConfigParser()
    stored.read(settings_file)
    assert stored.get("General", "log_path") == str((tmp_path / "logs" / "threatdeflect.log").resolve())


DAMAGED_SETTINGS = [
    b"language = pt_br\n[General\n",
    b"\xff\xfe[\x00G\x00e\x00n\x00e\x00r\x00a\x00l\x00]\x00\n\x00",
    b"[General]\nlanguage = pt_br\n[General]\nlanguage = en_us\n",
]
UNEXPANDABLE_SETTINGS = b"[General]\nlog_path = /tmp/50%done/app.log\nlanguage = %(missing)s\n[AI]\nendpoint = http://localhost/%zz\n"


def stored_value(settings_file: Path, section: str, option: str) -> str:
    config = configparser.ConfigParser()
    config.read(settings_file)
    return config.get(section, option, fallback="")


@pytest.mark.parametrize("content", DAMAGED_SETTINGS + [UNEXPANDABLE_SETTINGS])
def test_config_show_survives_a_damaged_settings_file(
    settings_file: Path, monkeypatch: pytest.MonkeyPatch, content: bytes
) -> None:
    settings_file.write_bytes(content)
    stub_models(monkeypatch, [])

    outcome = CliRunner().invoke(cli.app, ["config", "show"], env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    assert outcome.exception is None
    assert "Ollama Endpoint" in outcome.output


@pytest.mark.parametrize("content", DAMAGED_SETTINGS)
def test_config_show_says_the_settings_file_is_unreadable(
    settings_file: Path, monkeypatch: pytest.MonkeyPatch, content: bytes
) -> None:
    settings_file.write_bytes(content)
    stub_models(monkeypatch, [])

    outcome = CliRunner().invoke(cli.app, ["config", "show"], env=WIDE)

    assert T("cli_warning_settings_unreadable", file=str(settings_file)) in outcome.output


@pytest.mark.parametrize("content", DAMAGED_SETTINGS)
@pytest.mark.parametrize(
    ("arguments", "section", "option", "expected"),
    [
        (["set-ollama", LOCAL_ENDPOINT], "AI", "endpoint", LOCAL_ENDPOINT),
        (["set-lang", "en_us"], "General", "language", "en_us"),
    ],
)
def test_config_commands_repair_a_damaged_settings_file(
    settings_file: Path, content: bytes, arguments: List[str], section: str, option: str, expected: str
) -> None:
    settings_file.write_bytes(content)

    outcome = CliRunner().invoke(cli.app, ["config", *arguments], env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    assert stored_value(settings_file, section, option) == expected


def test_set_log_path_repairs_a_damaged_settings_file(
    settings_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings_file.write_bytes(DAMAGED_SETTINGS[0])
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    log_file = tmp_path / "logs" / "td.log"

    outcome = CliRunner().invoke(cli.app, ["config", "set-log-path", str(log_file)], env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    assert stored_value(settings_file, "General", "log_path") == str(log_file.resolve())


@pytest.mark.parametrize("arguments", [["set-ollama", LOCAL_ENDPOINT], ["set-lang", "en_us"]])
def test_config_commands_report_a_settings_file_that_cannot_be_saved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arguments: List[str]
) -> None:
    unreachable = tmp_path / "missing-folder" / "settings.ini"
    monkeypatch.setattr(cli, "get_config_path", lambda: unreachable)

    outcome = CliRunner().invoke(cli.app, ["config", *arguments], env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert isinstance(outcome.exception, SystemExit)
    assert T("cli_error_settings_not_saved", file=str(unreachable)) in outcome.output
    assert T("cli_success_prefix") not in outcome.output


def test_set_ollama_refuses_a_value_the_settings_file_cannot_hold(settings_file: Path) -> None:
    outcome = CliRunner().invoke(cli.app, ["config", "set-ollama", "http://localhost:11434/api/%zz"], env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert isinstance(outcome.exception, SystemExit)
    assert stored_endpoint(settings_file) == ""


def test_config_show_reports_the_language_in_use_when_none_is_stored(
    settings_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub_models(monkeypatch, [])
    monkeypatch.setattr(cli.translator, "language", "en_us")

    outcome = CliRunner().invoke(cli.app, ["config", "show"], env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    assert "en_us" in outcome.output
    assert "pt_br" not in outcome.output
