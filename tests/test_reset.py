import logging
from pathlib import Path
from typing import Dict, Iterator, Optional, Tuple

import keyring
import pytest
from keyring.backend import KeyringBackend
from keyring.backends import fail
from keyring.errors import PasswordDeleteError
from typer.testing import CliRunner

from threatdeflect.api.api_client import ApiClient
from threatdeflect.utils.reset import API_KEY_NAMES, reset_local_data
from threatdeflect.utils.utils import KEYRING_SERVICE, get_config_dir, get_log_path


class MemoryKeyring(KeyringBackend):
    priority = 1

    def __init__(self) -> None:
        super().__init__()
        self.store: Dict[Tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> Optional[str]:
        return self.store.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.store[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        if (service, username) not in self.store:
            raise PasswordDeleteError(username)
        del self.store[(service, username)]


class BrokenKeyring(MemoryKeyring):
    def get_password(self, service: str, username: str) -> Optional[str]:
        raise RuntimeError("locked")


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    user_home = tmp_path / "home"
    user_home.mkdir()
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setenv("APPDATA", str(user_home / "AppData"))
    for key_name in API_KEY_NAMES:
        monkeypatch.delenv(f"THREATDEFLECT_{key_name.upper()}", raising=False)
    return user_home


@pytest.fixture
def memory_keyring() -> Iterator[MemoryKeyring]:
    previous = keyring.get_keyring()
    backend = MemoryKeyring()
    keyring.set_keyring(backend)
    yield backend
    keyring.set_keyring(previous)


def _write_settings(log_path: Optional[Path] = None) -> Path:
    config_dir = get_config_dir()
    settings = config_dir / "settings.ini"
    lines = ["[General]", "language = pt_br"]
    if log_path is not None:
        lines.append(f"log_path = {log_path}")
    settings.write_text("\n".join(lines) + "\n", encoding="utf-8")
    cache_dir = config_dir / ".threatdeflect_cache"
    cache_dir.mkdir()
    (cache_dir / "cache.db").write_bytes(b"sqlite")
    return config_dir


def test_reset_removes_keys_settings_cache_and_logs(home: Path, memory_keyring: MemoryKeyring) -> None:
    memory_keyring.set_password(KEYRING_SERVICE, "virustotal_api_key", "vt")
    memory_keyring.set_password(KEYRING_SERVICE, "github_api_key", "gh")
    memory_keyring.set_password("other-app", "token", "keep")
    custom_log = home / "logs" / "custom.log"
    custom_log.parent.mkdir()
    custom_log.write_text("log", encoding="utf-8")
    default_log = home / "threatdeflect.log"
    default_log.write_text("log", encoding="utf-8")
    config_dir = _write_settings(custom_log)

    handler = logging.FileHandler(default_log, encoding="utf-8")
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        report = reset_local_data()
    finally:
        if handler in root.handlers:
            root.removeHandler(handler)
        handler.close()

    assert report.ok
    assert report.keys_removed == ["virustotal_api_key", "github_api_key"]
    assert memory_keyring.store == {("other-app", "token"): "keep"}
    assert not config_dir.exists()
    assert not custom_log.exists()
    assert not default_log.exists()
    assert handler not in root.handlers
    assert {config_dir, custom_log, default_log} <= set(report.paths_removed)
    assert report.paths_kept == []


def test_reset_keeps_unknown_files_and_non_log_paths(home: Path, memory_keyring: MemoryKeyring) -> None:
    notes = home / "notes.txt"
    notes.write_text("important", encoding="utf-8")
    config_dir = _write_settings(notes)
    unknown = config_dir / "my-notes.txt"
    unknown.write_text("mine", encoding="utf-8")

    report = reset_local_data()

    assert report.ok
    assert notes.read_text(encoding="utf-8") == "important"
    assert unknown.exists()
    assert not (config_dir / "settings.ini").exists()
    assert not (config_dir / ".threatdeflect_cache").exists()
    assert notes in report.paths_kept
    assert config_dir in report.paths_kept


def test_reset_reports_keyring_failure_and_still_removes_files(home: Path) -> None:
    previous = keyring.get_keyring()
    keyring.set_keyring(BrokenKeyring())
    try:
        config_dir = _write_settings()
        report = reset_local_data()
    finally:
        keyring.set_keyring(previous)

    assert not report.ok
    assert report.keys_failed == list(API_KEY_NAMES)
    assert not config_dir.exists()


def test_reset_with_unavailable_keyring(home: Path) -> None:
    previous = keyring.get_keyring()
    keyring.set_keyring(fail.Keyring())
    try:
        report = reset_local_data()
    finally:
        keyring.set_keyring(previous)

    assert report.ok
    assert not report.keyring_available
    assert report.keys_failed == []


def test_reset_lists_environment_keys(home: Path, memory_keyring: MemoryKeyring, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("THREATDEFLECT_GITHUB_API_KEY", "from-env")

    report = reset_local_data()

    assert report.env_keys == ["THREATDEFLECT_GITHUB_API_KEY"]


def test_reset_without_data_creates_nothing(home: Path, memory_keyring: MemoryKeyring) -> None:
    report = reset_local_data()

    assert report.ok
    assert report.paths_removed == []
    assert not get_config_dir(create=False).exists()


def test_cli_reset_with_yes_removes_everything(home: Path, memory_keyring: MemoryKeyring) -> None:
    from threatdeflect.cli.main import app

    memory_keyring.set_password(KEYRING_SERVICE, "shodan_api_key", "sh")
    config_dir = _write_settings()

    result = CliRunner().invoke(app, ["config", "reset", "--yes"])

    assert result.exit_code == 0, result.output
    assert "shodan" in result.output
    assert memory_keyring.store == {}
    assert not config_dir.exists()


def test_cli_reset_declined_keeps_everything(home: Path, memory_keyring: MemoryKeyring) -> None:
    from threatdeflect.cli.main import app

    memory_keyring.set_password(KEYRING_SERVICE, "shodan_api_key", "sh")
    config_dir = _write_settings()

    result = CliRunner().invoke(app, ["config", "reset"], input="n\n")

    assert result.exit_code == 1
    assert memory_keyring.store == {(KEYRING_SERVICE, "shodan_api_key"): "sh"}
    assert (config_dir / "settings.ini").exists()


BROKEN_SETTINGS = {
    "percent_in_value": "[General]\nlog_path = /tmp/100%done/app.log\n",
    "missing_section_header": "log_path = /tmp/app.log\n",
    "duplicated_section": "[General]\nlanguage = pt_br\n[General]\nlanguage = en_us\n",
    "not_text": "[General]\nlog_path = \udcff\udcfe\n",
}


@pytest.mark.parametrize("content", list(BROKEN_SETTINGS.values()), ids=list(BROKEN_SETTINGS))
def test_reset_removes_a_settings_file_that_cannot_be_parsed(home: Path, memory_keyring: MemoryKeyring, content: str) -> None:
    memory_keyring.set_password(KEYRING_SERVICE, "virustotal_api_key", "vt")
    config_dir = _write_settings()
    (config_dir / "settings.ini").write_bytes(content.encode("utf-8", "surrogateescape"))

    report = reset_local_data()

    assert report.ok
    assert report.keys_removed == ["virustotal_api_key"]
    assert not config_dir.exists()


@pytest.mark.parametrize("content", list(BROKEN_SETTINGS.values()), ids=list(BROKEN_SETTINGS))
def test_log_path_falls_back_when_settings_cannot_be_parsed(home: Path, content: str) -> None:
    config_dir = get_config_dir()
    (config_dir / "settings.ini").write_bytes(content.encode("utf-8", "surrogateescape"))

    assert get_log_path() == home / "threatdeflect.log"


@pytest.mark.parametrize("content", list(BROKEN_SETTINGS.values()), ids=list(BROKEN_SETTINGS))
def test_api_client_starts_when_settings_cannot_be_parsed(home: Path, memory_keyring: MemoryKeyring, content: str) -> None:
    config_dir = get_config_dir()
    (config_dir / "settings.ini").write_bytes(content.encode("utf-8", "surrogateescape"))

    assert ApiClient().ai_endpoint is None
