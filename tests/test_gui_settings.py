from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Tuple

import keyring
import pytest
from keyring.backend import KeyringBackend
from keyring.backends.fail import Keyring as UnavailableKeyring
from keyring.errors import PasswordDeleteError

from test_gui_fixtures import DialogLog, dialogs, offline_network
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import SettingsDialog
from threatdeflect.utils.utils import KEYRING_SERVICE, secret_env_name, set_secret

__all__ = ["dialogs", "offline_network"]

STORED_TOKEN = "stored-" + "token-" + "0123456789"
TYPED_TOKEN = "typed-" + "token-" + "9876543210"
ENV_TOKEN = "env-" + "token-" + "5555555555"


class MemoryKeyring(KeyringBackend):
    priority = 1

    def __init__(self, deletable: bool = True) -> None:
        super().__init__()
        self.values: Dict[Tuple[str, str], str] = {}
        self.deletable = deletable

    def get_password(self, service: str, username: str) -> Optional[str]:
        return self.values.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.values[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        if not self.deletable or (service, username) not in self.values:
            raise PasswordDeleteError(username)
        del self.values[(service, username)]


@pytest.fixture
def vault(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[MemoryKeyring]:
    previous = keyring.get_keyring()
    memory = MemoryKeyring()
    keyring.set_keyring(memory)
    monkeypatch.setattr(main_gui, "get_config_path", lambda: tmp_path / "settings.ini")
    yield memory
    keyring.set_keyring(previous)


def _open(qtbot: Any) -> SettingsDialog:
    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    return dialog


def test_clearing_a_key_and_saving_removes_it(qtbot: Any, vault: MemoryKeyring, dialogs: DialogLog) -> None:
    assert set_secret("github_api_key", STORED_TOKEN)
    assert set_secret("virustotal_api_key", STORED_TOKEN)
    dialog = _open(qtbot)
    assert dialog.github_key_entry.text() == STORED_TOKEN
    dialog.github_key_entry.clear()
    dialog.save_settings()
    assert keyring.get_password(KEYRING_SERVICE, "github_api_key") is None
    assert keyring.get_password(KEYRING_SERVICE, "virustotal_api_key") == STORED_TOKEN
    assert "warning" not in dialogs.kinds() and "critical" not in dialogs.kinds()
    assert _open(qtbot).github_key_entry.text() == ""


def test_typed_key_is_stored_on_save(qtbot: Any, vault: MemoryKeyring) -> None:
    dialog = _open(qtbot)
    dialog.shodan_key_entry.setText(f"  {TYPED_TOKEN} ")
    dialog.save_settings()
    assert keyring.get_password(KEYRING_SERVICE, "shodan_api_key") == TYPED_TOKEN
    assert set(vault.values) == {(KEYRING_SERVICE, "shodan_api_key")}


def test_environment_key_is_hinted_and_never_copied_to_the_keyring(
    qtbot: Any, vault: MemoryKeyring, monkeypatch: pytest.MonkeyPatch,
) -> None:
    variable = secret_env_name("github_api_key")
    monkeypatch.setenv(variable, ENV_TOKEN)
    dialog = _open(qtbot)
    assert dialog.github_key_entry.text() == ""
    assert variable in dialog.github_key_entry.placeholderText()
    assert ENV_TOKEN not in dialog.github_key_entry.placeholderText()
    dialog.save_settings()
    assert vault.values == {}


def test_saving_without_a_keyring_and_without_keys_does_not_warn(
    qtbot: Any, vault: MemoryKeyring, dialogs: DialogLog,
) -> None:
    keyring.set_keyring(UnavailableKeyring())
    dialog = _open(qtbot)
    dialog.save_settings()
    assert "warning" not in dialogs.kinds() and "critical" not in dialogs.kinds()
    dialog = _open(qtbot)
    dialog.urlhaus_key_entry.setText(TYPED_TOKEN)
    dialog.save_settings()
    assert dialogs.kinds().count("warning") == 1


def test_key_that_cannot_be_removed_is_reported(qtbot: Any, vault: MemoryKeyring, dialogs: DialogLog) -> None:
    assert set_secret("gitlab_api_key", STORED_TOKEN)
    vault.deletable = False
    dialog = _open(qtbot)
    dialog.gitlab_key_entry.clear()
    dialog.save_settings()
    warnings = [shown for shown in dialogs.shown if shown.kind == "warning"]
    assert len(warnings) == 1
    assert secret_env_name("gitlab_api_key") in warnings[0].text
    assert STORED_TOKEN not in dialogs.texts()


def test_settings_dialog_opens_and_repairs_a_damaged_settings_file(
    qtbot: Any, vault: MemoryKeyring, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    damaged = tmp_path / "settings.ini"
    damaged.write_text("language = pt_br\n[General\n", encoding="utf-8")
    monkeypatch.setattr(main_gui, "get_log_path", lambda: Path.home() / "threatdeflect.log")
    dialog = _open(qtbot)
    assert dialog.ollama_endpoint_entry.text() == "http://localhost:11434/api/generate"
    dialog.save_settings()
    assert "critical" not in dialogs.kinds()
    repaired = main_gui.read_settings(damaged)
    assert repaired.get("General", "language") in ("pt_br", "en_us")
    assert repaired.get("AI", "endpoint") == "http://localhost:11434/api/generate"


@pytest.mark.parametrize("content,expected", [
    ("[General]\nlanguage = pt-BR\n", "pt_br"),
    ("[General]\nlanguage = EN_US\n", "en_us"),
    ("[General]\nlanguage = klingon\n", None),
    ("", None),
])
def test_language_selector_shows_the_language_in_use(
    qtbot: Any, vault: MemoryKeyring, dialogs: DialogLog, tmp_path: Path, content: str, expected: Optional[str],
) -> None:
    (tmp_path / "settings.ini").write_text(content, encoding="utf-8")
    dialog = _open(qtbot)
    assert dialog.language_combo.currentData() == (expected or main_gui.translator.language)
    dialog.save_settings()
    assert not dialog.language_changed
    assert main_gui.read_settings(tmp_path / "settings.ini").get("General", "language") == dialog.language_combo.currentData()
