import os
import subprocess
import sys
from pathlib import Path
from typing import Dict

import pytest

from threatdeflect.ui import translations
from threatdeflect.ui.translations import Translator


@pytest.fixture
def settings_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    path = tmp_path / "settings.ini"
    monkeypatch.setattr(translations, "get_config_path", lambda: path)
    monkeypatch.setattr(translations.locale, "getlocale", lambda *args: ("pt_BR", "UTF-8"))
    return path


def isolated_environment(home: Path) -> Dict[str, str]:
    environment = dict(os.environ)
    environment.update({
        "HOME": str(home), "USERPROFILE": str(home), "APPDATA": str(home / "AppData" / "Roaming"),
        "XDG_CONFIG_HOME": str(home / ".config"), "PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring",
    })
    return environment


def test_importing_the_cli_does_not_create_a_settings_file(tmp_path: Path) -> None:
    outcome = subprocess.run(
        [sys.executable, "-c", "from threatdeflect.cli.main import app, translator; print(translator.language)"],
        env=isolated_environment(tmp_path), capture_output=True, text=True, timeout=120,
    )

    assert outcome.returncode == 0, outcome.stderr
    assert outcome.stdout.strip() in translations.SUPPORTED_LANGUAGES
    assert list(tmp_path.rglob("settings.ini")) == []


def test_shared_translator_does_not_store_the_detected_language(settings_path: Path) -> None:
    translator = Translator(persist_detected=False)

    assert translator.language == "pt_br"
    assert not settings_path.exists()


def test_detected_language_survives_a_settings_file_that_cannot_be_written(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(translations, "get_config_path", lambda: tmp_path / "missing-folder" / "settings.ini")
    monkeypatch.setattr(translations.locale, "getlocale", lambda *args: ("pt_BR", "UTF-8"))

    assert Translator().language == "pt_br"


def test_language_value_that_cannot_be_expanded_falls_back_to_the_system_language(settings_path: Path) -> None:
    settings_path.write_text("[General]\nlanguage = %(missing)s\n", encoding="utf-8")

    assert Translator().language == "pt_br"


HANDLER_COUNT = "import logging; from threatdeflect.cli.main import app; print(len(logging.getLogger().handlers))"
DAMAGE_SETTINGS = (
    "from threatdeflect.utils.utils import get_config_path; "
    "get_config_path().write_text('language = pt_br\\n[General\\n', encoding='utf-8'); "
)


@pytest.mark.parametrize("script", [HANDLER_COUNT, DAMAGE_SETTINGS + HANDLER_COUNT])
def test_importing_the_cli_does_not_start_logging_to_the_terminal(tmp_path: Path, script: str) -> None:
    outcome = subprocess.run(
        [sys.executable, "-c", script], env=isolated_environment(tmp_path), capture_output=True, text=True, timeout=120,
    )

    assert outcome.returncode == 0, outcome.stderr
    assert outcome.stdout.strip() == "0"
    assert "root:" not in outcome.stderr
