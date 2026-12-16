import json
from pathlib import Path
from typing import Callable, Dict

import pytest

import threatdeflect
from threatdeflect.ui import translations
from threatdeflect.ui.translations import Translator

LANG_DIR = Path(threatdeflect.__file__).parent / "assets" / "lang"


def _strings(language: str) -> Dict[str, str]:
    return json.loads((LANG_DIR / f"{language}.json").read_text(encoding="utf-8"))


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Callable[[str], Path]:
    path = tmp_path / "settings.ini"
    monkeypatch.setattr(translations, "get_config_path", lambda: path)
    monkeypatch.setattr(translations.locale, "getlocale", lambda *args: ("en_US", "UTF-8"))

    def write(content: str) -> Path:
        path.write_text(content, encoding="utf-8")
        return path

    return write


@pytest.mark.parametrize("content", ["language = pt_br\n[General\n", "[General]\nlanguage = pt_br\n[General]\nlanguage = en_us\n", "\x00\x01"])
def test_damaged_settings_file_does_not_stop_the_translator(settings: Callable[[str], Path], content: str) -> None:
    path = settings(content)
    translator = Translator()
    assert translator.language == "en_us"
    assert translator.get("settings_button") == _strings("en_us")["settings_button"]
    assert path.read_text(encoding="utf-8") == content


@pytest.mark.parametrize("value", ["pt_BR", "pt-br", " PT_BR ", "pt_br"])
def test_language_value_is_normalised(settings: Callable[[str], Path], value: str) -> None:
    settings(f"[General]\nlanguage = {value}\n")
    translator = Translator()
    assert translator.language == "pt_br"
    assert translator.get("settings_button") == _strings("pt_br")["settings_button"]


@pytest.mark.parametrize("value", ["fr_fr", "../../etc/passwd", ""])
def test_unknown_language_falls_back_to_a_real_language(settings: Callable[[str], Path], value: str) -> None:
    path = settings(f"[General]\nlanguage = {value}\n")
    translator = Translator()
    assert translator.language == "en_us"
    assert not translator.get("results_tab").startswith("_")
    assert f"language = {value}".strip() in path.read_text(encoding="utf-8")


def test_missing_language_file_falls_back_to_english_strings(
    settings: Callable[[str], Path], monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    settings("[General]\nlanguage = pt_br\n")
    real_resource_path = translations.resource_path

    def without_portuguese(relative: str) -> str:
        if relative.endswith("pt_br.json"):
            return str(tmp_path / "absent.json")
        return real_resource_path(relative)

    monkeypatch.setattr(translations, "resource_path", without_portuguese)
    translator = Translator()
    assert translator.get("analyze_repos_button") == _strings("en_us")["analyze_repos_button"]
    assert translator.get("no_such_key") == "_no_such_key_"


def test_first_run_stores_the_detected_language(settings: Callable[[str], Path], tmp_path: Path) -> None:
    translator = Translator()
    assert translator.language == "en_us"
    assert "language = en_us" in (tmp_path / "settings.ini").read_text(encoding="utf-8")
