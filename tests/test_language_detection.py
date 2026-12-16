from typing import Optional, Tuple

import pytest

from threatdeflect.ui.translations import DEFAULT_LANGUAGE, detect_system_language

LocaleName = Tuple[Optional[str], Optional[str]]


@pytest.mark.parametrize(("system_locale", "expected"), [
    (("pt_BR", "UTF-8"), "pt_br"),
    (("pt_PT", "UTF-8"), "pt_br"),
    (("Portuguese_Brazil", "1252"), "pt_br"),
    (("Portuguese_Portugal", "1252"), "pt_br"),
    (("en_US", "UTF-8"), DEFAULT_LANGUAGE),
    (("English_United States", "1252"), DEFAULT_LANGUAGE),
    ((None, None), DEFAULT_LANGUAGE),
])
def test_system_language_is_detected_from_unix_and_windows_locale_names(
    monkeypatch: pytest.MonkeyPatch, system_locale: LocaleName, expected: str
) -> None:
    monkeypatch.setattr("threatdeflect.ui.translations.locale.getlocale", lambda: system_locale)
    assert detect_system_language() == expected
