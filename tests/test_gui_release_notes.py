from typing import Any, Dict
from unittest.mock import patch

import pytest

from test_gui_fixtures import app, dialogs, offline_network
from threatdeflect.api.api_client import ApiClient
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import RELEASES_URL, VtotalscanGUI, release_page_url
from threatdeflect.ui.translations import T

__all__ = ["app", "dialogs", "offline_network"]

RELEASE_PAGE = "https://github.com/DevGreick/ThreatDeflect/releases/tag/v99.0.0"


def _client_release(payload: Dict[str, Any]) -> Dict[str, Any]:
    client = ApiClient()
    with patch.object(client, "_make_request", return_value=payload):
        return client.get_latest_release_info()


def _github_payload(**overrides: Any) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "tag_name": "v99.0.0", "name": "v99.0.0", "body": "## Novidades\n- item", "html_url": RELEASE_PAGE, "assets": [],
    }
    payload.update(overrides)
    return payload


def test_release_link_uses_the_address_the_client_returns() -> None:
    release = _client_release(_github_payload())
    assert release_page_url(release) == RELEASE_PAGE
    assert release_page_url(_client_release(_github_payload(html_url="https://evil.example/DevGreick/ThreatDeflect/"))) == RELEASES_URL


@pytest.mark.parametrize("overrides", [
    {"body": None}, {"name": None}, {"body": None, "name": None, "tag_name": None},
    {"assets": None}, {"assets": [{"name": None}, None, {"name": "ThreatDeflect-GUI-Linux"}]},
])
def test_release_without_notes_or_title_still_fills_the_updates_tab(
    app: VtotalscanGUI, overrides: Dict[str, Any],
) -> None:
    app.on_release_info_fetched(_client_release(_github_payload(**overrides)))
    shown = app.release_notes_box.toPlainText()
    assert T("release_notes_title") in shown
    assert "None" not in shown
    assert hasattr(app, "update_notification_widget")


def test_release_notes_keep_markup_from_the_release_as_text(app: VtotalscanGUI) -> None:
    hostile = "<img src='/nonexistent/x.png'><b>x</b>"
    app.on_release_info_fetched(_client_release(_github_payload(body=hostile, name=hostile)))
    assert app.release_notes_box.toPlainText().count(hostile) == 2
