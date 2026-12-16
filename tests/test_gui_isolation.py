from typing import Any, List
from unittest.mock import MagicMock

import pytest
from PySide6.QtCore import Qt

from test_gui_fixtures import DialogLog, app, dialogs, offline_network
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import VtotalscanGUI

__all__ = ["app", "dialogs", "offline_network"]


def test_remote_scan_through_the_shared_fixture_never_queries_github(
    qtbot: Any, app: VtotalscanGUI, monkeypatch: pytest.MonkeyPatch, tmp_path: Any,
) -> None:
    client = MagicMock()
    monkeypatch.setattr(main_gui, "ApiClient", client)
    monkeypatch.setattr(main_gui, "RepoAnalysisWorker", MagicMock())
    monkeypatch.setattr("PySide6.QtWidgets.QFileDialog.getSaveFileName", lambda *a, **k: (str(tmp_path / "r.xlsx"), None))
    app.repo_url_input.setPlainText("https://github.com/user/repo")
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)
    client.assert_not_called()
