from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest
from PySide6.QtWidgets import QFileDialog

from test_gui_fixtures import app, dialogs, offline_network
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import VtotalscanGUI

__all__ = ["app", "dialogs", "offline_network"]

WAIT_MS = 5000


def _clean(url: str) -> Dict[str, Any]:
    return {"url": url, "findings": [], "review": [], "notes": [], "stats": {"files_inspected": 3}}


@pytest.fixture
def project(tmp_path: Path) -> Path:
    folder = tmp_path / "project"
    folder.mkdir()
    return folder


@pytest.fixture
def report(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    target = tmp_path / "report.xlsx"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *args, **kwargs: (str(target), "")))
    return target


def _scan(qtbot: Any, window: VtotalscanGUI, project: Path) -> None:
    window.repo_url_input.setPlainText(str(project))
    window.start_repo_analysis()
    qtbot.waitUntil(window.btn_scan_repo.isEnabled, timeout=WAIT_MS)
    window.repo_thread.wait(WAIT_MS)


@pytest.mark.parametrize("listing, chosen, expected", [
    (["llama3.1:8b", "mistral:7b"], 1, "mistral:7b"),
    (["llama3.1:8b", "mistral:7b"], 0, "llama3.1:8b"),
    (["Ollama não encontrado"], 0, None),
    ([], 0, None),
])
def test_repository_scan_uses_the_model_selected_for_the_summary(
    qtbot: Any, app: VtotalscanGUI, project: Path, report: Path, monkeypatch: pytest.MonkeyPatch,
    listing: List[str], chosen: int, expected: Optional[str],
) -> None:
    requests_seen: List[Dict[str, Any]] = []

    def scan(**kwargs: Any) -> Dict[str, Any]:
        requests_seen.append(kwargs)
        return {"repositories": [_clean(str(project))]}

    monkeypatch.setattr(main_gui.engine, "run_repo_analysis", scan)
    app.populate_model_menu(listing)
    app.selected_model.setCurrentIndex(chosen)
    _scan(qtbot, app, project)
    assert [request["ai_model"] for request in requests_seen] == [expected]


def test_repository_scan_before_the_models_load_lets_the_engine_choose(
    qtbot: Any, app: VtotalscanGUI, project: Path, report: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests_seen: List[Dict[str, Any]] = []

    def scan(**kwargs: Any) -> Dict[str, Any]:
        requests_seen.append(kwargs)
        return {"repositories": [_clean(str(project))]}

    monkeypatch.setattr(main_gui.engine, "run_repo_analysis", scan)
    _scan(qtbot, app, project)
    assert [request["ai_model"] for request in requests_seen] == [None]
