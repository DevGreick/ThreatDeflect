import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from unittest.mock import MagicMock

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QMessageBox

from test_gui_fixtures import DialogLog, app, dialogs, offline_network
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import SettingsDialog, VtotalscanGUI
from threatdeflect.ui.translations import T

__all__ = ["app", "dialogs", "offline_network"]

WAIT_MS = 5000
START_RATE_CHECK = VtotalscanGUI._start_rate_limit_check
PLENTY = {"remaining": 4990, "limit": 5000, "reset": 0}
ALMOST_OUT = {"remaining": 2, "limit": 60, "reset": 0}
UNKNOWN = {"remaining": 0, "limit": 0, "reset": 0}


class GitHubStub:
    def __init__(self, answer: Optional[Dict[str, int]], hold: bool = False) -> None:
        self.answer = answer
        self.release = threading.Event()
        self.started = threading.Event()
        self.created = 0
        if not hold:
            self.release.set()

    def __call__(self) -> "GitHubStub":
        self.created += 1
        return self

    def check_github_rate_limit(self) -> Dict[str, int]:
        self.started.set()
        self.release.wait(3)
        if self.answer is None:
            raise RuntimeError("offline")
        return self.answer


@pytest.fixture
def scan(app: VtotalscanGUI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[MagicMock]:
    worker = MagicMock()
    monkeypatch.setattr(VtotalscanGUI, "_start_rate_limit_check", START_RATE_CHECK)
    monkeypatch.setattr(main_gui, "RepoAnalysisWorker", worker)
    monkeypatch.setattr("PySide6.QtWidgets.QFileDialog.getSaveFileName", lambda *a, **k: (str(tmp_path / "r.xlsx"), None))
    yield worker


def _use(monkeypatch: pytest.MonkeyPatch, stub: GitHubStub) -> GitHubStub:
    monkeypatch.setattr(main_gui, "ApiClient", stub)
    return stub


def test_rate_limit_check_does_not_block_the_window(
    qtbot: Any, app: VtotalscanGUI, scan: MagicMock, monkeypatch: pytest.MonkeyPatch,
) -> None:
    stub = _use(monkeypatch, GitHubStub(PLENTY, hold=True))
    app.repo_url_input.setPlainText("https://github.com/owner/repo")
    clicked_at = time.monotonic()
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)
    try:
        assert time.monotonic() - clicked_at < 1.0
        assert stub.started.wait(2)
        scan.assert_not_called()
        assert not app.btn_scan_repo.isEnabled()
        assert app.repo_action_stack.currentWidget() is app.progress_repo_container
        assert app.repo_progress_bar.format() == T("rate_limit_checking")
    finally:
        stub.release.set()
    qtbot.waitUntil(lambda: scan.called, timeout=WAIT_MS)
    assert scan.call_args.args[0] == ["https://github.com/owner/repo"]
    assert "4990/5000" in app.log_console.toPlainText()


@pytest.mark.parametrize("answer", [UNKNOWN, None])
def test_failed_rate_limit_check_is_not_reported_as_an_exhausted_limit(
    qtbot: Any, app: VtotalscanGUI, scan: MagicMock, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch,
    answer: Optional[Dict[str, int]],
) -> None:
    _use(monkeypatch, GitHubStub(answer))
    app.repo_url_input.setPlainText("owner/repo")
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)
    qtbot.waitUntil(lambda: scan.called, timeout=WAIT_MS)
    assert dialogs.shown == []
    assert T("rate_limit_unknown_log") in app.log_console.toPlainText()
    assert "0/0" not in app.log_console.toPlainText()


@pytest.mark.parametrize("answer,starts", [(QMessageBox.No, False), (QMessageBox.Yes, True)])
def test_low_rate_limit_asks_before_scanning(
    qtbot: Any, app: VtotalscanGUI, scan: MagicMock, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch,
    answer: QMessageBox.StandardButton, starts: bool,
) -> None:
    dialogs.answer = answer
    _use(monkeypatch, GitHubStub(ALMOST_OUT))
    app.repo_url_input.setPlainText("owner/repo")
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)
    qtbot.waitUntil(lambda: bool(dialogs.shown), timeout=WAIT_MS)
    assert dialogs.shown[0].kind == "warning" and "2/60" in dialogs.shown[0].text
    qtbot.waitUntil(lambda: scan.called or app.btn_scan_repo.isEnabled(), timeout=WAIT_MS)
    assert scan.called is starts
    assert app.btn_scan_repo.isEnabled() is not starts


def test_gitlab_and_local_scans_skip_the_github_check(
    qtbot: Any, app: VtotalscanGUI, scan: MagicMock, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    stub = _use(monkeypatch, GitHubStub(ALMOST_OUT))
    project = tmp_path / "project"
    project.mkdir()
    app.repo_url_input.setPlainText(f"https://gitlab.com/acme/api\n{project}")
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)
    scan.assert_called_once()
    assert stub.created == 0


def test_cancel_during_rate_limit_check_restores_the_window(
    qtbot: Any, app: VtotalscanGUI, scan: MagicMock, monkeypatch: pytest.MonkeyPatch,
) -> None:
    stub = _use(monkeypatch, GitHubStub(PLENTY, hold=True))
    app.repo_url_input.setPlainText("owner/repo")
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)
    try:
        assert stub.started.wait(2)
        qtbot.mouseClick(app.btn_cancel_repo_scan, Qt.LeftButton)
        assert app.btn_scan_repo.isEnabled()
        assert app.repo_action_stack.currentIndex() == 0
    finally:
        stub.release.set()
    app.rate_thread.wait(WAIT_MS)
    qtbot.wait(100)
    scan.assert_not_called()


def test_ollama_connection_test_does_not_block_the_dialog(
    qtbot: Any, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch,
) -> None:
    release = threading.Event()
    endpoints: List[str] = []

    class SlowOllama:
        ai_endpoint = ""

        def get_local_models(self) -> List[str]:
            endpoints.append(self.ai_endpoint)
            release.wait(3)
            return ["llama3.1:8b"]

    monkeypatch.setattr(main_gui, "get_secret", lambda name: None)
    monkeypatch.setattr(main_gui, "ApiClient", SlowOllama)
    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    dialog.ollama_endpoint_entry.setText("http://localhost:11434/api/generate")
    started_at = time.monotonic()
    dialog.test_ollama_connection()
    try:
        assert time.monotonic() - started_at < 1.0
        assert not dialog.ollama_test_button.isEnabled()
        assert dialogs.shown == []
    finally:
        release.set()
    qtbot.waitUntil(dialog.ollama_test_button.isEnabled, timeout=WAIT_MS)
    assert endpoints == ["http://localhost:11434/api/generate"]
    assert [shown.kind for shown in dialogs.shown] == ["information"]
