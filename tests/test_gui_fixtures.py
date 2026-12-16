import socket
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List

import pytest
from PySide6.QtCore import Qt, QThread
from PySide6.QtWidgets import QFileDialog, QMessageBox

from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import VtotalscanGUI


ICON_KINDS: Dict[QMessageBox.Icon, str] = {
    QMessageBox.Information: "information",
    QMessageBox.Warning: "warning",
    QMessageBox.Critical: "critical",
    QMessageBox.Question: "question",
}


@dataclass
class ShownDialog:
    kind: str
    title: str
    text: str
    plain: bool


@dataclass
class DialogLog:
    shown: List[ShownDialog] = field(default_factory=list)
    answer: QMessageBox.StandardButton = QMessageBox.No

    def kinds(self) -> List[str]:
        return [dialog.kind for dialog in self.shown]

    def texts(self) -> str:
        return "\n".join(f"{dialog.title}\n{dialog.text}" for dialog in self.shown)

    def containing(self, fragment: str) -> List[ShownDialog]:
        return [dialog for dialog in self.shown if fragment in dialog.text]


@pytest.fixture(autouse=True)
def offline_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[List[str]]:
    attempts: List[str] = []

    def refuse(*args: Any, **kwargs: Any) -> None:
        attempts.append(repr(args[-2:]))
        raise AssertionError("a GUI test tried to reach the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    yield attempts
    assert not attempts


@pytest.fixture(autouse=True)
def dialogs(monkeypatch: pytest.MonkeyPatch) -> DialogLog:
    log = DialogLog()

    def static_box(kind: str) -> Any:
        def show(parent: Any, title: str, text: str, *args: Any, **kwargs: Any) -> QMessageBox.StandardButton:
            log.shown.append(ShownDialog(kind, str(title), str(text), False))
            return log.answer if kind == "question" or len(args) > 0 else QMessageBox.Ok
        return staticmethod(show)

    def run_box(box: QMessageBox) -> int:
        kind = ICON_KINDS.get(box.icon(), "exec")
        log.shown.append(ShownDialog(kind, box.windowTitle(), box.text(), box.textFormat() == Qt.PlainText))
        asks = bool(box.standardButtons() & QMessageBox.No)
        return int(log.answer.value) if asks else int(QMessageBox.Ok.value)

    for kind in ("information", "warning", "critical", "question"):
        monkeypatch.setattr(QMessageBox, kind, static_box(kind))
    monkeypatch.setattr(QMessageBox, "exec", run_box)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *args, **kwargs: ("", "")))
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *args, **kwargs: ("", "")))
    monkeypatch.setattr(QFileDialog, "getOpenFileNames", staticmethod(lambda *args, **kwargs: ([], "")))
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", staticmethod(lambda *args, **kwargs: ""))
    return log


@pytest.fixture
def app(qtbot: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[VtotalscanGUI]:
    monkeypatch.setattr(VtotalscanGUI, "load_models_async", lambda self: None)
    monkeypatch.setattr(VtotalscanGUI, "load_release_notes_async", lambda self: None)
    monkeypatch.setattr(VtotalscanGUI, "check_api_key_on_startup", lambda self: None)
    monkeypatch.setattr(VtotalscanGUI, "_update_api_usage", lambda self: None)
    monkeypatch.setattr(
        VtotalscanGUI, "_start_rate_limit_check", lambda self, repo_urls, github_count: self._launch_repo_analysis(repo_urls),
    )
    window = VtotalscanGUI()
    qtbot.addWidget(window)
    window.show()
    yield window
    main_gui.stop_background_workers()
    main_gui._BACKGROUND_WORKERS[:] = [
        worker for worker in main_gui._BACKGROUND_WORKERS if isinstance(worker, QThread) and worker.isRunning()
    ]
