import threading
import time
from typing import Any, Dict, Iterator, List

import pytest
from PySide6.QtCore import QThread

from test_gui_fixtures import app, dialogs, offline_network
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import DownloadWorker, SettingsDialog, VtotalscanGUI

__all__ = ["app", "dialogs", "offline_network"]

STOP_DEADLINE = 2.0
WAIT_MS = 5000
START_MODELS = VtotalscanGUI.load_models_async
START_RELEASE_NOTES = VtotalscanGUI.load_release_notes_async
START_API_USAGE = VtotalscanGUI._update_api_usage


class Gate:
    def __init__(self) -> None:
        self.release = threading.Event()
        self.entered: Dict[str, threading.Event] = {}

    def block(self, name: str) -> None:
        self.entered.setdefault(name, threading.Event()).set()
        self.release.wait(10)

    def wait_for(self, *names: str) -> bool:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if all(name in self.entered and self.entered[name].is_set() for name in names):
                return True
            time.sleep(0.01)
        return False


@pytest.fixture
def gate(monkeypatch: pytest.MonkeyPatch) -> Iterator[Gate]:
    blocker = Gate()

    class SlowClient:
        def get_local_models(self) -> List[str]:
            blocker.block("models")
            return []

        def get_latest_release_info(self) -> Dict[str, Any]:
            blocker.block("release")
            return {"error": "x"}

        def get_api_usage_stats(self) -> Dict[str, Any]:
            blocker.block("usage")
            return {}

        def check_api_key(self, service: str, key: str) -> Dict[str, Any]:
            blocker.block("key")
            return {"status": "valid"}

    def slow_summary(**kwargs: Any) -> str:
        blocker.block("summary")
        return "RESUMO"

    def slow_download(*args: Any, **kwargs: Any) -> Any:
        blocker.block("download")
        raise main_gui.requests.ConnectionError("offline")

    monkeypatch.setattr(main_gui, "ApiClient", SlowClient)
    monkeypatch.setattr(main_gui.engine, "generate_ai_summary", slow_summary)
    monkeypatch.setattr(main_gui.requests, "get", slow_download)
    yield blocker
    blocker.release.set()


def _settle(workers: List[QThread]) -> None:
    for worker in workers:
        worker.wait(WAIT_MS)


def test_closing_window_stops_every_background_worker(qtbot: Any, app: VtotalscanGUI, gate: Gate) -> None:
    app.last_repo_results = {"repositories": [{"url": "REPO", "findings": []}]}
    app.populate_model_menu(["llama3.1:8b"])
    app._set_ui_for_analysis(False)
    START_MODELS(app)
    START_RELEASE_NOTES(app)
    START_API_USAGE(app)
    app._initiate_ai_summary(generate_pdf=False)
    workers: List[QThread] = [app.models_thread, app.release_thread, app.usage_thread, app.ai_thread]
    try:
        assert gate.wait_for("models", "release", "usage", "summary")
        closed_at = time.monotonic()
        app.close()
        assert time.monotonic() - closed_at < STOP_DEADLINE
        assert [worker.isRunning() for worker in workers] == [False, False, False, False]
    finally:
        gate.release.set()
        _settle(workers)
    qtbot.wait(50)
    assert app.ai_summary_box.toPlainText() != "RESUMO"


def test_key_check_and_download_stop_with_the_application(
    qtbot: Any, gate: Gate, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(main_gui, "get_secret", lambda name: None)
    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    dialog.vt_key_entry.setText("typed-" + "key")
    dialog.start_key_check("virustotal")
    download = DownloadWorker(
        "https://github.com/DevGreick/ThreatDeflect/releases/download/v9/App-GUI-Linux", "App-GUI-Linux", "sha256:" + "a" * 64,
    )
    outcome: List[Any] = []
    download.finished.connect(lambda ok, path, error: outcome.append((ok, path, error)))
    main_gui.start_tracked(download)
    workers: List[QThread] = [dialog._key_workers["virustotal"], download]
    try:
        assert gate.wait_for("key", "download")
        stopped_at = time.monotonic()
        assert main_gui.stop_background_workers()
        assert time.monotonic() - stopped_at < STOP_DEADLINE
        assert [worker.isRunning() for worker in workers] == [False, False]
    finally:
        gate.release.set()
        _settle(workers)
    qtbot.wait(50)
    assert outcome == []


class StubbornWorker(QThread):
    def __init__(self, release: threading.Event) -> None:
        super().__init__()
        self.release = release

    def run(self) -> None:
        self.release.wait(10)


class HardExit(Exception):
    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


def _hard_exit(code: int) -> None:
    raise HardExit(code)


def test_process_exits_without_destroying_a_worker_that_will_not_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()
    worker = StubbornWorker(release)
    monkeypatch.setattr(main_gui.os, "_exit", _hard_exit)
    monkeypatch.setattr(main_gui, "ANALYSIS_STOP_TIMEOUT_MS", 100)
    main_gui.start_tracked(worker)
    try:
        with pytest.raises(HardExit) as hard:
            main_gui.finish_process(3)
        assert hard.value.code == 3
    finally:
        release.set()
        worker.wait(WAIT_MS)
    with pytest.raises(SystemExit) as clean:
        main_gui.finish_process(0)
    assert clean.value.code == 0
