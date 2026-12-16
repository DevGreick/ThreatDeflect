import threading
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List

import pytest
from PySide6.QtWidgets import QFileDialog, QProgressBar

from test_gui_fixtures import app, dialogs, offline_network
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import VtotalscanGUI
from threatdeflect.ui.translations import T

__all__ = ["app", "dialogs", "offline_network"]

WAIT_MS = 5000
COUNT_FORMAT = "%v / %m (%p%)"


class PausedScan:
    def __init__(self, steps: List[int], total: int, results: Dict[str, Any]) -> None:
        self.steps = steps
        self.total = total
        self.results = results
        self.reported = threading.Event()
        self.release = threading.Event()

    def __call__(self, **kwargs: Any) -> Dict[str, Any]:
        for done in self.steps:
            kwargs["progress_callback"](done, self.total)
        self.reported.set()
        self.release.wait(10)
        return self.results


@pytest.fixture
def paused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Callable[[str, List[int], int, Dict[str, Any]], PausedScan]]:
    scans: List[PausedScan] = []
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *args, **kwargs: (str(tmp_path / "report.xlsx"), "")))

    def install(call: str, steps: List[int], total: int, results: Dict[str, Any]) -> PausedScan:
        scan = PausedScan(steps, total, results)
        scans.append(scan)
        monkeypatch.setattr(main_gui.engine, call, scan)
        return scan

    yield install
    for scan in scans:
        scan.release.set()


def _state(bar: QProgressBar) -> Dict[str, Any]:
    return {"range": (bar.minimum(), bar.maximum()), "value": bar.value(), "format": bar.format()}


def _folders(tmp_path: Path, count: int) -> List[Path]:
    folders = [tmp_path / f"project-{number}" for number in range(count)]
    for folder in folders:
        folder.mkdir()
    return folders


def test_scan_of_several_repositories_shows_how_many_are_done(
    qtbot: Any, app: VtotalscanGUI, paused: Callable[..., PausedScan], tmp_path: Path,
) -> None:
    folders = _folders(tmp_path, 3)
    scan = paused("run_repo_analysis", [0, 1, 2], 3, {"repositories": []})
    app.repo_url_input.setPlainText("\n".join(str(folder) for folder in folders))
    app.start_repo_analysis()
    assert _state(app.repo_progress_bar) == {"range": (0, 0), "value": -1, "format": T("repo_progress_text")}
    assert scan.reported.wait(5)
    qtbot.waitUntil(lambda: app.repo_progress_bar.value() == 2, timeout=WAIT_MS)
    assert _state(app.repo_progress_bar) == {"range": (0, 3), "value": 2, "format": COUNT_FORMAT}
    scan.release.set()
    qtbot.waitUntil(app.btn_scan_repo.isEnabled, timeout=WAIT_MS)
    app.repo_thread.wait(WAIT_MS)


def test_scan_of_one_repository_keeps_the_busy_bar(
    qtbot: Any, app: VtotalscanGUI, paused: Callable[..., PausedScan], tmp_path: Path,
) -> None:
    scan = paused("run_repo_analysis", [0, 1], 1, {"repositories": []})
    app.repo_url_input.setPlainText(str(_folders(tmp_path, 1)[0]))
    app.start_repo_analysis()
    assert scan.reported.wait(5)
    qtbot.wait(100)
    assert _state(app.repo_progress_bar) == {"range": (0, 0), "value": -1, "format": T("repo_progress_text")}
    scan.release.set()
    qtbot.waitUntil(app.btn_scan_repo.isEnabled, timeout=WAIT_MS)
    app.repo_thread.wait(WAIT_MS)


def test_next_repository_scan_starts_from_the_busy_bar_again(
    qtbot: Any, app: VtotalscanGUI, paused: Callable[..., PausedScan], tmp_path: Path,
) -> None:
    folders = _folders(tmp_path, 2)
    first = paused("run_repo_analysis", [0, 1, 2], 2, {"repositories": []})
    app.repo_url_input.setPlainText("\n".join(str(folder) for folder in folders))
    app.start_repo_analysis()
    qtbot.waitUntil(lambda: app.repo_progress_bar.value() == 2, timeout=WAIT_MS)
    first.release.set()
    qtbot.waitUntil(app.btn_scan_repo.isEnabled, timeout=WAIT_MS)
    app.repo_thread.wait(WAIT_MS)
    second = paused("run_repo_analysis", [], 2, {"repositories": []})
    app.start_repo_analysis()
    assert _state(app.repo_progress_bar) == {"range": (0, 0), "value": -1, "format": T("repo_progress_text")}
    second.release.set()
    qtbot.waitUntil(app.btn_scan_repo.isEnabled, timeout=WAIT_MS)
    app.repo_thread.wait(WAIT_MS)


def test_file_scan_shows_how_many_files_are_done(
    qtbot: Any, app: VtotalscanGUI, paused: Callable[..., PausedScan], monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    samples = [tmp_path / f"sample-{number}.bin" for number in range(4)]
    for sample in samples:
        sample.write_bytes(sample.name.encode())
    monkeypatch.setattr(
        QFileDialog, "getOpenFileNames", staticmethod(lambda *args, **kwargs: ([str(sample) for sample in samples], "")),
    )
    scan = paused("run_file_analysis", [0, 1, 3], 4, {"files": {}})
    app.start_file_analysis()
    assert _state(app.ioc_progress_bar) == {"range": (0, 0), "value": -1, "format": T("file_progress_text")}
    assert scan.reported.wait(5)
    qtbot.waitUntil(lambda: app.ioc_progress_bar.value() == 3, timeout=WAIT_MS)
    assert _state(app.ioc_progress_bar) == {"range": (0, 4), "value": 3, "format": COUNT_FORMAT}
    scan.release.set()
    qtbot.waitUntil(app.btn_scan_files.isEnabled, timeout=WAIT_MS)
    app.file_thread.wait(WAIT_MS)


def test_target_scan_keeps_counting_targets(
    qtbot: Any, app: VtotalscanGUI, paused: Callable[..., PausedScan],
) -> None:
    scan = paused("run_ioc_analysis", [0, 1], 2, {"ips": {}, "urls": {}})
    app.text_area.setPlainText("8.8.8.8\nexample.org")
    app.start_ioc_analysis()
    assert _state(app.ioc_progress_bar) == {"range": (0, 2), "value": 0, "format": COUNT_FORMAT}
    assert scan.reported.wait(5)
    qtbot.waitUntil(lambda: app.ioc_progress_bar.value() == 1, timeout=WAIT_MS)
    scan.release.set()
    qtbot.waitUntil(app.btn_scan_iocs.isEnabled, timeout=WAIT_MS)
    app.analysis_thread.wait(WAIT_MS)
