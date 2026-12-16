from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFileDialog

from test_gui_fixtures import DialogLog, app, dialogs, offline_network
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import VtotalscanGUI
from threatdeflect.ui.translations import T

__all__ = ["app", "dialogs", "offline_network"]


def _previous_results() -> Dict[str, Any]:
    finding = {"severity": "HIGH", "type": "AWS Key", "file": "a.py", "line": 1, "evidence": "AKIA…[20]", "confidence": 0.9}
    return {"repositories": [{"url": "/tmp/old", "stats": {"files_inspected": 2}, "findings": [finding], "review": []}]}


@pytest.fixture
def scanned(app: VtotalscanGUI) -> VtotalscanGUI:
    app.last_repo_results = _previous_results()
    app.results_panel.show_repo_results(app.last_repo_results)
    app._set_ui_for_analysis(False)
    assert app.btn_ai_summary.isEnabled()
    return app


def _assert_previous_results_kept(window: VtotalscanGUI) -> None:
    assert window.last_repo_results == _previous_results()
    assert window.results_panel.table.rowCount() == 1
    assert window.btn_ai_summary.isEnabled() and window.btn_ai_summary_pdf.isEnabled()
    assert window.btn_scan_repo.isEnabled() and window.btn_scan_iocs.isEnabled() and window.btn_scan_files.isEnabled()
    assert not window.status_dot.active


@pytest.fixture
def save_dialog_calls(monkeypatch: pytest.MonkeyPatch) -> List[str]:
    calls: List[str] = []

    def cancelled(parent: Any, title: str, *args: Any, **kwargs: Any) -> Any:
        calls.append(title)
        return ("", "")

    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(cancelled))
    return calls


def test_cancelled_repository_scan_keeps_previous_results(
    qtbot: Any, scanned: VtotalscanGUI, save_dialog_calls: List[str], tmp_path: Path,
) -> None:
    scanned.repo_url_input.setPlainText(str(tmp_path))
    qtbot.mouseClick(scanned.btn_scan_repo, Qt.LeftButton)
    assert len(save_dialog_calls) == 1
    _assert_previous_results_kept(scanned)
    scanned.repo_url_input.setPlainText("")
    qtbot.mouseClick(scanned.btn_scan_repo, Qt.LeftButton)
    assert len(save_dialog_calls) == 1
    _assert_previous_results_kept(scanned)


def test_cancelled_target_scan_keeps_previous_results(
    qtbot: Any, scanned: VtotalscanGUI, save_dialog_calls: List[str],
) -> None:
    scanned.text_area.setPlainText("8.8.8.8")
    qtbot.mouseClick(scanned.btn_scan_iocs, Qt.LeftButton)
    assert len(save_dialog_calls) == 1
    _assert_previous_results_kept(scanned)


def test_target_scan_without_targets_warns_before_asking_where_to_save(
    qtbot: Any, scanned: VtotalscanGUI, save_dialog_calls: List[str], dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch,
) -> None:
    worker = MagicMock()
    monkeypatch.setattr(main_gui, "AnalysisWorker", worker)
    scanned.text_area.setPlainText("not a target\n\n")
    qtbot.mouseClick(scanned.btn_scan_iocs, Qt.LeftButton)
    assert save_dialog_calls == []
    assert [shown.kind for shown in dialogs.shown] == ["warning"]
    assert dialogs.shown[0].text == T("error_no_results")
    worker.assert_not_called()
    _assert_previous_results_kept(scanned)


def test_cancelled_file_scan_keeps_previous_results(
    qtbot: Any, scanned: VtotalscanGUI, save_dialog_calls: List[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    qtbot.mouseClick(scanned.btn_scan_files, Qt.LeftButton)
    _assert_previous_results_kept(scanned)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    monkeypatch.setattr(QFileDialog, "getOpenFileNames", staticmethod(lambda *a, **k: ([str(sample)], "")))
    qtbot.mouseClick(scanned.btn_scan_files, Qt.LeftButton)
    assert len(save_dialog_calls) == 1
    _assert_previous_results_kept(scanned)


def test_started_scan_replaces_previous_results(
    qtbot: Any, scanned: VtotalscanGUI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.setattr(main_gui, "RepoAnalysisWorker", MagicMock())
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(tmp_path / "r.xlsx"), "")))
    scanned.repo_url_input.setPlainText(str(tmp_path))
    qtbot.mouseClick(scanned.btn_scan_repo, Qt.LeftButton)
    assert scanned.last_repo_results is None
    assert scanned.results_panel.table.rowCount() == 0
    assert not scanned.btn_ai_summary.isEnabled()
    assert scanned.status_dot.active


def test_lines_that_are_not_targets_are_listed_and_the_scan_continues(
    app: VtotalscanGUI, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    worker = MagicMock()
    monkeypatch.setattr(main_gui, "AnalysisWorker", worker)
    report = str(tmp_path / "report.xlsx")
    monkeypatch.setattr("PySide6.QtWidgets.QFileDialog.getSaveFileName", lambda *args, **kwargs: (report, None))
    typed = "8.8.8.8\nnot a target\n<b>x</b>\nexample.org\n"
    app.text_area.setPlainText(typed)
    app.start_ioc_analysis()
    warning = dialogs.shown[0]
    assert (warning.kind, warning.title, warning.plain) == ("warning", T("invalid_entries_title"), True)
    assert warning.text == f"{T('invalid_target_entries_text')}\nnot a target\n<b>x</b>"
    assert f"{T('invalid_target_entries_text')} not a target, <b>x</b>" in app.log_console.toPlainText()
    worker.assert_called_once_with(typed, report)


def test_long_list_of_rejected_lines_is_summarised(
    app: VtotalscanGUI, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.setattr(main_gui, "AnalysisWorker", MagicMock())
    monkeypatch.setattr(
        "PySide6.QtWidgets.QFileDialog.getSaveFileName", lambda *args, **kwargs: (str(tmp_path / "report.xlsx"), None),
    )
    rejected = [f"not a target {number}" for number in range(main_gui.MAX_LISTED_ENTRIES + 7)]
    app.text_area.setPlainText("\n".join(["8.8.8.8", *rejected]))
    app.start_ioc_analysis()
    lines = dialogs.shown[0].text.splitlines()
    assert lines[1:-1] == rejected[: main_gui.MAX_LISTED_ENTRIES]
    assert lines[-1] == T("invalid_entries_more", count=7)


def test_valid_targets_alone_start_the_scan_without_a_warning(
    app: VtotalscanGUI, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.setattr(main_gui, "AnalysisWorker", MagicMock())
    monkeypatch.setattr(
        "PySide6.QtWidgets.QFileDialog.getSaveFileName", lambda *args, **kwargs: (str(tmp_path / "report.xlsx"), None),
    )
    app.text_area.setPlainText("8.8.8.8\nhxxp://example[.]org/a\n# note\n")
    app.start_ioc_analysis()
    assert dialogs.shown == []
