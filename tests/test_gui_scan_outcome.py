import html
from pathlib import Path
from typing import Any, Dict

import pytest
from PySide6.QtWidgets import QFileDialog

from test_gui_fixtures import DialogLog, app, dialogs, offline_network
from threatdeflect.core.engine import ReportWriteError
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import VtotalscanGUI
from threatdeflect.ui.translations import T

__all__ = ["app", "dialogs", "offline_network"]

WAIT_MS = 5000
MARKUP = "<b>x</b>"


@pytest.fixture
def report(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    target = tmp_path / f"{MARKUP} report.xlsx"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *args, **kwargs: (str(target), "")))
    return target


@pytest.fixture
def sample(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"sample")
    monkeypatch.setattr(QFileDialog, "getOpenFileNames", staticmethod(lambda *args, **kwargs: ([str(path)], "")))
    return path


def _finding_repository(url: str) -> Dict[str, Any]:
    finding = {"severity": "HIGH", "type": "AWS Key", "file": "a.py", "line": 1, "evidence": "AKIA…[20]", "confidence": 0.9}
    return {"url": url, "findings": [finding], "review": [], "notes": [], "stats": {"files_inspected": 4}}


def _engine_returns(monkeypatch: pytest.MonkeyPatch, call: str, results: Dict[str, Any]) -> None:
    monkeypatch.setattr(main_gui.engine, call, lambda **kwargs: results)


def _engine_cannot_write(monkeypatch: pytest.MonkeyPatch, call: str, results: Dict[str, Any]) -> None:
    def scan(**kwargs: Any) -> Dict[str, Any]:
        raise ReportWriteError(results)

    monkeypatch.setattr(main_gui.engine, call, scan)


def _scan_repository(qtbot: Any, window: VtotalscanGUI, folder: Path) -> None:
    window.repo_url_input.setPlainText(str(folder))
    window.start_repo_analysis()
    qtbot.waitUntil(window.btn_scan_repo.isEnabled, timeout=WAIT_MS)
    window.repo_thread.wait(WAIT_MS)


def _scan_targets(qtbot: Any, window: VtotalscanGUI) -> None:
    window.text_area.setPlainText("8.8.8.8\nhttps://example.org/a")
    window.start_ioc_analysis()
    qtbot.waitUntil(window.btn_scan_iocs.isEnabled, timeout=WAIT_MS)
    window.analysis_thread.wait(WAIT_MS)


def _scan_files(qtbot: Any, window: VtotalscanGUI) -> None:
    window.start_file_analysis()
    qtbot.waitUntil(window.btn_scan_files.isEnabled, timeout=WAIT_MS)
    window.file_thread.wait(WAIT_MS)


def _assert_only_the_report_failed(window: VtotalscanGUI, dialogs: DialogLog, report: Path) -> None:
    last = dialogs.shown[-1]
    assert (last.kind, last.title, last.plain) == ("warning", T("report_not_saved_title"), True)
    assert last.text == T("report_not_saved_text", path=report)
    log = window.log_console.toPlainText()
    assert T("report_not_saved_log", path=report) in log
    assert T("report_saved_log", path=report) not in log
    assert window.btn_ai_summary.isEnabled() and window.btn_ai_summary_pdf.isEnabled()
    assert window.btn_scan_repo.isEnabled() and window.btn_scan_iocs.isEnabled()


def test_repository_results_are_kept_when_only_the_report_cannot_be_written(
    qtbot: Any, app: VtotalscanGUI, dialogs: DialogLog, report: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    results = {"repositories": [_finding_repository(str(tmp_path))], "executive_summary": ""}
    _engine_cannot_write(monkeypatch, "run_repo_analysis", results)
    _scan_repository(qtbot, app, tmp_path)
    assert app.last_repo_results is results
    assert app.results_panel.table.rowCount() == 1
    assert app.tab_view_results.currentWidget() is app.results_panel
    assert T("repo_findings_logged", findings=1, review=0) in app.log_console.toPlainText()
    _assert_only_the_report_failed(app, dialogs, report)


def test_target_results_are_kept_when_only_the_report_cannot_be_written(
    qtbot: Any, app: VtotalscanGUI, dialogs: DialogLog, report: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    results = {"ips": {"8.8.8.8": {"virustotal": {}}}, "urls": {"https://example.org/a": {"virustotal": {}}}}
    _engine_cannot_write(monkeypatch, "run_ioc_analysis", results)
    _scan_targets(qtbot, app)
    assert app.last_ioc_results is results
    _assert_only_the_report_failed(app, dialogs, report)


def test_file_results_are_kept_when_only_the_report_cannot_be_written(
    qtbot: Any, app: VtotalscanGUI, dialogs: DialogLog, report: Path, sample: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    results = {"files": {"0" * 64: {"filename": "sample.bin", "virustotal": {}}}}
    _engine_cannot_write(monkeypatch, "run_file_analysis", results)
    _scan_files(qtbot, app)
    assert app.last_file_results is results
    _assert_only_the_report_failed(app, dialogs, report)


def _finished_text(key: str, report: Path, **counts: int) -> str:
    return T(key).format(report_path=report.as_uri(), report_path_text=html.escape(str(report)), **counts)


def test_targets_that_failed_are_reported_as_not_analysed(
    qtbot: Any, app: VtotalscanGUI, dialogs: DialogLog, report: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    hostile_url = f"https://example.org/{MARKUP}"
    results = {
        "ips": {"8.8.8.8": {"error": "Falha inesperada na análise (Timeout)"}, "1.1.1.1": {"virustotal": {}}},
        "urls": {hostile_url: {"error": f"falha {MARKUP}"}},
    }
    _engine_returns(monkeypatch, "run_ioc_analysis", results)
    _scan_targets(qtbot, app)
    last = dialogs.shown[-1]
    assert last.kind == "warning"
    assert last.text == _finished_text("analysis_finished_failed_targets_text", report, count=2, total=3)
    log = app.log_console.toPlainText()
    assert T("target_not_analysed_logged", target="8.8.8.8", reason="Falha inesperada na análise (Timeout)") in log
    assert T("target_not_analysed_logged", target=hostile_url, reason=f"falha {MARKUP}") in log
    assert "1.1.1.1" not in log
    assert app.last_ioc_results is results


def test_files_that_failed_are_reported_by_name_as_not_analysed(
    qtbot: Any, app: VtotalscanGUI, dialogs: DialogLog, report: Path, sample: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    results = {"files": {"0" * 64: {"error": "Falha inesperada na análise (KeyError)", "filename": "sample.bin"}}}
    _engine_returns(monkeypatch, "run_file_analysis", results)
    _scan_files(qtbot, app)
    last = dialogs.shown[-1]
    assert last.kind == "warning"
    assert last.text == _finished_text("analysis_finished_failed_targets_text", report, count=1, total=1)
    assert T("target_not_analysed_logged", target="sample.bin", reason="Falha inesperada na análise (KeyError)") in (
        app.log_console.toPlainText()
    )


def test_targets_without_errors_keep_the_plain_success_message(
    qtbot: Any, app: VtotalscanGUI, dialogs: DialogLog, report: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    results = {
        "ips": {"8.8.8.8": {"virustotal": {"error": "Not Found"}, "error": ""}},
        "urls": {"https://example.org/a": {"virustotal": {}, "error": None}},
    }
    _engine_returns(monkeypatch, "run_ioc_analysis", results)
    _scan_targets(qtbot, app)
    last = dialogs.shown[-1]
    assert last.kind != "warning"
    assert last.text == _finished_text("analysis_finished_text", report)
    assert T("target_not_analysed_logged", target="8.8.8.8", reason="")[:12] not in app.log_console.toPlainText()


def test_failed_targets_are_still_listed_when_the_report_cannot_be_written(
    qtbot: Any, app: VtotalscanGUI, dialogs: DialogLog, report: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    results = {"ips": {"8.8.8.8": {"error": "sem resposta"}}, "urls": {}}
    _engine_cannot_write(monkeypatch, "run_ioc_analysis", results)
    _scan_targets(qtbot, app)
    assert T("target_not_analysed_logged", target="8.8.8.8", reason="sem resposta") in app.log_console.toPlainText()
    _assert_only_the_report_failed(app, dialogs, report)


def test_repository_with_an_error_is_reported_as_not_analysed(
    qtbot: Any, app: VtotalscanGUI, dialogs: DialogLog, report: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    failed = {
        "url": str(tmp_path), "risk_score": 0, "findings": [], "review": [], "error": "Falha inesperada na análise (OSError)",
        "notes": ["Repositório não analisado: Falha inesperada na análise (OSError)"], "stats": {"files_inspected": 9},
    }
    _engine_returns(monkeypatch, "run_repo_analysis", {"repositories": [failed], "executive_summary": ""})
    _scan_repository(qtbot, app, tmp_path)
    last = dialogs.shown[-1]
    assert last.kind == "warning"
    assert last.text == _finished_text("analysis_finished_unread_text", report, count=1)
    assert app.results_panel.unread_repositories == [(str(tmp_path), "Falha inesperada na análise (OSError)")]
    assert T("results_unread_state") in app.results_panel.notice_text
    assert T("repo_unread_logged", repo=str(tmp_path)) in app.log_console.toPlainText()
