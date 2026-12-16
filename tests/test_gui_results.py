from pathlib import Path
from typing import Any, Dict, List

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel

from test_gui_fixtures import DialogLog, app, dialogs, offline_network
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import VtotalscanGUI
from threatdeflect.ui.translations import T

__all__ = ["app", "dialogs", "offline_network"]

UNREACHABLE_NOTE = "Repositório vazio ou inacessível."


def _unreachable(url: str) -> Dict[str, Any]:
    return {"url": url, "findings": [], "review": [], "notes": [UNREACHABLE_NOTE], "stats": {}}


def _clean(url: str) -> Dict[str, Any]:
    return {"url": url, "findings": [], "review": [], "notes": [], "stats": {"files_inspected": 4}}


def _with_finding(url: str) -> Dict[str, Any]:
    finding = {"severity": "HIGH", "type": "AWS Key", "file": "a.py", "line": 1, "evidence": "AKIA…[20]", "confidence": 0.9}
    return {"url": url, "findings": [finding], "review": [], "notes": [], "stats": {"files_inspected": 4}}


def test_unreachable_repository_is_not_shown_as_a_clean_scan(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    panel.show_repo_results({"repositories": [_unreachable("https://github.com/owner/typo")]})
    assert panel.unread_repositories == [("https://github.com/owner/typo", UNREACHABLE_NOTE)]
    assert panel.table.rowCount() == 0
    assert T("cli_repo_no_findings") not in panel.notice_text
    assert T("results_unread_state") in panel.notice_text
    assert "https://github.com/owner/typo" in panel.notice_text
    assert UNREACHABLE_NOTE in panel.notice_text


def test_clean_repository_keeps_the_no_findings_state(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    panel.show_repo_results({"repositories": [_clean("/tmp/project")]})
    assert panel.unread_repositories == []
    assert panel.notice_text == T("cli_repo_no_findings")


def test_listing_error_and_missing_repository_are_flagged_next_to_findings(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    failed = {"url": "https://gitlab.com/acme/api", "error": "Token do GitLab recusado", "findings": [], "stats": {}}
    panel.show_repo_results(
        {"repositories": [_with_finding("/tmp/project"), failed]},
        requested=["/tmp/project", "https://gitlab.com/acme/api", "https://github.com/owner/gone"],
    )
    assert panel.table.rowCount() == 1
    assert panel.unread_repositories == [
        ("https://gitlab.com/acme/api", "Token do GitLab recusado"),
        ("https://github.com/owner/gone", ""),
    ]
    assert "Token do GitLab recusado" in panel.notice_text
    assert "https://github.com/owner/gone" in panel.notice_text
    panel.clear_results()
    assert panel.unread_repositories == [] and panel.notice_text == ""


def test_unread_notice_never_renders_repository_markup(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    hostile = _unreachable("<b>owner</b>/<img src='/nonexistent/x.png'>")
    panel.show_repo_results({"repositories": [hostile, _with_finding("/tmp/project")]})
    panel.show_repo_results({"repositories": [hostile]})
    labels: List[QLabel] = [panel.findChild(QLabel, "warningNote"), panel.findChild(QLabel, "emptyState")]
    assert all(label is not None and label.textFormat() == Qt.PlainText for label in labels)


def test_finished_dialog_warns_when_a_repository_was_not_read(
    qtbot: Any, app: VtotalscanGUI, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    report = tmp_path / "report.xlsx"
    results = {"repositories": [_unreachable(str(project))]}
    monkeypatch.setattr(main_gui.engine, "run_repo_analysis", lambda **kwargs: results)
    monkeypatch.setattr("PySide6.QtWidgets.QFileDialog.getSaveFileName", lambda *a, **k: (str(report), None))
    app.repo_url_input.setPlainText(str(project))
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)
    qtbot.waitUntil(app.btn_scan_repo.isEnabled, timeout=5000)
    app.repo_thread.wait(5000)
    finished = dialogs.shown[-1]
    assert finished.kind == "warning"
    assert "report.xlsx" in finished.text
    assert finished.text.startswith(T("analysis_finished_unread_text", count=1, report_path="", report_path_text="")[:20])
    assert T("repo_unread_logged", repo=str(project)) in app.log_console.toPlainText()
    assert app.tab_view_results.currentWidget() is app.results_panel


def test_finished_dialog_stays_plain_success_for_a_clean_scan(
    qtbot: Any, app: VtotalscanGUI, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    results = {"repositories": [_clean(str(project))]}
    monkeypatch.setattr(main_gui.engine, "run_repo_analysis", lambda **kwargs: results)
    monkeypatch.setattr("PySide6.QtWidgets.QFileDialog.getSaveFileName", lambda *a, **k: (str(tmp_path / "r.xlsx"), None))
    app.repo_url_input.setPlainText(str(project))
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)
    qtbot.waitUntil(app.btn_scan_repo.isEnabled, timeout=5000)
    app.repo_thread.wait(5000)
    assert dialogs.shown[-1].kind != "warning"
    assert dialogs.shown[-1].text.startswith(T("analysis_finished_text")[:20])
