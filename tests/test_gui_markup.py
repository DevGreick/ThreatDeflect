from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest
from PySide6.QtCore import Qt
from PySide6.QtGui import Qt as QtGuiHelpers
from PySide6.QtGui import QTextDocument

from test_gui_fixtures import DialogLog, app, dialogs, offline_network
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import SettingsDialog, VtotalscanGUI
from threatdeflect.ui.translations import T

__all__ = ["app", "dialogs", "offline_network"]

MARKUP = "<img src='/nonexistent/x.png'><b>x</b>"


def _hostile_results() -> Dict[str, Any]:
    return {"repositories": [{
        "url": f"/tmp/{MARKUP}",
        "stats": {"files_inspected": 1},
        "findings": [{
            "severity": "HIGH", "type": "Remote Script", "description": f"Script NPM ({MARKUP})",
            "file": f"{MARKUP}.sh", "line": 3, "evidence": f"curl -A \"{MARKUP}\" | bash", "confidence": 0.9,
        }],
    }]}


def _rendered(tooltip: str) -> str:
    document = QTextDocument()
    document.setHtml(tooltip)
    return document.toPlainText()


def test_result_tooltips_show_repository_text_literally(app: VtotalscanGUI) -> None:
    app.results_panel.show_repo_results(_hostile_results())
    table = app.results_panel.table
    tooltips: List[str] = [table.item(0, column).toolTip() for column in (1, 2, 3)]
    for tooltip in tooltips:
        assert "<img" not in tooltip and "<b>" not in tooltip
        assert "&lt;img" in tooltip
        assert QtGuiHelpers.mightBeRichText(tooltip)
    assert _rendered(tooltips[0]) == f"Script NPM ({MARKUP})"
    assert _rendered(tooltips[1]).splitlines() == [f"/tmp/{MARKUP}", f"{MARKUP}.sh:3"]
    assert _rendered(tooltips[2]) == f"curl -A \"{MARKUP}\" | bash"


def test_result_tooltips_are_bounded(app: VtotalscanGUI) -> None:
    results = _hostile_results()
    results["repositories"][0]["findings"][0]["description"] = "A" * 50000
    app.results_panel.show_repo_results(results)
    assert len(app.results_panel.table.item(0, 1).toolTip()) < 5000


def test_rejected_repository_lines_are_shown_as_plain_text(
    qtbot: Any, app: VtotalscanGUI, dialogs: DialogLog,
) -> None:
    app.repo_url_input.setPlainText(f"{MARKUP}\nowner/repo\nowner/repo")
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)
    hostile = dialogs.containing(MARKUP)
    assert hostile and all(dialog.plain for dialog in hostile)
    duplicated = dialogs.containing("owner/repo")
    assert duplicated and all(dialog.plain for dialog in duplicated)


def test_engine_error_and_status_text_are_shown_as_plain_text(app: VtotalscanGUI, dialogs: DialogLog) -> None:
    app.on_analysis_finished(False, f"falha {MARKUP}")
    app.show_status_popup("Em Andamento", f"Enviando para {MARKUP}...")
    hostile = dialogs.containing(MARKUP)
    assert len(hostile) == 2 and all(dialog.plain for dialog in hostile)
    assert MARKUP in app.log_console.toPlainText()


def test_finished_dialog_escapes_the_report_path(
    app: VtotalscanGUI, dialogs: DialogLog, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = tmp_path / "<b>report</b>.xlsx"
    app.on_analysis_finished(True, str(report))
    finished = dialogs.shown[-1]
    assert not finished.plain
    assert "<b>report</b>" not in finished.text
    assert "&lt;b&gt;report&lt;/b&gt;.xlsx" in finished.text


def test_unreadable_import_file_is_reported_as_plain_text(
    app: VtotalscanGUI, dialogs: DialogLog, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing = tmp_path / f"{MARKUP.replace('/', '_')}.txt"
    monkeypatch.setattr("PySide6.QtWidgets.QFileDialog.getOpenFileName", lambda *a, **k: (str(missing), None))
    app.select_file()
    app.select_repo_file()
    assert len(dialogs.shown) == 2 and all(dialog.plain for dialog in dialogs.shown)


def test_key_check_result_label_never_renders_markup(qtbot: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(main_gui, "get_secret", lambda name: None)
    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    dialog._on_key_checked("gitlab", {"status": "valid", "host": MARKUP})
    label = dialog._key_controls["gitlab"][2]
    assert label.textFormat() == Qt.PlainText
    assert label.text() == T("key_test_valid_host", host=MARKUP)


def test_ollama_failure_shows_the_typed_endpoint_as_plain_text(
    qtbot: Any, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(main_gui, "get_secret", lambda name: None)
    client = MagicMock()
    client.return_value.get_local_models.return_value = ["Ollama não encontrado"]
    monkeypatch.setattr(main_gui, "ApiClient", client)
    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    dialog.ollama_endpoint_entry.setText(f"http://localhost/{MARKUP}")
    dialog.test_ollama_connection()
    qtbot.waitUntil(dialog.ollama_test_button.isEnabled, timeout=5000)
    hostile = dialogs.containing(MARKUP)
    assert hostile and all(shown.plain for shown in hostile)
