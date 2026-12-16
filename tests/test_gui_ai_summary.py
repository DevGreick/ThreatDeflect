import threading
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from unittest.mock import MagicMock

import pytest

from test_gui_fixtures import DialogLog, app, dialogs, offline_network
from threatdeflect.core.engine import AiSummaryError
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import VtotalscanGUI
from threatdeflect.ui.translations import T

__all__ = ["app", "dialogs", "offline_network"]

WAIT_MS = 5000


def _repo_results(name: str) -> Dict[str, Any]:
    return {"repositories": [{"url": name, "stats": {"files_inspected": 1}, "findings": [], "review": []}]}


class SlowSummary:
    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()
        self.calls = 0

    def __call__(self, **kwargs: Any) -> str:
        self.calls += 1
        self.started.set()
        self.release.wait(10)
        names = [repo["url"] for repo in kwargs["analysis_data"]["repositories"]]
        return f"RESUMO {names}"


@pytest.fixture
def slow_summary(monkeypatch: pytest.MonkeyPatch) -> Iterator[SlowSummary]:
    summary = SlowSummary()
    monkeypatch.setattr(main_gui.engine, "generate_ai_summary", summary)
    yield summary
    summary.release.set()


@pytest.fixture
def ready(app: VtotalscanGUI) -> VtotalscanGUI:
    app.last_repo_results = _repo_results("REPO-A")
    app.populate_model_menu(["llama3.1:8b"])
    app._set_ui_for_analysis(False)
    return app


def test_second_summary_request_is_ignored_while_one_runs(
    qtbot: Any, ready: VtotalscanGUI, slow_summary: SlowSummary, tmp_path: Path,
) -> None:
    ready._initiate_ai_summary(generate_pdf=False)
    first = ready.ai_thread
    try:
        assert slow_summary.started.wait(5)
        assert not ready.btn_ai_summary.isEnabled()
        ready.on_analysis_finished(True, str(tmp_path / "report.xlsx"))
        assert not ready.btn_ai_summary.isEnabled()
        assert not ready.btn_ai_summary_pdf.isEnabled()
        ready._initiate_ai_summary(generate_pdf=False)
        assert ready.ai_thread is first
        assert slow_summary.calls == 1
    finally:
        slow_summary.release.set()
        first.wait(WAIT_MS)
    qtbot.waitUntil(ready.btn_ai_summary.isEnabled, timeout=WAIT_MS)
    assert ready.btn_ai_summary_pdf.isEnabled()
    assert ready.ai_summary_box.toPlainText() == "RESUMO ['REPO-A']"


def _scan_project(qtbot: Any, window: VtotalscanGUI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str) -> None:
    project = tmp_path / name
    project.mkdir()
    monkeypatch.setattr(main_gui.engine, "run_repo_analysis", lambda **kwargs: _repo_results(name))
    monkeypatch.setattr(
        "PySide6.QtWidgets.QFileDialog.getSaveFileName", lambda *a, **k: (str(tmp_path / f"{name}.xlsx"), None),
    )
    window.repo_url_input.setPlainText(str(project))
    window.btn_scan_repo.click()
    qtbot.waitUntil(window.btn_scan_repo.isEnabled, timeout=WAIT_MS)
    window.repo_thread.wait(WAIT_MS)


def test_summary_of_replaced_results_is_discarded(
    qtbot: Any, ready: VtotalscanGUI, slow_summary: SlowSummary, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    ready._initiate_ai_summary(generate_pdf=False)
    first = ready.ai_thread
    try:
        assert slow_summary.started.wait(5)
        _scan_project(qtbot, ready, monkeypatch, tmp_path, "REPO-B")
        assert ready.last_repo_results == _repo_results("REPO-B")
    finally:
        slow_summary.release.set()
        first.wait(WAIT_MS)
    qtbot.wait(100)
    assert "REPO-A" not in ready.ai_summary_box.toPlainText()
    assert ready.tab_view_results.currentWidget() is ready.results_panel
    assert ready.btn_ai_summary.isEnabled()

    slow_summary.started.clear()
    ready._initiate_ai_summary(generate_pdf=False)
    qtbot.waitUntil(lambda: ready.ai_summary_box.toPlainText() == "RESUMO ['REPO-B']", timeout=WAIT_MS)
    assert ready.tab_view_results.currentWidget() is ready.ai_summary_box


def test_pdf_summary_is_built_from_the_results_the_model_received(
    qtbot: Any, ready: VtotalscanGUI, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    target = tmp_path / "resumo.pdf"
    reports: list = []

    class FakeReport:
        def __init__(self, **kwargs: Any) -> None:
            self.sources = kwargs

        def generate_pdf_summary(self, filepath: str, summary: str) -> None:
            reports.append((self.sources, filepath, summary))

    monkeypatch.setattr(main_gui, "ReportGenerator", FakeReport)
    monkeypatch.setattr(main_gui.engine, "generate_ai_summary", lambda **kwargs: "RESUMO PDF")
    monkeypatch.setattr("PySide6.QtWidgets.QFileDialog.getSaveFileName", lambda *a, **k: (str(target), None))
    ready._initiate_ai_summary(generate_pdf=True)
    qtbot.waitUntil(lambda: bool(reports), timeout=WAIT_MS)
    sources, filepath, summary = reports[0]
    assert (filepath, summary) == (str(target), "RESUMO PDF")
    assert sources["repo_results"] == _repo_results("REPO-A")["repositories"]
    assert sources["repo_results"] is ready.ai_thread.analysis_data["repositories"]
    assert ready.ai_summary_box.toPlainText() == "RESUMO PDF"
    assert "resumo.pdf" in dialogs.shown[-1].text
    qtbot.waitUntil(ready.btn_ai_summary_pdf.isEnabled, timeout=WAIT_MS)


AI_FAILURES: List[Tuple[str, List[str], str]] = [
    ("model_missing", ["mistral:7b", "phi3:mini"], "ai_error_model_missing"),
    ("timeout", [], "ai_error_timeout"),
    ("unreachable", [], "ai_error_unreachable"),
    ("endpoint_missing", [], "ai_error_endpoint_missing"),
    ("endpoint_not_local", [], "ai_error_endpoint_not_local"),
    ("empty_answer", [], "ai_error_empty_answer"),
    ("no_analysis", [], "ai_error_no_analysis"),
]


@pytest.mark.parametrize("code, models, key", AI_FAILURES)
@pytest.mark.parametrize("as_pdf", [False, True])
def test_ai_failure_is_reported_and_never_saved_as_a_summary(
    qtbot: Any, ready: VtotalscanGUI, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    code: str, models: List[str], key: str, as_pdf: bool,
) -> None:
    def refused(**kwargs: Any) -> str:
        raise AiSummaryError(code, models)

    target = tmp_path / "resumo.pdf"
    report = MagicMock()
    monkeypatch.setattr(main_gui, "ReportGenerator", report)
    monkeypatch.setattr(main_gui.engine, "generate_ai_summary", refused)
    monkeypatch.setattr("PySide6.QtWidgets.QFileDialog.getSaveFileName", lambda *a, **k: (str(target), None))
    ready.tab_view_results.setCurrentWidget(ready.results_panel)
    ready._initiate_ai_summary(generate_pdf=as_pdf)
    qtbot.waitUntil(ready.btn_ai_summary.isEnabled, timeout=WAIT_MS)
    assert dialogs.shown[-1].kind == "warning"
    assert dialogs.shown[-1].text == T("ai_summary_failed_text")
    assert dialogs.shown[-1].plain
    report.assert_not_called()
    assert not target.exists()
    assert ready.ai_summary_box.toPlainText() == ""
    assert ready.tab_view_results.currentWidget() is ready.results_panel
    assert ready.btn_ai_summary_pdf.isEnabled()
    detail = T(key)
    if models:
        detail = f"{detail} {T('ai_error_models_available', models=', '.join(models))}"
    assert T("ai_summary_failed_log", detail=detail) in ready.log_console.toPlainText()


@pytest.mark.parametrize("answer", ["", "   ", None])
def test_blank_answer_is_reported_as_a_failure(
    qtbot: Any, ready: VtotalscanGUI, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch, answer: Optional[str],
) -> None:
    monkeypatch.setattr(main_gui.engine, "generate_ai_summary", lambda **kwargs: answer)
    ready._initiate_ai_summary(generate_pdf=False)
    qtbot.waitUntil(lambda: bool(dialogs.shown), timeout=WAIT_MS)
    assert dialogs.shown[-1].text == T("ai_summary_failed_text")
    assert T("ai_summary_failed_log", detail=T("ai_error_empty_answer")) in ready.log_console.toPlainText()
    assert ready.ai_summary_box.toPlainText() == ""


@pytest.mark.parametrize("summary", ["Erro: de digitação é o achado mais comum neste repositório.", "Erro ao contatar IA foi citado no log analisado."])
def test_summary_that_starts_like_an_error_message_is_still_shown(
    qtbot: Any, ready: VtotalscanGUI, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch, summary: str,
) -> None:
    monkeypatch.setattr(main_gui.engine, "generate_ai_summary", lambda **kwargs: summary)
    ready._initiate_ai_summary(generate_pdf=False)
    qtbot.waitUntil(lambda: ready.ai_summary_box.toPlainText() == summary, timeout=WAIT_MS)
    assert dialogs.shown == []


@pytest.mark.parametrize("listing, key", [
    (["Ollama não encontrado"], "ai_error_unreachable"),
    (["Erro: Endpoint não configurado"], "ai_error_endpoint_missing"),
    ([], "models_none"),
])
def test_model_list_failure_disables_the_selector_and_blocks_the_summary(
    ready: VtotalscanGUI, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch, listing: List[str], key: str,
) -> None:
    summary = MagicMock()
    monkeypatch.setattr(main_gui.engine, "generate_ai_summary", summary)
    ready.populate_model_menu(listing)
    assert [ready.selected_model.itemText(index) for index in range(ready.selected_model.count())] == [T(key)]
    assert not ready.selected_model.isEnabled()
    ready._initiate_ai_summary(generate_pdf=False)
    assert [(shown.kind, shown.title, shown.text) for shown in dialogs.shown] == [
        ("warning", T("ai_config_invalid_title"), T("ai_config_invalid_text")),
    ]
    assert ready.ai_thread is None
    summary.assert_not_called()


@pytest.mark.parametrize("first_model", ["interrogator:latest", "erro-detector", "llama3.1:8b"])
def test_any_model_name_keeps_the_selector_usable(ready: VtotalscanGUI, first_model: str) -> None:
    ready.populate_model_menu([first_model, "mistral:7b"])
    assert ready.selected_model.isEnabled()
    assert ready.selected_model.currentText() == first_model


def test_unexpected_ai_error_restores_the_interface(
    qtbot: Any, ready: VtotalscanGUI, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(**kwargs: Any) -> str:
        raise AttributeError("'NoneType' object has no attribute 'strip'")

    monkeypatch.setattr(main_gui.engine, "generate_ai_summary", broken)
    ready._initiate_ai_summary(generate_pdf=False)
    qtbot.waitUntil(lambda: bool(dialogs.shown), timeout=WAIT_MS)
    assert dialogs.shown[-1].kind == "warning"
    assert dialogs.shown[-1].text == T("ai_summary_failed_text")
    assert ready.btn_ai_summary.isEnabled() and ready.btn_ai_summary_pdf.isEnabled()
    assert ready.ai_summary_box.toPlainText() == ""
    assert "AttributeError" in ready.log_console.toPlainText()
    assert "NoneType" not in ready.log_console.toPlainText()
