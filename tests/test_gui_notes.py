from typing import Any, Dict, List

from PySide6.QtWidgets import QPlainTextEdit

from test_gui_fixtures import app, dialogs, offline_network
from threatdeflect.core.repository_analyzer import AI_NOT_CONFIGURED_NOTE, AI_NOT_USED_NOTE
from threatdeflect.ui.main_gui import VtotalscanGUI
from threatdeflect.ui.translations import T
from threatdeflect.ui.widgets import ResultsPanel

__all__ = ["app", "dialogs", "offline_network"]

LEFT_OUT = (
    "3 arquivos ficaram fora da análise (pastas de build ou de terceiros e bibliotecas conhecidas). "
    "O modo paranoico analisa esses arquivos."
)
INCOMPLETE = "Listagem incompleta: 5000 de 9120 arquivos analisados."
SUPPRESSED = (
    "2 achados foram ocultados por marcadores de supressão escritos no próprio código (nosec, gitleaks:allow e similares). "
    "O modo paranoico desconsidera esses marcadores."
)
MARKUP = "<b>negrito</b> <img src='/nonexistent/x.png'> &amp; <a href='https://example.org'>link</a>"
NOTES: List[str] = [LEFT_OUT, INCOMPLETE, SUPPRESSED, MARKUP]
UNREACHABLE = "Repositório vazio ou inacessível."
WITHOUT_AI = f"7 itens de confiança intermediária aguardam revisão manual {AI_NOT_CONFIGURED_NOTE}."
AFTER_AI = f"7 itens de confiança intermediária aguardam revisão manual {AI_NOT_USED_NOTE}."


def _repository(url: str, notes: List[str], findings: int = 0, files: int = 4, **extra: Any) -> Dict[str, Any]:
    finding = {"severity": "HIGH", "type": "AWS Key", "file": "a.py", "line": 1, "evidence": "AKIA…[20]", "confidence": 0.9}
    return {
        "url": url, "findings": [finding] * findings, "review": [], "notes": list(notes),
        "stats": {"files_inspected": files}, **extra,
    }


def _notes_box(panel: ResultsPanel) -> QPlainTextEdit:
    box = panel.findChild(QPlainTextEdit, "scanNotes")
    assert box is not None and box.isReadOnly()
    return box


def test_notes_of_an_analysed_repository_are_listed_in_full_next_to_the_findings(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    panel.show_repo_results({"repositories": [_repository("/tmp/project", NOTES, findings=2)]})
    assert panel.notes_text.splitlines() == NOTES
    assert not _notes_box(panel).isHidden()
    assert panel.table.rowCount() == 2


def test_notes_are_listed_when_the_scan_has_no_findings(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    panel.show_repo_results({"repositories": [_repository("/tmp/project", [LEFT_OUT, SUPPRESSED])]})
    assert panel.notice_text == T("cli_repo_no_findings")
    assert panel.notes_text.splitlines() == [LEFT_OUT, SUPPRESSED]
    assert not _notes_box(panel).isHidden()


def test_notes_keep_markup_and_long_text_literally(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    long_note = "arquivo " + "x" * 6000 + " fim"
    panel.show_repo_results({"repositories": [_repository("/tmp/project", [MARKUP, long_note])]})
    assert panel.notes_text == f"{MARKUP}\n{long_note}"
    assert _notes_box(panel).document().toPlainText() == f"{MARKUP}\n{long_note}"
    assert "negrito" in _notes_box(panel).toPlainText() and "<b>" in _notes_box(panel).toPlainText()


def test_notes_name_the_repository_when_several_were_scanned(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    panel.show_repo_results({"repositories": [
        _repository("/tmp/first", [LEFT_OUT], findings=1),
        _repository("/tmp/second", [LEFT_OUT, INCOMPLETE]),
        _repository("/tmp/third", []),
    ]})
    assert panel.notes_text.splitlines() == [
        f"/tmp/first: {LEFT_OUT}", f"/tmp/second: {LEFT_OUT}", f"/tmp/second: {INCOMPLETE}",
    ]


def test_reason_already_shown_for_an_unread_repository_is_not_repeated(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    failed = _repository(
        "https://gitlab.com/acme/api", ["Repositório não analisado: Token do GitLab recusado"], files=0,
        error="Token do GitLab recusado",
    )
    panel.show_repo_results({"repositories": [_repository("https://github.com/owner/typo", [UNREACHABLE], files=0), failed]})
    assert UNREACHABLE in panel.notice_text and "Token do GitLab recusado" in panel.notice_text
    assert panel.notes_text == ""
    assert _notes_box(panel).isHidden()


def test_notes_left_out_of_the_unread_summary_are_still_listed(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    total = panel.MAX_UNREAD_LINES + 3
    repositories = [_repository(f"/tmp/empty-{number}", [f"motivo {number}"], files=0) for number in range(total)]
    panel.show_repo_results({"repositories": repositories})
    assert panel.notes_text.splitlines() == [
        f"/tmp/empty-{number}: motivo {number}" for number in range(panel.MAX_UNREAD_LINES, total)
    ]


def test_unread_repository_keeps_its_other_notes(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    failed = _repository(
        "/tmp/project", ["Repositório não analisado: Falha inesperada na análise (OSError)", INCOMPLETE], files=0,
        error="Falha inesperada na análise (OSError)",
    )
    panel.show_repo_results({"repositories": [failed]})
    assert panel.notes_text.splitlines() == [INCOMPLETE]


def test_notes_are_removed_with_the_results(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    panel.show_repo_results({"repositories": [_repository("/tmp/project", NOTES, findings=1)]})
    panel.clear_results()
    assert panel.notes_text == ""
    assert _notes_box(panel).isHidden()
    panel.show_repo_results({"repositories": [_repository("/tmp/project", NOTES, findings=1)]})
    panel.show_repo_results({"repositories": [_repository("/tmp/project", [], findings=1)]})
    assert panel.notes_text == ""
    assert _notes_box(panel).isHidden()


def test_review_note_follows_the_model_list_after_the_scan(app: VtotalscanGUI) -> None:
    panel = app.results_panel
    panel.show_repo_results({"repositories": [_repository("/tmp/project", [WITHOUT_AI, LEFT_OUT], findings=1)]})
    assert panel.notes_text.splitlines() == [WITHOUT_AI, LEFT_OUT]

    app.populate_model_menu(["qwen3:8b"])
    assert panel.notes_text.splitlines() == [AFTER_AI, LEFT_OUT]
    assert not _notes_box(panel).isHidden()

    app.populate_model_menu([])
    assert panel.notes_text.splitlines() == [WITHOUT_AI, LEFT_OUT]


def test_results_shown_with_a_model_listed_do_not_say_that_no_ai_is_configured(app: VtotalscanGUI) -> None:
    app.populate_model_menu(["qwen3:8b"])
    panel = app.results_panel
    panel.show_repo_results({"repositories": [_repository("/tmp/project", [WITHOUT_AI], findings=1)]})
    assert panel.notes_text == AFTER_AI

    panel.clear_results()
    app.populate_model_menu([])
    assert panel.notes_text == "" and _notes_box(panel).isHidden()
