import json
import re
import sys
import threading
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from unittest.mock import MagicMock

import keyring
import pytest
import requests
from keyring.backends.fail import Keyring as UnavailableKeyring
from PySide6.QtWidgets import (
    QAbstractButton, QComboBox, QFileDialog, QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QTabWidget, QWidget,
)

import threatdeflect
from test_gui_fixtures import DialogLog, app, dialogs, offline_network
from threatdeflect.core.engine import AiSummaryError, InterruptedException
from threatdeflect.ui import main_gui, translations
from threatdeflect.ui.main_gui import (
    AnalysisWorker, CancellableWorker, DownloadWorker, FileAnalysisWorker, ReleaseWorker, RepoAnalysisWorker,
    SettingsDialog, VtotalscanGUI, api_usage_line,
)
from threatdeflect.utils.utils import secret_env_name

__all__ = ["app", "dialogs", "offline_network"]

LANG_DIR = Path(threatdeflect.__file__).parent / "assets" / "lang"
ACCENTED = re.compile(r"[À-ÖØ-öø-ÿ]")
OWN_LANGUAGE_NAMES = {"Português (Brasil)", "English (US)"}
TYPED_KEY = "typed-" + "key-" + "1029384756"


@pytest.fixture(autouse=True)
def english(monkeypatch: pytest.MonkeyPatch) -> Dict[str, str]:
    strings: Dict[str, str] = json.loads((LANG_DIR / "en_us.json").read_text(encoding="utf-8"))
    monkeypatch.setattr(translations.translator, "language", "en_us")
    monkeypatch.setattr(translations.translator, "translations", strings)
    return strings


@pytest.fixture
def settings(qtbot: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> SettingsDialog:
    monkeypatch.setattr(main_gui, "get_config_path", lambda: tmp_path / "settings.ini")
    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    return dialog


@pytest.fixture
def no_keyring() -> Iterator[None]:
    previous = keyring.get_keyring()
    keyring.set_keyring(UnavailableKeyring())
    yield
    keyring.set_keyring(previous)


def _visible_texts(root: QWidget) -> List[str]:
    texts: List[str] = [root.windowTitle()]
    for widget in root.findChildren(QWidget):
        texts.append(widget.toolTip())
        if isinstance(widget, (QLabel, QAbstractButton)):
            texts.append(widget.text())
        elif isinstance(widget, (QLineEdit, QPlainTextEdit)):
            texts.append(widget.placeholderText())
        elif isinstance(widget, QTabWidget):
            texts.extend(widget.tabText(index) for index in range(widget.count()))
        elif isinstance(widget, QComboBox):
            texts.extend(widget.itemText(index) for index in range(widget.count()))
    return [text for text in texts if text and text not in OWN_LANGUAGE_NAMES]


def _portuguese(texts: List[str]) -> List[str]:
    return [text for text in texts if ACCENTED.search(text)]


def test_settings_window_is_shown_in_english(settings: SettingsDialog, english: Dict[str, str]) -> None:
    texts = _visible_texts(settings)
    assert _portuguese(texts) == []
    assert english["api_key_label"] in texts
    assert any(english["get_api_key_link"] in text for text in texts)
    assert any("Responsible Use" in text for text in texts)


def test_cache_clearing_dialogs_are_shown_in_english(
    settings: SettingsDialog, english: Dict[str, str], dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch,
) -> None:
    dialogs.answer = QMessageBox.Yes
    monkeypatch.setattr(main_gui, "clear_all_caches", lambda: (True, ""))
    settings._prompt_and_clear_cache()
    monkeypatch.setattr(main_gui, "clear_all_caches", lambda: (False, "disk full"))
    settings._prompt_and_clear_cache()
    assert [(shown.kind, shown.title, shown.text) for shown in dialogs.shown] == [
        ("question", english["clear_cache_confirm_title"], english["clear_cache_confirm_text"]),
        ("information", english["success_title"], english["clear_cache_done_text"]),
        ("question", english["clear_cache_confirm_title"], english["clear_cache_confirm_text"]),
        ("critical", english["error_title"], english["clear_cache_failed_text"].format(detail="disk full")),
    ]


def test_saving_settings_is_confirmed_in_english(
    settings: SettingsDialog, english: Dict[str, str], dialogs: DialogLog, tmp_path: Path,
) -> None:
    settings.log_path_entry.setText(str(tmp_path / "other.log"))
    settings.save_settings()
    assert [(shown.title, shown.text) for shown in dialogs.shown] == [
        (english["success_title"], english["settings_saved_text"]),
        (english["reboot_required_title"], english["log_path_changed_text"]),
    ]


def test_unavailable_keyring_warning_is_shown_in_english(
    no_keyring: None, settings: SettingsDialog, english: Dict[str, str], dialogs: DialogLog,
) -> None:
    settings.github_key_entry.setText(TYPED_KEY)
    settings.save_settings()
    warning = dialogs.shown[0]
    assert warning.title == english["keyring_unavailable_title"]
    assert warning.text == english["keyring_unavailable_text"].format(names=secret_env_name("github_api_key"))
    assert TYPED_KEY not in dialogs.texts()


@pytest.mark.parametrize("listing, detail_key", [
    (["Ollama não encontrado"], "ai_error_unreachable"),
    (["Erro: Endpoint deve ser localhost"], "ai_error_endpoint_not_local"),
    ([], "ollama_check_endpoint"),
])
def test_failed_ollama_test_is_explained_in_english(
    qtbot: Any, settings: SettingsDialog, english: Dict[str, str], dialogs: DialogLog,
    monkeypatch: pytest.MonkeyPatch, listing: List[str], detail_key: str,
) -> None:
    monkeypatch.setattr(main_gui.ModelListWorker, "_list_models", lambda self: listing)
    endpoint = "http://localhost:11434/api/generate"
    settings.ollama_endpoint_entry.setText(endpoint)
    settings.test_ollama_connection()
    qtbot.waitUntil(settings.ollama_test_button.isEnabled, timeout=5000)
    failure = dialogs.shown[-1]
    assert (failure.kind, failure.title, failure.plain) == ("critical", english["ollama_test_title"], True)
    assert failure.text == english["ollama_test_failed"].format(endpoint=endpoint, detail=english[detail_key])


@pytest.mark.parametrize("first_model", ["llama3.1:8b", "interrogator:latest", "erro-detector"])
def test_ollama_test_succeeds_whatever_the_first_model_is_called(
    qtbot: Any, settings: SettingsDialog, english: Dict[str, str], dialogs: DialogLog,
    monkeypatch: pytest.MonkeyPatch, first_model: str,
) -> None:
    monkeypatch.setattr(main_gui.ModelListWorker, "_list_models", lambda self: [first_model, "mistral:7b"])
    settings.ollama_endpoint_entry.setText("http://localhost:11434/api/generate")
    settings.test_ollama_connection()
    qtbot.waitUntil(settings.ollama_test_button.isEnabled, timeout=5000)
    assert [(shown.kind, shown.title, shown.text) for shown in dialogs.shown] == [
        ("information", english["ollama_test_title"], english["ollama_test_success"]),
    ]


def test_empty_ollama_endpoint_is_reported_in_english(
    settings: SettingsDialog, english: Dict[str, str], dialogs: DialogLog,
) -> None:
    settings.ollama_endpoint_entry.clear()
    settings.test_ollama_connection()
    assert [(shown.title, shown.text) for shown in dialogs.shown] == [
        (english["ollama_test_title"], english["ollama_test_empty_endpoint"]),
    ]


ORIGINAL_RELEASE_NOTES_LOADER = VtotalscanGUI.load_release_notes_async
ASSET_URL = "https://github.com/DevGreick/ThreatDeflect/releases/download/v99.0.0/ThreatDeflect-GUI-Linux"
ASSET_DIGEST = "sha256:" + "a" * 64


class FakeDownload:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.headers = {"content-length": str(len(payload))}

    def raise_for_status(self) -> None:
        return None

    def iter_content(self, chunk_size: int = 8192) -> Iterator[bytes]:
        yield self.payload


def _download_outcome(url: str, name: str, digest: Optional[str]) -> Tuple[bool, str, str]:
    worker = DownloadWorker(url, name, digest)
    outcome: List[Tuple[bool, str, str]] = []
    worker.finished.connect(lambda ok, path, error: outcome.append((ok, path, error)))
    worker._download()
    return outcome[0]


@pytest.mark.parametrize("url, name, digest, key", [
    ("http://github.com/DevGreick/ThreatDeflect/x", "ThreatDeflect-GUI-Linux", ASSET_DIGEST, "update_error_untrusted_url"),
    ("https://example.org/ThreatDeflect-GUI-Linux", "ThreatDeflect-GUI-Linux", ASSET_DIGEST, "update_error_untrusted_url"),
    (ASSET_URL, "..", ASSET_DIGEST, "update_error_invalid_name"),
    (ASSET_URL, "ThreatDeflect-GUI-Linux", None, "update_error_no_digest"),
])
def test_refused_download_is_explained_in_english(
    english: Dict[str, str], url: str, name: str, digest: Optional[str], key: str,
) -> None:
    assert _download_outcome(url, name, digest) == (False, "", english[key])


def test_download_that_does_not_match_or_fails_is_explained_in_english(
    english: Dict[str, str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(main_gui.requests, "get", lambda *args, **kwargs: FakeDownload(b"payload"))
    assert _download_outcome(ASSET_URL, "ThreatDeflect-GUI-Linux", ASSET_DIGEST)[2] == english["update_error_digest_mismatch"]

    def unreachable(*args: Any, **kwargs: Any) -> FakeDownload:
        raise requests.ConnectionError("host unreachable")

    monkeypatch.setattr(main_gui.requests, "get", unreachable)
    assert _download_outcome(ASSET_URL, "ThreatDeflect-GUI-Linux", ASSET_DIGEST)[2] == english["update_error_network"].format(
        detail="host unreachable",
    )


def test_update_flow_is_shown_in_english(
    qtbot: Any, app: VtotalscanGUI, english: Dict[str, str], dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(main_gui, "DownloadWorker", MagicMock())
    monkeypatch.setattr(main_gui, "create_updater_script", lambda *args: None)
    app.on_release_info_fetched({
        "tag_name": "v99.0.0", "name": "v99.0.0", "body": "",
        "assets": [{"name": "ThreatDeflect-GUI-Linux", "browser_download_url": ASSET_URL, "digest": ASSET_DIGEST}],
    })
    assert english["release_body_missing"] in app.release_notes_box.toPlainText()
    app.start_update_process()
    assert app.btn_update_now.text() == english["update_downloading_button"]
    assert app.download_progress.labelText() == english["update_downloading_text"]
    assert app.download_progress.windowTitle() == english["update_progress_title"]
    assert english["cancel_button"] in [button.text() for button in app.download_progress.findChildren(QAbstractButton)]

    app._cancel_download()
    assert english["update_download_cancelled_log"] in app.log_console.toPlainText()
    app.on_download_finished(False, "", "disk full")
    dialogs.answer = QMessageBox.Yes
    app.on_download_finished(True, "/tmp/absent/ThreatDeflect-GUI-Linux", "")
    assert [(shown.kind, shown.title, shown.text) for shown in dialogs.shown] == [
        ("critical", english["update_download_failed_title"], english["update_download_failed_text"].format(detail="disk full")),
        ("question", english["update_ready_title"], english["update_ready_text"]),
        ("critical", english["update_script_failed_title"], english["update_script_failed_text"]),
    ]


def test_update_without_an_address_is_reported_in_english(
    app: VtotalscanGUI, english: Dict[str, str], dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    app.update_info = {}
    app.start_update_process()
    assert [(shown.kind, shown.title, shown.text) for shown in dialogs.shown] == [
        ("critical", english["error_title"], english["update_url_missing"]),
    ]


def test_release_notes_states_are_shown_in_english(
    app: VtotalscanGUI, english: Dict[str, str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(main_gui, "ReleaseWorker", MagicMock())
    monkeypatch.setattr(main_gui, "start_tracked", lambda worker: None)
    ORIGINAL_RELEASE_NOTES_LOADER(app)
    assert app.release_notes_box.toPlainText() == english["release_notes_loading"]
    app.on_release_info_fetched({"error": "<b>rate limit</b>"})
    assert app.release_notes_box.toPlainText() == f"{english['release_notes_failed']}\n<b>rate limit</b>"


def test_failed_release_lookup_is_reported_in_english(english: Dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    client = MagicMock()
    client.return_value.get_latest_release_info.side_effect = RuntimeError("boom")
    monkeypatch.setattr(main_gui, "ApiClient", client)
    worker = ReleaseWorker()
    outcome: List[Dict[str, Any]] = []
    worker.finished.connect(outcome.append)
    worker.run()
    assert outcome == [{"error": english["release_fetch_failed"]}]


ORIGINAL_USAGE_UPDATE = VtotalscanGUI._update_api_usage
SaveRequest = Tuple[str, str, str]


def _clean_repository(url: str) -> Dict[str, Any]:
    return {"url": url, "findings": [], "review": [], "notes": [], "stats": {"files_inspected": 1}}


@pytest.fixture
def save_requests(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> List[SaveRequest]:
    requests_seen: List[SaveRequest] = []

    def choose(parent: Any, title: str, name: str, file_filter: str) -> Tuple[str, str]:
        requests_seen.append((title, name, file_filter))
        return str(tmp_path / "report.xlsx"), ""

    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(choose))
    return requests_seen


def test_api_usage_line_is_shown_in_english(english: Dict[str, str]) -> None:
    usage = {
        "virustotal": {"daily_used": 3, "daily_allowed": 500},
        "shodan": {"remaining": 90},
        "github": {"remaining": 55, "limit": 60, "resets_at": "12:00:00"},
    }
    assert api_usage_line(usage) == " | ".join([
        english["usage_virustotal"].format(used=3, allowed=500),
        english["usage_shodan"].format(remaining=90),
        english["usage_github"].format(remaining=55, limit=60, reset_time="12:00:00"),
    ])
    assert api_usage_line({}) == english["usage_unavailable"]


def test_api_usage_line_hides_services_without_key_and_explains_failures(english: Dict[str, str]) -> None:
    assert api_usage_line({
        "virustotal": {"daily_used": 12, "daily_allowed": 500},
        "shodan": {"error": "no key"},
        "github": {"remaining": 4809, "limit": 5000, "resets_at": "16:49:31"},
    }) == " | ".join([
        english["usage_virustotal"].format(used=12, allowed=500),
        english["usage_github"].format(remaining=4809, limit=5000, reset_time="16:49:31"),
    ])
    assert api_usage_line({
        "virustotal": {"error": "rejected", "configured": True},
        "shodan": {"remaining": 100},
        "github": {"error": "unavailable", "configured": True},
    }) == f"VT: rejected | {english['usage_shodan'].format(remaining=100)} | GitHub: unavailable"


def test_status_bar_shows_the_usage_line_in_english(app: VtotalscanGUI, english: Dict[str, str]) -> None:
    app.on_api_usage_updated({"shodan": {"remaining": 7}})
    assert app.statusBar().currentMessage() == english["usage_shodan"].format(remaining=7)


def test_status_bar_announces_the_usage_update_in_english(
    app: VtotalscanGUI, english: Dict[str, str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(main_gui, "ApiUsageWorker", MagicMock())
    monkeypatch.setattr(main_gui, "start_tracked", lambda worker: None)
    ORIGINAL_USAGE_UPDATE(app)
    assert app.statusBar().currentMessage() == english["usage_updating"]


def test_main_window_is_shown_in_english(app: VtotalscanGUI, english: Dict[str, str]) -> None:
    log = app.log_console.toPlainText()
    assert _portuguese([*_visible_texts(app), log]) == []
    assert english["log_file_location_log"].format(path=main_gui.get_log_path()) in log


def test_importing_and_clearing_lists_is_logged_in_english(
    app: VtotalscanGUI, english: Dict[str, str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    targets = tmp_path / "targets.txt"
    targets.write_text("8.8.8.8\n", encoding="utf-8")
    filters: List[str] = []

    def choose(parent: Any, title: str, start: str, file_filter: str) -> Tuple[str, str]:
        filters.append(file_filter)
        return str(targets), ""

    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(choose))
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", staticmethod(lambda *args, **kwargs: str(tmp_path)))
    app.select_file()
    app.select_repo_file()
    app.select_repo_folder()
    app.clear_text()
    app.clear_repo_input()
    log = app.log_console.toPlainText()
    assert filters == [english["text_file_filter"]] * 2
    assert log.count(english["file_loaded_log"].format(name="targets.txt")) == 2
    assert english["folder_added_log"].format(folder=tmp_path) in log
    assert english["targets_cleared_log"] in log
    assert english["repos_cleared_log"] in log


def test_unreadable_import_file_is_reported_in_english(
    app: VtotalscanGUI, english: Dict[str, str], dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *args, **kwargs: (str(tmp_path), "")))
    app.select_file()
    app.select_repo_file()
    special, failed = dialogs.shown
    assert (special.kind, special.title, special.plain) == ("critical", english["file_error_title"], True)
    assert special.text == english["file_read_special_text"].format(path=tmp_path)
    assert (failed.kind, failed.title, failed.plain) == ("critical", english["error_title"], True)
    assert failed.text.startswith(english["file_read_failed_text"].format(detail=""))


def test_repository_scan_is_reported_in_english(
    qtbot: Any, app: VtotalscanGUI, english: Dict[str, str], dialogs: DialogLog,
    save_requests: List[SaveRequest], monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr(main_gui.engine, "run_repo_analysis", lambda **kwargs: {"repositories": [_clean_repository(str(project))]})
    app.repo_url_input.setPlainText(f"{project}\n{project}")
    app.start_repo_analysis()
    assert app.repo_progress_bar.format() == english["repo_progress_text"]
    qtbot.waitUntil(app.btn_scan_repo.isEnabled, timeout=5000)
    app.repo_thread.wait(5000)
    assert save_requests == [
        (english["save_report_title"], english["default_repo_report_name"], english["excel_file_filter"]),
    ]
    duplicate = dialogs.shown[0]
    assert duplicate.title == english["duplicate_entries_title"]
    assert duplicate.text.startswith(f"{english['duplicate_entries_text']}\n")
    log = app.log_console.toPlainText()
    assert english["repo_analysis_started_log"].format(count=1) in log
    assert english["report_saved_log"].format(path=tmp_path / "report.xlsx") in log


def test_unwritable_report_path_is_reported_in_english(
    app: VtotalscanGUI, english: Dict[str, str], dialogs: DialogLog,
    save_requests: List[SaveRequest], monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"sample")
    monkeypatch.setattr(main_gui, "is_file_writable", lambda path: False)
    monkeypatch.setattr(QFileDialog, "getOpenFileNames", staticmethod(lambda *args, **kwargs: ([str(sample)], "")))
    app.repo_url_input.setPlainText(str(tmp_path))
    app.start_repo_analysis()
    app.text_area.setPlainText("8.8.8.8")
    app.start_ioc_analysis()
    app.start_file_analysis()
    excel = english["excel_file_filter"]
    assert save_requests == [
        (english["save_report_title"], english["default_repo_report_name"], excel),
        (english["save_ioc_report_title"], english["default_ioc_report_name"], excel),
        (english["save_file_report_title"], english["default_file_report_name"], excel),
    ]
    refused = ("critical", english["permission_error_title"], english["cannot_write_text"].format(path=tmp_path / "report.xlsx"))
    assert [(shown.kind, shown.title, shown.text) for shown in dialogs.shown] == [refused] * 3


def test_file_scan_is_reported_in_english(
    qtbot: Any, app: VtotalscanGUI, english: Dict[str, str], dialogs: DialogLog,
    save_requests: List[SaveRequest], monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    missing = str(tmp_path / "gone.bin")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"sample")
    monkeypatch.setattr(QFileDialog, "getOpenFileNames", staticmethod(lambda *args, **kwargs: ([missing], "")))
    app.start_file_analysis()
    invalid = dialogs.shown[0]
    assert (invalid.kind, invalid.title) == ("warning", english["invalid_items_title"])
    assert invalid.text == english["invalid_files_text"].format(items=missing)
    assert english["no_valid_files_log"] in app.log_console.toPlainText()

    monkeypatch.setattr(QFileDialog, "getOpenFileNames", staticmethod(lambda *args, **kwargs: ([str(sample)], "")))
    monkeypatch.setattr(main_gui.engine, "run_file_analysis", lambda **kwargs: {"files": {"sample.bin": {}}})
    app.start_file_analysis()
    assert app.ioc_progress_bar.format() == english["file_progress_text"]
    qtbot.waitUntil(app.btn_scan_files.isEnabled, timeout=5000)
    app.file_thread.wait(5000)
    assert english["file_analysis_started_log"].format(count=1) in app.log_console.toPlainText()


@pytest.mark.parametrize("engine_call, key", [
    ("run_ioc_analysis", "ioc_analysis_cancelled_log"),
    ("run_repo_analysis", "repo_analysis_cancelled_log"),
    ("run_file_analysis", "file_analysis_cancelled_log"),
])
def test_cancelled_scan_is_logged_in_english(
    english: Dict[str, str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path, engine_call: str, key: str,
) -> None:
    def interrupted(**kwargs: Any) -> Dict[str, Any]:
        raise InterruptedException()

    report = str(tmp_path / "report.xlsx")
    workers: Dict[str, CancellableWorker] = {
        "run_ioc_analysis": AnalysisWorker("8.8.8.8", report),
        "run_repo_analysis": RepoAnalysisWorker([str(tmp_path)], report),
        "run_file_analysis": FileAnalysisWorker([report], report),
    }
    monkeypatch.setattr(main_gui.engine, engine_call, interrupted)
    worker = workers[engine_call]
    lines: List[str] = []
    worker.log_message.connect(lines.append)
    worker.run()
    assert lines == [english[key]]


def test_failed_scan_dialogs_use_english_titles(app: VtotalscanGUI, english: Dict[str, str], dialogs: DialogLog) -> None:
    app.on_analysis_finished(False, "NO_TARGETS")
    app.on_analysis_finished(False, "NO_VALID_FILES")
    app.on_analysis_finished(False, "unexpected failure")
    assert [(shown.kind, shown.title) for shown in dialogs.shown] == [
        ("warning", english["warning_title"]), ("warning", english["warning_title"]), ("critical", english["error_title"]),
    ]


def test_github_limit_is_logged_in_english(app: VtotalscanGUI, english: Dict[str, str]) -> None:
    assert app._rate_limit_allows_scan({"limit": 60, "remaining": 50, "reset": 0}, 1)
    assert english["rate_limit_remaining_log"].format(remaining=50, limit=60) in app.log_console.toPlainText()


def test_model_selector_states_are_shown_in_english(app: VtotalscanGUI, english: Dict[str, str]) -> None:
    assert app.selected_model.itemText(0) == english["models_loading"]
    app.populate_model_menu([])
    assert app.selected_model.itemText(0) == english["models_none"]
    app.populate_model_menu(["Ollama não encontrado"])
    assert app.selected_model.itemText(0) == english["ai_error_unreachable"]


def test_summary_requests_that_cannot_start_are_explained_in_english(
    app: VtotalscanGUI, english: Dict[str, str], dialogs: DialogLog,
) -> None:
    app._initiate_ai_summary(generate_pdf=False)
    app.last_repo_results = {"repositories": [_clean_repository("REPO")]}
    app._initiate_ai_summary(generate_pdf=False)
    assert [(shown.kind, shown.title, shown.text) for shown in dialogs.shown] == [
        ("warning", english["warning_title"], english["run_analysis_first_text"]),
        ("warning", english["ai_config_invalid_title"], english["ai_config_invalid_text"]),
    ]


def test_pdf_summary_is_reported_in_english(
    qtbot: Any, app: VtotalscanGUI, english: Dict[str, str], dialogs: DialogLog,
    save_requests: List[SaveRequest], monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    release = threading.Event()

    def summary(**kwargs: Any) -> str:
        release.wait(10)
        return "SUMMARY"

    report = MagicMock()
    monkeypatch.setattr(main_gui, "ReportGenerator", report)
    monkeypatch.setattr(main_gui.engine, "generate_ai_summary", summary)
    app.last_repo_results = {"repositories": [_clean_repository("REPO")]}
    app.populate_model_menu(["llama3.1:8b"])
    app._set_ui_for_analysis(False)
    app._initiate_ai_summary(generate_pdf=True)
    try:
        assert app.ai_summary_box.toPlainText() == english["ai_pdf_running"]
    finally:
        release.set()
    qtbot.waitUntil(app.btn_ai_summary_pdf.isEnabled, timeout=5000)
    target = tmp_path / "report.xlsx"
    assert save_requests == [
        (english["save_pdf_summary_title"], english["default_pdf_summary_name"], english["pdf_file_filter"]),
    ]
    assert english["pdf_summary_saved_log"].format(path=target) in app.log_console.toPlainText()
    assert dialogs.shown[-1].text == english["pdf_summary_done_html"].format(report_path=target.as_uri(), report_path_text=target)

    report.return_value.generate_pdf_summary.side_effect = OSError("disk full")
    app._initiate_ai_summary(generate_pdf=True)
    qtbot.waitUntil(lambda: dialogs.shown[-1].kind == "critical", timeout=5000)
    failure = dialogs.shown[-1]
    assert (failure.title, failure.plain) == (english["error_title"], True)
    assert failure.text == english["pdf_summary_failed_text"].format(detail="disk full")


def test_text_summary_progress_and_failure_are_shown_in_english(
    qtbot: Any, app: VtotalscanGUI, english: Dict[str, str], dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch,
) -> None:
    release = threading.Event()

    def refused(**kwargs: Any) -> str:
        release.wait(10)
        raise AiSummaryError("model_missing", ["mistral:7b"])

    monkeypatch.setattr(main_gui.engine, "generate_ai_summary", refused)
    app.last_repo_results = {"repositories": [_clean_repository("REPO")]}
    app.populate_model_menu(["llama3.1:8b"])
    app._set_ui_for_analysis(False)
    app._initiate_ai_summary(generate_pdf=False)
    try:
        assert app.ai_summary_box.toPlainText() == english["ai_summary_running"]
    finally:
        release.set()
    qtbot.waitUntil(lambda: bool(dialogs.shown), timeout=5000)
    detail = f"{english['ai_error_model_missing']} {english['ai_error_models_available'].format(models='mistral:7b')}"
    assert english["ai_summary_failed_log"].format(detail=detail) in app.log_console.toPlainText()
    assert _portuguese([app.log_console.toPlainText(), dialogs.texts()]) == []
