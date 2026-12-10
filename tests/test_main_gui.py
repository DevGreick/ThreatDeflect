# tests/test_main_gui.py

import threading
import time
from unittest.mock import patch, MagicMock
import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QMessageBox, QPushButton

from threatdeflect.core.repository_analyzer import RepositoryAnalyzer
from threatdeflect.ui.translations import T
from threatdeflect.ui.main_gui import VtotalscanGUI, SettingsDialog

pytest_plugins = ["pytest-qt"]

@pytest.fixture
def app(qtbot, monkeypatch):
    """
    Fixture principal para a aplicação GUI. Cria a janela e desativa todas as
    funções de inicialização que rodam em segundo plano para isolar os testes da UI.
    """
    monkeypatch.setattr(VtotalscanGUI, 'load_models_async', lambda self: None)
    monkeypatch.setattr(VtotalscanGUI, 'load_release_notes_async', lambda self: None)
    monkeypatch.setattr(VtotalscanGUI, 'check_api_key_on_startup', lambda self: None)
    monkeypatch.setattr(VtotalscanGUI, '_update_api_usage', lambda self: None)
    
    window = VtotalscanGUI()
    qtbot.addWidget(window)
    window.show()
    yield window

@patch('threatdeflect.ui.main_gui.AnalysisWorker')
def test_start_ioc_analysis_flow(MockAnalysisWorker, qtbot, app, monkeypatch, tmp_path):
    """Testa se o AnalysisWorker correto é criado e iniciado ao clicar no botão."""
    mock_worker_instance = MagicMock()
    MockAnalysisWorker.return_value = mock_worker_instance
    
    safe_report_path = tmp_path / "report.xlsx"
    monkeypatch.setattr('PySide6.QtWidgets.QFileDialog.getSaveFileName', lambda *args, **kwargs: (str(safe_report_path), None))

    app.text_area.setPlainText("8.8.8.8")
    qtbot.mouseClick(app.btn_scan_iocs, Qt.LeftButton)

    MockAnalysisWorker.assert_called_once_with("8.8.8.8", str(safe_report_path))
    mock_worker_instance.start.assert_called_once()

@patch('threatdeflect.ui.main_gui.RepoAnalysisWorker')
def test_start_repo_analysis_flow(MockRepoAnalysisWorker, qtbot, app, monkeypatch, tmp_path):
    """Testa se o RepoAnalysisWorker correto é criado e iniciado ao clicar no botão."""
    mock_worker_instance = MagicMock()
    MockRepoAnalysisWorker.return_value = mock_worker_instance
    
    safe_report_path = tmp_path / "report.xlsx"
    monkeypatch.setattr('PySide6.QtWidgets.QFileDialog.getSaveFileName', lambda *args, **kwargs: (str(safe_report_path), None))

    app.repo_url_input.setPlainText("https://github.com/user/repo")
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)

    MockRepoAnalysisWorker.assert_called_once_with(["https://github.com/user/repo"], str(safe_report_path), include_low_confidence=False, offline=False)
    mock_worker_instance.start.assert_called_once()

@patch('threatdeflect.ui.main_gui.FileAnalysisWorker')
def test_start_file_analysis_button_flow(MockFileAnalysisWorker, qtbot, app, monkeypatch, tmp_path):
    """Testa se o FileAnalysisWorker correto é criado e iniciado ao clicar no botão."""
    mock_worker_instance = MagicMock()
    MockFileAnalysisWorker.return_value = mock_worker_instance

    mock_selected_files = ['C:\\fake_path\\malware.exe']
    mock_save_path = tmp_path / "report.xlsx"
    
    monkeypatch.setattr('PySide6.QtWidgets.QFileDialog.getOpenFileNames', lambda *args, **kwargs: (mock_selected_files, None))
    monkeypatch.setattr('PySide6.QtWidgets.QFileDialog.getSaveFileName', lambda *args, **kwargs: (str(mock_save_path), None))
    monkeypatch.setattr('os.path.isfile', lambda path: True)
    
    qtbot.mouseClick(app.btn_scan_files, Qt.LeftButton)
    
    MockFileAnalysisWorker.assert_called_once_with(mock_selected_files, str(mock_save_path))
    mock_worker_instance.start.assert_called_once()

@patch('threatdeflect.ui.main_gui.RepoAnalysisWorker')
def test_cancel_button_requests_interruption(MockRepoWorker, qtbot, app, monkeypatch, tmp_path):
    mock_worker_instance = MockRepoWorker.return_value
    monkeypatch.setattr('PySide6.QtWidgets.QFileDialog.getSaveFileName', lambda *a, **k: (str(tmp_path / "report.xlsx"), None))

    app.repo_url_input.setPlainText("user/repo")
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)

    qtbot.mouseClick(app.btn_cancel_repo_scan, Qt.LeftButton)
    qtbot.mouseClick(app.btn_cancel_repo_scan, Qt.LeftButton)
    mock_worker_instance.requestInterruption.assert_called_once()
    assert app.btn_cancel_repo_scan.text() == T("cancelling_button")
    assert not app.btn_cancel_repo_scan.isEnabled()

@patch('threatdeflect.ui.main_gui.get_secret', return_value=None)
@patch('threatdeflect.ui.main_gui.ApiClient')
@patch('threatdeflect.ui.main_gui.clear_all_caches')
@patch('PySide6.QtWidgets.QMessageBox.critical')
@patch('PySide6.QtWidgets.QMessageBox.information')
@patch('PySide6.QtWidgets.QMessageBox.question')
def test_clear_cache_button_flow(mock_question, mock_information, mock_critical, mock_clear_caches, MockApiClient, mock_keyring_get, qtbot):
    """Testa se o botão 'Limpar Cache' na tela de configurações funciona como esperado."""
    mock_question.return_value = QMessageBox.Yes
    mock_clear_caches.return_value = (True, "/fake/cache/path")

    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    
    clear_cache_button = None
    for child in dialog.findChildren(QPushButton):
        if child.text() == T("clear_cache_button"):
            clear_cache_button = child
            break
    
    assert clear_cache_button is not None, "Botão 'Limpar Cache' não encontrado na janela de configurações"

    qtbot.mouseClick(clear_cache_button, Qt.LeftButton)
    
    mock_question.assert_called_once()
    mock_clear_caches.assert_called_once()
    mock_information.assert_called_once()
    mock_critical.assert_not_called()


def test_select_folder_appends_path_once(qtbot, app, monkeypatch, tmp_path):
    monkeypatch.setattr("PySide6.QtWidgets.QFileDialog.getExistingDirectory", lambda *a, **k: str(tmp_path))
    app.repo_url_input.setPlainText("owner/repo")
    qtbot.mouseClick(app.btn_select_folder, Qt.LeftButton)
    qtbot.mouseClick(app.btn_select_folder, Qt.LeftButton)
    assert app.repo_url_input.toPlainText().splitlines() == ["owner/repo", str(tmp_path)]


@patch("threatdeflect.ui.main_gui.RepoAnalysisWorker")
def test_local_paranoid_scan_skips_github_check(MockRepoAnalysisWorker, qtbot, app, monkeypatch, tmp_path):
    report = tmp_path / "report.xlsx"
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr("PySide6.QtWidgets.QFileDialog.getSaveFileName", lambda *a, **k: (str(report), None))
    rate_check = MagicMock(return_value=True)
    monkeypatch.setattr(app, "_check_rate_limit_before_scan", rate_check)
    app.repo_url_input.setPlainText(str(project))
    app.chk_paranoid.setChecked(True)
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)
    rate_check.assert_not_called()
    MockRepoAnalysisWorker.assert_called_once_with([str(project.resolve())], str(report), include_low_confidence=True, offline=False)
    assert app.status_dot.active


@patch("threatdeflect.ui.main_gui.RepoAnalysisWorker")
def test_offline_checkbox_reaches_worker(MockRepoAnalysisWorker, qtbot, app, monkeypatch, tmp_path):
    report = tmp_path / "report.xlsx"
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr("PySide6.QtWidgets.QFileDialog.getSaveFileName", lambda *a, **k: (str(report), None))
    monkeypatch.setattr(app, "_check_rate_limit_before_scan", MagicMock(return_value=True))
    app.repo_url_input.setPlainText(str(project))
    app.chk_offline.setChecked(True)
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)
    MockRepoAnalysisWorker.assert_called_once_with([str(project.resolve())], str(report), include_low_confidence=False, offline=True)


def test_results_panel_orders_and_counts(app):
    results = {"repositories": [{
        "url": "/tmp/project",
        "stats": {"files_inspected": 3, "files_cached": 2},
        "review": [{"type": "Generic API Key"}],
        "findings": [
            {"severity": "MEDIUM", "type": "Password in URL", "file": "b.py", "line": 4, "evidence": "pass…[9]", "confidence": 0.65},
            {"severity": "CRITICAL", "type": "AWS Key", "file": "a.py", "line": 1, "evidence": "AKIA…[20]", "confidence": 0.9},
        ],
    }]}
    findings, review = app.results_panel.show_repo_results(results)
    table = app.results_panel.table
    assert (findings, review) == (2, 1)
    assert [table.item(row, 0).text() for row in range(table.rowCount())] == ["CRITICAL", "MEDIUM"]
    assert table.item(0, 2).text() == "a.py:1"
    assert table.item(0, 3).text() == "AKIA…[20]"
    assert app.results_panel.chip_text("CRITICAL") == "CRITICAL 1"
    assert app.results_panel.chip_text("FILES").endswith(" 5")
    app.results_panel.clear_results()
    assert table.rowCount() == 0


def test_populate_model_menu_handles_empty_list(app):
    app.populate_model_menu(["llama3.1:8b", "mistral:7b"])
    assert app.selected_model.count() == 2
    assert app.selected_model.isEnabled()
    app.populate_model_menu([])
    assert app.selected_model.count() == 1
    assert not app.selected_model.isEnabled()


def test_log_renders_markup_as_text(app):
    app.log("<img src=x> & <b>bold</b>")
    assert "<img src=x> & <b>bold</b>" in app.log_console.toPlainText()


class _FakeDownload:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.headers = {"content-length": str(len(payload))}

    def raise_for_status(self) -> None:
        return None

    def iter_content(self, chunk_size: int = 8192):
        for start in range(0, len(self.payload), chunk_size):
            yield self.payload[start:start + chunk_size]


def _run_download(monkeypatch, payload: bytes, digest):
    from threatdeflect.ui.main_gui import DownloadWorker
    monkeypatch.setattr("threatdeflect.ui.main_gui.requests.get", lambda *a, **k: _FakeDownload(payload))
    worker = DownloadWorker("https://github.com/org/app/releases/download/v9/App-GUI-Linux", "App-GUI-Linux", digest)
    outcome = []
    worker.finished.connect(lambda ok, path, err: outcome.append((ok, path, err)))
    worker.run()
    return outcome[0]


def test_download_accepts_matching_digest(monkeypatch):
    import hashlib
    import os
    import tempfile
    payload = os.urandom(20000)
    ok, path, err = _run_download(monkeypatch, payload, "sha256:" + hashlib.sha256(payload).hexdigest())
    assert ok, err
    with open(path, "rb") as handle:
        assert handle.read() == payload
    parent = os.path.dirname(path)
    assert os.path.dirname(parent) == tempfile.gettempdir()
    assert os.stat(parent).st_mode & 0o077 == 0
    os.remove(path)
    os.rmdir(parent)


def test_download_rejects_mismatched_or_missing_digest(monkeypatch):
    import os
    payload = os.urandom(1024)
    ok, path, _ = _run_download(monkeypatch, payload, "sha256:" + "0" * 64)
    assert not ok and path == ""
    ok, path, _ = _run_download(monkeypatch, payload, None)
    assert not ok and path == ""


def _release(tag: str = "v99.0.0") -> dict:
    return {
        "tag_name": tag,
        "name": tag,
        "body": "",
        "html_url": f"https://github.com/DevGreick/ThreatDeflect/releases/tag/{tag}",
        "assets": [{
            "name": "ThreatDeflect-GUI-Linux",
            "browser_download_url": "https://github.com/DevGreick/ThreatDeflect/releases/download/v99.0.0/ThreatDeflect-GUI-Linux",
            "digest": "sha256:" + "a" * 64,
        }],
    }


def test_release_page_url_only_trusts_project_pages():
    from threatdeflect.ui.main_gui import RELEASES_URL, release_page_url
    good = "https://github.com/DevGreick/ThreatDeflect/releases/tag/v99.0.0"
    assert release_page_url({"html_url": good}) == good
    assert release_page_url({"html_url": "https://evil.example/DevGreick/ThreatDeflect/"}) == RELEASES_URL
    assert release_page_url({"html_url": "http://github.com/DevGreick/ThreatDeflect/releases"}) == RELEASES_URL
    assert release_page_url({}) == RELEASES_URL


def test_update_from_source_opens_release_page(qtbot, app, monkeypatch):
    import sys
    from threatdeflect.ui import main_gui
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    opened = []
    monkeypatch.setattr(main_gui, "QDesktopServices", type("FakeServices", (), {"openUrl": staticmethod(lambda url: opened.append(url.toString()))}))
    worker = MagicMock()
    monkeypatch.setattr(main_gui, "DownloadWorker", worker)
    app.on_release_info_fetched(_release())
    assert app.btn_update_now.text() == main_gui.T("update_open_release_button")
    qtbot.mouseClick(app.btn_update_now, Qt.LeftButton)
    assert opened == ["https://github.com/DevGreick/ThreatDeflect/releases/tag/v99.0.0"]
    app.start_update_process()
    worker.assert_not_called()


def test_update_in_frozen_build_downloads_with_digest(qtbot, app, monkeypatch):
    import sys
    from threatdeflect.ui import main_gui
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    worker = MagicMock()
    monkeypatch.setattr(main_gui, "DownloadWorker", worker)
    release = _release()
    app.on_release_info_fetched(release)
    assert app.btn_update_now.isEnabled()
    qtbot.mouseClick(app.btn_update_now, Qt.LeftButton)
    asset = release["assets"][0]
    worker.assert_called_once_with(asset["browser_download_url"], asset["name"], asset["digest"])
    app.download_progress.close()


def _find_button(dialog, text):
    return next(button for button in dialog.findChildren(QPushButton) if button.text() == text)


def test_reset_data_button_removes_and_closes_dialog(qtbot, monkeypatch):
    from threatdeflect.ui import main_gui
    from threatdeflect.utils.reset import ResetReport
    reset = MagicMock(return_value=ResetReport())
    monkeypatch.setattr(main_gui, "reset_local_data", reset)
    monkeypatch.setattr(main_gui.QMessageBox, "question", MagicMock(return_value=QMessageBox.Yes))
    info = MagicMock()
    monkeypatch.setattr(main_gui.QMessageBox, "information", info)
    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    qtbot.mouseClick(_find_button(dialog, T("reset_data_button")), Qt.LeftButton)
    reset.assert_called_once_with()
    info.assert_called_once()
    assert dialog.data_removed
    assert dialog.result() == main_gui.QDialog.Rejected


def test_reset_data_button_cancel_keeps_everything(qtbot, monkeypatch):
    from threatdeflect.ui import main_gui
    reset = MagicMock()
    monkeypatch.setattr(main_gui, "reset_local_data", reset)
    monkeypatch.setattr(main_gui.QMessageBox, "question", MagicMock(return_value=QMessageBox.No))
    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    qtbot.mouseClick(_find_button(dialog, T("reset_data_button")), Qt.LeftButton)
    reset.assert_not_called()
    assert not dialog.data_removed


def test_reset_data_partial_failure_lists_pending_items(qtbot, monkeypatch):
    from threatdeflect.ui import main_gui
    from threatdeflect.utils.reset import ResetReport
    report = ResetReport(keys_failed=["github_api_key"])
    monkeypatch.setattr(main_gui, "reset_local_data", MagicMock(return_value=report))
    monkeypatch.setattr(main_gui.QMessageBox, "question", MagicMock(return_value=QMessageBox.Yes))
    warning = MagicMock()
    monkeypatch.setattr(main_gui.QMessageBox, "warning", warning)
    dialog = SettingsDialog()
    qtbot.addWidget(dialog)
    qtbot.mouseClick(_find_button(dialog, T("reset_data_button")), Qt.LeftButton)
    assert "github_api_key" in warning.call_args.args[2]
    assert dialog.data_removed


def test_open_settings_closes_window_after_reset(app, monkeypatch):
    from threatdeflect.ui import main_gui

    class RemovedDialog:
        def __init__(self, parent=None):
            self.data_removed = True

        def exec(self):
            return 0

    monkeypatch.setattr(main_gui, "SettingsDialog", RemovedDialog)
    close = MagicMock()
    reload_models = MagicMock()
    monkeypatch.setattr(app, "close", close)
    monkeypatch.setattr(app, "load_models_async", reload_models)
    app.open_settings_window()
    close.assert_called_once_with()
    reload_models.assert_not_called()



CANCEL_UI_DEADLINE = 2.0


def _silence_dialogs(monkeypatch, report_path):
    monkeypatch.setattr('PySide6.QtWidgets.QFileDialog.getSaveFileName', lambda *a, **k: (str(report_path), None))
    monkeypatch.setattr(QMessageBox, "exec", lambda self: 0)
    monkeypatch.setattr(QMessageBox, "critical", MagicMock())
    monkeypatch.setattr(QMessageBox, "warning", MagicMock())


def _start_blocked_repo_scan(qtbot, app, monkeypatch, tmp_path, release):
    repo = tmp_path / "repo"
    repo.mkdir()
    for index in range(10):
        (repo / f"module_{index}.py").write_text(f"value = {index}\n", encoding="utf-8")
    reading = threading.Event()

    def slow_read(self, file_info):
        reading.set()
        release.wait(10)
        return None

    monkeypatch.setattr(RepositoryAnalyzer, "_read_file", slow_read)
    cache = MagicMock()
    cache.return_value.get_cached_results.return_value = {}
    monkeypatch.setattr("threatdeflect.core.engine.CacheManager", cache)
    monkeypatch.setattr("threatdeflect.core.engine.ApiClient", MagicMock)
    _silence_dialogs(monkeypatch, tmp_path / "report.xlsx")

    app.repo_url_input.setPlainText(str(repo))
    qtbot.mouseClick(app.btn_scan_repo, Qt.LeftButton)
    assert reading.wait(5)
    return cache


def test_cancel_stops_running_repo_analysis(qtbot, app, monkeypatch, tmp_path):
    release = threading.Event()
    try:
        cache = _start_blocked_repo_scan(qtbot, app, monkeypatch, tmp_path, release)

        clicked_at = time.monotonic()
        qtbot.mouseClick(app.btn_cancel_repo_scan, Qt.LeftButton)
        assert app.btn_cancel_repo_scan.text() == T("cancelling_button")
        assert not app.btn_cancel_repo_scan.isEnabled()

        qtbot.waitUntil(app.btn_scan_repo.isEnabled, timeout=int(CANCEL_UI_DEADLINE * 1000))
        assert time.monotonic() - clicked_at < CANCEL_UI_DEADLINE
        assert app.repo_action_stack.currentIndex() == 0
        assert app.btn_cancel_repo_scan.text() == T("cancel_button")
        assert app.btn_cancel_repo_scan.isEnabled()
        assert app.last_repo_results is None
        cache.return_value.update_cache.assert_not_called()
    finally:
        release.set()
        app.repo_thread.wait(5000)


def test_closing_window_stops_running_analysis(qtbot, app, monkeypatch, tmp_path):
    release = threading.Event()
    try:
        cache = _start_blocked_repo_scan(qtbot, app, monkeypatch, tmp_path, release)

        closed_at = time.monotonic()
        app.close()

        assert time.monotonic() - closed_at < CANCEL_UI_DEADLINE
        assert not app.repo_thread.isRunning()
        assert app.repo_thread.is_cancelled()
        cache.return_value.update_cache.assert_not_called()
    finally:
        release.set()
        app.repo_thread.wait(5000)


def test_cancel_stops_running_ioc_analysis(qtbot, app, monkeypatch, tmp_path):
    release = threading.Event()
    querying = threading.Event()

    def slow_lookup(target):
        querying.set()
        release.wait(10)
        return {}

    client = MagicMock()
    client.check_ip_multi.side_effect = slow_lookup
    client.check_url_multi.side_effect = slow_lookup
    monkeypatch.setattr("threatdeflect.core.engine.ApiClient", lambda: client)
    _silence_dialogs(monkeypatch, tmp_path / "report.xlsx")

    try:
        app.text_area.setPlainText("8.8.8.8\n1.1.1.1")
        qtbot.mouseClick(app.btn_scan_iocs, Qt.LeftButton)
        assert querying.wait(5)

        clicked_at = time.monotonic()
        qtbot.mouseClick(app.btn_cancel_ioc_scan, Qt.LeftButton)
        assert app.btn_cancel_ioc_scan.text() == T("cancelling_button")

        qtbot.waitUntil(app.btn_scan_iocs.isEnabled, timeout=int(CANCEL_UI_DEADLINE * 1000))
        assert time.monotonic() - clicked_at < CANCEL_UI_DEADLINE
        assert app.ioc_action_stack.currentIndex() == 0
        assert app.btn_cancel_ioc_scan.text() == T("cancel_button")
        assert app.btn_cancel_ioc_scan.isEnabled()
        assert app.last_ioc_results is None
    finally:
        release.set()
        app.analysis_thread.wait(5000)
