# threatdeflect/ui/main_gui.py

import sys
import os
import time
import html
import logging
import configparser
import hashlib
import hmac
import re
import tempfile
import subprocess
import threading
from contextlib import suppress
from functools import partial
from pathlib import Path
from typing import Callable, Optional, Dict, Any, List, Tuple, TypeVar
from urllib.parse import urlparse

import keyring
import requests
from PySide6.QtCore import QDeadlineTimer, QObject, Qt, QThread, QUrl, Signal
from PySide6.QtGui import QCloseEvent, QDesktopServices, QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QPlainTextEdit, QLabel, QTabWidget, QComboBox,
    QFileDialog, QMessageBox, QProgressDialog, QDialog, QLineEdit,
    QFormLayout, QTextEdit, QStatusBar, QProgressBar, QStackedWidget,
    QCheckBox, QFrame, QSplitter,
)

if sys.platform == "win32":
    import ctypes

from threatdeflect.api.api_client import ApiClient
from threatdeflect.core.report_generator import ReportGenerator
from threatdeflect.core import engine
from threatdeflect.core.cancellation import run_cancellable
from threatdeflect.core.engine import (
    AiSummaryError, AnalysisError, InterruptedException, NoValidTargetsError, ReportWriteError,
)
from threatdeflect.ui.translations import T, normalise_language, translator
from threatdeflect.ui.theme import CYAN_SOFT, DANGER, MINT, TEXT_MUTED, apply_theme, display_font, label_font, mono_font, repolish
from threatdeflect.ui.widgets import GlitchTitle, PulseDot, ResultsPanel
from threatdeflect.core.cache_manager import clear_all_caches
from threatdeflect.utils.reset import reset_local_data
from threatdeflect.utils.utils import (
    classify_targets, resource_path, parse_repo_urls,
    is_file_writable, get_config_path, create_updater_script,
    get_log_path, get_secret, set_secret, secret_env_name, KEYRING_SERVICE,
)

try:
    from importlib.metadata import version as _pkg_version
    __version__ = _pkg_version("threatdeflect")
except Exception:
    __version__ = "0.0.0"

GITHUB_HOSTS = ("github.com", "www.github.com")
VERSION_FLAGS = ("--version", "-V")
REPORT_NOT_SAVED = "REPORT_NOT_SAVED"
TARGET_GROUPS = ("ips", "urls", "files")
MAX_LISTED_ENTRIES = 20
PROGRESS_COUNT_FORMAT = "%v / %m (%p%)"
CMD_REWRITTEN_CHARACTERS = '"%\r\n'
REPOSITORY_URL = "https://github.com/DevGreick/ThreatDeflect"
REPOSITORY_NAME = "github.com/DevGreick/ThreatDeflect"
DEFAULT_OLLAMA_ENDPOINT = "http://localhost:11434/api/generate"
REPO_INPUT_EXAMPLE = "https://github.com/owner/repo\nowner/repo\nhttps://gitlab.com/owner/repo\n~/code/app"
IOC_INPUT_EXAMPLE = "8.8.8.8\n185.172.128.150\ngoogle.com\nhttps://some-random-domain.net/path"
AI_ERROR_KEYS: Dict[str, str] = {
    "no_analysis": "ai_error_no_analysis",
    "endpoint_missing": "ai_error_endpoint_missing",
    "endpoint_not_local": "ai_error_endpoint_not_local",
    "unreachable": "ai_error_unreachable",
    "timeout": "ai_error_timeout",
    "model_missing": "ai_error_model_missing",
    "empty_answer": "ai_error_empty_answer",
}
ANALYSIS_STOP_TIMEOUT_MS = 5000
WorkerResult = TypeVar("WorkerResult")
_BACKGROUND_WORKERS: List[QThread] = []


def start_tracked(worker: QThread) -> None:
    _BACKGROUND_WORKERS[:] = [known for known in _BACKGROUND_WORKERS if known.isRunning()]
    _BACKGROUND_WORKERS.append(worker)
    worker.start()


def stop_background_workers() -> bool:
    running = [worker for worker in _BACKGROUND_WORKERS if worker.isRunning()]
    for worker in running:
        worker.requestInterruption()
    deadline = QDeadlineTimer(ANALYSIS_STOP_TIMEOUT_MS)
    stopped = True
    for worker in running:
        if not worker.wait(deadline):
            stopped = False
    if not stopped:
        logging.warning("Tarefa em segundo plano ainda em execução após %d ms do encerramento.", ANALYSIS_STOP_TIMEOUT_MS)
    return stopped


def finish_process(exit_code: int) -> None:
    if not stop_background_workers():
        logging.shutdown()
        os._exit(exit_code)
    sys.exit(exit_code)


def setup_logging() -> None:
    log_formatter = logging.Formatter(
        '%(asctime)s - %(levelname)s - [%(module)s:%(lineno)d] - %(message)s'
    )
    log_file_path = get_log_path()
    file_handler = logging.FileHandler(log_file_path, mode='a', encoding='utf-8')
    file_handler.setFormatter(log_formatter)
    file_handler.setLevel(logging.INFO)
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    if root_logger.hasHandlers():
        root_logger.handlers.clear()
    root_logger.addHandler(file_handler)


SHA256_DIGEST_PATTERN = re.compile(r"sha256:([0-9a-f]{64})")
RELEASES_URL = "https://github.com/DevGreick/ThreatDeflect/releases"


def release_page_url(release_info: Dict[str, Any]) -> str:
    candidate = str(release_info.get("url") or release_info.get("html_url") or "")
    parsed = urlparse(candidate)
    if parsed.scheme == "https" and parsed.hostname == "github.com" and parsed.path.startswith("/DevGreick/ThreatDeflect/"):
        return candidate
    return RELEASES_URL


def show_plain_message(
    parent: Optional[QWidget], icon: QMessageBox.Icon, title: str, text: str,
    buttons: QMessageBox.StandardButton = QMessageBox.Ok,
    default_button: QMessageBox.StandardButton = QMessageBox.NoButton,
) -> int:
    box = QMessageBox(icon, title, text, buttons, parent)
    box.setTextFormat(Qt.PlainText)
    box.setDefaultButton(default_button)
    return box.exec()


def read_settings(config_path: Path) -> configparser.ConfigParser:
    config = configparser.ConfigParser()
    try:
        config.read(config_path)
    except (configparser.Error, UnicodeDecodeError) as exc:
        logging.warning("Arquivo de configuração inválido (%s). Usando valores padrão.", type(exc).__name__)
        return configparser.ConfigParser()
    return config


def stored_secret(key_name: str) -> Optional[str]:
    try:
        return keyring.get_password(KEYRING_SERVICE, key_name)
    except Exception as exc:
        logging.debug("Keyring do sistema indisponível (%s).", type(exc).__name__)
        return None


def delete_stored_secret(key_name: str) -> bool:
    if stored_secret(key_name) is None:
        return True
    try:
        keyring.delete_password(KEYRING_SERVICE, key_name)
        return True
    except Exception as exc:
        logging.error("Não foi possível remover '%s' do keyring do sistema (%s).", key_name, type(exc).__name__)
        return False


def ai_error_text(code: str) -> str:
    return T(AI_ERROR_KEYS[code]) if code in AI_ERROR_KEYS else code


def ai_failure_detail(error: AiSummaryError) -> str:
    detail = ai_error_text(error.code)
    if error.models:
        detail = f"{detail} {T('ai_error_models_available', models=', '.join(error.models))}"
    return detail


def model_list_error(models: List[str]) -> Optional[str]:
    try:
        engine.usable_models(models)
    except AiSummaryError as exc:
        return ai_error_text(exc.code)
    return None


def target_entries(results: Dict[str, Any]) -> List[Tuple[str, Any]]:
    return [
        (str(name), entry)
        for group in TARGET_GROUPS
        if isinstance(results.get(group), dict)
        for name, entry in results[group].items()
    ]


def failed_targets(results: Dict[str, Any]) -> List[Tuple[str, str]]:
    return [
        (str(entry.get("filename") or name), str(entry["error"]))
        for name, entry in target_entries(results)
        if isinstance(entry, dict) and entry.get("error")
    ]


def listed_entries(entries: List[str]) -> List[str]:
    listed = entries[:MAX_LISTED_ENTRIES]
    hidden = len(entries) - len(listed)
    return [*listed, T("invalid_entries_more", count=hidden)] if hidden > 0 else listed


def is_github_url(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() in GITHUB_HOSTS


def windows_updater_command(script_path: str) -> str:
    if any(character in script_path for character in CMD_REWRITTEN_CHARACTERS):
        raise ValueError("updater script path cannot be quoted for cmd.exe")
    return f'cmd /d /s /c ""{script_path}""'


def is_frozen_build() -> bool:
    return bool(getattr(sys, "frozen", False))


def expected_sha256(digest: Optional[str]) -> Optional[str]:
    match = SHA256_DIGEST_PATTERN.fullmatch((digest or "").strip().lower())
    return match.group(1) if match else None


class CancellableWorker(QThread):
    def __init__(self, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self.cancel_event = threading.Event()

    def requestInterruption(self) -> None:
        self.cancel_event.set()
        super().requestInterruption()

    def is_cancelled(self) -> bool:
        return self.cancel_event.is_set()

    def run_blocking(self, func: Callable[..., WorkerResult], *args: Any) -> WorkerResult:
        return run_cancellable(self.is_cancelled, func, *args)


class DownloadWorker(CancellableWorker):
    progress = Signal(int, int)
    finished = Signal(bool, str, str)

    def __init__(self, url: str, asset_name: str, expected_digest: Optional[str] = None) -> None:
        super().__init__()
        self.url = url
        self.asset_name = asset_name
        self.expected_digest = expected_digest

    @staticmethod
    def _discard(path: str) -> None:
        try:
            os.remove(path)
            os.rmdir(os.path.dirname(path))
        except OSError as e:
            logging.warning(f"Falha ao remover download descartado: {e}")

    def run(self) -> None:
        try:
            self.run_blocking(self._download)
        except InterruptedException:
            return

    def _download(self) -> None:
        try:
            parsed_url = urlparse(self.url)
            if parsed_url.scheme != "https" or parsed_url.hostname not in ("github.com", "objects.githubusercontent.com"):
                self.finished.emit(False, "", T("update_error_untrusted_url"))
                return

            safe_name = os.path.basename(self.asset_name).replace("..", "").strip()
            if not safe_name:
                self.finished.emit(False, "", T("update_error_invalid_name"))
                return

            expected_hex = expected_sha256(self.expected_digest)
            if not expected_hex:
                self.finished.emit(False, "", T("update_error_no_digest"))
                return

            response = requests.get(self.url, stream=True, timeout=30)
            response.raise_for_status()
            total_size = int(response.headers.get('content-length', 0))
            downloaded_size = 0
            download_dir = tempfile.mkdtemp(prefix="threatdeflect-update-")
            download_path = os.path.join(download_dir, safe_name)
            digest = hashlib.sha256()

            with open(download_path, 'xb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    if self.is_cancelled():
                        f.close()
                        self._discard(download_path)
                        return
                    f.write(chunk)
                    digest.update(chunk)
                    downloaded_size += len(chunk)
                    self.progress.emit(downloaded_size, total_size)

            if self.is_cancelled():
                self._discard(download_path)
                return
            if not hmac.compare_digest(digest.hexdigest(), expected_hex):
                self._discard(download_path)
                self.finished.emit(False, "", T("update_error_digest_mismatch"))
                return

            self.finished.emit(True, download_path, "")
        except requests.RequestException as e:
            if self.is_cancelled():
                return
            logging.error(f"Erro no download da atualização: {e}", exc_info=True)
            self.finished.emit(False, "", T("update_error_network", detail=e))
        except Exception as e:
            if self.is_cancelled():
                return
            logging.error(f"Erro inesperado no download: {e}", exc_info=True)
            self.finished.emit(False, "", T("update_error_unexpected", detail=e))


class AnalysisWorker(CancellableWorker):
    finished = Signal(bool, str)
    log_message = Signal(str)
    progress_update = Signal(int, int)

    def __init__(self, text_to_analyze: str, filepath: str) -> None:
        super().__init__()
        self.text_to_analyze = text_to_analyze
        self.filepath = filepath
        self.results: Optional[Dict[str, Any]] = None

    def run(self) -> None:
        try:
            self.results = engine.run_ioc_analysis(
                targets_text=self.text_to_analyze,
                output_path=Path(self.filepath),
                log_callback=self.log_message.emit,
                progress_callback=self.handle_progress,
                cancel_check=self.is_cancelled,
            )
            self.finished.emit(True, self.filepath)
        except InterruptedException:
            self.log_message.emit(T("ioc_analysis_cancelled_log"))
            self.finished.emit(False, "CANCELLED")
        except NoValidTargetsError:
            self.finished.emit(False, "NO_TARGETS")
        except ReportWriteError as e:
            self.results = e.results
            self.finished.emit(False, REPORT_NOT_SAVED)
        except AnalysisError as e:
            logging.error(f"AnalysisWorker falhou: {e}", exc_info=True)
            self.finished.emit(False, str(e))
        except Exception as e:
            logging.error("AnalysisWorker falhou de forma inesperada: %s", e, exc_info=True)
            self.finished.emit(False, str(e))

    def handle_progress(self, current: int, total: int) -> None:
        self.progress_update.emit(current, total)


class RepoAnalysisWorker(CancellableWorker):
    finished = Signal(bool, str)
    log_message = Signal(str)
    progress_update = Signal(int, int)

    def __init__(
        self, repo_urls: List[str], save_path: str, include_low_confidence: bool = False, offline: bool = False,
        ai_model: Optional[str] = None,
    ) -> None:
        super().__init__()
        self.repo_urls = repo_urls
        self.save_path = save_path
        self.include_low_confidence = include_low_confidence
        self.offline = offline
        self.ai_model = ai_model
        self.results: Optional[Dict[str, Any]] = None

    def run(self) -> None:
        try:
            self.results = engine.run_repo_analysis(
                repo_urls=self.repo_urls,
                output_path=Path(self.save_path),
                log_callback=self.log_message.emit,
                progress_callback=self.handle_progress,
                include_low_confidence=self.include_low_confidence,
                cancel_check=self.is_cancelled,
                offline=self.offline,
                ai_model=self.ai_model,
            )
            self.finished.emit(True, self.save_path)
        except InterruptedException:
            self.log_message.emit(T("repo_analysis_cancelled_log"))
            self.finished.emit(False, "CANCELLED")
        except ReportWriteError as e:
            self.results = e.results
            self.finished.emit(False, REPORT_NOT_SAVED)
        except AnalysisError as e:
            logging.error(f"RepoAnalysisWorker falhou: {e}", exc_info=True)
            self.finished.emit(False, str(e))
        except Exception as e:
            logging.error("RepoAnalysisWorker falhou de forma inesperada: %s", e, exc_info=True)
            self.finished.emit(False, str(e))

    def handle_progress(self, current: int, total: int) -> None:
        self.progress_update.emit(current, total)


class FileAnalysisWorker(CancellableWorker):
    finished = Signal(bool, str)
    log_message = Signal(str)
    progress_update = Signal(int, int)

    def __init__(self, file_paths: List[str], save_path: str) -> None:
        super().__init__()
        self.file_paths = file_paths
        self.save_path = save_path
        self.results: Optional[Dict[str, Any]] = None

    def run(self) -> None:
        try:
            self.results = engine.run_file_analysis(
                file_paths=self.file_paths,
                output_path=Path(self.save_path),
                log_callback=self.log_message.emit,
                progress_callback=self.handle_progress,
                cancel_check=self.is_cancelled,
            )
            self.finished.emit(True, self.save_path)
        except InterruptedException:
            self.log_message.emit(T("file_analysis_cancelled_log"))
            self.finished.emit(False, "CANCELLED")
        except NoValidTargetsError:
            self.finished.emit(False, "NO_VALID_FILES")
        except ReportWriteError as e:
            self.results = e.results
            self.finished.emit(False, REPORT_NOT_SAVED)
        except AnalysisError as e:
            logging.error(f"FileAnalysisWorker falhou: {e}", exc_info=True)
            self.finished.emit(False, str(e))
        except Exception as e:
            logging.error("FileAnalysisWorker falhou de forma inesperada: %s", e, exc_info=True)
            self.finished.emit(False, str(e))

    def handle_progress(self, current: int, total: int) -> None:
        self.progress_update.emit(current, total)


class AISummaryWorker(CancellableWorker):
    finished = Signal(str)
    failed = Signal(str)
    log_message = Signal(str)
    status_popup = Signal(str, str)
    
    def __init__(self, analysis_data: Dict[str, Any], model: str, generation: int = 0, pdf_path: str = "") -> None:
        super().__init__()
        self.analysis_data = analysis_data
        self.model = model
        self.generation = generation
        self.pdf_path = pdf_path

    def run(self) -> None:
        try:
            summary = self.run_blocking(partial(
                engine.generate_ai_summary,
                analysis_data=self.analysis_data,
                model=self.model,
                log_callback=self._forward_log,
                status_callback=self._forward_status,
            ))
        except InterruptedException:
            return
        except AiSummaryError as exc:
            self.failed.emit(ai_failure_detail(exc))
            return
        except Exception as exc:
            logging.error("AISummaryWorker falhou de forma inesperada: %s", type(exc).__name__, exc_info=True)
            self.failed.emit(type(exc).__name__)
            return
        if not isinstance(summary, str) or not summary.strip():
            self.failed.emit(ai_error_text("empty_answer"))
            return
        self.finished.emit(summary)

    def _forward_log(self, message: str) -> None:
        if not self.is_cancelled():
            self.log_message.emit(message)

    def _forward_status(self, title: str, message: str) -> None:
        if not self.is_cancelled():
            self.status_popup.emit(title, message)


class SettingsDialog(QDialog):
    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(T("settings_title"))
        self.setModal(True)
        self.setMinimumWidth(500)
        self.language_changed = False
        self.data_removed = False
        self._key_controls: Dict[str, Tuple[QLineEdit, QPushButton, QLabel]] = {}
        self._key_workers: Dict[str, "KeyCheckWorker"] = {}
        self._ollama_worker: Optional["ModelListWorker"] = None

        main_layout = QVBoxLayout(self)
        self.tab_widget = QTabWidget()
        
        self.tab_widget.addTab(self._create_general_tab(), T("general_tab"))
        
        link_style = "color:#5b9bd5; text-decoration: none;"
        self.vt_key_entry = QLineEdit()
        self.abuse_key_entry = QLineEdit()
        self.urlhaus_key_entry = QLineEdit()
        self.shodan_key_entry = QLineEdit()
        self.mb_key_entry = QLineEdit()
        self.github_key_entry = QLineEdit()
        self.gitlab_key_entry = QLineEdit()
        self.ollama_endpoint_entry = QLineEdit()
        
        api_keys_tab = QWidget()
        api_keys_layout = QVBoxLayout(api_keys_tab)
        api_tab_widget = QTabWidget()
        api_tab_widget.addTab(self.create_api_tab("virustotal", "https://www.virustotal.com/gui/join-us", self.vt_key_entry, link_style), "VirusTotal")
        api_tab_widget.addTab(self.create_api_tab("abuseipdb", "https://www.abuseipdb.com/register", self.abuse_key_entry, link_style), "AbuseIPDB")
        api_tab_widget.addTab(self.create_api_tab("urlhaus", "https://urlhaus.abuse.ch/api/", self.urlhaus_key_entry, link_style), "URLHaus")
        api_tab_widget.addTab(self.create_api_tab("shodan", "https://account.shodan.io/register", self.shodan_key_entry, link_style), "Shodan")
        api_tab_widget.addTab(self.create_api_tab("malwarebazaar", "https://bazaar.abuse.ch/account/", self.mb_key_entry, link_style), "MalwareBazaar")
        api_tab_widget.addTab(self.create_api_tab("github", "https://github.com/settings/tokens", self.github_key_entry, link_style), "GitHub")
        api_tab_widget.addTab(self.create_api_tab("gitlab", "https://gitlab.com/-/profile/personal_access_tokens", self.gitlab_key_entry, link_style), "GitLab")
        api_keys_layout.addWidget(api_tab_widget)
        self.tab_widget.addTab(api_keys_tab, T("api_keys_tab"))
        
        self.tab_widget.addTab(self.create_ollama_tab(), "Ollama")
        
        self.tab_widget.addTab(self._create_about_tab(), T("about_tab"))
        
        main_layout.addWidget(self.tab_widget)
        
        buttons_layout = QHBoxLayout()
        save_btn = QPushButton(T("save_close_button"))
        save_btn.setFixedHeight(35)
        save_btn.clicked.connect(self.save_settings)
        close_btn = QPushButton(T("close_button"))
        close_btn.clicked.connect(self.accept)
        buttons_layout.addStretch()
        buttons_layout.addWidget(close_btn)
        buttons_layout.addWidget(save_btn)
        
        main_layout.addLayout(buttons_layout)
        
        self.load_settings()

    def _create_general_tab(self) -> QWidget:
        general_tab = QWidget()
        layout = QFormLayout(general_tab)
        layout.setContentsMargins(15, 15, 15, 15)
        
        log_path_layout = QHBoxLayout()
        self.log_path_entry = QLineEdit()
        btn_browse_log = QPushButton(T("browse_button"))
        btn_browse_log.clicked.connect(self._select_log_path)
        log_path_layout.addWidget(self.log_path_entry)
        log_path_layout.addWidget(btn_browse_log)
        layout.addRow(T("log_path_label"), log_path_layout)
        
        self.language_combo = QComboBox()
        self.language_combo.addItem("Português (Brasil)", "pt_br")
        self.language_combo.addItem("English (US)", "en_us")
        layout.addRow(T("language_label"), self.language_combo)
        
        layout.addRow(QWidget()) 

        btn_clear_cache = QPushButton(T("clear_cache_button"))
        btn_clear_cache.setProperty("variant", "danger")
        btn_clear_cache.setToolTip(T("tooltip_clear_cache"))
        btn_clear_cache.clicked.connect(self._prompt_and_clear_cache)

        btn_reset_data = QPushButton(T("reset_data_button"))
        btn_reset_data.setProperty("variant", "danger")
        btn_reset_data.clicked.connect(self._prompt_and_reset_data)

        maintenance_layout = QVBoxLayout()
        maintenance_layout.addWidget(btn_clear_cache)
        maintenance_layout.addWidget(btn_reset_data)
        layout.addRow(QLabel(T("maintenance_actions_label")), maintenance_layout)

        return general_tab

    def _prompt_and_reset_data(self) -> None:
        reply = QMessageBox.question(
            self, T("reset_data_title"), T("reset_data_confirm_text"),
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return

        self.setCursor(Qt.WaitCursor)
        report = reset_local_data()
        self.unsetCursor()

        pending = [*report.keys_failed, *(str(path) for path in report.paths_failed), *(str(path) for path in report.paths_kept)]
        if pending:
            show_plain_message(self, QMessageBox.Warning, T("reset_data_title"), T("reset_data_partial_text", items="\n".join(pending)))
        else:
            QMessageBox.information(self, T("reset_data_title"), T("reset_data_done_text"))
        self.data_removed = True
        self.reject()

    def _prompt_and_clear_cache(self) -> None:
        reply = QMessageBox.question(
            self, T("clear_cache_confirm_title"), T("clear_cache_confirm_text"),
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )

        if reply == QMessageBox.Yes:
            self.setCursor(Qt.WaitCursor)
            success, message = clear_all_caches()
            self.unsetCursor()
            
            if success:
                QMessageBox.information(self, T("success_title"), T("clear_cache_done_text"))
            else:
                show_plain_message(self, QMessageBox.Critical, T("error_title"), T("clear_cache_failed_text", detail=message))

    def _create_about_tab(self) -> QWidget:
        about_tab = QWidget()
        layout = QVBoxLayout(about_tab)
        layout.setContentsMargins(15, 15, 15, 15)
        
        about_text = T(
            "about_html", version=html.escape(__version__),
            repository_url=REPOSITORY_URL, repository_name=REPOSITORY_NAME,
        )

        label = QLabel(about_text)
        label.setWordWrap(True)
        label.setOpenExternalLinks(True)
        label.setTextFormat(Qt.RichText)
        layout.addWidget(label)
        layout.addStretch()
        return about_tab

    def _select_log_path(self):
        caminho_sugerido = self.log_path_entry.text() or str(get_log_path())
        filepath, _ = QFileDialog.getSaveFileName(
            self, 
            T("log_path_label"),
            caminho_sugerido,
            T("log_file_filter")
        )
        if filepath:
            self.log_path_entry.setText(filepath)

    def create_api_tab(self, service: str, url: str, line_edit_widget: QLineEdit, link_style: str) -> QWidget:
        tab_widget = QWidget()
        layout = QFormLayout(tab_widget)
        layout.setContentsMargins(15, 15, 15, 15)
        link = QLabel(f"<a href='{url}' style='{link_style}'>{html.escape(T('get_api_key_link'))}</a>")
        link.setOpenExternalLinks(True)
        line_edit_widget.setEchoMode(QLineEdit.Password)
        check_button = QPushButton(T("test_key_button"))
        check_button.setObjectName(f"test_key_{service}")
        check_button.setProperty("service", service)
        result_label = QLabel("")
        result_label.setTextFormat(Qt.PlainText)
        result_label.setObjectName(f"key_result_{service}")
        check_button.clicked.connect(self._on_key_check_clicked)
        line_edit_widget.textEdited.connect(result_label.clear)
        self._key_controls[service] = (line_edit_widget, check_button, result_label)
        key_row = QHBoxLayout()
        key_row.addWidget(line_edit_widget)
        key_row.addWidget(check_button)
        layout.addRow(link)
        layout.addRow(T("api_key_label"), key_row)
        layout.addRow("", result_label)
        return tab_widget

    def _on_key_check_clicked(self) -> None:
        button = self.sender()
        service = button.property("service") if button is not None else None
        if isinstance(service, str) and service in self._key_controls:
            self.start_key_check(service)

    def start_key_check(self, service: str) -> None:
        line_edit, button, label = self._key_controls[service]
        key = line_edit.text().strip()
        if not key:
            self._show_key_result(label, T("key_test_empty"), TEXT_MUTED)
            return
        button.setEnabled(False)
        self._show_key_result(label, T("key_test_running"), TEXT_MUTED)
        worker = KeyCheckWorker(service, key)
        worker.result_ready.connect(self._on_key_checked)
        self._key_workers[service] = worker
        start_tracked(worker)

    def _on_key_checked(self, service: str, result: Dict[str, Any]) -> None:
        _, button, label = self._key_controls[service]
        button.setEnabled(True)
        status = result.get("status")
        host = result.get("host")
        if status == "valid" and isinstance(result.get("used"), int) and isinstance(result.get("allowed"), int):
            self._show_key_result(label, T("key_test_valid_quota", used=result["used"], allowed=result["allowed"]), MINT)
        elif status == "valid":
            self._show_key_result(label, T("key_test_valid_host", host=host) if host else T("key_test_valid"), MINT)
        elif status == "rejected":
            self._show_key_result(label, T("key_test_rejected_host", host=host) if host else T("key_test_rejected"), DANGER)
        elif status == "empty":
            self._show_key_result(label, T("key_test_empty"), TEXT_MUTED)
        else:
            self._show_key_result(label, T("key_test_unavailable"), TEXT_MUTED)

    @staticmethod
    def _show_key_result(label: QLabel, text: str, color: str) -> None:
        label.setStyleSheet(f"color: {color};")
        label.setText(text)

    def create_ollama_tab(self) -> QWidget:
        tab_widget = QWidget()
        layout = QFormLayout(tab_widget)
        layout.setContentsMargins(15, 15, 15, 15)
        ollama_layout = QHBoxLayout()
        self.ollama_test_button = QPushButton(T("test_connection_button"))
        self.ollama_test_button.clicked.connect(self.test_ollama_connection)
        ollama_layout.addWidget(self.ollama_endpoint_entry)
        ollama_layout.addWidget(self.ollama_test_button)
        layout.addRow(T("ollama_endpoint_label"), ollama_layout)
        return tab_widget

    def test_ollama_connection(self) -> None:
        endpoint = self.ollama_endpoint_entry.text().strip()
        if not endpoint:
            QMessageBox.warning(self, T("ollama_test_title"), T("ollama_test_empty_endpoint"))
            return
        self.ollama_test_button.setEnabled(False)
        self._ollama_worker = ModelListWorker(endpoint)
        self._ollama_worker.models_loaded.connect(self._on_ollama_tested)
        start_tracked(self._ollama_worker)

    def _on_ollama_tested(self, models: List[str]) -> None:
        worker = self.sender()
        if worker is not self._ollama_worker or not isinstance(worker, ModelListWorker):
            return
        endpoint = worker.endpoint
        self.ollama_test_button.setEnabled(True)
        failure = model_list_error(models)
        if models and failure is None:
            QMessageBox.information(self, T("ollama_test_title"), T("ollama_test_success"))
        else:
            show_plain_message(
                self, QMessageBox.Critical, T("ollama_test_title"),
                T("ollama_test_failed", endpoint=endpoint, detail=failure or T("ollama_check_endpoint")),
            )

    def load_settings(self) -> None:
        keys_services = {"virustotal_api_key": self.vt_key_entry, "abuseipdb_api_key": self.abuse_key_entry, "urlhaus_api_key": self.urlhaus_key_entry, "shodan_api_key": self.shodan_key_entry, "malwarebazaar_api_key": self.mb_key_entry, "github_api_key": self.github_key_entry, "gitlab_api_key": self.gitlab_key_entry}
        for key_name, widget in keys_services.items():
            if key := stored_secret(key_name):
                widget.setText(key)
            if os.environ.get(secret_env_name(key_name), "").strip():
                widget.setPlaceholderText(T("key_from_environment", name=secret_env_name(key_name)))
        
        config = read_settings(get_config_path())

        self.log_path_entry.setText(config.get('General', 'log_path', fallback=str(get_log_path())))
        self.ollama_endpoint_entry.setText(config.get('AI', 'endpoint', fallback=DEFAULT_OLLAMA_ENDPOINT))

        lang_code = normalise_language(config.get('General', 'language', fallback='')) or translator.language
        index = self.language_combo.findData(lang_code)
        if index != -1:
            self.language_combo.setCurrentIndex(index)

    def save_settings(self) -> None:
        try:
            config_path = get_config_path()
            config = read_settings(config_path)

            if not config.has_section('General'): config.add_section('General')
            
            old_lang = normalise_language(config.get('General', 'language', fallback='')) or translator.language
            new_lang = self.language_combo.currentData()
            if old_lang != new_lang:
                self.language_changed = True
            config.set('General', 'language', new_lang)

            new_log_path = self.log_path_entry.text().strip()
            old_log_path = config.get('General', 'log_path', fallback=str(get_log_path()))
            log_path_changed = Path(new_log_path).resolve() != Path(old_log_path).resolve()
            config.set('General', 'log_path', new_log_path)
            
            if not config.has_section('AI'): config.add_section('AI')
            config.set('AI', 'endpoint', self.ollama_endpoint_entry.text().strip())

            keys_to_save = {"virustotal_api_key": self.vt_key_entry, "abuseipdb_api_key": self.abuse_key_entry, "urlhaus_api_key": self.urlhaus_key_entry, "shodan_api_key": self.shodan_key_entry, "malwarebazaar_api_key": self.mb_key_entry, "github_api_key": self.github_key_entry, "gitlab_api_key": self.gitlab_key_entry}
            failed_keys = [
                key_name for key_name, widget in keys_to_save.items()
                if not (set_secret(key_name, key_text) if (key_text := widget.text().strip()) else delete_stored_secret(key_name))
            ]
            if failed_keys:
                QMessageBox.warning(
                    self, T("keyring_unavailable_title"),
                    T("keyring_unavailable_text", names=", ".join(secret_env_name(k) for k in failed_keys)),
                )

            with open(config_path, 'w') as configfile:
                config.write(configfile)

            QMessageBox.information(self, T("success_title"), T("settings_saved_text"))
            
            if log_path_changed:
                QMessageBox.information(self, T("reboot_required_title"), T("log_path_changed_text"))
            
            if self.language_changed:
                QMessageBox.information(self, T("reboot_required_title"), T("language_changed_text"))

            self.accept()
        except Exception as e:
            logging.error(f"Não foi possível salvar as configurações: {e}", exc_info=True)
            show_plain_message(self, QMessageBox.Critical, T("settings_save_failed_title"), T("settings_save_failed_text", detail=e))


def api_usage_line(usage_data: Dict[str, Any]) -> str:
    parts: List[str] = []
    vt_stats = usage_data.get('virustotal') or {}
    shodan_stats = usage_data.get('shodan') or {}
    github_stats = usage_data.get('github') or {}
    if vt_stats and 'error' not in vt_stats:
        parts.append(T("usage_virustotal", used=vt_stats.get('daily_used', 'N/A'), allowed=vt_stats.get('daily_allowed', 'N/A')))
    elif vt_stats.get('configured'):
        parts.append(f"VT: {vt_stats['error']}")
    if shodan_stats and 'error' not in shodan_stats:
        parts.append(T("usage_shodan", remaining=shodan_stats.get('remaining', 'N/A')))
    elif shodan_stats.get('configured'):
        parts.append(f"Shodan: {shodan_stats['error']}")
    if github_stats and 'error' not in github_stats:
        parts.append(T(
            "usage_github", remaining=github_stats.get('remaining', 'N/A'), limit=github_stats.get('limit', 'N/A'),
            reset_time=github_stats.get('resets_at', 'N/A'),
        ))
    elif github_stats.get('configured'):
        parts.append(f"GitHub: {github_stats['error']}")
    return " | ".join(parts) or T("usage_unavailable")


class KeyCheckWorker(CancellableWorker):
    result_ready = Signal(str, dict)

    def __init__(self, service: str, key: str, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.service = service
        self.key = key

    def run(self) -> None:
        try:
            result = self.run_blocking(lambda: ApiClient().check_api_key(self.service, self.key))
        except InterruptedException:
            return
        except Exception as exc:
            logging.error("Falha ao verificar a chave de %s: %s", self.service, type(exc).__name__)
            result = {"status": "unavailable"}
        self.result_ready.emit(self.service, result)


class ApiUsageWorker(CancellableWorker):
    finished = Signal(dict)
    def run(self) -> None:
        try:
            usage_data = self.run_blocking(lambda: ApiClient().get_api_usage_stats())
            self.finished.emit(usage_data)
        except InterruptedException:
            return
        except Exception as e:
            logging.error(f"Erro ao buscar uso das APIs: {e}", exc_info=True)
            self.finished.emit({})


class ModelListWorker(CancellableWorker):
    models_loaded = Signal(list)

    def __init__(self, endpoint: Optional[str] = None) -> None:
        super().__init__()
        self.endpoint = endpoint

    def _list_models(self) -> List[str]:
        api_client = ApiClient()
        if self.endpoint is not None:
            api_client.ai_endpoint = self.endpoint
        return api_client.get_local_models()

    def run(self) -> None:
        try:
            models = self.run_blocking(self._list_models)
        except InterruptedException:
            return
        except Exception as e:
            logging.error(f"Erro ao listar modelos locais: {e}", exc_info=True)
            models = []
        self.models_loaded.emit(list(models or []))


class RateLimitWorker(CancellableWorker):
    checked = Signal(object)

    def run(self) -> None:
        try:
            rate_info = self.run_blocking(lambda: ApiClient().check_github_rate_limit())
        except InterruptedException:
            return
        except Exception as exc:
            logging.warning("Falha ao verificar rate limit: %s", type(exc).__name__)
            rate_info = None
        self.checked.emit(rate_info)


class ReleaseWorker(CancellableWorker):
    finished = Signal(dict)
    def run(self) -> None:
        try:
            release_info = self.run_blocking(lambda: ApiClient().get_latest_release_info())
            self.finished.emit(release_info)
        except InterruptedException:
            return
        except Exception as e:
            logging.error(f"Erro ao buscar informações de release: {e}", exc_info=True)
            self.finished.emit({"error": T("release_fetch_failed")})


class VtotalscanGUI(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.last_ioc_results: Optional[Dict[str, Any]] = None
        self.last_file_results: Optional[Dict[str, Any]] = None
        self.last_repo_results: Optional[Dict[str, Any]] = None
        self.update_info: Dict[str, Any] = {}
        self.repo_thread: Optional[RepoAnalysisWorker] = None
        self.analysis_thread: Optional[AnalysisWorker] = None
        self.file_thread: Optional[FileAnalysisWorker] = None
        self.ioc_tab_worker: Optional[CancellableWorker] = None
        self.ai_thread: Optional[AISummaryWorker] = None
        self.rate_thread: Optional[RateLimitWorker] = None
        self._pending_repo_scan: Optional[Tuple[List[str], int]] = None
        self._analysis_running = False
        self._ai_busy = False
        self._models_ready = False
        self._results_generation = 0

        self.setWindowTitle(f"{T('window_title')} {__version__}")
        self.setMinimumSize(980, 680)

        try:
            self.setWindowIcon(QIcon(resource_path("threatlogo.ico")))
        except Exception as e:
            logging.error(f"Erro ao carregar ícone: {e}")
        self._setup_ui()
        self.load_models_async()
        self.load_release_notes_async()
        self.check_api_key_on_startup()
        self._update_api_usage()
        self.log(T("log_file_location_log", path=get_log_path()))

    def _set_ui_for_analysis(self, is_running: bool) -> None:
        self._analysis_running = is_running
        self.btn_scan_iocs.setEnabled(not is_running)
        self.btn_scan_repo.setEnabled(not is_running)
        self.btn_scan_files.setEnabled(not is_running)
        self.tab_view_main.tabBar().setEnabled(not is_running)
        self.status_dot.set_active(is_running)
        self.status_label.setText(T("status_scanning") if is_running else T("status_ready"))
        self.status_label.setProperty("active", "true" if is_running else "false")
        repolish(self.status_label)
        self._refresh_ai_buttons()

    def _refresh_ai_buttons(self) -> None:
        has_results = any([self.last_ioc_results, self.last_file_results, self.last_repo_results])
        enabled = has_results and not self._analysis_running and not self._ai_busy
        self.btn_ai_summary.setEnabled(enabled)
        self.btn_ai_summary_pdf.setEnabled(enabled)

    def show_status_popup(self, title: str, message: str) -> None:
        show_plain_message(self, QMessageBox.Information, title, message)

    @staticmethod
    def _section_label(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("sectionLabel")
        label.setFont(label_font(8.5))
        return label

    @staticmethod
    def _primary_button(text: str) -> QPushButton:
        button = QPushButton(text)
        button.setProperty("variant", "primary")
        button.setFont(display_font(10, spacing=2.5))
        button.setMinimumHeight(44)
        button.setCursor(Qt.PointingHandCursor)
        return button

    def _setup_ui(self) -> None:
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        root_layout = QVBoxLayout(central_widget)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)
        root_layout.addWidget(self._create_header())

        body = QWidget()
        main_layout = QVBoxLayout(body)
        main_layout.setContentsMargins(16, 14, 16, 12)
        main_layout.setSpacing(12)
        root_layout.addWidget(body, 1)

        self.tab_view_main = QTabWidget()
        self.tab_view_main.tabBar().setFont(label_font(9))
        self.tab_view_main.addTab(self._create_ioc_tab(), T("ioc_analysis_tab"))
        self.tab_view_main.addTab(self._create_repo_tab(), T("repo_analysis_tab"))

        self.tab_view_results = QTabWidget()
        self.tab_view_results.tabBar().setFont(label_font(9))
        self.log_console = QTextEdit()
        self.log_console.setReadOnly(True)
        self.log_console.setFont(mono_font(9.5))
        self.results_panel = ResultsPanel()
        self.ai_summary_box = QTextEdit()
        self.ai_summary_box.setReadOnly(True)

        self.update_tab_container = QWidget()
        self.update_tab_layout = QVBoxLayout(self.update_tab_container)
        self.update_tab_layout.setContentsMargins(10, 10, 10, 10)

        self.release_notes_box = QTextEdit()
        self.release_notes_box.setReadOnly(True)
        self.update_tab_layout.addWidget(self.release_notes_box)

        self.tab_view_results.addTab(self.log_console, T("activity_console_tab"))
        self.tab_view_results.addTab(self.results_panel, T("results_tab"))
        self.tab_view_results.addTab(self.ai_summary_box, T("ai_summary_tab"))
        self.tab_view_results.addTab(self.update_tab_container, T("updates_tab"))

        self.splitter = QSplitter(Qt.Vertical)
        self.splitter.setChildrenCollapsible(False)
        self.splitter.setHandleWidth(10)
        self.splitter.addWidget(self.tab_view_main)
        self.splitter.addWidget(self.tab_view_results)
        self.splitter.setStretchFactor(0, 2)
        self.splitter.setStretchFactor(1, 3)
        self.splitter.setSizes([330, 470])
        main_layout.addWidget(self.splitter, 1)
        main_layout.addLayout(self._create_ai_controls())
        status_bar = QStatusBar(self)
        status_bar.setFont(mono_font(8.5))
        self.setStatusBar(status_bar)

    def _create_header(self) -> QFrame:
        header = QFrame()
        header.setObjectName("headerBar")
        layout = QHBoxLayout(header)
        layout.setContentsMargins(16, 10, 16, 10)
        layout.setSpacing(10)
        logo_label = QLabel()
        logo_label.setPixmap(QPixmap(resource_path("threatlogo.png")).scaled(38, 38, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        version_tag = QLabel(f"v{__version__}")
        version_tag.setObjectName("versionTag")
        version_tag.setFont(mono_font(9))
        self.status_dot = PulseDot()
        self.status_label = QLabel(T("status_ready"))
        self.status_label.setObjectName("statusText")
        self.status_label.setFont(label_font(8.5))
        btn_update_usage = QPushButton(T("update_usage_button"))
        btn_update_usage.setProperty("variant", "ghost")
        btn_update_usage.clicked.connect(self._update_api_usage)
        btn_config = QPushButton(T("settings_button"))
        btn_config.setObjectName("btn_config")
        btn_config.setIcon(QIcon(resource_path("gear.png")))
        btn_config.clicked.connect(self.open_settings_window)
        layout.addWidget(logo_label)
        layout.addWidget(GlitchTitle("ThreatDeflect"))
        layout.addWidget(version_tag)
        layout.addStretch()
        layout.addWidget(self.status_dot)
        layout.addWidget(self.status_label)
        layout.addSpacing(14)
        layout.addWidget(btn_update_usage)
        layout.addWidget(btn_config)
        return header

    def _create_repo_tab(self) -> QWidget:
        repo_tab = QWidget()
        repo_layout = QVBoxLayout(repo_tab)
        repo_layout.setContentsMargins(12, 12, 12, 12)
        repo_layout.setSpacing(10)
        self.repo_url_input = QPlainTextEdit()
        self.repo_url_input.setFont(mono_font(10))
        self.repo_url_input.setPlaceholderText(REPO_INPUT_EXAMPLE)
        self.repo_url_input.setToolTip(T("tooltip_repo_input"))

        repo_action_layout = QHBoxLayout()
        repo_action_layout.setSpacing(8)
        btn_load_repos = QPushButton(T("import_repos_button"))
        btn_load_repos.clicked.connect(self.select_repo_file)
        self.btn_select_folder = QPushButton(T("select_folder_button"))
        self.btn_select_folder.clicked.connect(self.select_repo_folder)
        btn_clear_repos = QPushButton(T("clear_repos_button"))
        btn_clear_repos.setProperty("variant", "ghost")
        btn_clear_repos.clicked.connect(self.clear_repo_input)
        self.chk_paranoid = QCheckBox(T("paranoid_mode_checkbox"))
        self.chk_paranoid.setToolTip(T("tooltip_paranoid_mode"))
        self.chk_paranoid.setFont(label_font(8.5))
        self.chk_offline = QCheckBox(T("offline_mode_checkbox"))
        self.chk_offline.setToolTip(T("tooltip_offline_mode"))
        self.chk_offline.setFont(label_font(8.5))
        repo_action_layout.addWidget(btn_load_repos)
        repo_action_layout.addWidget(self.btn_select_folder)
        repo_action_layout.addWidget(btn_clear_repos)
        repo_action_layout.addStretch()
        repo_action_layout.addWidget(self.chk_offline)
        repo_action_layout.addWidget(self.chk_paranoid)

        self.btn_scan_repo = self._primary_button(T("analyze_repos_button"))
        self.btn_scan_repo.clicked.connect(self.start_repo_analysis)
        scan_repo_button_container = QWidget()
        scan_repo_layout = QVBoxLayout(scan_repo_button_container)
        scan_repo_layout.setContentsMargins(0, 0, 0, 0)
        scan_repo_layout.addWidget(self.btn_scan_repo)

        self.progress_repo_container = QWidget()
        self.progress_repo_container.setVisible(False)
        progress_repo_layout = QHBoxLayout(self.progress_repo_container)
        progress_repo_layout.setContentsMargins(0, 0, 0, 0)
        self.repo_progress_bar = QProgressBar()
        self.repo_progress_bar.setFont(mono_font(9))
        self.repo_progress_bar.setMinimumHeight(44)
        self.btn_cancel_repo_scan = QPushButton(T("cancel_button"))
        self.btn_cancel_repo_scan.setProperty("variant", "danger")
        self.btn_cancel_repo_scan.setMinimumHeight(44)
        self.btn_cancel_repo_scan.clicked.connect(self._cancel_repo_scan)
        progress_repo_layout.addWidget(self.repo_progress_bar, 1)
        progress_repo_layout.addWidget(self.btn_cancel_repo_scan)

        self.repo_action_stack = QStackedWidget()
        self.repo_action_stack.addWidget(scan_repo_button_container)
        self.repo_action_stack.addWidget(self.progress_repo_container)

        repo_layout.addWidget(self._section_label(T("repo_input_label")))
        repo_layout.addWidget(self.repo_url_input, 1)
        repo_layout.addLayout(repo_action_layout)
        repo_layout.addWidget(self.repo_action_stack)
        return repo_tab

    def _create_ioc_tab(self) -> QWidget:
        ioc_tab = QWidget()
        ioc_layout = QVBoxLayout(ioc_tab)
        ioc_layout.setContentsMargins(12, 12, 12, 12)
        ioc_layout.setSpacing(10)
        self.text_area = QPlainTextEdit()
        self.text_area.setFont(mono_font(10))
        self.text_area.setPlaceholderText(IOC_INPUT_EXAMPLE)
        self.text_area.setToolTip(T("tooltip_ioc_input"))

        action_bar_layout = QHBoxLayout()
        action_bar_layout.setSpacing(8)
        btn_load = QPushButton(T("import_targets_button"))
        btn_load.clicked.connect(self.select_file)
        self.btn_scan_files = QPushButton(T("check_file_reputation_button"))
        self.btn_scan_files.setToolTip(T("tooltip_file_reputation"))
        self.btn_scan_files.clicked.connect(self.start_file_analysis)
        btn_clear = QPushButton(T("clear_button"))
        btn_clear.setProperty("variant", "ghost")
        btn_clear.clicked.connect(self.clear_text)
        action_bar_layout.addWidget(btn_load)
        action_bar_layout.addWidget(self.btn_scan_files)
        action_bar_layout.addWidget(btn_clear)
        action_bar_layout.addStretch()

        self.btn_scan_iocs = self._primary_button(T("analyze_targets_button"))
        self.btn_scan_iocs.clicked.connect(self.start_ioc_analysis)
        scan_ioc_button_container = QWidget()
        scan_ioc_layout = QVBoxLayout(scan_ioc_button_container)
        scan_ioc_layout.setContentsMargins(0, 0, 0, 0)
        scan_ioc_layout.addWidget(self.btn_scan_iocs)

        self.progress_ioc_container = QWidget()
        self.progress_ioc_container.setVisible(False)
        progress_ioc_layout = QHBoxLayout(self.progress_ioc_container)
        progress_ioc_layout.setContentsMargins(0, 0, 0, 0)
        self.ioc_progress_bar = QProgressBar()
        self.ioc_progress_bar.setFont(mono_font(9))
        self.ioc_progress_bar.setMinimumHeight(44)
        self.btn_cancel_ioc_scan = QPushButton(T("cancel_button"))
        self.btn_cancel_ioc_scan.setProperty("variant", "danger")
        self.btn_cancel_ioc_scan.setMinimumHeight(44)
        self.btn_cancel_ioc_scan.clicked.connect(self._cancel_ioc_scan)
        progress_ioc_layout.addWidget(self.ioc_progress_bar, 1)
        progress_ioc_layout.addWidget(self.btn_cancel_ioc_scan)

        self.ioc_action_stack = QStackedWidget()
        self.ioc_action_stack.addWidget(scan_ioc_button_container)
        self.ioc_action_stack.addWidget(self.progress_ioc_container)

        ioc_layout.addWidget(self._section_label(T("ioc_input_label")))
        ioc_layout.addWidget(self.text_area, 1)
        ioc_layout.addLayout(action_bar_layout)
        ioc_layout.addWidget(self.ioc_action_stack)
        return ioc_tab

    def _create_ai_controls(self) -> QHBoxLayout:
        ai_controls_layout = QHBoxLayout()
        ai_controls_layout.setSpacing(8)
        self.selected_model = QComboBox()
        self.selected_model.addItem(T("models_loading"))
        self.selected_model.setEnabled(False)
        self.selected_model.setToolTip(T("tooltip_ai_model"))
        self.selected_model.setFont(mono_font(9.5))
        self.btn_ai_summary = QPushButton(T("generate_text_summary_button"))
        self.btn_ai_summary.setProperty("variant", "ai")
        self.btn_ai_summary.setEnabled(False)
        self.btn_ai_summary.clicked.connect(lambda: self._initiate_ai_summary(generate_pdf=False))
        self.btn_ai_summary_pdf = QPushButton(T("generate_pdf_summary_button"))
        self.btn_ai_summary_pdf.setProperty("variant", "ai")
        self.btn_ai_summary_pdf.setEnabled(False)
        self.btn_ai_summary_pdf.clicked.connect(lambda: self._initiate_ai_summary(generate_pdf=True))
        ai_controls_layout.addWidget(self._section_label(T("ai_model_label")))
        ai_controls_layout.addWidget(self.selected_model, 1)
        ai_controls_layout.addWidget(self.btn_ai_summary)
        ai_controls_layout.addWidget(self.btn_ai_summary_pdf)
        return ai_controls_layout

    def _update_api_usage(self) -> None:
        running = getattr(self, "usage_thread", None)
        if running is not None and running.isRunning():
            return
        self.statusBar().showMessage(T("usage_updating"))
        self.usage_thread = ApiUsageWorker()
        self.usage_thread.finished.connect(self.on_api_usage_updated)
        start_tracked(self.usage_thread)

    def on_api_usage_updated(self, usage_data: Dict[str, Any]) -> None:
        self.statusBar().showMessage(api_usage_line(usage_data))

    def open_settings_window(self) -> None:
        dialog = SettingsDialog(self)
        accepted = dialog.exec()
        if dialog.data_removed:
            self.close()
            return
        if accepted:
            self.load_models_async()
            self._update_api_usage()

    def load_release_notes_async(self) -> None:
        self.release_notes_box.setPlainText(T("release_notes_loading"))
        self.release_thread = ReleaseWorker()
        self.release_thread.finished.connect(self.on_release_info_fetched)
        start_tracked(self.release_thread)

    def on_release_info_fetched(self, release_info: Dict[str, Any]) -> None:
        if hasattr(self, 'update_notification_widget'):
            self.update_notification_widget.deleteLater()

        if "error" in release_info:
            safe_error = str(release_info['error']).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            self.release_notes_box.setHtml(f"<b>{html.escape(T('release_notes_failed'))}</b><br>{safe_error}")
            return

        latest_version_str = re.sub(r'[^0-9.]', '', str(release_info.get("tag_name") or "0.0.0"))
        try:
            latest_version = tuple(map(int, latest_version_str.split('.'))) if latest_version_str else (0,)
            current_version = tuple(map(int, __version__.split('.')))
        except (ValueError, TypeError):
            latest_version, current_version = (0,), (0,)

        if latest_version > current_version:
            gui_assets = [
                a for a in release_info.get("assets") or []
                if isinstance(a, dict) and "GUI" in str(a.get("name") or "")
            ]
            if sys.platform == "win32":
                asset = next((a for a in gui_assets if str(a["name"]).endswith(".exe")), None)
            elif sys.platform == "darwin":
                asset = next((a for a in gui_assets if "macOS" in str(a["name"])), None)
            else:
                asset = next((a for a in gui_assets if "Linux" in str(a["name"])), None)
            self.update_info = {
                "url": asset.get("browser_download_url") if asset else None,
                "asset_name": asset.get("name") if asset else None,
                "digest": asset.get("digest") if asset else None,
            }
            
            self.update_notification_widget = QFrame()
            self.update_notification_widget.setObjectName("card")
            self.update_notification_widget.setProperty("tone", "accent")
            layout = QVBoxLayout(self.update_notification_widget)
            title = QLabel(T("update_available_title", version=latest_version_str))
            title.setObjectName("cardTitle"); title.setFont(display_font(12, spacing=2.5)); title.setAlignment(Qt.AlignCenter)
            subtitle = QLabel(T("update_current_version", version=__version__)); subtitle.setObjectName("mutedNote"); subtitle.setAlignment(Qt.AlignCenter)
            self.btn_update_now = self._primary_button(T("update_now_button"))
            if not is_frozen_build():
                release_url = release_page_url(release_info)
                self.btn_update_now.setText(T("update_open_release_button"))
                self.btn_update_now.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(release_url)))
            elif not self.update_info["url"]:
                platform_name = "Windows" if sys.platform == "win32" else "macOS" if sys.platform == "darwin" else "Linux"
                self.btn_update_now.setText(T("update_asset_missing", platform=platform_name))
                self.btn_update_now.setEnabled(False)
            else:
                self.btn_update_now.clicked.connect(self.start_update_process)
            layout.addWidget(title); layout.addWidget(subtitle); layout.addWidget(self.btn_update_now)
            self.update_tab_layout.insertWidget(0, self.update_notification_widget)
        else:
            self.update_notification_widget = QFrame()
            self.update_notification_widget.setObjectName("card")
            self.update_notification_widget.setProperty("tone", "ok")
            layout = QHBoxLayout(self.update_notification_widget)
            label = QLabel(T("update_up_to_date"))
            label.setObjectName("cardOk"); label.setFont(label_font(9)); label.setAlignment(Qt.AlignCenter)
            layout.addWidget(label)
            self.update_tab_layout.insertWidget(0, self.update_notification_widget)

        line = QFrame(); line.setObjectName("divider")
        self.update_tab_layout.insertWidget(1, line)
        
        raw_body = str(release_info.get('body') or T("release_body_missing"))
        raw_name = str(release_info.get('name') or release_info.get('tag_name') or '')

        body = raw_body.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')
        safe_name = raw_name.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')

        body = re.sub(r'### (.+)', r'<h3>\1</h3>', body)
        body = re.sub(r'## (.+)', r'<h2>\1</h2>', body)
        body = re.sub(r'# (.+)', r'<h1>\1</h1>', body)
        body = re.sub(r'\*\*(.+?)\*\*', r'<b>\1</b>', body)
        body = re.sub(r'`(.+?)`', r'<code>\1</code>', body)
        body = re.sub(r'^\* (.+)$', r'<li>\1</li>', body, flags=re.MULTILINE)
        body = re.sub(r'^- (.+)$', r'<li>\1</li>', body, flags=re.MULTILINE)
        body = re.sub(r'(<li>.*?</li>(?:\n<li>.*?</li>)*)', r'<ul>\1</ul>', body, flags=re.DOTALL)
        body = re.sub(r'---', r'<hr>', body)
        body = body.replace('\r\n', '<br>').replace('\n', '<br>')
        body = body.replace('<br><h', '<h').replace('</h1><br>', '</h1>').replace('</h2><br>', '</h2>').replace('</h3><br>', '</h3>')
        body = body.replace('<br><ul>', '<ul>').replace('</ul><br>', '</ul>').replace('<br><li>', '<li>').replace('</li><br>', '</li>')
        body = body.replace('<br><hr>', '<hr>').replace('<hr><br>', '<hr>')
        release_html = f"<h2>{html.escape(T('release_notes_title'))}: {safe_name}</h2>{body}"
        self.release_notes_box.setHtml(release_html)
    
    def start_update_process(self) -> None:
        if not is_frozen_build():
            return
        url, asset_name = self.update_info.get("url"), self.update_info.get("asset_name")
        if not url or not asset_name:
            QMessageBox.critical(self, T("error_title"), T("update_url_missing"))
            return

        self.btn_update_now.setEnabled(False); self.btn_update_now.setText(T("update_downloading_button"))
        self.download_progress = QProgressDialog(T("update_downloading_text"), T("cancel_button"), 0, 100, self)
        self.download_progress.setWindowTitle(T("update_progress_title")); self.download_progress.setWindowModality(Qt.WindowModal); self.download_progress.show()

        self.download_worker = DownloadWorker(url, asset_name, self.update_info.get("digest"))
        self.download_progress.canceled.connect(self._cancel_download)
        self.download_worker.progress.connect(lambda d, t: self.download_progress.setValue(int(d / t * 100) if t > 0 else 0))
        self.download_worker.finished.connect(self.on_download_finished)
        start_tracked(self.download_worker)

    def _cancel_download(self) -> None:
        self.download_worker.requestInterruption()
        self.btn_update_now.setEnabled(True)
        self.btn_update_now.setText(T("update_now_button"))
        self.log(T("update_download_cancelled_log"))

    def on_download_finished(self, success: bool, downloaded_path: str, error_message: str) -> None:
        self.download_progress.close()
        self.btn_update_now.setEnabled(True); self.btn_update_now.setText(T("update_now_button"))

        if not success:
            show_plain_message(self, QMessageBox.Critical, T("update_download_failed_title"), T("update_download_failed_text", detail=error_message))
            return

        if QMessageBox.question(self, T("update_ready_title"), T("update_ready_text"), QMessageBox.Yes | QMessageBox.No, QMessageBox.No) == QMessageBox.Yes:
            updater_script_path = create_updater_script(downloaded_path, sys.executable, os.getpid())
            if not updater_script_path:
                QMessageBox.critical(self, T("update_script_failed_title"), T("update_script_failed_text"))
                return
            try:
                if sys.platform == "win32":
                    subprocess.Popen(windows_updater_command(updater_script_path), creationflags=subprocess.CREATE_NEW_CONSOLE)
                else:
                    subprocess.Popen([updater_script_path], start_new_session=True)
                QApplication.instance().quit()
            except Exception as e:
                logging.error(f"Falha ao executar o script de atualização: {e}", exc_info=True)
                QMessageBox.critical(self, T("update_launch_failed_title"), T("update_launch_failed_text"))

    def check_api_key_on_startup(self) -> None:
        if not get_secret("virustotal_api_key"):
            self.log(T("error_api_key_missing"))
            self._show_first_run_wizard()

    def _show_first_run_wizard(self) -> None:
        wizard = QDialog(self)
        wizard.setWindowTitle(T("wizard_title"))
        wizard.setMinimumWidth(520)
        wizard.setModal(True)
        layout = QVBoxLayout(wizard)

        desc = QLabel(T("wizard_description"))
        desc.setWordWrap(True)
        layout.addWidget(desc)

        form = QFormLayout()
        vt_input = QLineEdit()
        vt_input.setPlaceholderText(T("wizard_vt_placeholder"))
        vt_input.setEchoMode(QLineEdit.Password)
        form.addRow(T("wizard_vt_label"), vt_input)

        github_input = QLineEdit()
        github_input.setPlaceholderText(T("wizard_github_placeholder"))
        github_input.setEchoMode(QLineEdit.Password)
        github_hint = QLabel(T("wizard_github_hint"))
        github_hint.setWordWrap(True)
        github_hint.setObjectName("mutedNote")
        form.addRow(T("wizard_github_label"), github_input)
        form.addRow("", github_hint)

        ollama_input = QLineEdit()
        ollama_input.setPlaceholderText(T("wizard_ollama_placeholder"))
        ollama_input.setText(DEFAULT_OLLAMA_ENDPOINT)
        form.addRow(T("wizard_ollama_label"), ollama_input)
        layout.addLayout(form)

        status_label = QLabel("")
        status_label.setObjectName("errorText")
        layout.addWidget(status_label)

        btn_layout = QHBoxLayout()
        btn_save = QPushButton(T("wizard_save_button"))
        btn_save.setProperty("variant", "primary")
        btn_skip = QPushButton(T("wizard_skip_button"))
        btn_layout.addWidget(btn_skip)
        btn_layout.addWidget(btn_save)
        layout.addLayout(btn_layout)

        def on_save() -> None:
            vt_key = vt_input.text().strip()
            if not vt_key:
                status_label.setText(T("wizard_error_no_vt"))
                return
            saved = set_secret("virustotal_api_key", vt_key)

            gh_key = github_input.text().strip()
            if gh_key:
                saved = set_secret("github_api_key", gh_key) and saved
            if not saved:
                status_label.setText(T("wizard_keyring_unavailable", name=secret_env_name('virustotal_api_key')))
                return

            config_path = get_config_path()
            config = read_settings(config_path)
            endpoint = ollama_input.text().strip()
            if endpoint:
                if not config.has_section('AI'):
                    config.add_section('AI')
                config.set('AI', 'endpoint', endpoint)
                with open(config_path, 'w') as f:
                    config.write(f)
            self.log(T("wizard_success"))
            wizard.accept()

        btn_save.clicked.connect(on_save)
        btn_skip.clicked.connect(wizard.reject)
        wizard.exec()

    def load_models_async(self) -> None:
        running = getattr(self, "models_thread", None)
        if running is not None and running.isRunning():
            return
        self.models_thread = ModelListWorker()
        self.models_thread.models_loaded.connect(self.populate_model_menu)
        start_tracked(self.models_thread)

    def populate_model_menu(self, models: List[str]) -> None:
        failure = model_list_error(models)
        self._models_ready = bool(models) and failure is None
        self.selected_model.clear()
        if self._models_ready:
            self.selected_model.addItems(models)
        else:
            self.selected_model.addItem(failure or T("models_none"))
        self.selected_model.setEnabled(self._models_ready)
        self.results_panel.set_ai_available(self._models_ready)

    def select_file(self) -> None:
        filepath, _ = QFileDialog.getOpenFileName(self, T("import_targets_button"), "", T("text_file_filter"))
        if filepath:
            try:
                with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                    self.text_area.setPlainText(f.read())
                self.log(T("file_loaded_log", name=os.path.basename(filepath)))
            except OSError as e:
                logging.error(f"Erro de OS ao tentar ler o arquivo {filepath}: {e}", exc_info=True)
                show_plain_message(self, QMessageBox.Critical, T("file_error_title"), T("file_read_special_text", path=filepath))
            except Exception as e:
                logging.error(f"Não foi possível ler o arquivo {filepath}: {e}", exc_info=True)
                show_plain_message(self, QMessageBox.Critical, T("error_title"), T("file_read_failed_text", detail=e))

    def select_repo_file(self) -> None:
        filepath, _ = QFileDialog.getOpenFileName(self, T("import_repos_button"), "", T("text_file_filter"))
        if filepath:
            try:
                with open(filepath, 'r', encoding='utf-8') as f:
                    self.repo_url_input.setPlainText(f.read())
                self.log(T("file_loaded_log", name=os.path.basename(filepath)))
            except Exception as e:
                show_plain_message(self, QMessageBox.Critical, T("error_title"), T("file_read_failed_text", detail=e))

    def select_repo_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, T("select_folder_dialog_title"), str(Path.home()))
        if not folder:
            return
        lines = [line for line in self.repo_url_input.toPlainText().splitlines() if line.strip()]
        if folder in (line.strip() for line in lines):
            return
        lines.append(folder)
        self.repo_url_input.setPlainText("\n".join(lines))
        self.log(T("folder_added_log", folder=folder))

    def clear_text(self) -> None:
        self.text_area.clear()
        self.log(T("targets_cleared_log"))

    def clear_repo_input(self) -> None:
        self.repo_url_input.clear()
        self.log(T("repos_cleared_log"))

    def log(self, message: str) -> None:
        timestamp = time.strftime('%H:%M:%S')
        safe_message = html.escape(str(message)).replace("\n", "<br>")
        self.log_console.append(f'<span style="color:{CYAN_SOFT}">[{timestamp}]</span> {safe_message}')

    def _reset_results(self) -> None:
        self.last_ioc_results, self.last_file_results, self.last_repo_results = None, None, None
        self._results_generation += 1
        if self.ai_thread is not None and self.ai_thread.isRunning():
            self.ai_thread.requestInterruption()
        self._ai_busy = False
        self.ai_summary_box.clear()
        self.results_panel.clear_results()
        self._refresh_ai_buttons()

    def _start_rate_limit_check(self, repo_urls: List[str], github_count: int) -> None:
        self._pending_repo_scan = (repo_urls, github_count)
        self.repo_action_stack.setCurrentWidget(self.progress_repo_container)
        self.repo_progress_bar.setRange(0, 0)
        self.repo_progress_bar.setFormat(T("rate_limit_checking"))
        self._reset_cancel_button(self.btn_cancel_repo_scan)
        self.rate_thread = RateLimitWorker()
        self.rate_thread.checked.connect(self._on_rate_limit_checked)
        start_tracked(self.rate_thread)

    def _on_rate_limit_checked(self, rate_info: object) -> None:
        if self.sender() is not self.rate_thread or self._pending_repo_scan is None:
            return
        repo_urls, github_count = self._pending_repo_scan
        self._pending_repo_scan = None
        self.repo_action_stack.setCurrentWidget(self.repo_action_stack.widget(0))
        if not self._rate_limit_allows_scan(rate_info, github_count):
            self._set_ui_for_analysis(False)
            return
        self._launch_repo_analysis(repo_urls)

    def _rate_limit_allows_scan(self, rate_info: object, repo_count: int) -> bool:
        limit = rate_info.get("limit") if isinstance(rate_info, dict) else None
        remaining = rate_info.get("remaining") if isinstance(rate_info, dict) else None
        if not isinstance(limit, int) or not isinstance(remaining, int) or limit <= 0:
            self.log(T("rate_limit_unknown_log"))
            return True

        min_needed = repo_count * 5
        if remaining < min_needed:
            from datetime import datetime
            reset_ts = rate_info.get("reset", 0)
            reset_str = datetime.fromtimestamp(reset_ts).strftime('%H:%M:%S') if isinstance(reset_ts, int) and reset_ts else "N/A"

            msg = T("rate_limit_warning").format(
                remaining=remaining, limit=limit, reset_time=reset_str
            )
            reply = show_plain_message(
                self, QMessageBox.Warning, T("rate_limit_title"), msg,
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No
            )
            if reply == QMessageBox.No:
                return False

        self.log(T("rate_limit_remaining_log", remaining=remaining, limit=limit))
        return True

    def start_repo_analysis(self) -> None:
        repo_urls, invalid, duplicates = parse_repo_urls(self.repo_url_input.toPlainText())
        if duplicates: show_plain_message(self, QMessageBox.Information, T("duplicate_entries_title"), T("duplicate_entries_text") + "\n" + "\n".join(duplicates))
        if invalid: show_plain_message(self, QMessageBox.Warning, T("invalid_entries_title"), T("invalid_repo_entries_text") + "\n" + "\n".join(invalid))
        if not repo_urls:
            QMessageBox.warning(self, T("no_targets_title"), T("no_repo_targets_text"))
            return

        github_count = sum(1 for url in repo_urls if is_github_url(url))
        if github_count:
            self._set_ui_for_analysis(True)
            self._start_rate_limit_check(repo_urls, github_count)
            return
        self._launch_repo_analysis(repo_urls)

    def _launch_repo_analysis(self, repo_urls: List[str]) -> None:
        save_path, _ = QFileDialog.getSaveFileName(self, T("save_report_title"), T("default_repo_report_name"), T("excel_file_filter"))
        if not save_path:
            self._set_ui_for_analysis(False)
            return
        if not is_file_writable(save_path):
            show_plain_message(self, QMessageBox.Critical, T("permission_error_title"), T("cannot_write_text", path=save_path))
            self._set_ui_for_analysis(False)
            return

        self._set_ui_for_analysis(True)
        self._reset_results()
        self.log(T("repo_analysis_started_log", count=len(repo_urls)))

        self.repo_action_stack.setCurrentWidget(self.progress_repo_container)
        self.repo_progress_bar.setRange(0, 0)
        self.repo_progress_bar.setFormat(T("repo_progress_text"))
        
        self.repo_thread = RepoAnalysisWorker(
            repo_urls, save_path,
            include_low_confidence=self.chk_paranoid.isChecked(), offline=self.chk_offline.isChecked(),
            ai_model=self.selected_model.currentText() if self._models_ready else None,
        )
        self._reset_cancel_button(self.btn_cancel_repo_scan)
        self.repo_thread.log_message.connect(self.log)
        self.repo_thread.progress_update.connect(self._update_repo_progress)
        self.repo_thread.finished.connect(self.on_analysis_finished)
        start_tracked(self.repo_thread)

    def start_ioc_analysis(self) -> None:
        ips, urls, rejected = classify_targets(self.text_area.toPlainText())
        total_targets = len(ips) + len(urls)
        if not total_targets:
            QMessageBox.warning(self, T("no_targets_title"), T("error_no_results"))
            self.log(T("error_no_results"))
            return
        if rejected:
            listed = listed_entries(rejected)
            self.log(f"{T('invalid_target_entries_text')} {', '.join(listed)}")
            show_plain_message(
                self, QMessageBox.Warning, T("invalid_entries_title"),
                T("invalid_target_entries_text") + "\n" + "\n".join(listed),
            )

        filepath, _ = QFileDialog.getSaveFileName(self, T("save_ioc_report_title"), T("default_ioc_report_name"), T("excel_file_filter"))
        if not filepath:
            return
        if not is_file_writable(filepath):
            show_plain_message(self, QMessageBox.Critical, T("permission_error_title"), T("cannot_write_text", path=filepath))
            return

        self._set_ui_for_analysis(True)
        self._reset_results()
        self.ioc_action_stack.setCurrentWidget(self.progress_ioc_container)
        self.ioc_progress_bar.setRange(0, total_targets)
        self.ioc_progress_bar.setValue(0)
        self.ioc_progress_bar.setFormat(PROGRESS_COUNT_FORMAT)

        self.analysis_thread = AnalysisWorker(self.text_area.toPlainText(), filepath)
        self.ioc_tab_worker = self.analysis_thread
        self._reset_cancel_button(self.btn_cancel_ioc_scan)
        self.analysis_thread.log_message.connect(self.log)
        self.analysis_thread.progress_update.connect(self._update_progress)
        self.analysis_thread.finished.connect(self.on_analysis_finished)
        start_tracked(self.analysis_thread)

    def start_file_analysis(self) -> None:
        file_paths, _ = QFileDialog.getOpenFileNames(self, T("check_file_reputation_button"))
        if not file_paths:
            return

        valid_files = [p for p in file_paths if os.path.isfile(p)]
        invalid_entries = [p for p in file_paths if not os.path.isfile(p)]

        if invalid_entries:
            show_plain_message(
                self, QMessageBox.Warning, T("invalid_items_title"),
                T("invalid_files_text", items="\n".join(invalid_entries)),
            )

        if not valid_files:
            self.log(T("no_valid_files_log"))
            return
        
        save_path, _ = QFileDialog.getSaveFileName(self, T("save_file_report_title"), T("default_file_report_name"), T("excel_file_filter"))
        if not save_path:
            return
        if not is_file_writable(save_path):
            show_plain_message(self, QMessageBox.Critical, T("permission_error_title"), T("cannot_write_text", path=save_path))
            return

        self._set_ui_for_analysis(True)
        self._reset_results()
        self.log(T("file_analysis_started_log", count=len(valid_files)))
        
        self.ioc_action_stack.setCurrentWidget(self.progress_ioc_container)
        self.ioc_progress_bar.setRange(0, 0)
        self.ioc_progress_bar.setFormat(T("file_progress_text"))

        self.file_thread = FileAnalysisWorker(valid_files, save_path)
        self.ioc_tab_worker = self.file_thread
        self._reset_cancel_button(self.btn_cancel_ioc_scan)
        self.file_thread.log_message.connect(self.log)
        self.file_thread.progress_update.connect(self._update_progress)
        self.file_thread.finished.connect(self.on_analysis_finished)
        start_tracked(self.file_thread)
        
    def closeEvent(self, event: QCloseEvent) -> None:
        stop_background_workers()
        super().closeEvent(event)

    def _cancel_repo_scan(self) -> None:
        if self._pending_repo_scan is not None:
            self._pending_repo_scan = None
            if self.rate_thread is not None:
                self.rate_thread.requestInterruption()
            self.repo_action_stack.setCurrentWidget(self.repo_action_stack.widget(0))
            self._set_ui_for_analysis(False)
            self.log(T("cancel_requested_log"))
            return
        self._request_cancel(self.btn_cancel_repo_scan, self.repo_thread)

    def _cancel_ioc_scan(self) -> None:
        self._request_cancel(self.btn_cancel_ioc_scan, self.ioc_tab_worker)

    def _request_cancel(self, button: QPushButton, worker: Optional[CancellableWorker]) -> None:
        if worker is None or not worker.isRunning():
            return
        worker.requestInterruption()
        button.setEnabled(False)
        button.setText(T("cancelling_button"))
        self.log(T("cancel_requested_log"))

    @staticmethod
    def _reset_cancel_button(button: QPushButton) -> None:
        button.setText(T("cancel_button"))
        button.setEnabled(True)

    def _update_progress(self, current: int, total: int) -> None:
        if self.sender() is self.ioc_tab_worker and total > 0:
            self._show_progress(self.ioc_progress_bar, current, total)

    def _update_repo_progress(self, current: int, total: int) -> None:
        if self.sender() is self.repo_thread and total > 1:
            self._show_progress(self.repo_progress_bar, current, total)

    @staticmethod
    def _show_progress(bar: QProgressBar, current: int, total: int) -> None:
        if bar.maximum() != total:
            bar.setRange(0, total)
        bar.setFormat(PROGRESS_COUNT_FORMAT)
        bar.setValue(current)

    def on_analysis_finished(self, success: bool, filepath_or_error: str) -> None:
        sender_thread = self.sender()
        results = getattr(sender_thread, 'results', None)

        if isinstance(sender_thread, RepoAnalysisWorker):
            self.repo_action_stack.setCurrentWidget(self.repo_action_stack.widget(0))
            self._reset_cancel_button(self.btn_cancel_repo_scan)
        else:
            self.ioc_action_stack.setCurrentWidget(self.ioc_action_stack.widget(0))
            self._reset_cancel_button(self.btn_cancel_ioc_scan)

        if filepath_or_error == "CANCELLED":
            pass
        elif filepath_or_error == REPORT_NOT_SAVED:
            self._update_api_usage()
            self._keep_results(results, sender_thread)
            report_path = str(getattr(sender_thread, "save_path", "") or getattr(sender_thread, "filepath", ""))
            self.log(T("report_not_saved_log", path=report_path))
            show_plain_message(
                self, QMessageBox.Warning, T("report_not_saved_title"), T("report_not_saved_text", path=report_path),
            )
        elif success:
            self._update_api_usage()
            self._keep_results(results, sender_thread)
            self.log(T("report_saved_log", path=filepath_or_error))

            msg_box = QMessageBox(self)
            msg_box.setWindowTitle(T("analysis_finished_title"))
            msg_box.setTextFormat(Qt.RichText)
            report_path = Path(filepath_or_error)
            unread_count = len(self.results_panel.unread_repositories) if results and 'repositories' in results else 0
            failed_count = len(failed_targets(results or {}))
            if unread_count or failed_count:
                msg_box.setIcon(QMessageBox.Warning)
            if unread_count:
                finished_text = T("analysis_finished_unread_text")
            elif failed_count:
                finished_text = T("analysis_finished_failed_targets_text")
            else:
                finished_text = T("analysis_finished_text")
            msg_box.setText(finished_text.format(
                count=unread_count or failed_count,
                total=len(target_entries(results or {})),
                report_path=report_path.as_uri(),
                report_path_text=html.escape(str(report_path))
            ))
            msg_box.exec()
        else:
            if filepath_or_error == "NO_TARGETS":
                QMessageBox.warning(self, T("warning_title"), T("error_no_results"))
                self.log(T("error_no_results"))
            elif filepath_or_error == "NO_VALID_FILES":
                QMessageBox.warning(self, T("warning_title"), T("error_no_results"))
                self.log(T("error_no_results"))
            else:
                user_msg = self._map_error_to_guidance(filepath_or_error)
                self.log(f"{filepath_or_error}")
                show_plain_message(self, QMessageBox.Critical, T("error_title"), user_msg)
        
        self._set_ui_for_analysis(False)
                

    def _keep_results(self, results: Optional[Dict[str, Any]], worker: Optional[QObject]) -> None:
        if not results:
            return
        for target, reason in failed_targets(results):
            self.log(T("target_not_analysed_logged", target=target, reason=reason))
        if 'ips' in results or 'urls' in results:
            self.last_ioc_results = results
        elif 'repositories' in results:
            self.last_repo_results = results
            findings_count, review_count = self.results_panel.show_repo_results(
                results, getattr(worker, "repo_urls", None),
            )
            self.log(T("repo_findings_logged", findings=findings_count, review=review_count))
            for unread_url, _ in self.results_panel.unread_repositories:
                self.log(T("repo_unread_logged", repo=unread_url))
            self.tab_view_results.setCurrentWidget(self.results_panel)
        elif 'files' in results:
            self.last_file_results = results

    def _map_error_to_guidance(self, error_msg: str) -> str:
        lower = error_msg.lower()
        if "api" in lower or "chave" in lower or "key" in lower or "401" in lower or "403" in lower:
            return T("error_api_key_missing")
        if "ollama" in lower or "modelo" in lower or "model" in lower:
            return T("error_ollama_not_running")
        if "timeout" in lower or "timed out" in lower or "conexão" in lower or "connection" in lower:
            return T("error_network_timeout")
        return f"{error_msg}\n\n{T('error_no_results')}"

    def _initiate_ai_summary(self, generate_pdf: bool) -> None:
        if self._ai_busy or (self.ai_thread is not None and self.ai_thread.isRunning()):
            return
        if not any([self.last_ioc_results, self.last_file_results, self.last_repo_results]):
            QMessageBox.warning(self, T("warning_title"), T("run_analysis_first_text")); return

        if not self._models_ready:
            QMessageBox.warning(self, T("ai_config_invalid_title"), T("ai_config_invalid_text")); return

        selected_model_text = self.selected_model.currentText()
        filepath = ""
        if generate_pdf:
            filepath, _ = QFileDialog.getSaveFileName(self, T("save_pdf_summary_title"), T("default_pdf_summary_name"), T("pdf_file_filter"))
            if not filepath: return
                
        combined_results = {
            "ips": self.last_ioc_results.get('ips', {}) if self.last_ioc_results else {},
            "urls": self.last_ioc_results.get('urls', {}) if self.last_ioc_results else {},
            "files": self.last_file_results.get('files', {}) if self.last_file_results else {},
            "repositories": self.last_repo_results.get('repositories', []) if self.last_repo_results else []
        }
        self._ai_busy = True
        self._refresh_ai_buttons()

        self.ai_summary_box.setPlainText(T("ai_pdf_running") if generate_pdf else T("ai_summary_running"))
        
        self.ai_thread = AISummaryWorker(combined_results, selected_model_text, self._results_generation, filepath)
        self.ai_thread.log_message.connect(self.log)
        self.ai_thread.status_popup.connect(self.show_status_popup)
        self.ai_thread.finished.connect(self._on_ai_summary_ready)
        self.ai_thread.failed.connect(self._on_ai_summary_failed)
        start_tracked(self.ai_thread)

    def _current_ai_worker(self) -> Optional[AISummaryWorker]:
        worker = self.sender()
        if worker is not self.ai_thread or not isinstance(worker, AISummaryWorker):
            return None
        if worker.is_cancelled() or worker.generation != self._results_generation:
            return None
        return worker

    def _on_ai_summary_ready(self, summary: str) -> None:
        worker = self._current_ai_worker()
        if worker is None:
            return
        if worker.pdf_path:
            self.on_ai_finished_pdf(summary, worker.pdf_path, worker.analysis_data)
        else:
            self.on_ai_finished_text(summary)

    def _on_ai_summary_failed(self, detail: str) -> None:
        if self._current_ai_worker() is None:
            return
        self._ai_busy = False
        self.ai_summary_box.clear()
        self._refresh_ai_buttons()
        if detail:
            self.log(T("ai_summary_failed_log", detail=detail))
        show_plain_message(self, QMessageBox.Warning, T("ai_summary_failed_title"), T("ai_summary_failed_text"))

    def on_ai_finished_text(self, summary: str) -> None:
        self.ai_summary_box.setPlainText(summary)
        self.tab_view_results.setCurrentWidget(self.ai_summary_box)
        self._ai_busy = False
        self._refresh_ai_buttons()

    def on_ai_finished_pdf(self, summary: str, filepath: str, analysis_data: Dict[str, Any]) -> None:
        try:
            reporter = ReportGenerator(
                ip_results=analysis_data.get('ips', {}),
                url_results=analysis_data.get('urls', {}),
                file_results=analysis_data.get('files', {}),
                repo_results=analysis_data.get('repositories', []),
            )
            reporter.generate_pdf_summary(filepath, summary)
            self.log(T("pdf_summary_saved_log", path=filepath))
            msg_box = QMessageBox(self); msg_box.setWindowTitle(T("analysis_finished_title"))
            msg_box.setTextFormat(Qt.RichText)
            msg_box.setText(T("pdf_summary_done_html", report_path=Path(filepath).as_uri(), report_path_text=html.escape(filepath)))
            msg_box.exec()
            self.ai_summary_box.setPlainText(summary)
            self.tab_view_results.setCurrentWidget(self.ai_summary_box)
        except Exception as e:
            logging.error(f"Falha ao gerar o relatório em PDF: {e}", exc_info=True)
            show_plain_message(self, QMessageBox.Critical, T("error_title"), T("pdf_summary_failed_text", detail=e))
        finally:
            self._ai_busy = False
            self._refresh_ai_buttons()

def print_version() -> None:
    stream = sys.stdout
    if stream is None:
        return
    with suppress(OSError, ValueError):
        stream.write(f"ThreatDeflect {__version__}\n")
        stream.flush()


def main() -> int:
    if any(argument in VERSION_FLAGS for argument in sys.argv[1:]):
        print_version()
        return 0

    setup_logging()
    logging.info("Aplicação ThreatDeflect (GUI) iniciada.")

    if sys.platform == "win32":
        myappid = 'DevGreick.ThreatDeflect.1.0'
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)

    app = QApplication(sys.argv)
    
    app.setWindowIcon(QIcon(resource_path("threatlogo.ico")))

    apply_theme(app)
    gui = VtotalscanGUI()
    gui.resize(1200, 840)
    gui.show()
    finish_process(app.exec())
    return 0


if __name__ == "__main__":
    sys.exit(main())
