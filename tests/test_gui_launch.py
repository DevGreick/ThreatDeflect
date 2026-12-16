import io
import os
import subprocess
import sys
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock

import pytest
from PySide6.QtWidgets import QMessageBox, QPushButton

from test_gui_fixtures import DialogLog, app, dialogs, offline_network
from threatdeflect.ui import main_gui
from threatdeflect.ui.main_gui import VtotalscanGUI
from threatdeflect.ui.translations import T

__all__ = ["app", "dialogs", "offline_network"]

WAIT_SECONDS = 60
UNAVAILABLE_DISPLAY = "no-display-for-the-version-flag"


def _refuse(*args: Any, **kwargs: Any) -> None:
    raise AssertionError("the version flag must not start the application")


@pytest.fixture
def no_application(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("QApplication", "VtotalscanGUI", "setup_logging", "apply_theme", "get_secret", "ApiClient"):
        monkeypatch.setattr(main_gui, name, _refuse)


@pytest.mark.parametrize("arguments", [["--version"], ["-V"], ["--style", "fusion", "--version"]])
def test_version_flag_prints_the_version_without_opening_a_window(
    no_application: None, monkeypatch: pytest.MonkeyPatch, arguments: List[str],
) -> None:
    output = io.StringIO()
    monkeypatch.setattr(sys, "argv", ["threatdeflect-gui", *arguments])
    monkeypatch.setattr(sys, "stdout", output)
    assert main_gui.main() == 0
    assert output.getvalue() == f"ThreatDeflect {main_gui.__version__}\n"


class ClosedStream(io.StringIO):
    def write(self, text: str) -> int:
        raise OSError("no console")


@pytest.mark.parametrize("stream", [None, ClosedStream()])
def test_version_flag_succeeds_without_a_usable_console(
    no_application: None, monkeypatch: pytest.MonkeyPatch, stream: Any,
) -> None:
    monkeypatch.setattr(sys, "argv", ["threatdeflect-gui", "--version"])
    monkeypatch.setattr(sys, "stdout", stream)
    assert main_gui.main() == 0


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_version_flag_ends_the_process_with_success(flag: str) -> None:
    finished = subprocess.run(
        [sys.executable, "-m", "threatdeflect.ui.main_gui", flag],
        capture_output=True, text=True, timeout=WAIT_SECONDS, check=False,
        env={**os.environ, "QT_QPA_PLATFORM": UNAVAILABLE_DISPLAY},
    )
    assert finished.returncode == 0
    assert finished.stdout.strip() == f"ThreatDeflect {main_gui.__version__}"


NEW_CONSOLE = 0x10
WINDOWS_SCRIPTS = [
    r"C:\Users\R&D\AppData\Local\Temp\threatdeflect-update.bat",
    r"C:\Users\a^b\AppData\Local\Temp\threatdeflect-update.bat",
    r"C:\Users\dev(x86)\AppData\Local\Temp\threatdeflect-update.bat",
    r"C:\Users\Ana Maria\AppData\Local\Temp\threatdeflect-update.bat",
    r"C:\Users\dev\AppData\Local\Temp\threatdeflect-update.bat",
]


@pytest.fixture
def launches(app: VtotalscanGUI, dialogs: DialogLog, monkeypatch: pytest.MonkeyPatch) -> List[Tuple[Any, Dict[str, Any]]]:
    started: List[Tuple[Any, Dict[str, Any]]] = []
    monkeypatch.setattr(main_gui.subprocess, "CREATE_NEW_CONSOLE", NEW_CONSOLE, raising=False)
    monkeypatch.setattr(main_gui.subprocess, "Popen", lambda command, **options: started.append((command, options)))
    monkeypatch.setattr(main_gui, "QApplication", MagicMock())
    app.download_progress = MagicMock()
    app.btn_update_now = QPushButton()
    dialogs.answer = QMessageBox.Yes
    return started


@pytest.mark.parametrize("script", WINDOWS_SCRIPTS)
def test_windows_updater_is_started_with_the_whole_script_path_quoted(
    app: VtotalscanGUI, launches: List[Tuple[Any, Dict[str, Any]]], monkeypatch: pytest.MonkeyPatch, script: str,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(main_gui, "create_updater_script", lambda *args: script)
    app.on_download_finished(True, r"C:\Temp\ThreatDeflect-GUI-Windows.exe", "")
    assert launches == [(f'cmd /d /s /c ""{script}""', {"creationflags": NEW_CONSOLE})]
    main_gui.QApplication.instance.return_value.quit.assert_called_once()


@pytest.mark.parametrize("script", [
    r"C:\Users\dev\AppData\Local\Temp\%COMSPEC%\threatdeflect-update.bat",
    'C:\\Users\\dev\\AppData\\Local\\Temp\\a" & calc & "\\threatdeflect-update.bat',
    "C:\\Users\\dev\\AppData\\Local\\Temp\\a\nb\\threatdeflect-update.bat",
])
def test_windows_updater_is_not_started_from_a_path_the_shell_would_rewrite(
    app: VtotalscanGUI, dialogs: DialogLog, launches: List[Tuple[Any, Dict[str, Any]]],
    monkeypatch: pytest.MonkeyPatch, script: str,
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(main_gui, "create_updater_script", lambda *args: script)
    app.on_download_finished(True, r"C:\Temp\ThreatDeflect-GUI-Windows.exe", "")
    assert launches == []
    assert (dialogs.shown[-1].kind, dialogs.shown[-1].title) == ("critical", T("update_launch_failed_title"))
    main_gui.QApplication.instance.return_value.quit.assert_not_called()


def test_unix_updater_keeps_running_after_the_application_closes(
    app: VtotalscanGUI, launches: List[Tuple[Any, Dict[str, Any]]], monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = "/tmp/threatdeflect-update/update & run.sh"
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(main_gui, "create_updater_script", lambda *args: script)
    app.on_download_finished(True, "/tmp/threatdeflect-update/ThreatDeflect-GUI-Linux", "")
    assert launches == [([script], {"start_new_session": True})]
