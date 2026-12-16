import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Tuple
from unittest.mock import patch

import pytest

from threatdeflect.utils.utils import create_updater_script

DEAD_PID = 4_000_000


@pytest.fixture
def update_files(tmp_path: Path) -> Tuple[Path, Path]:
    temp_dir = tmp_path / "tmp"
    temp_dir.mkdir()
    install_dir = tmp_path / "apps"
    install_dir.mkdir()
    asset = temp_dir / "ThreatDeflect-new"
    asset.write_bytes(b"new version")
    current = install_dir / "ThreatDeflect"
    current.write_bytes(b"old version")
    with patch.object(tempfile, "tempdir", str(temp_dir)):
        yield asset, current


def unix_script(asset: Path, current: Path, pid: int = DEAD_PID) -> Path:
    with patch.object(sys, "platform", "linux"):
        script_path = create_updater_script(str(asset), str(current), pid)
    assert script_path is not None
    return Path(script_path)


def windows_script(asset: Path, current: Path, pid: int = DEAD_PID) -> str:
    with patch.object(sys, "platform", "win32"):
        script_path = create_updater_script(str(asset), str(current), pid)
    assert script_path is not None
    assert script_path.endswith(".bat")
    return Path(script_path).read_text(encoding="utf-8")


def test_unix_updater_starts_with_the_interpreter_line(update_files: Tuple[Path, Path]) -> None:
    script = unix_script(*update_files)

    assert script.read_bytes().startswith(b"#!/bin/sh\n")
    assert stat.S_IMODE(script.stat().st_mode) == 0o700


def test_unix_updater_is_valid_shell(update_files: Tuple[Path, Path], tmp_path: Path) -> None:
    script = unix_script(*update_files)
    copy = tmp_path / "copy.sh"
    shutil.copyfile(script, copy)

    checked = subprocess.run(["bash", "-n", str(copy)], capture_output=True, text=True, timeout=10)

    assert checked.returncode == 0, checked.stderr


def test_unix_updater_quotes_paths_with_spaces(tmp_path: Path) -> None:
    temp_dir = tmp_path / "my tmp"
    temp_dir.mkdir()
    asset = temp_dir / "new build"
    asset.write_bytes(b"new")
    current = tmp_path / "my apps" / "Threat Deflect"
    current.parent.mkdir()
    current.write_bytes(b"old")
    with patch.object(tempfile, "tempdir", str(temp_dir)):
        script = unix_script(asset, current)
    copy = tmp_path / "copy.sh"
    shutil.copyfile(script, copy)

    text = script.read_text(encoding="utf-8")
    checked = subprocess.run(["bash", "-n", str(copy)], capture_output=True, text=True, timeout=10)

    assert f"mv -f '{asset}' '{current}'" in text
    assert checked.returncode == 0, checked.stderr


def batch_lines(script: str) -> list[str]:
    return [line.strip() for line in script.splitlines() if line.strip()]


def test_windows_updater_waits_in_a_loop_until_the_process_is_gone(update_files: Tuple[Path, Path]) -> None:
    lines = batch_lines(windows_script(*update_files, pid=4321))

    assert lines[0] == "@echo off"
    probe = lines.index('tasklist /FI "PID eq 4321" /NH 2>nul | find " 4321 " >nul')
    assert lines[probe - 1] == ":wait_exit"
    assert lines[probe + 1] == "if errorlevel 1 goto replace"
    assert lines[probe + 3] == "goto wait_exit"
    assert lines.index(":replace") > probe


def test_windows_updater_only_launches_after_a_successful_replace(update_files: Tuple[Path, Path]) -> None:
    asset, current = update_files
    lines = batch_lines(windows_script(asset, current))

    move = lines.index(f'move /Y "{asset}" "{current}" >nul 2>&1')
    launch = lines.index(f'start "" "{current}"')
    assert lines[move + 1] == "if not errorlevel 1 goto launch"
    assert "goto try_move" in lines[move:launch]
    assert ":launch" in lines[move:launch]
    assert lines[launch + 1] == "goto cleanup"
    assert lines.index(":failed") > launch
    assert lines[-1] == '(goto) 2>nul & del "%~f0"'


def test_windows_updater_defines_every_label_it_jumps_to(update_files: Tuple[Path, Path]) -> None:
    lines = batch_lines(windows_script(*update_files))

    labels = {line[1:] for line in lines if line.startswith(":")}
    targets = {line.rsplit("goto ", 1)[1] for line in lines if "goto " in line and not line.startswith("(goto)")}

    assert targets <= labels


def test_unix_updater_relaunches_with_a_fresh_onefile_environment(update_files: Tuple[Path, Path], tmp_path: Path) -> None:
    asset, current = update_files
    script = unix_script(asset, current)
    lines = [line.strip() for line in script.read_text(encoding="utf-8").splitlines()]
    copy = tmp_path / "copy.sh"
    shutil.copyfile(script, copy)

    launch = lines.index(f"nohup {current} &")
    before_launch = lines[:launch]

    assert "export PYINSTALLER_RESET_ENVIRONMENT=1" in before_launch
    assert 'LD_LIBRARY_PATH="$LD_LIBRARY_PATH_ORIG"' in before_launch
    assert "unset LD_LIBRARY_PATH" in before_launch
    assert "unset LD_LIBRARY_PATH_ORIG" in before_launch
    assert subprocess.run(["bash", "-n", str(copy)], capture_output=True, timeout=10).returncode == 0


def test_windows_updater_relaunches_with_a_fresh_onefile_environment(update_files: Tuple[Path, Path]) -> None:
    asset, current = update_files
    lines = batch_lines(windows_script(asset, current))

    assert 'set "PYINSTALLER_RESET_ENVIRONMENT=1"' in lines[:lines.index(f'start "" "{current}"')]


@pytest.mark.parametrize("folder", ["Program Files (x86)", "R&D", "Joao (Work)", "caret^dir", "bang!dir"])
def test_windows_updater_accepts_install_folders_that_are_safe_inside_quotes(update_files: Tuple[Path, Path], folder: str) -> None:
    asset, current = update_files
    installed = current.parent / folder / "ThreatDeflect.exe"
    installed.parent.mkdir()
    installed.write_bytes(b"old")

    script = windows_script(asset, installed)

    assert f'move /Y "{asset}" "{installed}" >nul 2>&1' in script
    assert f'start "" "{installed}"' in script


@pytest.mark.parametrize("folder", ["100%done", 'quo"te'])
def test_windows_updater_refuses_install_folders_that_break_quoting(update_files: Tuple[Path, Path], folder: str) -> None:
    asset, current = update_files
    installed = current.parent / folder / "ThreatDeflect.exe"
    installed.parent.mkdir()
    installed.write_bytes(b"old")

    with patch.object(sys, "platform", "win32"):
        assert create_updater_script(str(asset), str(installed), DEAD_PID) is None


def test_windows_updater_still_refuses_a_download_folder_with_shell_characters(tmp_path: Path) -> None:
    temp_dir = tmp_path / "R&D" / "Temp"
    temp_dir.mkdir(parents=True)
    asset = temp_dir / "ThreatDeflect-new.exe"
    asset.write_bytes(b"new")
    current = tmp_path / "ThreatDeflect.exe"
    current.write_bytes(b"old")

    with patch.object(tempfile, "tempdir", str(temp_dir)), patch.object(sys, "platform", "win32"):
        assert create_updater_script(str(asset), str(current), DEAD_PID) is None
