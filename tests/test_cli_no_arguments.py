import os
import subprocess
import sys
from pathlib import Path

from typer.testing import CliRunner

import threatdeflect
from threatdeflect.cli import main as cli

FROZEN_START = (
    "import sys\n"
    "sys.frozen = True\n"
    f"sys._MEIPASS = {str(Path(threatdeflect.__file__).parent)!r}\n"
    "sys.argv = ['threatdeflect']\n"
    "from threatdeflect.cli.main import app\n"
    "app()\n"
)


def test_no_arguments_shows_the_help() -> None:
    outcome = CliRunner().invoke(cli.app, [])

    assert outcome.exit_code == 0, outcome.output
    for command in ("ioc", "file", "repo", "config"):
        assert command in outcome.output


def test_version_and_commands_are_not_replaced_by_the_help() -> None:
    version = CliRunner().invoke(cli.app, ["--version"])
    config_help = CliRunner().invoke(cli.app, ["config", "--help"])

    assert version.exit_code == 0 and version.output.startswith("ThreatDeflect ")
    assert config_help.exit_code == 0 and "set-ollama" in config_help.output


def test_packaged_binary_without_arguments_or_terminal_shows_the_help(tmp_path: Path) -> None:
    environment = {**os.environ, "DISPLAY": "", "WAYLAND_DISPLAY": ""}

    outcome = subprocess.run(
        [sys.executable, "-c", FROZEN_START], cwd=tmp_path, env=environment,
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
    )

    assert outcome.returncode == 0, outcome.stderr
    assert "repo" in outcome.stdout
    assert list(tmp_path.iterdir()) == []
