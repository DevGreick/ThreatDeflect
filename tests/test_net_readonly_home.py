import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterator

import pytest

from threatdeflect.core.cache_manager import CacheManager
from threatdeflect.utils.utils import get_config_dir, get_config_path

STATE: Dict[str, Dict[str, Any]] = {"src/a.py": {"hash": "a" * 40, "data": {"findings": []}}}

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="needs POSIX permissions and a non-root user"
)


@pytest.fixture
def read_only_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    home = tmp_path / "home"
    home.mkdir()
    home.chmod(0o500)
    monkeypatch.setenv("HOME", str(home))
    yield home
    home.chmod(0o700)


def test_config_folder_lookup_survives_a_read_only_home(read_only_home: Path) -> None:
    config_dir = get_config_dir()

    assert config_dir == read_only_home / ".config" / "ThreatDeflect"
    assert get_config_path() == config_dir / "settings.ini"
    assert not config_dir.exists()


def test_scan_cache_works_in_memory_when_it_cannot_be_stored(read_only_home: Path) -> None:
    cache = CacheManager("https://github.com/acme/app")
    try:
        assert cache.get_cached_results() == {}
        cache.update_cache(STATE)
        assert sorted(cache.get_cached_results()) == ["src/a.py"]
    finally:
        cache.close()

    assert list(read_only_home.iterdir()) == []


@pytest.mark.parametrize("argument", ["--version", "--help"])
def test_cli_starts_with_a_read_only_home(read_only_home: Path, argument: str) -> None:
    env = dict(os.environ, HOME=str(read_only_home), PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring", NO_COLOR="1")

    finished = subprocess.run(
        [sys.executable, "-m", "threatdeflect.cli.main", argument],
        capture_output=True, text=True, timeout=120, env=env, cwd=str(Path(__file__).resolve().parent.parent),
    )

    assert "Traceback" not in finished.stderr
    assert finished.returncode == 0
