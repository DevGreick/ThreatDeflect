import logging
import os
import stat
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

from threatdeflect.core.cache_manager import CacheManager, clear_all_caches

REPO_URL = "https://github.com/acme/app"
STATE: Dict[str, Dict[str, Any]] = {"src/a.py": {"hash": "a" * 40, "data": {"findings": []}}}

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_cache_is_created_private_to_the_user(isolated_home: Path) -> None:
    previous = os.umask(0o022)
    try:
        cache = CacheManager(REPO_URL)
        cache.update_cache(STATE)
        cache.close()
    finally:
        os.umask(previous)

    assert mode_of(cache.db_path.parent) == 0o700
    assert mode_of(cache.db_path) == 0o600


def test_existing_world_readable_cache_is_tightened(isolated_home: Path) -> None:
    first = CacheManager(REPO_URL)
    first.update_cache(STATE)
    first.close()
    os.chmod(first.db_path.parent, 0o755)
    os.chmod(first.db_path, 0o644)

    second = CacheManager(REPO_URL)
    cached = second.get_cached_results()
    second.close()

    assert sorted(cached) == ["src/a.py"]
    assert mode_of(second.db_path.parent) == 0o700
    assert mode_of(second.db_path) == 0o600


@pytest.mark.parametrize("garbage", [b"this is not a database at all, just text\n" * 40, b"SQLite format 3\x00" + b"\xff" * 4096])
def test_corrupted_cache_file_is_replaced(isolated_home: Path, garbage: bytes) -> None:
    first = CacheManager(REPO_URL)
    first.close()
    first.db_path.write_bytes(garbage)

    damaged = CacheManager(REPO_URL)
    assert damaged.get_cached_results() == {}
    damaged.update_cache(STATE)
    damaged.close()

    reopened = CacheManager(REPO_URL)
    cached = reopened.get_cached_results()
    reopened.close()
    assert sorted(cached) == ["src/a.py"]


def test_cleared_cache_folder_stays_private(isolated_home: Path) -> None:
    cache = CacheManager(REPO_URL)
    cache.close()

    ok, _ = clear_all_caches()

    assert ok
    assert mode_of(cache.db_path.parent) == 0o700
    assert not cache.db_path.exists()


def test_entries_without_a_hash_do_not_block_the_rest(isolated_home: Path, caplog: pytest.LogCaptureFixture) -> None:
    cache = CacheManager(REPO_URL)
    state: Dict[str, Dict[str, Any]] = {
        "static/vendor.min.js": {"hash": None, "data": {"findings": []}},
        "src/i18n/pt.json": {"hash": "", "data": {"findings": []}},
        "src/a.py": {"hash": "120-1765843200", "data": {"findings": []}},
    }
    try:
        with caplog.at_level(logging.ERROR):
            cache.update_cache(state)
        stored = cache.get_cached_results()
    finally:
        cache.close()

    assert stored == {"src/a.py": {"hash": "120-1765843200", "data": {"findings": []}}}
    assert not caplog.records
