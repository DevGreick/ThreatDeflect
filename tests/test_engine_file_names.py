from pathlib import Path
from typing import List, Tuple
from unittest.mock import MagicMock

import pytest

from threatdeflect.core import engine


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    client = MagicMock()
    client.check_file_multi.side_effect = lambda file_hash: {"virustotal": {}}
    monkeypatch.setattr(engine, "ApiClient", lambda: client)
    monkeypatch.setattr("threatdeflect.core.report_generator.ReportGenerator.generate_excel", lambda self, path: None)
    return client


def write(tmp_path: Path, name: str, content: bytes) -> str:
    target = tmp_path / name
    target.write_bytes(content)
    return str(target)


def test_files_with_the_same_content_keep_every_submitted_name(tmp_path: Path, api: MagicMock) -> None:
    paths = [
        write(tmp_path, "invoice.exe", b"same payload"),
        write(tmp_path, "copy.bin", b"same payload"),
        write(tmp_path, "other.dll", b"different payload"),
    ]

    results = engine.run_file_analysis(paths, tmp_path / "r.xlsx")

    names = sorted(entry["filename"] for entry in results["files"].values())
    assert names == ["invoice.exe, copy.bin", "other.dll"]
    assert api.check_file_multi.call_count == 2


def test_same_file_given_twice_is_listed_once(tmp_path: Path, api: MagicMock) -> None:
    path = write(tmp_path, "invoice.exe", b"same payload")

    results = engine.run_file_analysis([path, path], tmp_path / "r.xlsx")

    assert [entry["filename"] for entry in results["files"].values()] == ["invoice.exe"]


def test_progress_uses_one_total_and_reaches_it(tmp_path: Path, api: MagicMock) -> None:
    paths = [
        write(tmp_path, "invoice.exe", b"same payload"),
        write(tmp_path, "copy.bin", b"same payload"),
        write(tmp_path, "other.dll", b"different payload"),
        str(tmp_path / "unreadable.bin"),
    ]
    progress: List[Tuple[int, int]] = []

    engine.run_file_analysis(paths, tmp_path / "r.xlsx", progress_callback=lambda done, total: progress.append((done, total)))

    assert {total for _, total in progress} == {4}
    assert progress[0] == (0, 4)
    assert progress[-1] == (4, 4)
    assert [done for done, _ in progress] == sorted(done for done, _ in progress)
