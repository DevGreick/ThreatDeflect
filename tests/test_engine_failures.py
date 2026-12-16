from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock

import pytest

from threatdeflect.core import engine
from threatdeflect.core.engine import InterruptedException

GOOD_REPO = "https://github.com/org/good"
BAD_REPO = "https://github.com/org/bad"


class StubAnalyzer:
    def __init__(self, repo_url: str, *args: Any, **kwargs: Any) -> None:
        self.repo_url = repo_url

    def run_analysis(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        if self.repo_url == BAD_REPO:
            raise TypeError("unhashable type: 'list'")
        findings = [{"severity": "CRITICAL", "type": "GitHub Token", "file": "app/settings.py", "description": "token"}]
        return {"url": self.repo_url, "risk_score": 90, "findings": findings, "review": [], "notes": []}, {"a": {}}


@pytest.fixture
def written_reports(monkeypatch: pytest.MonkeyPatch) -> List[Dict[str, Any]]:
    reports: List[Dict[str, Any]] = []

    def record(self: Any, path: str) -> None:
        reports.append({"repos": self.repo_results, "ips": self.ip_results, "urls": self.url_results, "files": self.file_results})

    monkeypatch.setattr("threatdeflect.core.report_generator.ReportGenerator.generate_excel", record)
    return reports


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    client = MagicMock()
    client.get_local_models.return_value = ["Erro: Endpoint não configurado"]
    monkeypatch.setattr(engine, "ApiClient", lambda: client)
    return client


@pytest.fixture
def cache(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    manager = MagicMock()
    manager.get_cached_results.return_value = {}
    monkeypatch.setattr(engine, "CacheManager", lambda url: manager)
    return manager


def by_url(results: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {repo["url"]: repo for repo in results["repositories"]}


def test_repository_whose_analysis_raises_is_reported_with_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, api: MagicMock, cache: MagicMock, written_reports: List[Dict[str, Any]]
) -> None:
    monkeypatch.setattr(engine, "RepositoryAnalyzer", StubAnalyzer)

    results = engine.run_repo_analysis([BAD_REPO, GOOD_REPO], tmp_path / "r.xlsx", offline=True)

    repos = by_url(results)
    assert set(repos) == {BAD_REPO, GOOD_REPO}
    assert repos[BAD_REPO]["error"]
    assert repos[BAD_REPO]["findings"] == []
    assert any("TypeError" in note for note in repos[BAD_REPO]["notes"])
    assert not repos[GOOD_REPO].get("error")
    assert repos[GOOD_REPO]["findings"][0]["severity"] == "CRITICAL"
    assert {repo["url"] for repo in written_reports[0]["repos"]} == {BAD_REPO, GOOD_REPO}


def test_failure_reason_does_not_repeat_the_exception_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, api: MagicMock, cache: MagicMock, written_reports: List[Dict[str, Any]]
) -> None:
    marker = "ghp_" + "A" * 36

    class LeakyAnalyzer(StubAnalyzer):
        def run_analysis(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
            raise ValueError(f"invalid literal: {marker}")

    monkeypatch.setattr(engine, "RepositoryAnalyzer", LeakyAnalyzer)

    results = engine.run_repo_analysis([GOOD_REPO], tmp_path / "r.xlsx", offline=True)

    assert results["repositories"][0]["error"]
    assert marker not in str(results)


def test_cache_write_failure_keeps_the_finished_analysis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, api: MagicMock, cache: MagicMock, written_reports: List[Dict[str, Any]]
) -> None:
    monkeypatch.setattr(engine, "RepositoryAnalyzer", StubAnalyzer)
    cache.update_cache.side_effect = OSError("disk full")

    results = engine.run_repo_analysis([GOOD_REPO], tmp_path / "r.xlsx", offline=True)

    assert len(results["repositories"]) == 1
    assert not results["repositories"][0].get("error")
    assert results["repositories"][0]["findings"][0]["severity"] == "CRITICAL"
    cache.close.assert_called_once()


def test_cache_that_cannot_be_opened_fails_only_that_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, api: MagicMock, written_reports: List[Dict[str, Any]]
) -> None:
    healthy = MagicMock()
    healthy.get_cached_results.return_value = {}

    def open_cache(url: str) -> MagicMock:
        if url == BAD_REPO:
            raise OSError("database is locked")
        return healthy

    monkeypatch.setattr(engine, "CacheManager", open_cache)
    monkeypatch.setattr(engine, "RepositoryAnalyzer", StubAnalyzer)

    results = engine.run_repo_analysis([BAD_REPO, GOOD_REPO], tmp_path / "r.xlsx", offline=True)

    repos = by_url(results)
    assert repos[BAD_REPO]["error"]
    assert repos[GOOD_REPO]["findings"]


def test_cancellation_inside_the_analyzer_still_stops_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, api: MagicMock, cache: MagicMock, written_reports: List[Dict[str, Any]]
) -> None:
    class CancelledAnalyzer(StubAnalyzer):
        def run_analysis(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
            raise InterruptedException("cancelled")

    monkeypatch.setattr(engine, "RepositoryAnalyzer", CancelledAnalyzer)

    with pytest.raises(InterruptedException):
        engine.run_repo_analysis([GOOD_REPO], tmp_path / "r.xlsx", offline=True)
    assert written_reports == []


def test_ioc_lookup_that_raises_is_kept_as_a_failed_target(
    tmp_path: Path, api: MagicMock, written_reports: List[Dict[str, Any]]
) -> None:
    api.check_ip_multi.side_effect = lambda ip: (_ for _ in ()).throw(RuntimeError("boom")) if ip == "1.1.1.1" else {"virustotal": {}}
    api.check_url_multi.side_effect = RuntimeError("boom")

    results = engine.run_ioc_analysis("1.1.1.1\n8.8.8.8\nhttps://example.com/a", tmp_path / "r.xlsx")

    assert results["ips"]["1.1.1.1"]["error"]
    assert "error" not in results["ips"]["8.8.8.8"]
    assert results["urls"]["https://example.com/a"]["error"]
    assert set(written_reports[0]["ips"]) == {"1.1.1.1", "8.8.8.8"}


def test_file_lookup_that_raises_is_kept_as_a_failed_target(
    tmp_path: Path, api: MagicMock, written_reports: List[Dict[str, Any]]
) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"threatdeflect")
    api.check_file_multi.side_effect = RuntimeError("boom")

    results = engine.run_file_analysis([str(sample)], tmp_path / "r.xlsx")

    entry = next(iter(results["files"].values()))
    assert entry["error"]
    assert entry["filename"] == "sample.bin"


def test_ioc_lines_that_are_not_targets_are_reported_to_the_caller(
    tmp_path: Path, api: MagicMock, written_reports: List[Dict[str, Any]]
) -> None:
    api.check_ip_multi.return_value = {"virustotal": {}}
    messages: List[str] = []

    results = engine.run_ioc_analysis("8.8.8.8\nnot a target\nhttp://\n", tmp_path / "r.xlsx", messages.append)

    assert set(results) == {"ips", "urls"}
    assert set(results["ips"]) == {"8.8.8.8"}
    assert any("not a target" in message for message in messages)
    assert any("http://" in message for message in messages)


def test_ioc_input_without_targets_reports_the_ignored_lines_before_failing(tmp_path: Path, api: MagicMock) -> None:
    messages: List[str] = []

    with pytest.raises(engine.NoValidTargetsError):
        engine.run_ioc_analysis("not a target", tmp_path / "r.xlsx", messages.append)

    assert any("not a target" in message for message in messages)


def test_long_list_of_ignored_ioc_lines_is_summarised_for_the_caller(
    tmp_path: Path, api: MagicMock, written_reports: List[Dict[str, Any]]
) -> None:
    api.check_ip_multi.return_value = {"virustotal": {}}
    messages: List[str] = []
    junk = "".join(f"junk {index}\n" for index in range(engine.REJECTED_TARGETS_LISTED + 5))

    engine.run_ioc_analysis("8.8.8.8\n" + junk, tmp_path / "r.xlsx", messages.append)

    listed = [message for message in messages if "junk " in message]
    assert len(listed) == engine.REJECTED_TARGETS_LISTED
    assert any("5" in message and "junk" not in message and "ignorad" in message for message in messages)
