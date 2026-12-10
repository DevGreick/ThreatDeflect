import _thread
import threading
import time
from pathlib import Path
from typing import Any, Iterator, List, Tuple
from unittest.mock import MagicMock

import pytest

from threatdeflect.core import engine
from threatdeflect.core.cancellation import (
    InterruptedException,
    cancellable_executor,
    iter_completed,
    run_cancellable,
)
from threatdeflect.core.repository_analyzer import RepositoryAnalyzer

CANCEL_DEADLINE: float = 1.5
BLOCK_SECONDS: float = 5.0


class SlowCall:
    def __init__(self, release: threading.Event, result: Any = None) -> None:
        self.release = release
        self.result = result
        self.started = threading.Event()
        self._lock = threading.Lock()
        self._started_at: List[float] = []

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            if not self._started_at:
                self._started_at.append(time.monotonic())
        self.started.set()
        self.release.wait(BLOCK_SECONDS)
        return self.result

    def elapsed(self) -> float:
        return time.monotonic() - self._started_at[0]


@pytest.fixture
def release() -> Iterator[threading.Event]:
    gate = threading.Event()
    yield gate
    gate.set()


@pytest.fixture
def local_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    for index in range(25):
        (root / f"module_{index}.py").write_text(f"value_{index} = {index}\n", encoding="utf-8")
    (root / "requirements.txt").write_text("requests==2.0.0\nflask==1.0\n", encoding="utf-8")
    return root


def _patch_repo_environment(monkeypatch: pytest.MonkeyPatch, client: Any) -> Tuple[MagicMock, MagicMock]:
    cache = MagicMock()
    cache.return_value.get_cached_results.return_value = {}
    report = MagicMock()
    monkeypatch.setattr("threatdeflect.core.engine.CacheManager", cache)
    monkeypatch.setattr("threatdeflect.core.engine.ApiClient", lambda: client)
    monkeypatch.setattr("threatdeflect.core.engine.ReportGenerator", report)
    return cache, report


def test_interruption_escapes_generic_exception_handlers() -> None:
    with pytest.raises(InterruptedException):
        try:
            raise InterruptedException("cancelled")
        except Exception:
            pytest.fail("cancellation was swallowed by a generic handler")


def test_engine_reexports_the_same_exception() -> None:
    assert engine.InterruptedException is InterruptedException


def test_iter_completed_yields_every_future_without_cancel_check() -> None:
    with cancellable_executor(max_workers=4) as executor:
        futures = [executor.submit(pow, 2, exponent) for exponent in range(20)]
        results = sorted(future.result() for future in iter_completed(futures, None))
    assert results == sorted(2 ** exponent for exponent in range(20))


def test_iter_completed_stops_while_tasks_are_blocked(release: threading.Event) -> None:
    slow = SlowCall(release)
    with pytest.raises(InterruptedException):
        with cancellable_executor(max_workers=2) as executor:
            futures = [executor.submit(slow) for _ in range(4)]
            for _ in iter_completed(futures, slow.started.is_set):
                pass
    assert slow.elapsed() < CANCEL_DEADLINE


def test_run_cancellable_returns_results_and_errors() -> None:
    assert run_cancellable(lambda: False, sum, [1, 2, 3]) == 6
    with pytest.raises(ZeroDivisionError):
        run_cancellable(lambda: False, divmod, 1, 0)


def test_run_cancellable_abandons_a_blocking_call(release: threading.Event) -> None:
    slow = SlowCall(release, result="late")
    with pytest.raises(InterruptedException):
        run_cancellable(slow.started.is_set, slow)
    assert slow.elapsed() < CANCEL_DEADLINE


def test_ctrl_c_does_not_wait_for_blocked_tasks(release: threading.Event) -> None:
    slow = SlowCall(release)
    started_at = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        with cancellable_executor(max_workers=1) as executor:
            running = executor.submit(slow)
            queued = executor.submit(slow)
            assert slow.started.wait(BLOCK_SECONDS)
            raise KeyboardInterrupt
    assert time.monotonic() - started_at < CANCEL_DEADLINE
    assert queued.cancelled()
    assert not running.done()


def test_ctrl_c_is_noticed_while_waiting_without_cancel_check(release: threading.Event) -> None:
    slow = SlowCall(release)
    interrupt = threading.Timer(0.3, _thread.interrupt_main)
    started_at = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        with cancellable_executor(max_workers=1) as executor:
            future = executor.submit(slow)
            assert slow.started.wait(BLOCK_SECONDS)
            interrupt.start()
            try:
                list(iter_completed([future], None))
            finally:
                interrupt.cancel()
    assert time.monotonic() - started_at < CANCEL_DEADLINE


def test_ioc_analysis_cancels_while_lookups_are_blocked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, release: threading.Event
) -> None:
    slow = SlowCall(release, result={})
    client = MagicMock()
    client.check_ip_multi.side_effect = slow
    client.check_url_multi.side_effect = slow
    report = MagicMock()
    monkeypatch.setattr("threatdeflect.core.engine.ApiClient", lambda: client)
    monkeypatch.setattr("threatdeflect.core.engine.ReportGenerator", report)

    with pytest.raises(InterruptedException):
        engine.run_ioc_analysis(
            "8.8.8.8\n1.1.1.1\nhttps://example.com", tmp_path / "report.xlsx", cancel_check=slow.started.is_set
        )

    assert slow.elapsed() < CANCEL_DEADLINE
    report.assert_not_called()


def test_file_analysis_cancels_while_lookups_are_blocked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, release: threading.Event
) -> None:
    samples: List[str] = []
    for index in range(3):
        sample = tmp_path / f"sample_{index}.bin"
        sample.write_bytes(f"payload-{index}".encode())
        samples.append(str(sample))
    slow = SlowCall(release, result={})
    client = MagicMock()
    client.check_file_multi.side_effect = slow
    report = MagicMock()
    monkeypatch.setattr("threatdeflect.core.engine.ApiClient", lambda: client)
    monkeypatch.setattr("threatdeflect.core.engine.ReportGenerator", report)

    with pytest.raises(InterruptedException):
        engine.run_file_analysis(samples, tmp_path / "report.xlsx", cancel_check=slow.started.is_set)

    assert slow.elapsed() < CANCEL_DEADLINE
    report.assert_not_called()


def test_repo_analysis_cancels_during_file_reads(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, local_repo: Path, release: threading.Event
) -> None:
    slow = SlowCall(release)
    monkeypatch.setattr(RepositoryAnalyzer, "_read_file", lambda self, file_info: slow(file_info))
    cache, report = _patch_repo_environment(monkeypatch, MagicMock())

    with pytest.raises(InterruptedException):
        engine.run_repo_analysis([str(local_repo)], tmp_path / "report.xlsx", cancel_check=slow.started.is_set)

    assert slow.elapsed() < CANCEL_DEADLINE
    cache.return_value.update_cache.assert_not_called()
    cache.return_value.close.assert_called_once()
    report.assert_not_called()


def test_repo_analysis_cancels_during_dependency_lookups(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, local_repo: Path, release: threading.Event
) -> None:
    slow = SlowCall(release, result=[])
    client = MagicMock()
    client.check_package_vulnerability.side_effect = slow
    cache, report = _patch_repo_environment(monkeypatch, client)

    with pytest.raises(InterruptedException):
        engine.run_repo_analysis([str(local_repo)], tmp_path / "report.xlsx", cancel_check=slow.started.is_set)

    assert slow.started.is_set()
    assert slow.elapsed() < CANCEL_DEADLINE
    cache.return_value.update_cache.assert_not_called()
    report.assert_not_called()


def test_repo_analysis_cancels_during_executive_summary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, release: threading.Event
) -> None:
    slow = SlowCall(release, result=["local-model"])
    client = MagicMock()
    client.get_local_models.side_effect = slow
    analyzer = MagicMock()
    finding = {"type": "AWS Key", "severity": "CRITICAL", "description": "chave exposta", "file": "app.py"}
    analyzer.run_analysis.return_value = ({"url": "repo", "findings": [finding], "review": []}, {})
    monkeypatch.setattr("threatdeflect.core.engine.RepositoryAnalyzer", lambda *args, **kwargs: analyzer)
    monkeypatch.setattr("threatdeflect.core.engine.build_triage_prompt", lambda findings, target: "prompt")
    _, report = _patch_repo_environment(monkeypatch, client)

    with pytest.raises(InterruptedException):
        engine.run_repo_analysis(["repo"], tmp_path / "report.xlsx", cancel_check=slow.started.is_set)

    assert slow.elapsed() < CANCEL_DEADLINE
    report.assert_not_called()


def test_cancellation_inside_a_repository_is_not_swallowed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    analyzer = MagicMock()
    analyzer.run_analysis.side_effect = InterruptedException("cancelled")
    monkeypatch.setattr("threatdeflect.core.engine.RepositoryAnalyzer", lambda *args, **kwargs: analyzer)
    _, report = _patch_repo_environment(monkeypatch, MagicMock())

    with pytest.raises(InterruptedException):
        engine.run_repo_analysis(["first", "second"], tmp_path / "report.xlsx")

    assert analyzer.run_analysis.call_count == 1
    report.assert_not_called()
