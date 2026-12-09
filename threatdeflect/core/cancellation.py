import queue
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any, Callable, Iterable, Iterator, List, Optional, TypeVar

T = TypeVar("T")

CancelCheck = Optional[Callable[[], bool]]

POLL_INTERVAL_SECONDS: float = 0.2


class InterruptedException(BaseException):
    pass


def raise_if_cancelled(cancel_check: CancelCheck) -> None:
    if cancel_check is not None and cancel_check():
        raise InterruptedException("Cancelamento solicitado pelo usuário.")


def iter_completed(
    futures: Iterable["Future[T]"],
    cancel_check: CancelCheck,
    poll_interval: float = POLL_INTERVAL_SECONDS,
) -> Iterator["Future[T]"]:
    pending: List["Future[T]"] = list(futures)
    completed: "queue.SimpleQueue[Future[T]]" = queue.SimpleQueue()
    for future in pending:
        future.add_done_callback(completed.put)
    timeout = poll_interval if cancel_check is not None else None
    remaining = len(pending)
    while remaining:
        raise_if_cancelled(cancel_check)
        try:
            future = completed.get(timeout=timeout)
        except queue.Empty:
            continue
        remaining -= 1
        yield future


@contextmanager
def cancellable_executor(max_workers: int) -> Iterator[ThreadPoolExecutor]:
    executor = ThreadPoolExecutor(max_workers=max_workers)
    cancelled = False
    try:
        yield executor
    except InterruptedException:
        cancelled = True
        raise
    finally:
        if cancelled:
            executor.shutdown(wait=False, cancel_futures=True)
        else:
            executor.shutdown(wait=True)


def run_cancellable(cancel_check: CancelCheck, func: Callable[..., T], *args: Any) -> T:
    if cancel_check is None:
        return func(*args)
    raise_if_cancelled(cancel_check)
    outcome: "Future[T]" = Future()

    def target() -> None:
        if not outcome.set_running_or_notify_cancel():
            return
        try:
            outcome.set_result(func(*args))
        except BaseException as exc:
            outcome.set_exception(exc)

    threading.Thread(target=target, name="threatdeflect-cancellable", daemon=True).start()
    for _ in iter_completed([outcome], cancel_check):
        pass
    return outcome.result()
