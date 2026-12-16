import json
from typing import Any, Dict, List, Optional
from unittest.mock import patch

import pytest
import requests

from threatdeflect.api.api_client import ApiClient
from threatdeflect.utils.utils import safe_get

FAKE_KEY = "f" * 64
STATS_PATH = "data.attributes.last_analysis_stats.malicious"


def build_response(status: int, payload: Optional[Any], headers: Optional[Dict[str, str]] = None) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(payload).encode() if payload is not None else b""
    response.headers["Content-Type"] = "application/json"
    response.headers.update(headers or {})
    response.url = "https://service.invalid/resource"
    return response


@pytest.fixture
def client() -> ApiClient:
    with patch("threatdeflect.api.api_client.get_secret", return_value=None):
        api = ApiClient()
    api.vt_api_key = FAKE_KEY
    return api


def test_url_unknown_to_virustotal_is_not_reported_as_zero_detections(client: ApiClient) -> None:
    not_found = build_response(404, {"error": {"code": "NotFoundError"}})
    with patch.object(client.session, "request", return_value=not_found):
        report = client.check_url("https://fresh-phish.example/login")

    assert report is not None
    assert report.get("error") == "Not Found"
    assert safe_get(report, STATS_PATH) is None


def test_url_analysed_and_clean_keeps_its_zero(client: ApiClient) -> None:
    clean = build_response(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0}}}})
    with patch.object(client.session, "request", return_value=clean):
        report = client.check_url("https://example.com/")

    assert safe_get(report, STATS_PATH) == 0
    assert "error" not in report


URL = "https://service.invalid/resource"


def run_request(client: ApiClient, answers: List[Any], max_retries: int = 3) -> Any:
    def fake_request(method: str, url: str, **kwargs: Any) -> requests.Response:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    with patch.object(client.session, "request", side_effect=fake_request) as request, \
            patch("threatdeflect.api.api_client.time.sleep") as sleeper:
        result = client._make_request("GET", URL, max_retries=max_retries)
    return result, request.call_count, [call.args[0] for call in sleeper.call_args_list]


def test_no_sleep_after_the_last_attempt(client: ApiClient) -> None:
    failures = [requests.exceptions.ConnectionError("down") for _ in range(3)]

    result, attempts, sleeps = run_request(client, failures)

    assert result is None
    assert attempts == 3
    assert sleeps == [1, 2]


def test_single_attempt_never_sleeps(client: ApiClient) -> None:
    result, attempts, sleeps = run_request(client, [build_response(503, None)], max_retries=1)

    assert result is None
    assert attempts == 1
    assert sleeps == []


def test_retry_after_is_honoured_for_lookups(client: ApiClient) -> None:
    answers = [build_response(429, None, {"Retry-After": "5"}), build_response(200, {"ok": True})]

    result, attempts, sleeps = run_request(client, answers)

    assert result == {"ok": True}
    assert attempts == 2
    assert sleeps == [5.0]


def test_long_retry_after_gives_up_instead_of_retrying_too_early(client: ApiClient) -> None:
    answers = [build_response(429, None, {"Retry-After": "600"}), build_response(200, {"ok": True})]

    result, attempts, sleeps = run_request(client, answers)

    assert result is None
    assert attempts == 1
    assert sleeps == []


@pytest.mark.parametrize("error", [
    requests.exceptions.SSLError("bad certificate"),
    requests.exceptions.InvalidURL("bad url"),
])
def test_errors_that_cannot_succeed_are_not_retried(client: ApiClient, error: Exception) -> None:
    result, attempts, sleeps = run_request(client, [error, build_response(200, {"ok": True})])

    assert result is None
    assert attempts == 1
    assert sleeps == []


def test_body_that_is_not_json_is_not_requested_again(client: ApiClient) -> None:
    broken = build_response(200, None)
    broken._content = b"<html>maintenance</html>"

    result, attempts, sleeps = run_request(client, [broken, build_response(200, {"ok": True})])

    assert result is None
    assert attempts == 1
    assert sleeps == []
