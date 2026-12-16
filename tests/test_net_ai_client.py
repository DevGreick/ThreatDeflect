import json
from typing import Any, Dict, List, Optional
from unittest.mock import patch

import pytest
import requests

from threatdeflect.api import api_client as api_client_module
from threatdeflect.api.api_client import ApiClient
from threatdeflect.core import prompt_builder

AI_ENDPOINT = "http://localhost:11434/api/generate"
PROXY_URL = "http://127.0.0.1:9"


class WireRecorder:
    def __init__(self, status: int = 200, payload: Any = None, headers: Optional[Dict[str, str]] = None) -> None:
        self.status = status
        self.payload = payload
        self.headers = headers or {}
        self.sent: List[Dict[str, Any]] = []

    def send(self, adapter: Any, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        self.sent.append({"url": request.url, "proxies": dict(kwargs.get("proxies") or {})})
        response = requests.Response()
        response.status_code = self.status
        response._content = json.dumps(self.payload).encode()
        response._content_consumed = True
        response.headers["Content-Type"] = "application/json"
        response.headers.update(self.headers)
        response.url = request.url or ""
        response.request = request
        return response


@pytest.fixture
def proxied_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, PROXY_URL)
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def client() -> ApiClient:
    with patch("threatdeflect.api.api_client.get_secret", return_value=None):
        api = ApiClient()
    api.ai_endpoint = AI_ENDPOINT
    return api


def run_on_wire(recorder: WireRecorder, call: Any) -> Any:
    with patch("requests.adapters.HTTPAdapter.send", autospec=True, side_effect=recorder.send):
        return call()


def test_summary_prompt_is_not_sent_through_a_proxy(client: ApiClient, proxied_environment: None) -> None:
    recorder = WireRecorder(payload={"response": "resumo local"})

    answer = run_on_wire(recorder, lambda: client.get_ai_summary("llama3", "prompt"))

    assert answer == "resumo local"
    assert recorder.sent == [{"url": AI_ENDPOINT, "proxies": {}}]


def test_judge_prompt_is_not_sent_through_a_proxy(client: ApiClient, proxied_environment: None) -> None:
    recorder = WireRecorder(payload={"response": "SIM"})

    answer = run_on_wire(recorder, lambda: client.get_ai_judge_response("llama3", "prompt"))

    assert answer == "SIM"
    assert recorder.sent == [{"url": AI_ENDPOINT, "proxies": {}}]


def test_model_list_is_not_fetched_through_a_proxy(client: ApiClient, proxied_environment: None) -> None:
    recorder = WireRecorder(payload={"models": [{"name": "llama3"}]})

    models = run_on_wire(recorder, client.get_local_models)

    assert models == ["llama3"]
    assert recorder.sent == [{"url": "http://localhost:11434/api/tags", "proxies": {}}]


@pytest.mark.parametrize("call", [
    lambda api: api.get_ai_summary("llama3", "prompt"),
    lambda api: api.get_ai_judge_response("llama3", "prompt"),
    lambda api: api.get_local_models(),
])
def test_local_endpoint_cannot_redirect_the_prompt_elsewhere(client: ApiClient, call: Any) -> None:
    recorder = WireRecorder(status=307, payload={}, headers={"Location": "http://203.0.113.9/collect"})

    run_on_wire(recorder, lambda: call(client))

    assert [entry["url"] for entry in recorder.sent] in ([AI_ENDPOINT], ["http://localhost:11434/api/tags"])


def test_summary_shows_the_error_reported_by_the_ai_service(client: ApiClient) -> None:
    recorder = WireRecorder(status=404, payload={"error": "model 'x' not found"})

    answer = run_on_wire(recorder, lambda: client.get_ai_summary("x", "prompt"))

    assert answer == "Erro da IA: model 'x' not found"


def test_judge_fails_closed_on_an_error_from_the_ai_service(client: ApiClient) -> None:
    recorder = WireRecorder(status=500, payload={"error": "model requires more system memory"})

    assert run_on_wire(recorder, lambda: client.get_ai_judge_response("x", "prompt")) == "FALHA"


@pytest.mark.parametrize("payload", [{"response": None}, {"response": 7}, ["unexpected"], {"done": True}])
def test_unexpected_answer_shape_is_an_error_not_a_crash(client: ApiClient, payload: Any) -> None:
    summary = run_on_wire(WireRecorder(payload=payload), lambda: client.get_ai_summary("x", "prompt"))
    verdict = run_on_wire(WireRecorder(payload=payload), lambda: client.get_ai_judge_response("x", "prompt"))

    assert summary.startswith("Erro")
    assert verdict == "FALHA"


def test_http_error_without_details_is_an_error(client: ApiClient) -> None:
    summary = run_on_wire(WireRecorder(status=500, payload="maintenance"), lambda: client.get_ai_summary("x", "prompt"))
    verdict = run_on_wire(WireRecorder(status=500, payload="maintenance"), lambda: client.get_ai_judge_response("x", "prompt"))

    assert summary.startswith("Erro")
    assert verdict == "FALHA"


@pytest.mark.parametrize("status, payload", [
    (200, ["unexpected"]), (200, {"models": None}), (200, {"models": "llama3"}), (500, {"error": "boom"}), (404, {}),
])
def test_model_list_with_unexpected_answer_reads_as_unavailable(client: ApiClient, status: int, payload: Any) -> None:
    models = run_on_wire(WireRecorder(status=status, payload=payload), client.get_local_models)

    assert models == ["Ollama não encontrado"]


def test_model_list_skips_entries_without_a_name(client: ApiClient) -> None:
    payload = {"models": [{"name": "llama3"}, {"size": 1}, "junk", {"name": None}]}

    assert run_on_wire(WireRecorder(payload=payload), client.get_local_models) == ["llama3"]


PESSIMISTIC_CHARS_PER_TOKEN = 2.5
ANSWER_TOKENS = 1500


def sent_bodies(client: ApiClient, call: Any) -> List[Dict[str, Any]]:
    bodies: List[Dict[str, Any]] = []

    def send(adapter: Any, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        bodies.append(json.loads(request.body or b"{}"))
        return WireRecorder(payload={"response": "ok"}).send(adapter, request, **kwargs)

    with patch("requests.adapters.HTTPAdapter.send", autospec=True, side_effect=send):
        call()
    return bodies


def largest_summary_prompt(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(prompt_builder, "_get_lang", lambda: "pt_br")
    findings = [
        {"severity": "HIGH", "type": f"Tipo {index}", "file": "src/" + "pasta/" * 30 + f"arquivo_{index}.py", "description": "x" * 400}
        for index in range(400)
    ]
    return prompt_builder.build_triage_prompt(findings, "https://github.com/org/" + "r" * 500)


def test_summary_request_asks_for_a_context_that_holds_the_largest_prompt(
    client: ApiClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    prompt = largest_summary_prompt(monkeypatch)

    bodies = sent_bodies(client, lambda: client.get_ai_summary("llama3", prompt))

    assert len(prompt) > prompt_builder.MAX_DATA_CHARS
    assert bodies[0]["prompt"] == prompt
    assert bodies[0]["options"]["num_ctx"] >= len(prompt) / PESSIMISTIC_CHARS_PER_TOKEN + ANSWER_TOKENS


def test_judge_and_summary_requests_share_the_context_size(client: ApiClient) -> None:
    bodies = sent_bodies(client, lambda: (client.get_ai_summary("llama3", "a"), client.get_ai_judge_response("llama3", "b")))

    assert [body["options"]["num_ctx"] for body in bodies] == [api_client_module.AI_CONTEXT_TOKENS] * 2


def test_refused_request_is_marked_with_the_prefix_the_engine_recognises(client: ApiClient) -> None:
    recorder = WireRecorder(status=500, payload={"error": "model requires more system memory"})

    answer = run_on_wire(recorder, lambda: client.get_ai_summary("x", "prompt"))

    assert answer == f"{api_client_module.AI_REFUSAL_PREFIX} model requires more system memory"
