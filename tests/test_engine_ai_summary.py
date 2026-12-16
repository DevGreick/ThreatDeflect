from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest

from threatdeflect.core import engine
from threatdeflect.core.engine import AiSummaryError

IOC_DATA: Dict[str, Any] = {"ips": {"8.8.8.8": {}}, "urls": {}}
INSTALLED = ["nomic-embed-text:latest", "llama3:latest", "mistral:7b"]


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    client = MagicMock()
    client.get_local_models.return_value = list(INSTALLED)
    client.get_ai_summary.return_value = "Resumo sobre 8.8.8.8"
    monkeypatch.setattr(engine, "ApiClient", lambda: client)
    monkeypatch.setattr(engine, "build_dossier_prompt", lambda data: "prompt")
    return client


@pytest.mark.parametrize(
    ("requested", "sent"),
    [("llama3", "llama3:latest"), ("llama3:latest", "llama3:latest"), ("mistral:7b", "mistral:7b")],
)
def test_model_name_without_tag_matches_the_latest_tag(api: MagicMock, requested: str, sent: str) -> None:
    summary = engine.generate_ai_summary(IOC_DATA, requested)

    assert summary.startswith("Resumo sobre 8.8.8.8")
    api.get_ai_summary.assert_called_once_with(sent, "prompt")


def test_missing_model_reports_the_installed_ones(api: MagicMock) -> None:
    with pytest.raises(AiSummaryError) as raised:
        engine.generate_ai_summary(IOC_DATA, "mistral")

    assert raised.value.code == "model_missing"
    assert raised.value.models == INSTALLED
    api.get_ai_summary.assert_not_called()


@pytest.mark.parametrize(
    ("listing", "code"),
    [
        (["Erro: Endpoint não configurado"], "endpoint_missing"),
        (["Erro: Endpoint deve ser localhost"], "endpoint_not_local"),
        (["Ollama não encontrado"], "unreachable"),
        ([], "model_missing"),
    ],
)
def test_unusable_model_list_reports_its_own_reason(api: MagicMock, listing: List[str], code: str) -> None:
    api.get_local_models.return_value = listing

    with pytest.raises(AiSummaryError) as raised:
        engine.generate_ai_summary(IOC_DATA, "llama3")

    assert raised.value.code == code
    assert raised.value.models == []
    api.get_ai_summary.assert_not_called()


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        ("", "empty_answer"),
        ("Erro ao contatar IA", "unreachable"),
        ("Erro: Timeout na IA", "timeout"),
        ("Erro configuração IA", "endpoint_missing"),
    ],
)
def test_failed_generation_is_an_error_and_not_a_summary(api: MagicMock, answer: str, code: str) -> None:
    api.get_ai_summary.return_value = answer

    with pytest.raises(AiSummaryError) as raised:
        engine.generate_ai_summary(IOC_DATA, "llama3")

    assert raised.value.code == code


def test_no_analysis_data_is_an_error() -> None:
    with pytest.raises(AiSummaryError) as raised:
        engine.generate_ai_summary({"ips": {}, "urls": {}}, "llama3")

    assert raised.value.code == "no_analysis"


def test_text_api_keeps_returning_a_string_with_the_real_reason(api: MagicMock) -> None:
    api.get_local_models.return_value = ["Ollama não encontrado"]
    unreachable = engine.get_ai_summary(IOC_DATA, "llama3")
    api.get_local_models.return_value = list(INSTALLED)
    missing = engine.get_ai_summary(IOC_DATA, "gemma2")
    working = engine.get_ai_summary(IOC_DATA, "llama3")

    assert unreachable.startswith("Erro:") and "Ollama" in unreachable and "Modelo" not in unreachable
    assert missing.startswith("Erro:") and "llama3:latest" in missing
    assert working.startswith("Resumo sobre 8.8.8.8")


REFUSAL_REASON = "model requires more system memory (5.6 GiB) than is available"


def test_request_refused_by_the_model_server_is_an_error_and_not_a_summary(api: MagicMock) -> None:
    api.get_ai_summary.return_value = f"Erro da IA: {REFUSAL_REASON}"

    with pytest.raises(AiSummaryError) as raised:
        engine.generate_ai_summary(IOC_DATA, "llama3")

    assert raised.value.code == "refused"
    assert raised.value.detail == REFUSAL_REASON


def test_text_api_reports_a_refused_request_with_its_reason(api: MagicMock) -> None:
    api.get_ai_summary.return_value = f"Erro da IA: {REFUSAL_REASON}"

    answer = engine.get_ai_summary(IOC_DATA, "llama3")

    assert answer.startswith("Erro:")
    assert "recusou" in answer
    assert REFUSAL_REASON in answer
