from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock

import pytest

from threatdeflect.core import engine

REPO = "https://github.com/org/app"
LOCAL_MARK = "Resumo gerado sem IA local"


class StubAnalyzer:
    def __init__(self, repo_url: str, *args: Any, **kwargs: Any) -> None:
        self.repo_url = repo_url

    def run_analysis(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        findings = [{"severity": "HIGH", "type": "GitHub Token", "file": "a.py", "description": "token"}]
        return {"url": self.repo_url, "risk_score": 80, "findings": findings, "review": [], "notes": []}, {}


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    client = MagicMock()
    client.get_local_models.return_value = ["llama3:latest"]
    client.get_ai_summary.return_value = "Resumo do modelo."
    cache = MagicMock()
    cache.get_cached_results.return_value = {}
    monkeypatch.setattr(engine, "ApiClient", lambda: client)
    monkeypatch.setattr(engine, "CacheManager", lambda url: cache)
    monkeypatch.setattr(engine, "RepositoryAnalyzer", StubAnalyzer)
    monkeypatch.setattr("threatdeflect.core.report_generator.ReportGenerator.generate_excel", lambda self, path: None)
    return client


def summary_of(tmp_path: Path, **options: Any) -> str:
    return engine.run_repo_analysis([REPO], tmp_path / "r.xlsx", offline=True, **options)["executive_summary"]


@pytest.mark.parametrize(
    ("listing", "reason"),
    [
        (["Ollama não encontrado"], "Ollama inacessível"),
        (["Erro: Endpoint não configurado"], "Ollama não configurado"),
        (["Erro: Endpoint deve ser localhost"], "localhost"),
        ([], "modelo"),
    ],
)
def test_unusable_ollama_falls_back_to_the_local_summary(
    tmp_path: Path, api: MagicMock, listing: List[str], reason: str
) -> None:
    api.get_local_models.return_value = listing

    summary = summary_of(tmp_path)

    assert LOCAL_MARK in summary
    assert reason in summary.splitlines()[-1]
    assert "1 HIGH" in summary
    api.get_ai_summary.assert_not_called()


@pytest.mark.parametrize("answer", ["", "Erro ao contatar IA", "Erro: Timeout na IA", "Erro configuração IA"])
def test_failed_generation_falls_back_to_the_local_summary(tmp_path: Path, api: MagicMock, answer: str) -> None:
    api.get_ai_summary.return_value = answer

    summary = summary_of(tmp_path)

    assert LOCAL_MARK in summary
    assert "Erro" not in summary


def test_embedding_models_are_not_asked_for_a_summary(tmp_path: Path, api: MagicMock) -> None:
    api.get_local_models.return_value = ["nomic-embed-text:latest", "all-minilm:latest", "llama3:latest"]

    summary = summary_of(tmp_path)

    assert summary == "Resumo do modelo."
    assert api.get_ai_summary.call_args.args[0] == "llama3:latest"


def test_only_embedding_models_means_local_summary(tmp_path: Path, api: MagicMock) -> None:
    api.get_local_models.return_value = ["nomic-embed-text:latest"]

    summary = summary_of(tmp_path)

    assert LOCAL_MARK in summary
    api.get_ai_summary.assert_not_called()


def test_requested_model_writes_the_report_summary(tmp_path: Path, api: MagicMock) -> None:
    api.get_local_models.return_value = ["llama3:latest", "mistral:latest"]

    summary = summary_of(tmp_path, ai_model="mistral")

    assert summary == "Resumo do modelo."
    assert api.get_ai_summary.call_args.args[0] == "mistral:latest"


def test_requested_model_that_is_missing_is_not_replaced_by_another(tmp_path: Path, api: MagicMock) -> None:
    summary = summary_of(tmp_path, ai_model="gemma2")

    assert LOCAL_MARK in summary
    api.get_ai_summary.assert_not_called()


def scan_error_repo(url: str) -> Dict[str, Any]:
    finding = {"severity": "INFO", "type": "Scan Error", "file": url, "description": "Erro ao listar o repositório: 403"}
    return {"url": url, "findings": [finding], "review": [], "notes": [], "error": "403"}


def analysed_repo(url: str, severities: List[str]) -> Dict[str, Any]:
    findings = [{"severity": level, "type": "GitHub Token", "file": "a.py"} for level in severities]
    return {"url": url, "findings": findings, "review": [], "notes": []}


def test_local_summary_does_not_count_scan_errors_as_findings() -> None:
    summary = engine.build_local_summary([scan_error_repo("https://github.com/org/gone")])
    first_line = summary.splitlines()[0]

    assert first_line.startswith("0 achados de alta confiança")
    assert ": ." not in summary
    assert "Scan Error" not in summary
    assert "1 repositório(s) não puderam ser analisados." in summary


def test_local_summary_separates_analysed_and_failed_repositories() -> None:
    summary = engine.build_local_summary([
        analysed_repo("https://github.com/org/app", ["CRITICAL", "HIGH", "HIGH"]),
        scan_error_repo("https://github.com/org/gone"),
    ])
    lines = summary.splitlines()

    assert lines[0] == "3 achados de alta confiança em 1 repositório(s): 1 CRITICAL, 2 HIGH."
    assert "Tipos mais frequentes: GitHub Token (3)." in lines
    assert "1 repositório(s) não puderam ser analisados." in lines


def test_local_summary_without_findings_has_no_dangling_punctuation() -> None:
    summary = engine.build_local_summary([analysed_repo("https://github.com/org/app", [])])

    assert summary.splitlines()[0] == "0 achados de alta confiança em 1 repositório(s)."


def test_request_refused_by_the_model_server_falls_back_to_the_local_summary(tmp_path: Path, api: MagicMock) -> None:
    api.get_ai_summary.return_value = "Erro da IA: model requires more system memory"

    summary = summary_of(tmp_path)

    assert LOCAL_MARK in summary
    assert "recusou" in summary.splitlines()[-1]
    assert "Erro da IA" not in summary
    assert "1 HIGH" in summary


PARTIAL_REPO = "https://github.com/org/partial"
BROKEN_REPO = "https://github.com/org/broken"
FILES_LEFT_OUT = "2 arquivo(s) não puderam ser analisados e ficaram fora do resultado."
REPOSITORIES_FAILED = "1 repositório(s) não puderam ser analisados."


class CoverageAnalyzer(StubAnalyzer):
    def run_analysis(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        if self.repo_url == BROKEN_REPO:
            raise RuntimeError("boom")
        results, state = super().run_analysis()
        results["stats"] = {"files_inspected": 8, "files_failed": 2}
        return results, state


def test_local_summary_mentions_files_left_out_of_the_scan() -> None:
    partial = dict(analysed_repo(PARTIAL_REPO, ["HIGH"]), stats={"files_inspected": 8, "files_failed": 2})

    summary = engine.build_local_summary([partial, analysed_repo("https://github.com/org/app", [])])

    assert FILES_LEFT_OUT in summary.splitlines()
    assert REPOSITORIES_FAILED not in summary


def test_model_summary_is_completed_with_what_the_scan_did_not_cover(
    tmp_path: Path, api: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engine, "RepositoryAnalyzer", CoverageAnalyzer)

    results = engine.run_repo_analysis([PARTIAL_REPO, BROKEN_REPO], tmp_path / "r.xlsx", offline=True)
    summary = results["executive_summary"]

    assert summary.startswith("Resumo do modelo.")
    assert FILES_LEFT_OUT in summary
    assert REPOSITORIES_FAILED in summary
    assert LOCAL_MARK not in summary


def test_model_summary_of_a_complete_scan_is_left_as_written(tmp_path: Path, api: MagicMock) -> None:
    assert summary_of(tmp_path) == "Resumo do modelo."
