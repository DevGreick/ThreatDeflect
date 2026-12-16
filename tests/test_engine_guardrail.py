from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import MagicMock

import pytest

from threatdeflect.core import engine

ALERT = "GUARDRAIL"
KNOWN_HASH = "ab" * 32
IOC_DATA: Dict[str, Any] = {
    "ips": {"8.8.8.8": {}},
    "urls": {"https://malware.example/payload.php": {}, "https://example.org": {}},
    "files": {KNOWN_HASH: {"filename": "a.bin"}},
}
REPO_DATA: Dict[str, Any] = {
    "repositories": [
        {
            "url": "https://github.com/org/app",
            "findings": [{"severity": "HIGH", "type": "GitHub Token", "file": "a.py"}],
            "extracted_iocs": [{"ioc": "http://198.51.100.7/a.sh", "source_file": "run.sh"}],
        }
    ]
}
COMBINED_DATA: Dict[str, Any] = {**IOC_DATA, **REPO_DATA}


def check(summary: str, data: Dict[str, Any]) -> str:
    return engine._validate_hallucinations(summary, data)


@pytest.mark.parametrize(
    ("summary", "data"),
    [
        ("O IP 8.8.8.8 é limpo.", IOC_DATA),
        ("Veja https://malware.example/payload.php, que é maliciosa.", IOC_DATA),
        ("A URL é https://malware.example/payload.php.", IOC_DATA),
        ("A URL **https://malware.example/payload.php** é maliciosa.", IOC_DATA),
        ("A URL `https://malware.example/payload.php` é maliciosa.", IOC_DATA),
        ("Link: [payload](https://malware.example/payload.php).", IOC_DATA),
        ("O alvo https://example.org/ respondeu.", IOC_DATA),
        ("O alvo HTTPS://Example.ORG respondeu.", IOC_DATA),
        ("| https://example.org | limpo |", IOC_DATA),
        (f"O hash {KNOWN_HASH.upper()} é conhecido.", IOC_DATA),
        ("O IP 8[.]8[.]8[.]8 e hxxps://malware[.]example/payload.php constam.", IOC_DATA),
        ("O repositório esconde um loader em http://198.51.100.7/a.sh.", REPO_DATA),
        ("O host 198.51.100.7 serve o loader.", REPO_DATA),
        ("O repositório https://github.com/org/app expõe um token.", REPO_DATA),
        ("Veja https://github.com/org/app/blob/main/a.py para o token.", REPO_DATA),
        ("Atualize para a versão 4.17.20.1 da biblioteca.", REPO_DATA),
        ("Atualize para a version 4.17.20.1 ou v4.17.20.2.", REPO_DATA),
        ("O build 1.2.3.4.5 e o valor 999.1.1.1 não são IPs.", REPO_DATA),
        ("O repositório https://github.com/org/app e a URL https://example.org constam.", COMBINED_DATA),
        ("Sem indicadores neste resumo.", REPO_DATA),
    ],
)
def test_indicators_present_in_the_analysis_raise_no_alert(summary: str, data: Dict[str, Any]) -> None:
    assert check(summary, data) == summary


@pytest.mark.parametrize(
    ("summary", "data", "flagged"),
    [
        ("O IP 9.9.9.9 é malicioso.", IOC_DATA, ["9.9.9.9"]),
        ("Baixe de https://inventada.example/x.exe agora.", IOC_DATA, ["https://inventada.example/x.exe"]),
        ("Baixe a correção em https://totally-invented.example/fix.exe", REPO_DATA, ["https://totally-invented.example/fix.exe"]),
        ("O servidor 203.0.113.9 controla o loader.", REPO_DATA, ["203.0.113.9"]),
        (f"O hash {'cd' * 32} é do malware.", REPO_DATA, ["cd" * 32]),
        (f"O hash {'cd' * 32} é do malware.", IOC_DATA, ["cd" * 32]),
        ("O IP 8[.]8[.]8[.]9 e hxxp://inventado[.]example também.", IOC_DATA, ["8.8.8.9", "http://inventado.example"]),
        ("Rotacione em [https://github.com/settings/tokens](https://evil.example/login).", REPO_DATA, ["https://evil.example/login"]),
        ("Veja https://github.com/org/application-clone para detalhes.", REPO_DATA, ["https://github.com/org/application-clone"]),
        ("Sem dados, mas cito https://qualquer.example mesmo assim.", {"ips": {"8.8.8.8": {}}}, ["https://qualquer.example"]),
    ],
)
def test_indicators_absent_from_the_analysis_are_flagged(summary: str, data: Dict[str, Any], flagged: List[str]) -> None:
    checked = check(summary, data)

    assert checked.startswith(summary)
    alert = checked[len(summary):]
    assert ALERT in alert
    for indicator in flagged:
        assert indicator in alert


def test_alert_lists_only_the_unknown_indicators() -> None:
    summary = "O IP 8.8.8.8 é limpo, mas 9.9.9.9 e https://inventada.example/x não constam."

    alert = check(summary, IOC_DATA)[len(summary):]

    assert "9.9.9.9" in alert and "https://inventada.example/x" in alert
    assert "8.8.8.8" not in alert


class StubAnalyzer:
    def __init__(self, repo_url: str, *args: Any, **kwargs: Any) -> None:
        self.repo_url = repo_url

    def run_analysis(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        return dict(REPO_DATA["repositories"][0], review=[], notes=[], risk_score=80), {}


def test_report_summary_written_by_the_model_is_checked_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = MagicMock()
    client.get_local_models.return_value = ["llama3:latest"]
    client.get_ai_summary.return_value = "Baixe a correção em https://totally-invented.example/fix.exe"
    cache = MagicMock()
    cache.get_cached_results.return_value = {}
    monkeypatch.setattr(engine, "ApiClient", lambda: client)
    monkeypatch.setattr(engine, "CacheManager", lambda url: cache)
    monkeypatch.setattr(engine, "RepositoryAnalyzer", StubAnalyzer)
    monkeypatch.setattr("threatdeflect.core.report_generator.ReportGenerator.generate_excel", lambda self, path: None)

    results = engine.run_repo_analysis(["https://github.com/org/app"], tmp_path / "r.xlsx", offline=True)

    assert ALERT in results["executive_summary"]
    assert "https://totally-invented.example/fix.exe" in results["executive_summary"].split(ALERT)[1]
