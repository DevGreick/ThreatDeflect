import json
from pathlib import Path
from typing import Any, Dict

from typer.testing import CliRunner

from threatdeflect.cli import main as cli
from threatdeflect.core.sarif import FINGERPRINT_KEY, build_sarif, write_sarif


def _repo(url: str, findings: list) -> Dict[str, Any]:
    return {"url": url, "findings": findings, "review": [], "stats": {}}


def test_build_sarif_maps_findings() -> None:
    results = {"repositories": [_repo("/srv/work/api/", [
        {"type": "AWS Key", "severity": "CRITICAL", "file": "./src/config file.py", "line": 3,
         "evidence": "AKIA…[20]", "description": "AWS access key", "confidence": 0.9, "fingerprint": "abc123"},
        {"type": "AWS Key", "severity": "MEDIUM", "file": "src\\legacy.py", "line": "7",
         "evidence": "AKIA…[20]", "description": "AWS access key", "confidence": 0.613},
        {"type": "Sensitive File", "severity": "LOW", "file": ".env.example", "line": 0,
         "evidence": "", "description": "Sensitive file", "fingerprint": "f0"},
        {"type": "Generic API Key", "severity": "HIGH", "file": "", "line": 1, "evidence": "x…[9]"},
    ])]}
    document = build_sarif(results, "3.4.0")
    assert document["version"] == "2.1.0"
    run = document["runs"][0]
    assert "automationDetails" not in run
    assert run["properties"] == {"target": "api"}
    driver = run["tool"]["driver"]
    assert driver["name"] == "ThreatDeflect"
    assert driver["version"] == "3.4.0"
    rules = driver["rules"]
    assert [rule["id"] for rule in rules] == ["aws-key", "sensitive-file"]
    assert rules[0]["defaultConfiguration"] == {"level": "error"}
    assert rules[0]["properties"]["security-severity"] == "9.5"
    assert rules[1]["properties"]["security-severity"] == "3.0"
    results_out = run["results"]
    assert len(results_out) == 3
    first, second, third = results_out
    assert first["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "src/config%20file.py"},
        "region": {"startLine": 3},
    }
    assert first["message"]["text"] == "AWS access key [AKIA…[20]]"
    assert first["partialFingerprints"] == {FINGERPRINT_KEY: "abc123"}
    assert first["properties"] == {"severity": "CRITICAL", "confidence": 0.9}
    assert second["level"] == "warning"
    assert second["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/legacy.py"
    assert second["locations"][0]["physicalLocation"]["region"] == {"startLine": 7}
    assert second["properties"]["confidence"] == 0.61
    assert "partialFingerprints" not in second
    assert third["level"] == "note"
    assert third["message"]["text"] == "Sensitive file"
    assert "region" not in third["locations"][0]["physicalLocation"]
    assert [result["ruleIndex"] for result in results_out] == [0, 0, 1]


def test_build_sarif_gives_each_repository_its_own_category() -> None:
    finding = {"type": "Slack Token", "severity": "HIGH", "file": "a.py", "line": 1, "evidence": "xoxb…[50]"}
    results = {"repositories": [
        _repo("https://github.com/org/api", [finding]),
        _repo("https://github.com/org/web", [finding]),
    ]}
    runs = build_sarif(results, "3.4.0")["runs"]
    categories = [run["automationDetails"]["id"] for run in runs]
    assert categories == ["threatdeflect/01-api/", "threatdeflect/02-web/"]


def test_build_sarif_without_repositories_is_still_valid() -> None:
    document = build_sarif({}, "dev")
    assert len(document["runs"]) == 1
    assert document["runs"][0]["results"] == []
    assert document["runs"][0]["tool"]["driver"]["rules"] == []


def test_write_sarif_round_trip(tmp_path: Path) -> None:
    target = tmp_path / "out.sarif"
    results = {"repositories": [_repo("/srv/app", [
        {"type": "Stripe API Key", "severity": "CRITICAL", "file": "billing.js", "line": 2, "evidence": "sk_l…[40]"},
    ])]}
    write_sarif(results, target, "3.4.0")
    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["runs"][0]["results"][0]["ruleId"] == "stripe-api-key"


def test_cli_repo_writes_sarif_and_honors_fail_on(tmp_path: Path, monkeypatch) -> None:
    project = tmp_path / "project"
    project.mkdir()
    sarif_path = tmp_path / "scan.sarif"
    fake = {"repositories": [_repo(str(project), [
        {"type": "GitHub Token", "severity": "HIGH", "file": "deploy.py", "line": 4, "evidence": "ghp_…[40]",
         "description": "GitHub token", "confidence": 0.87, "fingerprint": "9f1"},
    ])], "executive_summary": {}}
    monkeypatch.setattr(cli.engine, "run_repo_analysis", lambda *args, **kwargs: fake)
    outcome = CliRunner().invoke(cli.app, [
        "repo", str(project), "-o", str(tmp_path / "report.xlsx"),
        "--sarif", str(sarif_path), "--fail-on", "high",
    ])
    assert outcome.exit_code == 2, outcome.output
    document = json.loads(sarif_path.read_text(encoding="utf-8"))
    result = document["runs"][0]["results"][0]
    assert result["ruleId"] == "github-token"
    assert result["level"] == "error"
    assert result["partialFingerprints"] == {FINGERPRINT_KEY: "9f1"}
