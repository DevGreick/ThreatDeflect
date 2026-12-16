import json
from pathlib import Path
from typing import Any, Dict

import pytest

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
    assert [rule["id"] for rule in rules] == ["aws-key", "aws-key-medium", "sensitive-file-low"]
    assert rules[0]["defaultConfiguration"] == {"level": "error"}
    assert rules[0]["properties"]["security-severity"] == "9.5"
    assert rules[1]["properties"]["security-severity"] == "5.5"
    assert rules[2]["properties"]["security-severity"] == "3.0"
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
    assert [result["ruleIndex"] for result in results_out] == [0, 1, 2]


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
        {"type": "GitHub Token", "severity": "CRITICAL", "file": "deploy.py", "line": 4, "evidence": "ghp_…[40]",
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


def test_write_sarif_survives_lone_surrogates(tmp_path: Path) -> None:
    lone = chr(0xD800)
    finding = {
        "severity": "HIGH",
        "type": f"Remote{lone} Code Loading",
        "description": f"script post{lone}install",
        "file": f"pkg{lone}/package.json",
        "line": 1,
        "evidence": f"curl{lone}",
        "fingerprint": f"abc{lone}",
    }
    target = tmp_path / "out.sarif"
    write_sarif({"repositories": [_repo(f"https://github.com/org/app{lone}", [finding])]}, target, "3.5.2")
    document = json.loads(target.read_bytes().decode("utf-8"))
    result = document["runs"][0]["results"][0]
    assert "post" in result["message"]["text"] and "install" in result["message"]["text"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("/package.json")


def _multi_location_finding(**extra: Any) -> Dict[str, Any]:
    finding = {
        "type": "AWS Key", "severity": "CRITICAL", "file": "b/deploy.py", "line": 4, "evidence": "AKIA…[20]",
        "description": "AWS access key", "confidence": 0.9, "fingerprint": "abc123",
        "locations": ["a/settings.py:1", "b/deploy.py:4", "c/ci file.py:9", "b/deploy.py:30", "docs/NOTES"],
        "occurrence_count": 5,
    }
    finding.update(extra)
    return finding


def test_build_sarif_reports_every_location_of_a_finding() -> None:
    document = build_sarif({"repositories": [_repo("https://github.com/org/app", [_multi_location_finding()])]}, "3.5.2")
    results = document["runs"][0]["results"]
    places = [
        (
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            result["locations"][0]["physicalLocation"].get("region", {}).get("startLine"),
        )
        for result in results
    ]
    assert places == [("b/deploy.py", 4), ("a/settings.py", 1), ("c/ci%20file.py", 9), ("b/deploy.py", 30), ("docs/NOTES", None)]
    assert {result["ruleId"] for result in results} == {"aws-key"}
    assert {result["message"]["text"] for result in results} == {"AWS access key [AKIA…[20]]"}
    assert {result["level"] for result in results} == {"error"}
    fingerprints = [result["partialFingerprints"][FINGERPRINT_KEY] for result in results]
    assert fingerprints[0] == "abc123"
    assert len(set(fingerprints)) == 5
    assert all(value.startswith("abc123") for value in fingerprints)
    assert len(document["runs"][0]["tool"]["driver"]["rules"]) == 1


def test_build_sarif_location_fingerprints_do_not_depend_on_line_numbers() -> None:
    def fingerprints(locations: list) -> list:
        finding = _multi_location_finding(locations=locations)
        document = build_sarif({"repositories": [_repo("https://github.com/org/app", [finding])]}, "3.5.2")
        return [result["partialFingerprints"][FINGERPRINT_KEY] for result in document["runs"][0]["results"]]

    assert fingerprints(["b/deploy.py:4", "a/settings.py:1", "c/ci.py:9"]) == fingerprints(["b/deploy.py:4", "a/settings.py:70", "c/ci.py:12"])


def test_build_sarif_ignores_odd_location_entries() -> None:
    finding = _multi_location_finding(locations=["b/deploy.py:4", None, 7, "", "b/deploy.py:4"])
    document = build_sarif({"repositories": [_repo("https://github.com/org/app", [finding])]}, "3.5.2")
    assert len(document["runs"][0]["results"]) == 1
    finding = _multi_location_finding(locations="b/deploy.py:4")
    document = build_sarif({"repositories": [_repo("https://github.com/org/app", [finding])]}, "3.5.2")
    assert len(document["runs"][0]["results"]) == 1


def _rules_of(findings: list) -> Dict[str, Dict[str, Any]]:
    document = build_sarif({"repositories": [_repo("https://github.com/org/app", findings)]}, "3.5.2")
    return {rule["id"]: rule for rule in document["runs"][0]["tool"]["driver"]["rules"]}


def test_build_sarif_rule_severity_does_not_depend_on_the_other_findings() -> None:
    confirmed = {"type": "Generic API Key", "severity": "HIGH", "file": "a.py", "line": 1, "description": "Possível chave"}
    review = {"type": "Generic API Key", "severity": "LOW", "file": "b.py", "line": 2, "description": "[Revisão] Possível chave"}
    mixed = _rules_of([confirmed, review])
    assert set(mixed) == {"generic-api-key", "generic-api-key-low"}
    assert mixed["generic-api-key"]["properties"]["security-severity"] == "8.0"
    assert mixed["generic-api-key"]["defaultConfiguration"] == {"level": "error"}
    assert mixed["generic-api-key-low"]["properties"]["security-severity"] == "3.0"
    assert mixed["generic-api-key-low"]["defaultConfiguration"] == {"level": "note"}
    assert _rules_of([review]) == {"generic-api-key-low": mixed["generic-api-key-low"]}
    assert _rules_of([confirmed]) == {"generic-api-key": mixed["generic-api-key"]}


def test_build_sarif_results_point_to_the_rule_with_their_own_severity() -> None:
    hook = {"type": "NPM Dangerous Hook", "severity": "CRITICAL", "file": "package.json", "line": 1, "description": "postinstall"}
    plain = {"type": "NPM Dangerous Hook", "severity": "HIGH", "file": "web/package.json", "line": 1, "description": "postinstall"}
    document = build_sarif({"repositories": [_repo("https://github.com/org/app", [hook, plain])]}, "3.5.2")
    run = document["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    for result in run["results"]:
        rule = rules[result["ruleIndex"]]
        assert rule["id"] == result["ruleId"]
        assert rule["defaultConfiguration"]["level"] == result["level"]
    assert [result["ruleId"] for result in run["results"]] == ["npm-dangerous-hook-critical", "npm-dangerous-hook"]


def test_build_sarif_handles_unknown_types_and_severities() -> None:
    rules = _rules_of([
        {"type": "Custom Check", "severity": "LOW", "file": "a.py"},
        {"type": "Custom Check", "severity": "HIGH", "file": "b.py"},
        {"type": "Custom Check", "severity": "weird", "file": "c.py"},
    ])
    assert {name: rule["properties"]["security-severity"] for name, rule in rules.items()} == {
        "custom-check": "3.0", "custom-check-high": "8.0", "custom-check-medium": "5.5",
    }


def test_build_sarif_reports_a_failed_scan_as_an_unsuccessful_run() -> None:
    url = "https://github.com/org/typo-repo"
    repo = _repo(url, [{"type": "Scan Error", "severity": "INFO", "file": url, "description": "Erro ao listar o repositório: 404"}])
    repo["error"] = "404"
    run = build_sarif({"repositories": [repo]}, "3.5.2")["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
    assert run["invocations"] == [{
        "executionSuccessful": False,
        "toolExecutionNotifications": [{"level": "error", "message": {"text": "Erro ao listar o repositório: 404"}}],
    }]


def test_build_sarif_uses_the_repository_error_when_there_is_no_finding_for_it() -> None:
    repo = _repo("https://github.com/org/app", [])
    repo["error"] = "Tempo esgotado"
    run = build_sarif({"repositories": [repo]}, "3.5.2")["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False
    assert run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"] == "Tempo esgotado"


def test_build_sarif_marks_a_normal_scan_as_successful() -> None:
    finding = {"type": "Slack Token", "severity": "CRITICAL", "file": "a.py", "line": 1}
    run = build_sarif({"repositories": [_repo("https://github.com/org/app", [finding])]}, "3.5.2")["runs"][0]
    assert run["invocations"] == [{"executionSuccessful": True}]
    assert len(run["results"]) == 1


def test_build_sarif_warns_about_an_incomplete_listing() -> None:
    repo = _repo("https://github.com/org/app", [])
    repo["stats"] = {"files_inspected": 5000, "files_failed": 0, "listing_truncated": True}
    invocation = build_sarif({"repositories": [repo]}, "3.5.2")["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is True
    assert [note["level"] for note in invocation["toolExecutionNotifications"]] == ["warning"]


def test_build_sarif_warns_about_files_left_out_of_the_scan() -> None:
    finding = {"type": "Slack Token", "severity": "CRITICAL", "file": "a.py", "line": 1}
    repo = _repo("https://github.com/org/app", [finding])
    repo["stats"] = {"files_inspected": 40, "files_failed": 3}
    run = build_sarif({"repositories": [repo]}, "3.5.2")["runs"][0]
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is True
    assert [note["level"] for note in invocation["toolExecutionNotifications"]] == ["warning"]
    assert invocation["toolExecutionNotifications"][0]["message"]["text"].startswith("3 ")
    assert len(run["results"]) == 1


@pytest.mark.parametrize("stats", [None, "x", [], {"files_failed": None}, {"files_failed": "x"}, {"files_failed": float("inf")}, {"files_failed": 0}])
def test_build_sarif_ignores_unusable_scan_statistics(stats: Any) -> None:
    repo = _repo("https://github.com/org/app", [])
    repo["stats"] = stats
    run = build_sarif({"repositories": [repo]}, "3.5.2")["runs"][0]
    assert run["invocations"] == [{"executionSuccessful": True}]
