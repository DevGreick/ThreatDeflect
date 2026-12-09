import json
import re
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import quote

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "ThreatDeflect"
INFORMATION_URI = "https://github.com/DevGreick/ThreatDeflect"
FINGERPRINT_KEY = "threatdeflectFingerprint/v1"
LEVELS: Dict[str, str] = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
SECURITY_SEVERITY: Dict[str, str] = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "1.0"}
SEVERITY_RANK: Dict[str, int] = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def rule_id(finding_type: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", finding_type.lower()).strip("-")
    return slug or "finding"


def artifact_uri(file_path: str) -> str:
    path = file_path.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return quote(path, safe="/")


def _line(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _message(finding: Dict[str, Any], finding_type: str) -> str:
    description = str(finding.get("description", "") or finding_type)
    evidence = str(finding.get("evidence", "") or "")
    return f"{description} [{evidence}]" if evidence else description


def _target_name(url: str) -> str:
    cleaned = url.rstrip("/\\")
    return re.split(r"[/\\]", cleaned)[-1] if cleaned else ""


def _build_run(repo: Dict[str, Any], tool_version: str) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    rule_rank: Dict[str, int] = {}
    results: List[Dict[str, Any]] = []
    for finding in repo.get("findings", []) or []:
        finding_type = str(finding.get("type", "") or "Finding")
        file_path = str(finding.get("file", "") or "")
        if not file_path:
            continue
        severity = str(finding.get("severity", "") or "MEDIUM").upper()
        identifier = rule_id(finding_type)
        if identifier not in rules:
            rules[identifier] = {
                "id": identifier,
                "name": finding_type,
                "shortDescription": {"text": finding_type},
                "properties": {"tags": ["security"]},
            }
        rank = SEVERITY_RANK.get(severity, 2)
        rule_rank[identifier] = min(rank, rule_rank.get(identifier, rank))

        physical: Dict[str, Any] = {"artifactLocation": {"uri": artifact_uri(file_path)}}
        line = _line(finding.get("line"))
        if line > 0:
            physical["region"] = {"startLine": line}
        result: Dict[str, Any] = {
            "ruleId": identifier,
            "level": LEVELS.get(severity, "warning"),
            "message": {"text": _message(finding, finding_type)},
            "locations": [{"physicalLocation": physical}],
            "properties": {"severity": severity},
        }
        confidence = finding.get("confidence")
        if isinstance(confidence, (int, float)):
            result["properties"]["confidence"] = round(float(confidence), 2)
        fingerprint = finding.get("fingerprint")
        if fingerprint:
            result["partialFingerprints"] = {FINGERPRINT_KEY: str(fingerprint)}
        results.append(result)

    ordered_rules = list(rules.values())
    severities = {rank: name for name, rank in SEVERITY_RANK.items()}
    index_of = {rule["id"]: index for index, rule in enumerate(ordered_rules)}
    for rule in ordered_rules:
        severity = severities.get(rule_rank.get(rule["id"], 2), "MEDIUM")
        rule["defaultConfiguration"] = {"level": LEVELS[severity]}
        rule["properties"]["security-severity"] = SECURITY_SEVERITY[severity]
    for result in results:
        result["ruleIndex"] = index_of[result["ruleId"]]

    run: Dict[str, Any] = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": tool_version,
                "informationUri": INFORMATION_URI,
                "rules": ordered_rules,
            }
        },
        "results": results,
    }
    target = _target_name(str(repo.get("url", "") or ""))
    if target:
        run["properties"] = {"target": target}
    return run


def build_sarif(results: Dict[str, Any], tool_version: str) -> Dict[str, Any]:
    repositories = results.get("repositories", []) or []
    runs = [_build_run(repo, tool_version) for repo in repositories]
    if not runs:
        runs = [_build_run({}, tool_version)]
    if len(runs) > 1:
        for index, run in enumerate(runs, start=1):
            target = (run.get("properties") or {}).get("target") or "target"
            run["automationDetails"] = {"id": f"threatdeflect/{index:02d}-{rule_id(target)}/"}
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": runs}


def write_sarif(results: Dict[str, Any], path: Path, tool_version: str) -> Path:
    document = build_sarif(results, tool_version)
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path
