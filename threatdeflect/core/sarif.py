import json
import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import quote

import yaml

from threatdeflect.utils.utils import resource_path

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "ThreatDeflect"
INFORMATION_URI = "https://github.com/DevGreick/ThreatDeflect"
FINGERPRINT_KEY = "threatdeflectFingerprint/v1"
LEVELS: Dict[str, str] = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
SECURITY_SEVERITY: Dict[str, str] = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "1.0"}
SEVERITY_RANK: Dict[str, int] = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SCAN_ERROR_TYPE = "Scan Error"


def printable_text(value: str) -> str:
    return value.encode("utf-8", "backslashreplace").decode("utf-8")


def printable_data(value: Any) -> Any:
    if isinstance(value, str):
        return printable_text(value)
    if isinstance(value, dict):
        return {printable_data(key): printable_data(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [printable_data(item) for item in value]
    return value


@lru_cache(maxsize=1)
def _rule_severities() -> Dict[str, str]:
    try:
        with open(resource_path("rules.yaml"), "r", encoding="utf-8") as handle:
            config = yaml.safe_load(handle)
    except (OSError, yaml.YAMLError) as error:
        logging.warning("Não foi possível ler as severidades das regras para o SARIF: %s", error)
        return {}
    mapping = config.get("severity_map") if isinstance(config, dict) else None
    if not isinstance(mapping, dict):
        return {}
    return {str(name): str(level).upper() for name, level in mapping.items()}


def rule_id(finding_type: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", finding_type.lower()).strip("-")
    return slug or "finding"


def artifact_uri(file_path: str) -> str:
    path = printable_text(file_path).replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return quote(path, safe="/")


def _line(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def files_left_out(repo: Dict[str, Any]) -> int:
    stats = repo.get("stats")
    value = stats.get("files_failed") if isinstance(stats, dict) else None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    try:
        return max(int(value), 0)
    except (ValueError, OverflowError):
        return 0


def listing_truncated(repo: Dict[str, Any]) -> bool:
    stats = repo.get("stats")
    return isinstance(stats, dict) and stats.get("listing_truncated") is True


def _places(finding: Dict[str, Any], file_path: str) -> List[Tuple[str, int]]:
    places: List[Tuple[str, int]] = [(file_path, _line(finding.get("line")))]
    listed = finding.get("locations")
    for entry in listed if isinstance(listed, list) else []:
        if not isinstance(entry, str) or not entry:
            continue
        path, _, tail = entry.rpartition(":")
        place = (path, int(tail)) if path and tail.isascii() and tail.isdigit() else (entry, 0)
        if place not in places:
            places.append(place)
    return places


def _message(finding: Dict[str, Any], finding_type: str) -> str:
    description = str(finding.get("description", "") or finding_type)
    evidence = str(finding.get("evidence", "") or "")
    return f"{description} [{evidence}]" if evidence else description


def _target_name(url: str) -> str:
    cleaned = url.rstrip("/\\")
    return re.split(r"[/\\]", cleaned)[-1] if cleaned else ""


def _build_run(repo: Dict[str, Any], tool_version: str) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    failures: List[str] = []
    for finding in repo.get("findings", []) or []:
        finding_type = str(finding.get("type", "") or "Finding")
        if finding_type == SCAN_ERROR_TYPE:
            failures.append(str(finding.get("description", "") or finding_type))
            continue
        file_path = str(finding.get("file", "") or "")
        if not file_path:
            continue
        severity = str(finding.get("severity", "") or "MEDIUM").upper()
        rule_severity = severity if severity in SEVERITY_RANK else "MEDIUM"
        identifier = rule_id(finding_type)
        if rule_severity != _rule_severities().get(finding_type, "LOW"):
            identifier = f"{identifier}-{rule_severity.lower()}"
        if identifier not in rules:
            rules[identifier] = {
                "id": identifier,
                "name": finding_type,
                "shortDescription": {"text": finding_type},
                "defaultConfiguration": {"level": LEVELS[rule_severity]},
                "properties": {"tags": ["security"], "security-severity": SECURITY_SEVERITY[rule_severity]},
            }

        confidence = finding.get("confidence")
        fingerprint = finding.get("fingerprint")
        repeats: Dict[str, int] = {}
        for position, (place_path, line) in enumerate(_places(finding, file_path)):
            uri = artifact_uri(place_path)
            physical: Dict[str, Any] = {"artifactLocation": {"uri": uri}}
            if line > 0:
                physical["region"] = {"startLine": line}
            result: Dict[str, Any] = {
                "ruleId": identifier,
                "level": LEVELS.get(severity, "warning"),
                "message": {"text": _message(finding, finding_type)},
                "locations": [{"physicalLocation": physical}],
                "properties": {"severity": severity},
            }
            if isinstance(confidence, (int, float)):
                result["properties"]["confidence"] = round(float(confidence), 2)
            if fingerprint:
                value = str(fingerprint)
                if position:
                    repeats[uri] = repeats.get(uri, 0) + 1
                    value = f"{value}/{uri}" + (f"#{repeats[uri]}" if repeats[uri] > 1 else "")
                result["partialFingerprints"] = {FINGERPRINT_KEY: value}
            results.append(result)

    ordered_rules = list(rules.values())
    index_of = {rule["id"]: index for index, rule in enumerate(ordered_rules)}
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
    if repo.get("error") and not failures:
        failures.append(str(repo["error"]))
    invocation: Dict[str, Any] = {"executionSuccessful": not failures}
    notifications = [{"level": "error", "message": {"text": text}} for text in failures]
    left_out = files_left_out(repo)
    if left_out:
        text = f"{left_out} arquivo(s) não puderam ser analisados e ficaram fora do resultado."
        notifications.append({"level": "warning", "message": {"text": text}})
    if listing_truncated(repo):
        text = "A listagem de arquivos veio incompleta do provedor e parte do repositório ficou fora do resultado."
        notifications.append({"level": "warning", "message": {"text": text}})
    if notifications:
        invocation["toolExecutionNotifications"] = notifications
    run["invocations"] = [invocation]
    target = _target_name(str(repo.get("url", "") or ""))
    if target:
        run["properties"] = {"target": target}
    return run


def build_sarif(results: Dict[str, Any], tool_version: str) -> Dict[str, Any]:
    repositories = printable_data(results.get("repositories", []) or [])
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
