from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from threatdeflect.core.repository_analyzer import (
    RepositoryAnalyzer,
    ranged_dependency,
    requirement_dependency,
    yarn_dependencies,
)

ADVISORIES: List[Dict[str, str]] = [{"id": "GHSA-0000-0000-0000"}, {"id": "MAL-2026-1"}]


class RecordingApi:
    def __init__(self) -> None:
        self.queries: List[Tuple[str, str, str]] = []

    def get_local_models(self) -> List[str]:
        return []

    def check_package_vulnerability(self, name: str, ecosystem: str, version: str = "") -> Optional[List[Dict[str, str]]]:
        self.queries.append((name, ecosystem, version))
        return ADVISORIES


@pytest.mark.parametrize(("line", "expected"), [
    ("requests==2.31.0", {"name": "requests", "version": "2.31.0"}),
    ("urllib3==2.2  # pinned", {"name": "urllib3", "version": "2.2"}),
    ("cryptography==42.0.5 \\", {"name": "cryptography", "version": "42.0.5"}),
    ('uvicorn[standard]==0.30.1 ; python_version < "3.13"', {"name": "uvicorn", "version": "0.30.1"}),
    ("django>=3.2", {"name": "django", "version": "3.2", "pinned": False}),
    ("celery==5.3,<6.0", {"name": "celery", "version": "5.3", "pinned": False}),
    ("numpy==1.*", {"name": "numpy", "version": "1", "pinned": False}),
    ("flask", {"name": "flask", "version": "", "pinned": False}),
    ("tool @ https://example.org/tool-1.0.0.whl", {"name": "tool", "version": "", "pinned": False}),
])
def test_requirement_lines_keep_only_exact_pins(line: str, expected: Dict[str, Any]) -> None:
    assert requirement_dependency(line) == expected


def test_requirement_urls_are_not_packages() -> None:
    assert requirement_dependency("https://example.org/tool-1.0.0.whl") is None


@pytest.mark.parametrize(("spec", "expected"), [
    ("4.17.21", {"name": "pkg", "version": "4.17.21"}),
    ("v1.2.3-beta.1", {"name": "pkg", "version": "1.2.3-beta.1"}),
    ("^4.17.4", {"name": "pkg", "version": "4.17.4", "pinned": False}),
    ("~1.2", {"name": "pkg", "version": "1.2", "pinned": False}),
    ("1.x", {"name": "pkg", "version": "1.x", "pinned": False}),
    ("latest", {"name": "pkg", "version": "", "pinned": False}),
    ("github:acme/pkg#v1.2.0", {"name": "pkg", "version": "", "pinned": False}),
    (None, {"name": "pkg", "version": "", "pinned": False}),
])
def test_manifest_ranges_are_not_pins(spec: Any, expected: Dict[str, Any]) -> None:
    assert ranged_dependency("pkg", spec) == expected


def test_yarn_lock_reads_scoped_and_modern_entries() -> None:
    classic = '"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.24.0"\n\nlodash@^4.17.4:\n  version "4.17.21"\n'
    modern = '__metadata:\n  version: 8\n\n"@types/node@npm:^20.0.0":\n  version: 20.11.5\n\n"left-pad@npm:1.3.0":\n  version: 1.3.0\n'
    assert yarn_dependencies(classic) == [
        {"name": "@babel/core", "version": "7.24.0"}, {"name": "lodash", "version": "4.17.21"},
    ]
    assert yarn_dependencies(modern) == [
        {"name": "@types/node", "version": "20.11.5"}, {"name": "left-pad", "version": "1.3.0"},
    ]


def scan(root: Path) -> Tuple[Dict[str, Any], RecordingApi]:
    api = RecordingApi()
    results, _ = RepositoryAnalyzer(str(root), api).run_analysis()
    return results, api


def vulnerable(results: Dict[str, Any]) -> List[str]:
    return sorted(f["description"] for f in results["findings"] if f["type"] == "Vulnerable Dependency")


def test_only_exact_versions_are_reported_as_vulnerable(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.0.0\ndjango>=3.2\nflask\n", encoding="utf-8")
    results, api = scan(tmp_path)
    assert sorted(api.queries) == [("django", "PyPI", ""), ("flask", "PyPI", ""), ("requests", "PyPI", "2.0.0")]
    assert len(vulnerable(results)) == 1 and "'requests' 2.0.0" in vulnerable(results)[0]
    malicious = [f for f in results["findings"] if f["type"] == "Malicious Dependency"]
    assert len(malicious) == 3
    assert any("2 dependências sem versão exata" in note for note in results["notes"])


def test_lockfile_covers_the_ranges_of_its_manifest(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name": "app", "dependencies": {"lodash": "^4.17.4"}}', encoding="utf-8")
    (tmp_path / "yarn.lock").write_text('lodash@^4.17.4:\n  version "4.17.21"\n', encoding="utf-8")
    results, api = scan(tmp_path)
    assert ("lodash", "npm", "4.17.21") in api.queries
    assert len(vulnerable(results)) == 1 and "4.17.21" in vulnerable(results)[0]
    assert not any("sem versão exata" in note for note in results["notes"])
