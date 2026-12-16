from pathlib import Path
from typing import Any, Dict, List

import pytest
from typer.testing import CliRunner

from threatdeflect.cli import main as cli
from threatdeflect.ui.translations import T


@pytest.fixture
def scanned(monkeypatch: pytest.MonkeyPatch) -> List[List[str]]:
    calls: List[List[str]] = []

    def run(urls: List[str], *args: Any, **kwargs: Any) -> Dict[str, Any]:
        calls.append(list(urls))
        repositories = [{"url": url, "findings": [], "review": [], "notes": []} for url in urls]
        return {"repositories": repositories, "executive_summary": ""}

    monkeypatch.setattr(cli.engine, "run_repo_analysis", run)
    return calls


WIDE = {"COLUMNS": "400"}


def flat(output: str) -> str:
    return " ".join(output.split())


@pytest.mark.parametrize("bad_target", ["/nonexistent/abs/path", "git@github.com:org/repo.git", "https://gitlab.example.org/a/b"])
def test_invalid_target_stops_the_run_before_scanning(
    tmp_path: Path, scanned: List[List[str]], bad_target: str
) -> None:
    project = tmp_path / "lib"
    project.mkdir()

    outcome = CliRunner().invoke(
        cli.app, ["repo", bad_target, str(project), "-o", str(tmp_path / "r.xlsx"), "--fail-on", "high"], env=WIDE
    )

    assert outcome.exit_code == 1, outcome.output
    assert scanned == []
    assert T("cli_error_invalid_repo_target", target=bad_target) in flat(outcome.output)
    assert T("cli_analysis_success") not in outcome.output


def test_repeated_target_is_reported_and_scanned_once(tmp_path: Path, scanned: List[List[str]]) -> None:
    project = tmp_path / "lib"
    project.mkdir()

    outcome = CliRunner().invoke(
        cli.app, ["repo", str(project), str(project), "-o", str(tmp_path / "r.xlsx")], env=WIDE
    )

    assert outcome.exit_code == 0, outcome.output
    assert len(scanned) == 1 and len(scanned[0]) == 1
    assert T("cli_warning_duplicate_repo_target", target=str(project)) in flat(outcome.output)


def test_target_with_markup_characters_is_printed_literally(tmp_path: Path, scanned: List[List[str]]) -> None:
    outcome = CliRunner().invoke(cli.app, ["repo", "[/x]", "-o", str(tmp_path / "r.xlsx")])

    assert outcome.exit_code == 1, outcome.output
    assert "[/x]" in outcome.output
    assert scanned == []


@pytest.mark.parametrize("missing", ["./does-not-exist", "../does-not-exist", "~/does-not-exist-td", "./a/b"])
def test_local_path_that_does_not_exist_is_not_taken_for_a_remote_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scanned: List[List[str]], missing: str
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    project = tmp_path / "lib"
    project.mkdir()

    outcome = CliRunner().invoke(cli.app, ["repo", missing, "./lib", "-o", str(tmp_path / "r.xlsx")], env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert scanned == []
    assert T("cli_error_invalid_repo_target", target=missing) in flat(outcome.output)


def test_shorthand_and_existing_relative_folder_are_still_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, scanned: List[List[str]]
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "lib").mkdir()

    outcome = CliRunner().invoke(cli.app, ["repo", "./lib", "org/project", "-o", str(tmp_path / "r.xlsx")], env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    assert sorted(scanned[0]) == sorted([str((tmp_path / "lib").resolve()), "https://github.com/org/project"])


@pytest.mark.parametrize(
    ("text", "valid", "invalid"),
    [
        ("org/repo", ["https://github.com/org/repo"], []),
        ("https://github.com/org/repo.git", ["https://github.com/org/repo"], []),
        ("gitlab.com/group/project", ["https://gitlab.com/group/project"], []),
        ("# only a comment", [], []),
        ("org/repo # trailing comment", ["https://github.com/org/repo"], []),
        ("not a repo", [], ["not a repo"]),
        ("git@github.com:org/repo.git", [], ["git@github.com:org/repo.git"]),
    ],
)
def test_remote_target_forms(text: str, valid: List[str], invalid: List[str]) -> None:
    parsed_valid, parsed_invalid, _ = cli.parse_repo_urls(text)

    assert parsed_valid == valid
    assert parsed_invalid == invalid


@pytest.mark.parametrize("written", ["./lib", "lib", "./nested/app"])
def test_existing_folder_forms(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, written: str) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "lib").mkdir()
    (tmp_path / "nested" / "app").mkdir(parents=True)

    parsed_valid, parsed_invalid, _ = cli.parse_repo_urls(written)

    assert parsed_valid == [str((tmp_path / written).resolve())]
    assert parsed_invalid == []


def test_comment_only_target_list_is_an_error(tmp_path: Path, scanned: List[List[str]]) -> None:
    outcome = CliRunner().invoke(cli.app, ["repo", "# nothing here", "-o", str(tmp_path / "r.xlsx")], env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert scanned == []
    assert T("cli_error_no_valid_repos") in flat(outcome.output)
