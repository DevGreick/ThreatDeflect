from pathlib import Path
from typing import Any, Dict, List

import pytest
from typer.testing import CliRunner

from threatdeflect.cli import main as cli
from threatdeflect.ui.translations import T

WIDE = {"COLUMNS": "400"}


@pytest.fixture
def analysed(monkeypatch: pytest.MonkeyPatch) -> List[str]:
    received: List[str] = []

    def run(targets_text: str, *args: Any, **kwargs: Any) -> Dict[str, Any]:
        received.append(targets_text)
        return {"ips": {"8.8.8.8": {}}, "urls": {}}

    monkeypatch.setattr(cli.engine, "run_ioc_analysis", run)
    return received


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be"])
def test_targets_file_is_read_in_the_encodings_windows_tools_write(
    tmp_path: Path, analysed: List[str], encoding: str
) -> None:
    targets = tmp_path / "targets.txt"
    content = "8.8.8.8\r\nhttps://example.com/a\r\n"
    data = content.encode(encoding)
    if encoding == "utf-16-le":
        data = b"\xff\xfe" + data
    if encoding == "utf-16-be":
        data = b"\xfe\xff" + data
    targets.write_bytes(data)

    outcome = CliRunner().invoke(cli.app, ["ioc", "--file", str(targets), "-o", str(tmp_path / "r.xlsx")], env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    assert analysed == ["8.8.8.8\nhttps://example.com/a"]


def test_targets_file_that_is_not_text_is_refused_with_a_message(tmp_path: Path, analysed: List[str]) -> None:
    targets = tmp_path / "targets.bin"
    targets.write_bytes(b"8.8.8.8\n\xff\xfe\xfd\x80\x81\n")

    outcome = CliRunner().invoke(cli.app, ["ioc", "--file", str(targets), "-o", str(tmp_path / "r.xlsx")], env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert isinstance(outcome.exception, SystemExit)
    assert analysed == []
    assert T("cli_error_targets_file_encoding", file="targets.bin") in outcome.output


def flat(output: str) -> str:
    return " ".join(output.split())


def test_entries_that_are_not_an_ip_or_a_url_are_shown_and_fail_the_run(tmp_path: Path, analysed: List[str]) -> None:
    outcome = CliRunner().invoke(
        cli.app, ["ioc", "8.8.8.8", "not a target", "https://example.com/a", "-o", str(tmp_path / "r.xlsx")], env=WIDE
    )

    assert analysed == ["8.8.8.8\nhttps://example.com/a"]
    assert T("cli_warning_target_ignored", target="not a target") in flat(outcome.output)
    assert T("cli_targets_ignored", count=1) in flat(outcome.output)
    assert T("cli_analysis_success") not in outcome.output
    assert T("cli_report_saved_to") in outcome.output
    assert outcome.exit_code == 1, outcome.output


def test_run_without_ignored_entries_still_succeeds(tmp_path: Path, analysed: List[str]) -> None:
    targets = tmp_path / "targets.txt"
    targets.write_text("# lista\n8.8.8.8  # dns\n\nhxxps://example[.]com/a\n", encoding="utf-8")

    outcome = CliRunner().invoke(cli.app, ["ioc", "--file", str(targets), "-o", str(tmp_path / "r.xlsx")], env=WIDE)

    assert outcome.exit_code == 0, outcome.output
    assert analysed == ["8.8.8.8\nhttps://example.com/a"]
    assert T("cli_analysis_success") in outcome.output
    assert T("cli_analyzing_targets", count=2) in outcome.output


def test_input_with_only_ignored_entries_names_them_and_analyses_nothing(tmp_path: Path, analysed: List[str]) -> None:
    outcome = CliRunner().invoke(cli.app, ["ioc", "[red]alvo[/red]", "-o", str(tmp_path / "r.xlsx")], env=WIDE)

    assert outcome.exit_code == 1, outcome.output
    assert isinstance(outcome.exception, SystemExit)
    assert analysed == []
    assert T("cli_warning_target_ignored", target="[red]alvo[/red]") in flat(outcome.output)
    assert T("cli_warning_no_valid_targets") in flat(outcome.output)


def test_long_list_of_ignored_entries_is_summarised(tmp_path: Path, analysed: List[str]) -> None:
    targets = tmp_path / "targets.txt"
    targets.write_text("8.8.8.8\n" + "".join(f"junk {index}\n" for index in range(25)), encoding="utf-8")

    outcome = CliRunner().invoke(cli.app, ["ioc", "--file", str(targets), "-o", str(tmp_path / "r.xlsx")], env=WIDE)

    assert T("cli_warning_target_ignored", target="junk 19") in flat(outcome.output)
    assert T("cli_warning_target_ignored", target="junk 20") not in flat(outcome.output)
    assert T("cli_more_targets_ignored", count=5) in flat(outcome.output)
    assert T("cli_targets_ignored", count=25) in flat(outcome.output)
