# main.py

import logging
from importlib.metadata import PackageNotFoundError, version as pkg_version
import configparser
import os
import re
from pathlib import Path
from typing import Any, Dict, List, NoReturn, Optional
from textwrap import dedent
import sys  # ADICIONADO

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.markup import escape
from rich.table import Table

from threatdeflect.core import engine
from threatdeflect.core.engine import AnalysisError, NoValidTargetsError
from threatdeflect.core.sarif import write_sarif
from threatdeflect.utils.reset import reset_local_data
from threatdeflect.utils.utils import (
    is_file_writable, parse_repo_urls, get_config_path, get_log_path, get_secret, set_secret, secret_env_name,
)
from threatdeflect.api.api_client import ApiClient
from threatdeflect.ui.translations import T, translator
try:
    import click
except ModuleNotFoundError:
    from typer import _click as click

_CLICK_CORE = getattr(click, "core", click)
_HELP_FORMATTER = getattr(click, "HelpFormatter", None)
_COMMAND = getattr(click, "Command", None) or getattr(_CLICK_CORE, "Command", None)
_GROUP = (
    getattr(click, "Group", None)
    or getattr(_CLICK_CORE, "Group", None)
    or getattr(click, "MultiCommand", None)
)

if translator.language == "pt_br":
    _PT_HEADINGS = {
        "Options": "Opções",
        "Commands": "Comandos",
        "Arguments": "Argumentos",
    }

    if _HELP_FORMATTER is not None and hasattr(_HELP_FORMATTER, "write_heading"):
        _orig_write_heading = _HELP_FORMATTER.write_heading

        def _i18n_heading(self, heading):
            return _orig_write_heading(self, _PT_HEADINGS.get(heading, heading))
        _HELP_FORMATTER.write_heading = _i18n_heading

    if _HELP_FORMATTER is not None and hasattr(_HELP_FORMATTER, "write_usage"):
        _orig_write_usage = _HELP_FORMATTER.write_usage

        def _i18n_usage(self, prog, args="", prefix=None):
            return _orig_write_usage(self, prog, args, prefix=("Uso: " if prefix is None else prefix))
        _HELP_FORMATTER.write_usage = _i18n_usage

    if _COMMAND is not None and hasattr(_COMMAND, "get_help_option"):
        _orig_get_help_option = _COMMAND.get_help_option

        def _i18n_help_option(self, ctx):
            opt = _orig_get_help_option(self, ctx)
            if opt is not None:
                opt.help = "Mostra esta mensagem e encerra."
            return opt
        _COMMAND.get_help_option = _i18n_help_option

    if _GROUP is not None and hasattr(_GROUP, "format_usage"):
        _orig_multi_format_usage = _GROUP.format_usage

        def _i18n_multi_format_usage(self, ctx, formatter):
            orig_opts, orig_sub = self.options_metavar, self.subcommand_metavar
            self.options_metavar = "[OPÇÕES]"
            self.subcommand_metavar = "COMANDO [ARGS]..."
            _orig_multi_format_usage(self, ctx, formatter)
            self.options_metavar, self.subcommand_metavar = orig_opts, orig_sub
        _GROUP.format_usage = _i18n_multi_format_usage

    if _COMMAND is not None and hasattr(_COMMAND, "collect_usage_pieces"):
        _orig_collect_usage = _COMMAND.collect_usage_pieces

        def _i18n_collect_usage(self, ctx):
            pieces = _orig_collect_usage(self, ctx)
            return ["[OPÇÕES]" if p == "[OPTIONS]" else p for p in pieces]
        _COMMAND.collect_usage_pieces = _i18n_collect_usage

    # Patch Typer's Rich panel titles (Options/Commands/Arguments boxes)
    try:
        from typer import rich_utils
        _orig_panel_title = getattr(rich_utils, '_get_rich_console', None)
        # Typer uses these module-level constants for panel titles
        if hasattr(rich_utils, 'STYLE_OPTIONS_PANEL_BORDER'):
            _PT_PANELS = {
                "Options": "Opções",
                "Commands": "Comandos",
                "Arguments": "Argumentos",
                "Default": "Padrão",
            }
            _orig_make_rich_text = rich_utils._make_rich_rext if hasattr(rich_utils, '_make_rich_rext') else None

            _orig_get_help_text = rich_utils._get_help_text if hasattr(rich_utils, '_get_help_text') else None

            # Monkey-patch the Rich help rendering to translate panel titles
            import rich.panel
            _orig_panel_init = rich.panel.Panel.__init__

            def _i18n_panel_init(self, *args, **kwargs):
                if 'title' in kwargs and isinstance(kwargs['title'], str):
                    kwargs['title'] = _PT_PANELS.get(kwargs['title'], kwargs['title'])
                _orig_panel_init(self, *args, **kwargs)
            rich.panel.Panel.__init__ = _i18n_panel_init
    except (ImportError, AttributeError):
        pass


if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
   
    
    if len(sys.argv) == 1 and not sys.stdout.isatty():
        try:
            import tkinter as tk
            from tkinter import messagebox

            root = tk.Tk()
            root.withdraw()  

            messagebox.showinfo(
                "ThreatDeflect CLI",
                "Esta é a versão de linha de comando (CLI) do ThreatDeflect.\n\n"
                "Para usar, abra um terminal (cmd, PowerShell, etc.), navegue até esta pasta e execute o comando:\n\n"
                "threatdeflect --help"
            )
            sys.exit(0) 
        except Exception as e:
            
            logging.basicConfig(filename='threatdeflect_popup_error.log', level=logging.INFO)
            logging.error("Falha ao criar o pop-up de ajuda: %s", e)
            sys.exit(1)




main_epilog = dedent(f"""
    [bold]{T('cli_main_epilog_apis')}[/bold]  {T('cli_main_epilog_api_list')}
    [bold]{T('cli_main_epilog_ai')}[/bold]     {T('cli_main_epilog_ai_desc')}
    [bold]{T('cli_main_epilog_gui')}[/bold]       {T('cli_main_epilog_gui_desc')}

    [bold]{T('cli_help_more_info')}[/bold]
      [green]$ threatdeflect [COMMAND] --help[/green]
""")

ioc_examples = dedent(f"""
    [bold]{T('cli_examples_title')}[/bold]

      [cyan]# {T('cli_ioc_example1_desc')}[/cyan]
      [green]$ threatdeflect ioc 8.8.8.8 https://malware.com/payload.php --ai llama3[/green]

      [cyan]# {T('cli_ioc_example2_desc')}[/cyan]
      [green]$ threatdeflect ioc --file targets.txt[/green]

      [cyan]# {T('cli_ioc_example3_desc')}[/cyan]
      [green]$ threatdeflect ioc 1.1.1.1 -o report_cloudflare.xlsx[/green]

      [cyan]# {T('cli_ioc_example4_desc')}[/cyan]
      [green]$ threatdeflect ioc 8.8.8.8 1.1.1.1 https://example.com https://test.org[/green]
""")

repo_examples = dedent(f"""
    [bold]{T('cli_examples_title')}[/bold]

      [cyan]# {T('cli_repo_example1_desc')}[/cyan]
      [green]$ threatdeflect repo https://github.com/some/repo --ai mistral[/green]

      [cyan]# {T('cli_repo_example2_desc')}[/cyan]
      [green]$ threatdeflect repo https://github.com/org/repo1 https://github.com/org/repo2[/green]

      [cyan]# {T('cli_repo_example3_desc')}[/cyan]
      [green]$ threatdeflect repo https://github.com/some/repo -o audit_results.xlsx[/green]

      [cyan]# {T('cli_repo_example4_desc')}[/cyan]
      [green]$ threatdeflect repo . --fail-on high[/green]

      [cyan]# {T('cli_repo_example5_desc')}[/cyan]
      [green]$ threatdeflect repo . --sarif threatdeflect.sarif[/green]
""")

config_examples = dedent(f"""
    [bold]{T('cli_examples_title')}[/bold]

      [cyan]# {T('cli_config_example1_desc')}[/cyan]
      [green]$ threatdeflect config set virustotal YOUR_KEY_HERE[/green]

      [cyan]# {T('cli_config_example2_desc')}[/cyan]
      [green]$ threatdeflect config set-ollama http://localhost:11434/api/generate[/green]

      [cyan]# {T('cli_config_example3_desc')}[/cyan]
      [green]$ threatdeflect config set-log-path /var/logs/threatdeflect.log[/green]
      
      [cyan]# {T('cli_config_example4_desc')}[/cyan]
      [green]$ threatdeflect config set-lang pt_br[/green]

      [cyan]# {T('cli_config_example5_desc')}[/cyan]
      [green]$ threatdeflect config show[/green]

      [cyan]# {T('cli_config_example6_desc')}[/cyan]
      [green]$ threatdeflect config reset[/green]
""")


def _package_version() -> str:
    try:
        return pkg_version("threatdeflect")
    except PackageNotFoundError:
        return "dev"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"ThreatDeflect {_package_version()}")
        raise typer.Exit()

app = typer.Typer(
    name="threatdeflect",
    help=T('cli_app_help'),
    epilog=main_epilog,
    add_completion=False,
    rich_markup_mode="rich",
)

@app.callback(invoke_without_command=True)
def main_callback(
    version: bool = typer.Option(False, "--version", "-V", help=T('cli_option_version_help'), callback=_version_callback, is_eager=True),
) -> None:
    pass
console = Console()
TERMINAL_UNSAFE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
LINE_BREAKS = re.compile(r"[\n\t]")


def terminal_text(value: Any, keep_newlines: bool = False) -> str:
    text = str(value)
    if not keep_newlines:
        text = LINE_BREAKS.sub(" ", text)
    return TERMINAL_UNSAFE.sub(lambda match: f"\\u{ord(match.group()):04x}", text)


config_app = typer.Typer(
    name="config",
    help=T('cli_config_app_help'),
    epilog=config_examples,
    rich_markup_mode="rich"
)
app.add_typer(config_app)


def cli_log_callback(message: str) -> None:
    """Callback para imprimir logs na consola, usado pelo engine."""
    logging.info(message)
    console.log(f"[dim]{T('cli_log_engine_prefix')}[/] {escape(terminal_text(message))}")


INTERRUPTED_EXIT_CODE = 130


def _terminate(code: int) -> NoReturn:
    os._exit(code)


def _exit_on_interrupt() -> NoReturn:
    console.print(f"\n[bold yellow]{T('cli_analysis_cancelled')}[/]")
    for handler in logging.getLogger().handlers:
        handler.flush()
    sys.stdout.flush()
    sys.stderr.flush()
    _terminate(INTERRUPTED_EXIT_CODE)


@app.command(
    name="ioc",
    help=T('cli_ioc_command_help'),
    epilog=ioc_examples
)
def analyze_iocs(
    targets: Optional[List[str]] = typer.Argument(None, help=T('cli_ioc_arg_targets_help')),
    input_file: Optional[Path] = typer.Option(
        None, "--file", "-f",
        help=T('cli_ioc_option_file_help'),
        exists=True, file_okay=True, dir_okay=False, readable=True
    ),
    output: Path = typer.Option(
        "Analise_IOCs.xlsx", "--output", "-o",
        help=T('cli_ioc_option_output_help'),
        writable=True, dir_okay=False
    ),
    ai_model: Optional[str] = typer.Option(
        None, "--ai",
        help=T('cli_option_ai_help')
    )
) -> None:
    all_targets = []
    if targets:
        all_targets.extend(targets)
    if input_file:
        console.print(f":page_facing_up: {T('cli_reading_targets_from')} [cyan]{input_file.name}[/cyan]")
        all_targets.extend(input_file.read_text(encoding='utf-8').splitlines())

    if not all_targets:
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_no_targets')}")
        raise typer.Exit(code=1)

    console.print(f":mag: {T('cli_analyzing_targets', count=len(all_targets))}")
    
    if not is_file_writable(str(output)):
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_cannot_write_to', file=output)}")
        raise typer.Exit(code=1)

    try:
        with console.status(f"[bold green]{T('cli_status_processing')}...", spinner="dots") as status:
            def progress_callback(current: int, total: int) -> None:
                status.update(f"[bold green]{T('cli_status_processing')}... {current}/{total}")
            
            results = engine.run_ioc_analysis(
                "\n".join(all_targets), output, cli_log_callback, progress_callback
            )

        console.print(f"\n[bold green]{T('cli_analysis_success')}[/]")
        console.print(f"{T('cli_report_saved_to')} [link=file://{output.resolve()}]{output}[/link]")
        
        if ai_model:
            with console.status(f"[bold magenta]{T('cli_status_generating_summary', model=ai_model)}...", spinner="moon"):
                summary = engine.get_ai_summary(results, ai_model, cli_log_callback)
            console.rule(f"[bold magenta]{T('cli_summary_title', model=ai_model)}")
            console.print(Markdown(terminal_text(summary, keep_newlines=True)))
            console.rule()

    except NoValidTargetsError:
        console.print(f"\n[bold yellow]{T('cli_warning_prefix')}[/] {T('cli_warning_no_valid_targets')}")
    except AnalysisError:
        console.print(f"\n[bold red]{T('cli_analysis_failed')}[/]")
        raise typer.Exit(code=1)
    except KeyboardInterrupt:
        _exit_on_interrupt()

file_examples = dedent(f"""
    [bold]{T('cli_examples_title')}[/bold]

      [cyan]# {T('cli_file_example1_desc')}[/cyan]
      [green]$ threatdeflect file suspicious.exe malware.dll --ai llama3[/green]

      [cyan]# {T('cli_file_example2_desc')}[/cyan]
      [green]$ threatdeflect file /path/to/suspicious_file.bin[/green]

      [cyan]# {T('cli_file_example3_desc')}[/cyan]
      [green]$ threatdeflect file ransomware.exe -o file_audit.xlsx[/green]
""")

@app.command(
    name="file",
    help=T('cli_file_command_help'),
    epilog=file_examples
)
def analyze_files(
    files: List[Path] = typer.Argument(..., help=T('cli_file_arg_files_help')),
    output: Path = typer.Option(
        "Analise_Arquivos.xlsx", "--output", "-o",
        help=T('cli_file_option_output_help'),
        writable=True, dir_okay=False
    ),
    ai_model: Optional[str] = typer.Option(
        None, "--ai",
        help=T('cli_option_ai_help')
    )
) -> None:
    for f in files:
        if not f.exists() or not f.is_file():
            console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_file_not_found', file=f)}")
            raise typer.Exit(code=1)

    console.print(f":microscope: {T('cli_analyzing_files', count=len(files))}")

    if not is_file_writable(str(output)):
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_cannot_write_to', file=output)}")
        raise typer.Exit(code=1)

    try:
        with console.status(f"[bold green]{T('cli_status_processing')}...", spinner="dots") as status:
            def progress_callback(current: int, total: int) -> None:
                status.update(f"[bold green]{T('cli_status_processing')}... {current}/{total}")

            results = engine.run_file_analysis(
                [str(f) for f in files], output, cli_log_callback, progress_callback
            )

        console.print(f"\n[bold green]{T('cli_analysis_success')}[/]")
        console.print(f"{T('cli_report_saved_to')} [link=file://{output.resolve()}]{output}[/link]")

        if ai_model:
            with console.status(f"[bold magenta]{T('cli_status_generating_summary', model=ai_model)}...", spinner="moon"):
                summary = engine.get_ai_summary(results, ai_model, cli_log_callback)
            console.rule(f"[bold magenta]{T('cli_summary_title', model=ai_model)}")
            console.print(Markdown(terminal_text(summary, keep_newlines=True)))
            console.rule()

    except NoValidTargetsError:
        console.print(f"\n[bold yellow]{T('cli_warning_prefix')}[/] {T('cli_warning_no_valid_files')}")
    except AnalysisError:
        console.print(f"\n[bold red]{T('cli_analysis_failed')}[/]")
        raise typer.Exit(code=1)
    except KeyboardInterrupt:
        _exit_on_interrupt()

FAIL_ON_LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_STYLE = {"CRITICAL": "bold white on red", "HIGH": "bold red", "MEDIUM": "yellow", "LOW": "cyan"}
SUMMARY_ROWS = 15


def _print_repo_summary(results: Dict[str, Any]) -> int:
    findings = [f for repo in results.get("repositories", []) for f in repo.get("findings", [])]
    review_count = sum(len(repo.get("review", [])) for repo in results.get("repositories", []))
    console.rule(f"[bold]{T('cli_repo_summary_title')}")
    if not findings:
        console.print(f"[bold green]{T('cli_repo_no_findings')}[/]")
    else:
        table = Table(show_lines=False, header_style="bold")
        table.add_column(T('cli_col_severity'), no_wrap=True)
        table.add_column(T('cli_col_type'))
        table.add_column(T('cli_col_location'), overflow="fold")
        table.add_column(T('cli_col_evidence'), overflow="fold")
        ordered = sorted(findings, key=lambda f: (SEVERITY_RANK.get(f.get("severity", ""), 9), f.get("file", "")))
        for finding in ordered[:SUMMARY_ROWS]:
            severity = finding.get("severity", "")
            location = finding.get("file", "")
            if finding.get("line"):
                location = f"{location}:{finding['line']}"
            table.add_row(
                f"[{SEVERITY_STYLE.get(severity, 'white')}]{severity}[/]",
                escape(terminal_text(finding.get("type", ""))),
                escape(terminal_text(location)),
                escape(terminal_text(finding.get("evidence", "") or "")),
            )
        console.print(table)
        if len(ordered) > SUMMARY_ROWS:
            console.print(f"[dim]{T('cli_more_findings', count=len(ordered) - SUMMARY_ROWS)}[/]")
    if review_count:
        console.print(f"[dim]{T('cli_repo_review_pending', count=review_count)}[/]")
    notes = [note for repo in results.get("repositories", []) for note in repo.get("notes", [])]
    for note in dict.fromkeys(notes):
        console.print(f"[yellow]{escape(terminal_text(note))}[/]")
    ranks = [SEVERITY_RANK.get(f.get("severity", ""), 9) for f in findings]
    return min(ranks) if ranks else 9


@app.command(
    name="repo",
    help=T('cli_repo_command_help'),
    epilog=repo_examples
)
def analyze_repos(
    urls: List[str] = typer.Argument(..., help=T('cli_repo_arg_urls_help')),
    output: Path = typer.Option(
        "Analise_Repositorios.xlsx", "--output", "-o",
        help=T('cli_repo_option_output_help'),
        writable=True, dir_okay=False
    ),
    ai_model: Optional[str] = typer.Option(
        None, "--ai",
        help=T('cli_option_ai_help')
    ),
    paranoid: bool = typer.Option(
        False, "--paranoid", "-p",
        help=T('cli_repo_option_paranoid_help')
    ),
    fail_on: str = typer.Option(
        "none", "--fail-on",
        help=T('cli_repo_option_fail_on_help')
    ),
    sarif: Optional[Path] = typer.Option(
        None, "--sarif",
        help=T('cli_repo_option_sarif_help'),
        writable=True, dir_okay=False
    ),
    offline: bool = typer.Option(
        False, "--offline",
        help=T('cli_repo_option_offline_help')
    ),
) -> None:
    fail_on_key = fail_on.strip().lower()
    if fail_on_key != "none" and fail_on_key not in FAIL_ON_LEVELS:
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_invalid_fail_on', value=fail_on)}")
        raise typer.Exit(code=1)

    valid_urls, _, _ = parse_repo_urls("\n".join(urls))
    if not valid_urls:
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_no_valid_repos')}")
        raise typer.Exit(code=1)

    console.print(f":package: {T('cli_analyzing_repos', count=len(valid_urls))}")

    try:
        with console.status(f"[bold green]{T('cli_status_processing')}...", spinner="dots") as status:
            def progress_callback(current: int, total: int) -> None:
                status.update(f"[bold green]{T('cli_status_analyzing_repos')}... {current}/{total}")

            results = engine.run_repo_analysis(
                valid_urls, output, cli_log_callback, progress_callback, include_low_confidence=paranoid,
                offline=offline,
            )

        console.print(f"\n[bold green]{T('cli_analysis_success')}[/]")
        console.print(f"{T('cli_report_saved_to')} [link=file://{output.resolve()}]{output}[/link]")
        worst_rank = _print_repo_summary(results or {})

        if sarif is not None:
            try:
                write_sarif(results or {}, sarif, _package_version())
            except OSError as exc:
                console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_sarif_write_failed', error=escape(str(exc)))}")
                raise typer.Exit(code=1)
            console.print(f"{T('cli_sarif_saved_to')} {escape(str(sarif))}")

        if ai_model and results:
            with console.status(f"[bold magenta]{T('cli_status_generating_summary', model=ai_model)}...", spinner="moon"):
                summary = engine.get_ai_summary(results, ai_model, cli_log_callback)
            console.rule(f"[bold magenta]{T('cli_summary_title', model=ai_model)}")
            console.print(Markdown(terminal_text(summary, keep_newlines=True)))
            console.rule()
    except AnalysisError:
        console.print(f"\n[bold red]{T('cli_analysis_failed')}[/]")
        raise typer.Exit(code=1)
    except KeyboardInterrupt:
        _exit_on_interrupt()

    if fail_on_key != "none" and worst_rank <= FAIL_ON_LEVELS[fail_on_key]:
        console.print(f"[bold red]{T('cli_repo_fail_on_triggered', severity=fail_on_key.upper())}[/]")
        raise typer.Exit(code=2)


KEYRING_MAP = {
    "virustotal": "virustotal_api_key", "abuseipdb": "abuseipdb_api_key",
    "urlhaus": "urlhaus_api_key", "shodan": "shodan_api_key",
    "malwarebazaar": "malwarebazaar_api_key", "github": "github_api_key",
    "gitlab": "gitlab_api_key",
}

@config_app.command("set", help=T('cli_config_set_help'))
def set_key(
    service: str = typer.Argument(..., help=T('cli_config_set_arg_service_help', services=', '.join(KEYRING_MAP.keys()))),
    key: Optional[str] = typer.Argument(None, help=T('cli_config_set_arg_key_help'))
):
    service_lower = service.lower()
    if service_lower not in KEYRING_MAP:
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_invalid_service', service=service)}")
        raise typer.Exit(code=1)

    if key is None:
        key = typer.prompt(T('cli_prompt_api_key', service=service_lower), hide_input=True)
        key_confirm = typer.prompt(T('cli_prompt_api_key_confirm'), hide_input=True)
        if key != key_confirm:
            console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_keys_mismatch')}")
            raise typer.Exit(code=1)

    if not set_secret(KEYRING_MAP[service_lower], key):
        console.print(
            f"[bold red]{T('cli_error_prefix')}[/] Keyring do sistema indisponível. "
            f"Defina a variável de ambiente {secret_env_name(KEYRING_MAP[service_lower])}."
        )
        raise typer.Exit(code=1)
    console.print(f"[bold green]{T('cli_success_prefix')}[/] {T('cli_success_key_saved', service=service_lower)}")

@config_app.command("set-ollama", help=T('cli_config_set_ollama_help'))
def set_ollama_endpoint(
    endpoint: str = typer.Argument(..., help=T('cli_config_set_ollama_arg_endpoint_help'))
):
    from urllib.parse import urlparse as _urlparse
    parsed = _urlparse(endpoint)
    if parsed.scheme not in ("http", "https"):
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_ollama_invalid_scheme')}")
        raise typer.Exit(code=1)
    if not parsed.hostname:
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_ollama_no_host')}")
        raise typer.Exit(code=1)
    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_ollama_invalid_port')}")
        raise typer.Exit(code=1)

    config_path = get_config_path()
    config = configparser.ConfigParser()
    config.read(config_path)
    if not config.has_section('AI'):
        config.add_section('AI')
    config.set('AI', 'endpoint', endpoint)
    with open(config_path, 'w') as configfile:
        config.write(configfile)
    console.print(f"[bold green]{T('cli_success_prefix')}[/] {T('cli_success_ollama_endpoint', endpoint=endpoint)}")

@config_app.command("set-log-path", help=T('cli_config_set_log_path_help'))
def set_log_path(
    path: Path = typer.Argument(..., help=T('cli_config_set_log_path_arg_path_help'))
):
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if not is_file_writable(str(path)):
            console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_path_not_writable', path=path)}")
            raise typer.Exit(code=1)
    except Exception as e:
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_validating_path', path=path, error=e)}")
        raise typer.Exit(code=1)

    config_path = get_config_path()
    config = configparser.ConfigParser()
    config.read(config_path)
    if not config.has_section('General'):
        config.add_section('General')
    config.set('General', 'log_path', str(path.resolve()))
    with open(config_path, 'w') as configfile:
        config.write(configfile)
    console.print(f"[bold green]{T('cli_success_prefix')}[/] {T('cli_success_log_path_set', path=path.resolve())}")

@config_app.command("set-lang", help=T('cli_config_set_lang_help'))
def set_language(
    language_code: str = typer.Argument(..., help=T('cli_config_set_lang_arg_code_help'))
):
    supported_langs = ["pt_br", "en_us"]
    lang_lower = language_code.lower()

    if lang_lower not in supported_langs:
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_error_lang_not_supported', lang=language_code, supported_langs=', '.join(supported_langs))}")
        raise typer.Exit(code=1)

    config_path = get_config_path()
    config = configparser.ConfigParser()
    config.read(config_path)
    if not config.has_section('General'):
        config.add_section('General')
    
    config.set('General', 'language', lang_lower)
    with open(config_path, 'w') as configfile:
        config.write(configfile)
    
    console.print(f"[bold green]{T('cli_success_prefix')}[/] {T('cli_success_lang_set', lang=lang_lower)}")

@config_app.command("show", help=T('cli_config_show_help'))
def show_config():
    table = Table(T('cli_config_table_header_setting'), T('cli_config_table_header_status'), show_lines=True)
    
    for service, key_name in KEYRING_MAP.items():
        status = f"[green]{T('cli_status_configured')}[/green]" if get_secret(key_name) else f"[yellow]{T('cli_status_not_configured')}[/yellow]"
        table.add_row(f"{T('cli_api_key_for')} {service.capitalize()}", status)
    
    config_path = get_config_path()
    config = configparser.ConfigParser()
    config.read(config_path)
    
    log_path = config.get('General', 'log_path', fallback=str(get_log_path()))
    table.add_row(f"[bold]{T('cli_log_path')}[/bold]", log_path)
    
    language = config.get('General', 'language', fallback="pt_br")
    table.add_row(f"[bold]{T('cli_language')}[/bold]", language)

    endpoint = config.get('AI', 'endpoint', fallback=T('cli_status_not_configured'))
    table.add_row("Ollama Endpoint", endpoint)
    api_client = ApiClient()
    models = api_client.get_local_models()
    models_str = ", ".join(models) if models and "não encontrado" not in models[0].lower() else f"[yellow]{T('cli_ollama_no_models')}[/yellow]"
    table.add_row(T('cli_ollama_available_models'), models_str)
    
    console.print(table)


@config_app.command("reset", help=T('cli_config_reset_help'))
def reset_config(
    yes: bool = typer.Option(False, "--yes", "-y", help=T('cli_config_reset_option_yes_help')),
) -> None:
    if not yes and not typer.confirm(T('cli_config_reset_confirm'), default=False):
        console.print(T('cli_config_reset_cancelled'))
        raise typer.Exit(code=1)

    report = reset_local_data()
    services = {key_name: service for service, key_name in KEYRING_MAP.items()}

    if not report.keyring_available:
        console.print(f"[yellow]{T('cli_config_reset_keyring_unavailable')}[/yellow]")
    elif report.keys_removed:
        names = ", ".join(services.get(key_name, key_name) for key_name in report.keys_removed)
        console.print(f"[bold green]{T('cli_success_prefix')}[/] {T('cli_config_reset_keys_removed', services=names)}")
    elif not report.keys_failed:
        console.print(T('cli_config_reset_no_keys'))

    if report.keys_failed:
        names = ", ".join(services.get(key_name, key_name) for key_name in report.keys_failed)
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_config_reset_keys_failed', services=names)}")

    for path in report.paths_removed:
        console.print(T('cli_config_reset_path_removed', path=escape(str(path))))
    for path in report.paths_kept:
        console.print(f"[yellow]{T('cli_config_reset_path_kept', path=escape(str(path)))}[/yellow]")
    for path in report.paths_failed:
        console.print(f"[bold red]{T('cli_error_prefix')}[/] {T('cli_config_reset_path_failed', path=escape(str(path)))}")
    if report.env_keys:
        console.print(f"[yellow]{T('cli_config_reset_env_vars', names=', '.join(report.env_keys))}[/yellow]")

    if not report.ok:
        raise typer.Exit(code=1)
    console.print(f"\n{T('cli_config_reset_done')}")


if __name__ == "__main__":
    app()