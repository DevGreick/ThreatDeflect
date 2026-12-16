import ast
import json
import re
from pathlib import Path
from typing import Dict, Iterator, List, Set, Tuple

import pytest

import threatdeflect

PACKAGE_DIR = Path(threatdeflect.__file__).parent
LANG_DIR = PACKAGE_DIR / "assets" / "lang"
UI_SOURCES: Tuple[str, ...] = ("main_gui.py", "widgets.py", "theme.py")
ACCENTED = re.compile(r"[À-ÖØ-öø-ÿ]")
WORD = re.compile(r"[A-Za-zÀ-ÖØ-öø-ÿ]{3,}")
MARKUP = re.compile(r"<[^<>]*>")
CONSTANT_NAME = re.compile(r"[A-Z0-9_]+")
PLACEHOLDER = re.compile(r"\{(\w+)\}")
OWN_LANGUAGE_NAMES: Set[str] = {"Português (Brasil)", "English (US)"}
ERROR_KEYWORDS: Set[str] = {"conexão"}
ACCENTED_ALLOWED: Set[str] = OWN_LANGUAGE_NAMES | ERROR_KEYWORDS
UNTRANSLATED_FUNCTIONS: Set[str] = set()
NEUTRAL_WORDS: Set[str] = {
    "virustotal", "abuseipdb", "urlhaus", "shodan", "malwarebazaar", "github", "gitlab", "ollama", "threatdeflect",
    "português", "brasil", "english",
}
TEXT_SINKS: Set[str] = {
    "setText", "setPlainText", "setHtml", "setWindowTitle", "setToolTip", "setPlaceholderText", "setFormat",
    "setLabelText", "showMessage", "addTab", "addItem", "addItems", "addRow", "setTabText", "append", "log", "emit",
    "information", "warning", "critical", "question", "getSaveFileName", "getOpenFileName", "getOpenFileNames",
    "getExistingDirectory", "show_plain_message", "show_status_popup", "QLabel", "QPushButton", "QCheckBox",
    "QProgressDialog", "QMessageBox", "GlitchTitle", "QTableWidgetItem", "setHorizontalHeaderLabels",
    "_section_label", "_primary_button", "_show_key_result", "_set_chip",
}


def _strings(language: str) -> Dict[str, str]:
    return json.loads((LANG_DIR / f"{language}.json").read_text(encoding="utf-8"))


def _tree(name: str) -> ast.Module:
    return ast.parse((PACKAGE_DIR / "ui" / name).read_text(encoding="utf-8"))


def _call_name(call: ast.Call) -> str:
    parts: List[str] = []
    func: ast.AST = call.func
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    return ".".join(reversed(parts))


def _translated_or_logged(call: ast.Call) -> bool:
    name = _call_name(call)
    return name == "T" or name.startswith("logging.")


def _pinned(node: ast.AST) -> bool:
    return isinstance(node, ast.FunctionDef) and node.name in UNTRANSLATED_FUNCTIONS


def _calls(node: ast.AST) -> Iterator[ast.Call]:
    if _pinned(node):
        return
    if isinstance(node, ast.Call):
        yield node
    for child in ast.iter_child_nodes(node):
        yield from _calls(child)


def _free_literals(node: ast.AST) -> Iterator[Tuple[int, str]]:
    if _pinned(node) or (isinstance(node, ast.Call) and _translated_or_logged(node)):
        return
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
        return
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        yield node.lineno, node.value
    for child in ast.iter_child_nodes(node):
        yield from _free_literals(child)


def _templates(node: ast.AST) -> Iterator[Tuple[int, str]]:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            yield node.lineno, node.value
    elif isinstance(node, ast.JoinedStr):
        yield node.lineno, "".join(
            part.value if isinstance(part, ast.Constant) and isinstance(part.value, str) else "\x00"
            for part in node.values
        )
        for part in node.values:
            if isinstance(part, ast.FormattedValue):
                yield from _templates(part.value)
    elif isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, (ast.Constant, ast.JoinedStr)):
            yield from _templates(node.func.value)
    elif isinstance(node, ast.Subscript):
        yield from _templates(node.value)
    elif isinstance(node, ast.Dict):
        for value in node.values:
            yield from _templates(value)
    else:
        for child in ast.iter_child_nodes(node):
            yield from _templates(child)


def _sink_texts(tree: ast.Module) -> Iterator[Tuple[int, str]]:
    for node in _calls(tree):
        if _translated_or_logged(node):
            continue
        if _call_name(node).rpartition(".")[2] in TEXT_SINKS:
            for argument in (*node.args, *(keyword.value for keyword in node.keywords)):
                yield from _templates(argument)


def _foreign_words(text: str) -> List[str]:
    if CONSTANT_NAME.fullmatch(text):
        return []
    return [word for word in WORD.findall(MARKUP.sub(" ", text)) if word.lower() not in NEUTRAL_WORDS]


def _translation_keys_in(path: Path) -> Iterator[Tuple[int, str]]:
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Call) and _call_name(node) == "T" and node.args:
            key = node.args[0]
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                yield node.lineno, key.value


@pytest.mark.parametrize("name", UI_SOURCES)
def test_interface_code_has_no_accented_text_outside_the_language_files(name: str) -> None:
    offenders = [
        f"{name}:{line}: {text!r}" for line, text in _free_literals(_tree(name))
        if ACCENTED.search(text) and text not in ACCENTED_ALLOWED
    ]
    assert not offenders, "\n".join(offenders)


@pytest.mark.parametrize("name", UI_SOURCES)
def test_text_shown_by_the_interface_comes_from_the_language_files(name: str) -> None:
    offenders = [f"{name}:{line}: {text!r}" for line, text in _sink_texts(_tree(name)) if _foreign_words(text)]
    assert not offenders, "\n".join(offenders)


def test_language_files_have_the_same_keys() -> None:
    portuguese, english = _strings("pt_br"), _strings("en_us")
    assert sorted(set(portuguese) ^ set(english)) == []


def test_language_files_have_the_same_placeholders() -> None:
    portuguese, english = _strings("pt_br"), _strings("en_us")
    different = [
        key for key in portuguese
        if key in english and set(PLACEHOLDER.findall(portuguese[key])) != set(PLACEHOLDER.findall(english[key]))
    ]
    assert different == []


def test_language_files_have_no_empty_text_or_em_dash() -> None:
    for language in ("pt_br", "en_us"):
        strings = _strings(language)
        assert [key for key, value in strings.items() if not isinstance(value, str) or not value.strip()] == []
        assert [key for key, value in strings.items() if not key.startswith("cli_") and "—" in value] == []


def test_every_translation_key_used_by_the_code_exists() -> None:
    portuguese, english = _strings("pt_br"), _strings("en_us")
    missing = [
        f"{path.relative_to(PACKAGE_DIR)}:{line}: {key}"
        for path in sorted(PACKAGE_DIR.rglob("*.py"))
        for line, key in _translation_keys_in(path)
        if key not in portuguese or key not in english
    ]
    assert missing == []


def _string_literals(path: Path) -> Set[str]:
    return {
        node.value for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }


def test_every_interface_key_in_the_language_files_is_used_by_the_code() -> None:
    used: Set[str] = set()
    for path in PACKAGE_DIR.rglob("*.py"):
        if path.name != "translations.py":
            used |= _string_literals(path)
    unused = [key for key in _strings("pt_br") if not key.startswith("cli_") and key not in used]
    assert unused == []


def test_portuguese_guidance_texts_are_fully_accented() -> None:
    portuguese = _strings("pt_br")
    assert "Vá em Configurações" in portuguese["error_api_key_missing"]
    assert "resetado às {reset_time}" in portuguese["rate_limit_warning"]
    unaccented = re.compile(r"\b(?:Va em|sera|nao|voce|analise de|configuracao|configuracoes|relatorio|repositorio)\b", re.IGNORECASE)
    assert [key for key, value in portuguese.items() if not key.startswith("cli_") and unaccented.search(value)] == []
