from typing import List

import pytest
from reportlab.platypus import HRFlowable, Paragraph

from threatdeflect.core.report_generator import ReportGenerator

NBSP: str = chr(0xA0)


def _story(text: str) -> List:
    generator = ReportGenerator()
    _, _, styles = generator._setup_pdf_styles()
    return generator._build_ai_summary_story(text, styles)


def _plain(text: str) -> List[str]:
    return [" ".join(item.getPlainText().replace(NBSP, " ").split()) for item in _story(text) if isinstance(item, Paragraph)]


@pytest.mark.parametrize(
    "line",
    [
        "192.168.1.10 foi classificado como malicioso por 12 engines.",
        "8.8.8.8: limpo",
        "1.2.3 é a versão vulnerável do pacote",
        "-5 pontos no score",
        "3.5.2",
        "2024.12.01 foi a data da coleta",
    ],
)
def test_summary_lines_keep_their_leading_numbers(line: str) -> None:
    assert _plain(line) == [line]


def test_summary_bullets_keep_their_text() -> None:
    assert _plain("- 192.168.1.10 é malicioso\n* 1.2.3 é vulnerável\n• item") == [
        "• 192.168.1.10 é malicioso",
        "• 1.2.3 é vulnerável",
        "• item",
    ]


def test_summary_numbered_items_keep_their_numbers() -> None:
    assert _plain("1. Revogar a chave\n2. Rotacionar segredos\n3) Monitorar") == [
        "1. Revogar a chave",
        "2. Rotacionar segredos",
        "3. Monitorar",
    ]


def test_summary_rule_line_becomes_a_separator() -> None:
    story = _story("antes\n---\ndepois")
    assert _plain("antes\n---\ndepois") == ["antes", "depois"]
    assert sum(isinstance(item, HRFlowable) for item in story) == 1


@pytest.mark.parametrize(
    ("line", "style"),
    [("# Título", "Heading1"), ("## Título", "Heading2"), ("### Título", "Heading3"), ("#### Título", "Heading3")],
)
def test_summary_headings_of_every_level_are_rendered_as_headings(line: str, style: str) -> None:
    story = _story(line)
    assert [item.getPlainText() for item in story] == ["Título"]
    assert story[0].style.name == style


def test_summary_bold_line_is_not_a_bullet() -> None:
    assert _plain("**Atenção** ao item") == ["Atenção ao item"]
