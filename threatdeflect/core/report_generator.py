# ===================================================================
# Módulo de Geração de Relatórios (report_generator.py)
# ===================================================================
# ThreatDeflect
# Copyright (C) 2025  Jackson Greick <seczeror.ocelot245@passmail.net>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

import datetime
import hashlib
import logging
import math
import re
import unicodedata
from typing import Dict, Any, List, Optional, Tuple
from html import escape as _html_escape
from urllib.parse import quote
import xlsxwriter
from reportlab.lib import colors
from reportlab.lib.colors import HexColor
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT, TA_RIGHT
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak, HRFlowable
from xlsxwriter.format import Format
from xlsxwriter.workbook import Workbook
from xlsxwriter.worksheet import Worksheet

from threatdeflect.core.sarif import SCAN_ERROR_TYPE, printable_data, printable_text
from threatdeflect.utils.utils import defang_ioc, resource_path, safe_get, detect_visual_spoofing


PDF_FONT = 'DejaVuSans'
PDF_FONT_BOLD = 'DejaVuSans-Bold'


def _glyph_or_code(char: str, glyphs: Dict[int, int]) -> str:
    code = ord(char)
    if code in glyphs or unicodedata.category(char)[0] not in "LNSP":
        return char
    return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


def pdf_glyph_safe(text: str) -> str:
    if text.isascii():
        return text
    try:
        glyphs = pdfmetrics.getFont(PDF_FONT).face.charToGlyph
    except (LookupError, AttributeError):
        return text
    return "".join(_glyph_or_code(char, glyphs) for char in text)


def xml_escape(value: str) -> str:
    return _html_escape(pdf_glyph_safe(value), quote=False)


def inline_markup(text: str) -> str:
    escaped = re.sub(r"&lt;br\s*/?&gt;", "<br/>", xml_escape(text), flags=re.IGNORECASE)
    return re.sub(r"\*\*(.*?)\*\*", r"<b>\1</b>", escaped)


EXCEL_URL_MAX_LENGTH = 2079
EXCEL_URLS_PER_SHEET = 65530
EXCEL_URL_ESCAPED = re.compile(r'[%"\s<>\\\[\]`^{}]')
PDF_CELL_LIMIT = 5000
PDF_SUMMARY_TABLE_MAX_COLUMNS = 12


def shorten_middle(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    head = (limit - 1) // 2
    return text[:head] + "…" + text[len(text) - (limit - 1 - head):]


def pdf_text(value: Any) -> str:
    return xml_escape(shorten_middle(str(value), PDF_CELL_LIMIT))


def excel_link_fits(url: str) -> bool:
    return len(url.encode("utf-16-le", "replace")) // 2 + 2 * len(EXCEL_URL_ESCAPED.findall(url)) <= EXCEL_URL_MAX_LENGTH


def as_count(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) else None
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


NOT_FOUND_LABEL = "Não encontrado"
NOT_ANALYSED_LABEL = "Não analisado"
VT_DETECTIONS = 'virustotal.data.attributes.last_analysis_stats.malicious'


def unknown_to_virustotal(results: Any) -> bool:
    return safe_get(results, 'virustotal.error') == 'Not Found'


def repo_failure(repo: Dict[str, Any]) -> str:
    return str(repo.get('error') or "")


def repo_notes(repo: Dict[str, Any]) -> List[str]:
    notes = [str(note) for note in repo.get('notes', []) or []]
    failure = repo_failure(repo)
    if failure and not any(failure in note for note in notes):
        notes.append(f"{NOT_ANALYSED_LABEL}: {failure}")
    return notes


def pdf_detections(results: Any) -> Any:
    return NOT_FOUND_LABEL if unknown_to_virustotal(results) else safe_get(results, VT_DETECTIONS, 'N/A')


RISK_BANDS: Tuple[Tuple[int, str], ...] = ((90, 'CRITICAL'), (70, 'HIGH'), (40, 'MEDIUM'))


def risk_band(score: Any) -> str:
    value = as_count(score) or 0
    for threshold, band in RISK_BANDS:
        if value > threshold:
            return band
    return 'LOW'


def as_items(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    return [value]


def cell_value(value: Any) -> Any:
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    return str(value)


class ReportGenerator:
    """Gera relatórios em Excel e PDF a partir dos resultados da análise."""

    def __init__(self, ip_results: Optional[Dict] = None, url_results: Optional[Dict] = None, file_results: Optional[Dict] = None, repo_results: Optional[List] = None, executive_summary: str = ""):
        self.ip_results = printable_data(ip_results or {})
        self.url_results = printable_data(url_results or {})
        self.file_results = printable_data(file_results or {})
        self.repo_results = printable_data(repo_results or [])
        self.executive_summary = printable_text(executive_summary or "")
        self.generation_time = datetime.datetime.now().strftime("%d-%m-%Y %H:%M:%S")

        all_urls_to_check = set(self.url_results.keys())
        for repo in self.repo_results:
            for ioc in repo.get('extracted_iocs', []):
                all_urls_to_check.add(ioc.get('ioc'))

        self.spoofing_warnings = {
            url: detect_visual_spoofing(url)
            for url in all_urls_to_check
            if url and detect_visual_spoofing(url)
        }

    def _setup_excel_formats(self, workbook: Workbook) -> Dict[str, Format]:
        """Cria e retorna um dicionário de formatos de célula para o Excel."""
        formats = {
            'header': workbook.add_format({'bold': True, 'font_color': 'white', 'bg_color': '#004B8B', 'border': 1, 'align': 'center', 'valign': 'vcenter'}),
            'cell': workbook.add_format({'border': 1, 'valign': 'top'}),
            'wrap': workbook.add_format({'border': 1, 'valign': 'top', 'text_wrap': True}),
            'title': workbook.add_format({'bold': True, 'font_size': 14, 'valign': 'top'}),
            'score_crit': workbook.add_format({'bg_color': '#FF0000', 'font_color': 'white', 'border': 1, 'valign': 'top'}),
            'score_high': workbook.add_format({'bg_color': '#FFC7CE', 'font_color': '#9C0006', 'border': 1, 'valign': 'top'}),
            'score_med': workbook.add_format({'bg_color': '#FFEB9C', 'font_color': '#9C6500', 'border': 1, 'valign': 'top'}),
            'punycode_warn': workbook.add_format({'bg_color': '#FFEB9C', 'font_color': '#9C6500', 'border': 1, 'valign': 'top', 'text_wrap': True, 'bold': True}),
            'warning_title': workbook.add_format({'bold': True, 'font_size': 12, 'font_color': '#9C0006', 'bg_color': '#FFC7CE'}),
            'url': workbook.add_format({'border': 1, 'valign': 'top', 'font_color': 'black', 'underline': True}),
        }
        return formats

    def _write_security_warnings_sheet(self, workbook: Workbook, formats: Dict[str, Format]) -> None:
        """Cria uma aba dedicada para avisos de segurança, como ataques de homograph e RTLO."""
        if not self.spoofing_warnings:
            return

        ws = workbook.add_worksheet("Avisos de Segurança")
        ws.set_column('A:A', 25); ws.set_column('B:B', 95)
        
        ws.merge_range('A1:B1', '⚠️ Avisos de Segurança de Spoofing Visual', formats['warning_title'])
        explanation_format = workbook.add_format({'valign': 'top', 'text_wrap': True, 'border': 1})
        header_format = formats['header']

        row = 2
        if any(v == "Punycode/Cyrillic" for v in self.spoofing_warnings.values()):
            ws.merge_range(f'A{row}:B{row}', 'Risco: Ataque de Homograph (Punycode/Cirílico)', header_format)
            row += 1
            explanation_text = (
                "As URLs abaixo usam caracteres não-padrão (cirílicos) ou Punycode ('xn--'). "
                "Isso pode ser uma tentativa de ataque de homograph, onde uma URL maliciosa se parece com uma legítima para enganar usuários. "
                "Ex: 'microsоft.com' (com 'о' cirílico) vs. 'microsoft.com'."
            )
            ws.set_row(row - 1, 70)
            ws.merge_range(f'A{row}:B{row}', explanation_text, explanation_format)
            row += 1

        if any(v == "RTLO" for v in self.spoofing_warnings.values()):
            ws.merge_range(f'A{row}:B{row}', 'Risco: Ofuscação com Right-to-Left Override (RTLO)', header_format)
            row += 1
            explanation_text_rtlo = (
                "As URLs/nomes de arquivo abaixo usam o caractere de controle Unicode RTLO (U+202E). "
                "Este caractere invisível inverte o texto que o segue, sendo uma técnica comum para mascarar a extensão real de arquivos maliciosos. "
                "Ex: 'fatura_gpj<RTLO>.exe' pode ser exibido como 'fatura_exe.jpg'."
            )
            ws.set_row(row - 1, 70)
            ws.merge_range(f'A{row}:B{row}', explanation_text_rtlo, explanation_format)
            row += 2

        ws.write(f'A{row}', 'Tipo de Alerta', header_format)
        ws.write(f'B{row}', 'URL/IOC Suspeito', header_format)
        row += 1

        for url, warning_type in self.spoofing_warnings.items():
            ws.write(f'A{row}', warning_type, formats['cell'])
            ws.write(f'B{row}', defang_ioc(url), formats['cell'])
            row += 1

    def _analysis_type(self) -> str:
        has_iocs = bool(self.ip_results or self.url_results or self.file_results)
        if self.repo_results and has_iocs:
            return "Repositórios, IOCs / Arquivos"
        return "Repositórios" if self.repo_results else "IOCs / Arquivos"

    def _write_executive_summary_sheet(self, workbook: Workbook, formats: Dict[str, Format]) -> None:
        ws = workbook.add_worksheet("Resumo Executivo")
        ws.set_column('A:A', 25)
        ws.set_column('B:B', 100)
        ws.set_default_row(15)
        ws.hide_gridlines(2)

        title_fmt = workbook.add_format({
            'bold': True, 'font_size': 14, 'font_color': '#0F172A',
            'bottom': 2, 'bottom_color': '#1E40AF', 'valign': 'vcenter',
        })
        meta_label_fmt = workbook.add_format({
            'bold': True, 'font_size': 9, 'font_color': '#64748B',
            'bg_color': '#F8FAFC', 'border': 1, 'border_color': '#CBD5E1',
        })
        meta_value_fmt = workbook.add_format({
            'font_size': 9, 'font_color': '#0F172A',
            'bg_color': '#F8FAFC', 'border': 1, 'border_color': '#CBD5E1',
        })
        summary_fmt = workbook.add_format({'valign': 'top', 'text_wrap': True, 'font_size': 10, 'font_color': '#1E293B'})
        section_fmt = workbook.add_format({
            'bold': True, 'font_size': 11, 'font_color': '#1E40AF',
            'bottom': 1, 'bottom_color': '#CBD5E1',
        })
        tlp_fmt = workbook.add_format({
            'bold': True, 'font_size': 9, 'font_color': '#D97706',
            'align': 'right', 'valign': 'vcenter',
        })

        ws.merge_range('A1:B1', "ThreatDeflect — Resumo Executivo", title_fmt)
        ws.set_row(0, 30)

        total_targets = len(self.ip_results) + len(self.url_results) + len(self.file_results) + len(self.repo_results)
        analysis_type = self._analysis_type()
        meta = [
            ("Classificação:", "TLP:AMBER — Uso interno autorizado"),
            ("Data/Hora:", self.generation_time),
            ("Tipo de Análise:", analysis_type),
            ("Alvos Analisados:", str(total_targets)),
        ]
        row = 2
        for label, value in meta:
            ws.write(row, 0, label, meta_label_fmt)
            ws.write(row, 1, value, meta_value_fmt)
            row += 1

        row += 1
        ws.merge_range(f'A{row + 1}:B{row + 1}', "Análise de Riscos", section_fmt)
        ws.set_row(row, 22)
        row += 1

        num_lines = self.executive_summary.count('\n') + 15
        ws.set_row(row, max(num_lines * 12, 200))
        ws.merge_range(f'A{row + 1}:B{row + 1}', self.executive_summary, summary_fmt)

    @staticmethod
    def _write_link(ws: Any, cell: str, url: str, cell_format: Format, text: Optional[str] = None) -> None:
        if excel_link_fits(url) and getattr(ws, 'hlink_count', 0) < EXCEL_URLS_PER_SHEET:
            if ws.write_url(cell, url, cell_format, text) == 0:
                return
        ws.write(cell, url if text is None else text, cell_format)

    @staticmethod
    def _write_repo_cell(ws: Any, cell: str, repo_url: str, formats: Dict[str, Format]) -> None:
        if repo_url.startswith(("http://", "https://")):
            ReportGenerator._write_link(ws, cell, repo_url, formats['url'], repo_url)
        else:
            ws.write(cell, repo_url, formats['cell'])

    @staticmethod
    def _severity_format(severity: str, formats: Dict[str, Format]) -> Format:
        return {
            'CRITICAL': formats['score_crit'], 'HIGH': formats['score_high'], 'MEDIUM': formats['score_med'],
        }.get(severity, formats['cell'])

    def _write_repo_summary_sheet(self, workbook: Workbook, formats: Dict[str, Format]) -> None:
        ws = workbook.add_worksheet("Repo - Resumo")
        headers = [
            "Repositório", "Risco", "CRITICAL", "HIGH", "MEDIUM", "LOW", "Em revisão",
            "Arquivos analisados", "Arquivos ignorados", "Observações",
        ]
        ws.write_row('A1', headers, formats['header'])
        ws.set_column('A:A', 60); ws.set_column('B:B', 12); ws.set_column('C:I', 13); ws.set_column('J:J', 80)
        ws.freeze_panes(1, 0)

        for row_num, res in enumerate(self.repo_results, 2):
            score = res.get('risk_score', 0)
            score_format = self._severity_format(risk_band(score), formats)
            findings = res.get('findings', [])
            stats = res.get('stats', {}) or {}
            self._write_repo_cell(ws, f'A{row_num}', res.get('url', ''), formats)
            if repo_failure(res):
                ws.write(f'B{row_num}', NOT_ANALYSED_LABEL, formats['cell'])
                ws.write_row(f'C{row_num}', ["-"] * 5, formats['cell'])
            else:
                ws.write(f'B{row_num}', f"{score}/100", score_format)
                for column, level in zip("CDEF", ("CRITICAL", "HIGH", "MEDIUM", "LOW")):
                    ws.write(f'{column}{row_num}', sum(1 for f in findings if f.get('severity') == level), formats['cell'])
                ws.write(f'G{row_num}', len(res.get('review', [])), formats['cell'])
            ws.write(f'H{row_num}', stats.get('files_inspected', ''), formats['cell'])
            ws.write(f'I{row_num}', stats.get('files_ignored', ''), formats['cell'])
            ws.write(f'J{row_num}', "\n".join(repo_notes(res)), formats['wrap'])

    def _write_repo_findings_sheet(self, workbook: Workbook, formats: Dict[str, Format]) -> None:
        ws = workbook.add_worksheet("Repo - Achados")
        headers = [
            "Repositório", "Severidade", "Confiança", "Tipo do Achado", "Arquivo", "Linha",
            "Evidência (mascarada)", "Descrição", "Ocorrências", "Fingerprint",
        ]
        ws.write_row('A1', headers, formats['header'])
        ws.set_column('A:A', 45); ws.set_column('B:C', 12); ws.set_column('D:D', 28); ws.set_column('E:E', 50)
        ws.set_column('F:F', 8); ws.set_column('G:G', 45); ws.set_column('H:H', 55); ws.set_column('I:I', 30)
        ws.set_column('J:J', 20)
        ws.freeze_panes(1, 0)

        row_num = 2
        for res in self.repo_results:
            repo_url = res.get('url', '')
            if not res.get('findings'):
                self._write_repo_cell(ws, f'A{row_num}', repo_url, formats)
                failure = repo_failure(res)
                outcome = [NOT_ANALYSED_LABEL, "-", "-", "-", "-", "-", failure, "-", "-"] if failure else ["Nenhum achado"] + ["-"] * 8
                ws.write_row(f'B{row_num}', outcome, formats['cell'])
                row_num += 1
                continue

            for finding in res.get('findings', []):
                severity = finding.get('severity', 'N/A')
                confidence = finding.get('confidence')
                locations = finding.get('locations') or []
                self._write_repo_cell(ws, f'A{row_num}', repo_url, formats)
                ws.write(f'B{row_num}', severity, self._severity_format(severity, formats))
                ws.write(f'C{row_num}', f"{confidence:.0%}" if isinstance(confidence, (int, float)) else "-", formats['cell'])
                ws.write(f'D{row_num}', finding.get('type'), formats['wrap'])
                ws.write(f'E{row_num}', finding.get('file'), formats['wrap'])
                ws.write(f'F{row_num}', finding.get('line') or "-", formats['cell'])
                ws.write(f'G{row_num}', finding.get('evidence') or "-", formats['wrap'])
                ws.write(f'H{row_num}', finding.get('description'), formats['wrap'])
                ws.write(f'I{row_num}', "\n".join(locations) if locations else "1", formats['wrap'])
                ws.write(f'J{row_num}', finding.get('fingerprint') or "-", formats['cell'])
                row_num += 1
        ws.autofilter(0, 0, max(row_num - 2, 1), len(headers) - 1)

    def _write_repo_review_sheet(self, workbook: Workbook, formats: Dict[str, Format]) -> None:
        items = [(res.get('url', ''), item) for res in self.repo_results for item in res.get('review', [])]
        if not items:
            return
        ws = workbook.add_worksheet("Repo - Revisão")
        headers = ["Repositório", "Confiança", "Tipo", "Arquivo", "Linha", "Evidência (mascarada)", "Motivo", "Fingerprint"]
        ws.write_row('A1', headers, formats['header'])
        ws.set_column('A:A', 45); ws.set_column('B:B', 12); ws.set_column('C:C', 28); ws.set_column('D:D', 50)
        ws.set_column('E:E', 8); ws.set_column('F:F', 45); ws.set_column('G:G', 40); ws.set_column('H:H', 20)
        ws.freeze_panes(1, 0)
        for row_num, (repo_url, item) in enumerate(items, 2):
            confidence = item.get('confidence')
            self._write_repo_cell(ws, f'A{row_num}', repo_url, formats)
            ws.write(f'B{row_num}', f"{confidence:.0%}" if isinstance(confidence, (int, float)) else "-", formats['cell'])
            ws.write(f'C{row_num}', item.get('type'), formats['wrap'])
            ws.write(f'D{row_num}', item.get('file'), formats['wrap'])
            ws.write(f'E{row_num}', item.get('line') or "-", formats['cell'])
            ws.write(f'F{row_num}', item.get('evidence') or "-", formats['wrap'])
            ws.write(f'G{row_num}', item.get('reason') or "-", formats['wrap'])
            ws.write(f'H{row_num}', item.get('fingerprint') or "-", formats['cell'])
        ws.autofilter(0, 0, len(items), len(headers) - 1)

    def _write_repo_dependencies_sheet(self, workbook: Workbook, formats: Dict[str, Format]) -> None:
        ws = workbook.add_worksheet("Repo - Dependências")
        headers = ["Repositório URL", "Arquivo de Dependência", "Pacote", "Versão"]
        ws.write_row('A1', headers, formats['header'])
        ws.set_column('A:A', 60); ws.set_column('B:B', 30); ws.set_column('C:C', 40); ws.set_column('D:D', 20)

        row_num = 2; has_deps = False
        for res in self.repo_results:
            if res.get('dependencies'):
                has_deps = True
                repo_url = res.get('url')
                for file, packages in res.get('dependencies', {}).items():
                    for package in packages:
                        self._write_repo_cell(ws, f'A{row_num}', repo_url or '', formats)
                        ws.write(f'B{row_num}', file, formats['cell'])
                        if isinstance(package, dict):
                            ws.write(f'C{row_num}', package.get('name', ''), formats['wrap'])
                            ws.write(f'D{row_num}', package.get('version', ''), formats['wrap'])
                        else:
                            ws.write(f'C{row_num}', str(package), formats['wrap'])
                            ws.write(f'D{row_num}', '', formats['wrap'])
                        row_num += 1
        if not has_deps:
            ws.write('A2', "Nenhuma dependência encontrada nos repositórios analisados.", formats['cell'])

    def _write_repo_iocs_sheet(self, workbook: Workbook, formats: Dict[str, Format]) -> None:
        """Escreve os IOCs extraídos dos repositórios em uma planilha."""
        ws = workbook.add_worksheet("Repo - IOCs Extraídos")
        headers = ["Repositório URL", "IOC", "Arquivo de Origem", "Detecções VT"]
        ws.write_row('A1', headers, formats['header'])
        ws.set_column('A:A', 60); ws.set_column('B:B', 60); ws.set_column('C:C', 50); ws.set_column('D:D', 15)

        row_num = 2; has_iocs = False
        for res in self.repo_results:
            if res.get('extracted_iocs'):
                has_iocs = True
                repo_url = res.get('url')
                for ioc in res.get('extracted_iocs', []):
                    ioc_string = ioc.get('ioc')
                    vt_malicious = as_count(safe_get(ioc, 'reputation.virustotal.data.attributes.last_analysis_stats.malicious'))
                    vt_missing = NOT_FOUND_LABEL if unknown_to_virustotal(ioc.get('reputation')) else "N/A"
                    vt_malicious_count = vt_malicious if vt_malicious is not None else vt_missing
                    
                    score_format = formats['cell']
                    if vt_malicious is not None and vt_malicious > 0:
                        score_format = formats['score_high']

                    self._write_repo_cell(ws, f'A{row_num}', repo_url or '', formats)

                    if warning_type := self.spoofing_warnings.get(ioc_string):
                        text_to_write = f"⚠️ ALERTA ({warning_type}): {defang_ioc(ioc_string)}"
                        ws.write(f'B{row_num}', text_to_write, formats['punycode_warn'])
                    else:
                        ws.write(f'B{row_num}', defang_ioc(ioc_string), formats['wrap'])

                    ws.write(f'C{row_num}', ioc.get('source_file'), formats['wrap'])
                    ws.write(f'D{row_num}', vt_malicious_count, score_format)
                    row_num += 1
        if not has_iocs:
            ws.write('A2', "Nenhum IOC extraído dos repositórios analisados.", formats['cell'])

    def _write_ip_sheet(self, workbook: Workbook, formats: Dict[str, Format]) -> None:
        """Escreve os resultados da análise de IP em uma nova planilha."""
        ws = workbook.add_worksheet("Relatório de IPs")
        headers = ["IP", "VT Link", "AbuseIPDB Link", "VT Detecções", "AbuseIPDB Score", "País", "Provedor", "Shodan Portas", "Shodan Organização", "Shodan Hostnames", "Shodan CVEs"]
        ws.write_row('A1', headers, formats['header'])
        ws.set_column('A:A', 20); ws.set_column('B:C', 50); ws.set_column('D:F', 15); ws.set_column('G:G', 30); ws.set_column('H:H', 20); ws.set_column('I:K', 35)

        for row_num, (ip, results) in enumerate(self.ip_results.items(), 2):
            ws.write(f'A{row_num}', defang_ioc(ip), formats['cell'])
            self._write_link(ws, f'B{row_num}', f'https://www.virustotal.com/gui/ip-address/{ip}', formats['cell'])
            self._write_link(ws, f'C{row_num}', f'https://www.abuseipdb.com/check/{ip}', formats['cell'])
            
            vt_malicious = as_count(safe_get(results, 'virustotal.data.attributes.last_analysis_stats.malicious'))
            vt_missing = NOT_FOUND_LABEL if unknown_to_virustotal(results) else "Falha"
            ws.write(f'D{row_num}', vt_malicious if vt_malicious is not None else vt_missing, formats['score_high'] if vt_malicious and vt_malicious > 0 else formats['cell'])
            ws.write(f'G{row_num}', cell_value(safe_get(results, 'virustotal.data.attributes.as_owner', 'N/A')), formats['cell'])
            
            abuse_score = as_count(safe_get(results, 'abuseipdb.data.abuseConfidenceScore'))
            score_format = formats['score_high'] if abuse_score and abuse_score >= 90 else (formats['score_med'] if abuse_score and abuse_score >= 50 else formats['cell'])
            ws.write(f'E{row_num}', abuse_score if abuse_score is not None else "Falha", score_format)
            ws.write(f'F{row_num}', cell_value(safe_get(results, 'abuseipdb.data.countryCode', 'N/A')), formats['cell'])

            if shodan := results.get('shodan'):
                if not isinstance(shodan, dict): ws.write_row(f'H{row_num}', ['Falha'] * 4, formats['cell'])
                elif shodan.get('error') == 'Not Found': ws.write_row(f'H{row_num}', ['Não encontrado'] * 4, formats['cell'])
                elif shodan.get('error'): ws.write_row(f'H{row_num}', ['Falha'] * 4, formats['cell'])
                else:
                    ws.write(f'H{row_num}', ", ".join(map(str, as_items(shodan.get('ports')))), formats['wrap'])
                    ws.write(f'I{row_num}', cell_value(shodan.get('org', 'N/A')), formats['wrap'])
                    ws.write(f'J{row_num}', ", ".join(defang_ioc(str(h)) for h in as_items(shodan.get('hostnames'))), formats['wrap'])
                    ws.write(f'K{row_num}', ", ".join(map(str, as_items(shodan.get('vulns')))) or "Nenhuma", formats['wrap'])

    def _write_url_sheet(self, workbook: Workbook, formats: Dict[str, Format]) -> None:
        """Escreve os resultados da análise de URL em uma nova planilha."""
        ws = workbook.add_worksheet("Relatório de URLs")
        headers = ["URL", "VT Link", "VT Detecções", "URLHaus Status", "URLHaus Tags"]
        ws.write_row('A1', headers, formats['header'])
        ws.set_column('A:A', 60); ws.set_column('B:B', 65); ws.set_column('C:E', 25)

        for row_num, (url, results) in enumerate(self.url_results.items(), 2):
            
            vt_id = safe_get(results, 'virustotal.data.id')
            if not isinstance(vt_id, str):
                vt_id = None

            if vt_id and vt_id.startswith('u-'):
                parts = vt_id.split('-')
                if len(parts) > 1:
                    vt_id = parts[1] 

            if vt_id:
                vt_link = f"https://www.virustotal.com/gui/url/{vt_id}"
            else:
                try:
                    encoded_url = quote(url, safe='')
                    vt_link = f"https://www.virustotal.com/gui/search/{encoded_url}"
                except Exception:
                    vt_link = f"https://www.virustotal.com/gui/domain/{url}"

            vt_malicious = as_count(safe_get(results, 'virustotal.data.attributes.last_analysis_stats.malicious'))

            
            if warning_type := self.spoofing_warnings.get(url):
                text_to_write = f"⚠️ ALERTA ({warning_type}): {defang_ioc(url)}"
                ws.write(f'A{row_num}', text_to_write, formats['punycode_warn'])
            else:
                ws.write(f'A{row_num}', defang_ioc(url), formats['wrap'])
            
            self._write_link(ws, f'B{row_num}', vt_link, formats['cell'])
            
            if vt_malicious is not None:
                style = formats['score_high'] if vt_malicious > 0 else formats['cell']
                ws.write(f'C{row_num}', vt_malicious, style)
            else:
                ws.write(f'C{row_num}', NOT_FOUND_LABEL if unknown_to_virustotal(results) else "Falha", formats['cell'])
            
            uh = results.get('urlhaus')
            if uh and not isinstance(uh, dict):
                ws.write_row(f'D{row_num}', ['Falha', 'N/A'], formats['cell'])
            elif uh:
                status = uh.get('url_status', 'N/A')
                if uh.get('query_status') == 'ok':
                    ws.write(f'D{row_num}', cell_value(status), formats['score_high'] if status == 'online' else formats['cell'])
                    ws.write(f'E{row_num}', ", ".join(map(str, as_items(uh.get('tags')))) or "N/A", formats['cell'])
                elif uh.get('query_status') == 'no_results': 
                    ws.write_row(f'D{row_num}', ['Não encontrado', 'N/A'], formats['cell'])
                else: 
                    ws.write_row(f'D{row_num}', ['Falha', 'N/A'], formats['cell'])

    def _write_file_sheet(self, workbook: Workbook, formats: Dict[str, Format]) -> None:
        """Escreve os resultados da análise de arquivo em uma nova planilha."""
        ws = workbook.add_worksheet("Relatório de Arquivos")
        headers = ["Arquivo Original", "SHA256", "VT Link", "VT Detecções", "MB Nome da Ameaça", "Tipo (TrID)", "Tamanho (Bytes)"]
        ws.write_row('A1', headers, formats['header'])
        ws.set_column('A:A', 30); ws.set_column('B:B', 65); ws.set_column('C:C', 65); ws.set_column('D:G', 20)
        
        for row_num, (f_hash, results) in enumerate(self.file_results.items(), 2):
            ws.write(f'A{row_num}', cell_value(results.get('filename', 'N/A')), formats['cell'])
            ws.write(f'B{row_num}', f_hash, formats['cell'])
            self._write_link(ws, f'C{row_num}', f'https://www.virustotal.com/gui/file/{f_hash}', formats['cell'])
            
            vt_malicious = as_count(safe_get(results, 'virustotal.data.attributes.last_analysis_stats.malicious'))
            if unknown_to_virustotal(results):
                ws.write(f'D{row_num}', NOT_FOUND_LABEL, formats['cell'])
                ws.write_row(f'F{row_num}', ['N/A'] * 2, formats['cell'])
            elif vt_malicious is not None:
                ws.write(f'D{row_num}', vt_malicious, formats['score_high'] if vt_malicious > 0 else formats['cell'])
                ws.write(f'F{row_num}', cell_value(safe_get(results, 'virustotal.data.attributes.trid.0.file_type', 'N/A')), formats['wrap'])
                ws.write(f'G{row_num}', cell_value(safe_get(results, 'virustotal.data.attributes.size', 'N/A')), formats['wrap'])
            else:
                ws.write(f'D{row_num}', 'Falha', formats['cell'])
                ws.write_row(f'F{row_num}', ['N/A'] * 2, formats['cell'])

            mb_status = safe_get(results, 'malwarebazaar.query_status')
            if mb_status == 'ok':
                threat_name = cell_value(safe_get(results, 'malwarebazaar.data.0.signature'))
                ws.write(f'E{row_num}', threat_name, formats['score_high'] if threat_name else formats['cell'])
            elif mb_status == 'hash_not_found': ws.write(f'E{row_num}', 'Não encontrado', formats['cell'])
            else: ws.write(f'E{row_num}', 'Falha', formats['cell'])

    def generate_excel(self, filepath: str) -> None:
        """Gera um relatório Excel completo com múltiplas planilhas."""
        try:
            with xlsxwriter.Workbook(filepath, {"strings_to_formulas": False, "strings_to_urls": False}) as workbook:
                formats = self._setup_excel_formats(workbook)
                
                if self.executive_summary:
                    self._write_executive_summary_sheet(workbook, formats)
                
                self._write_security_warnings_sheet(workbook, formats)

                if self.repo_results:
                    self._write_repo_summary_sheet(workbook, formats)
                    self._write_repo_findings_sheet(workbook, formats)
                    self._write_repo_review_sheet(workbook, formats)
                    self._write_repo_dependencies_sheet(workbook, formats)
                    self._write_repo_iocs_sheet(workbook, formats)
                
                if self.ip_results: self._write_ip_sheet(workbook, formats)
                if self.url_results: self._write_url_sheet(workbook, formats)
                if self.file_results: self._write_file_sheet(workbook, formats)
        except Exception as e:
            logging.error(f"Falha ao escrever o arquivo XLSX: {e}", exc_info=True)
            raise

    def _draw_footer(self, canvas: Any, doc: Any) -> None:
        canvas.saveState()
        y_line = 0.7 * inch
        canvas.setStrokeColor(HexColor('#CBD5E1'))
        canvas.setLineWidth(0.5)
        canvas.line(doc.leftMargin, y_line, doc.width + doc.leftMargin, y_line)

        canvas.setFont('Helvetica-Bold', 7)
        canvas.setFillColor(HexColor('#0F172A'))
        canvas.drawString(doc.leftMargin, 0.52 * inch, "ThreatDeflect")
        canvas.setFont('Helvetica', 7)
        canvas.setFillColor(HexColor('#64748B'))
        canvas.drawString(doc.leftMargin + 65, 0.52 * inch, "| CONFIDENCIAL | Uso interno autorizado")
        canvas.drawRightString(doc.width + doc.leftMargin, 0.52 * inch, f"Pág. {canvas.getPageNumber()}")
        canvas.setFont('Helvetica', 6)
        canvas.drawString(doc.leftMargin, 0.38 * inch, f"Gerado em {self.generation_time} | Este documento contém informações sensíveis de segurança.")
        canvas.restoreState()

    SEVERITY_COLORS: Dict[str, HexColor] = {
        'CRITICAL': HexColor('#B91C1C'),
        'HIGH': HexColor('#D97706'),
        'MEDIUM': HexColor('#2563EB'),
        'LOW': HexColor('#6B7280'),
    }
    COLOR_HEADER_BG = HexColor('#0F172A')
    COLOR_ACCENT = HexColor('#1E40AF')
    COLOR_LIGHT_BG = HexColor('#F8FAFC')
    COLOR_BORDER = HexColor('#CBD5E1')

    def _setup_pdf_styles(self) -> Tuple[str, str, Dict[str, ParagraphStyle]]:
        font_name = PDF_FONT
        font_name_bold = PDF_FONT_BOLD
        try:
            pdfmetrics.registerFont(TTFont(font_name, resource_path('DejaVuSans.ttf')))
            pdfmetrics.registerFont(TTFont(font_name_bold, resource_path('DejaVuSans-Bold.ttf')))
            pdfmetrics.registerFontFamily(font_name, normal=font_name, bold=font_name_bold)
        except Exception:
            logging.error("FALHA CRÍTICA: Fontes DejaVuSans não encontradas.")
            font_name, font_name_bold = 'Helvetica', 'Helvetica-Bold'

        styles = getSampleStyleSheet()
        styles['Normal'].fontName = font_name
        styles['Normal'].fontSize = 9
        styles['Normal'].leading = 13
        styles['BodyText'].fontName = font_name
        styles['h1'].fontName = font_name_bold
        styles['h1'].fontSize = 16
        styles['h1'].textColor = self.COLOR_HEADER_BG
        styles['h1'].spaceAfter = 6
        styles['h2'].fontName = font_name_bold
        styles['h2'].fontSize = 13
        styles['h2'].textColor = self.COLOR_ACCENT
        styles['h2'].spaceBefore = 12
        styles['h2'].spaceAfter = 4
        styles['h3'].fontName = font_name_bold
        styles['h3'].fontSize = 11
        styles['h3'].textColor = self.COLOR_HEADER_BG
        styles['h3'].spaceBefore = 8
        styles['h3'].spaceAfter = 3

        styles.add(ParagraphStyle(name='Justify', parent=styles['Normal'], alignment=TA_JUSTIFY, fontSize=9, leading=13))
        styles.add(ParagraphStyle(name='TableCell', parent=styles['Normal'], fontSize=8, leading=10))
        styles.add(ParagraphStyle(name='TableCellBold', fontName=font_name_bold, fontSize=8, leading=10, textColor=colors.white))
        styles.add(ParagraphStyle(name='MetaLabel', fontName=font_name_bold, fontSize=8, leading=10, textColor=HexColor('#64748B')))
        styles.add(ParagraphStyle(name='MetaValue', fontName=font_name, fontSize=8, leading=10, textColor=self.COLOR_HEADER_BG))
        styles.add(ParagraphStyle(name='TLP', fontName=font_name_bold, fontSize=8, leading=10, textColor=HexColor('#D97706'), alignment=TA_RIGHT))
        styles.add(ParagraphStyle(name='SeverityCritical', fontName=font_name_bold, fontSize=8, leading=10, textColor=self.SEVERITY_COLORS['CRITICAL']))
        styles.add(ParagraphStyle(name='SeverityHigh', fontName=font_name_bold, fontSize=8, leading=10, textColor=self.SEVERITY_COLORS['HIGH']))
        styles.add(ParagraphStyle(name='SeverityMedium', fontName=font_name_bold, fontSize=8, leading=10, textColor=self.SEVERITY_COLORS['MEDIUM']))
        styles.add(ParagraphStyle(name='SeverityLow', fontName=font_name_bold, fontSize=8, leading=10, textColor=self.SEVERITY_COLORS['LOW']))

        return font_name, font_name_bold, styles

    def _severity_cell_style(self, text: str, styles: Dict) -> Paragraph:
        upper = text.strip().upper()
        style_name = {
            'CRITICAL': 'SeverityCritical', 'HIGH': 'SeverityHigh',
            'MEDIUM': 'SeverityMedium', 'LOW': 'SeverityLow',
        }.get(upper)
        if style_name:
            return Paragraph(f"<b>{xml_escape(text.strip())}</b>", styles[style_name])
        return Paragraph(xml_escape(text.strip()), styles['TableCell'])

    def _build_ai_summary_story(self, summary_text: str, styles: Dict) -> List:
        story = []
        if not summary_text or summary_text.strip().lower().startswith(("erro:", "falha:", "não foi possível")):
            error_style = ParagraphStyle(name='ErrorStyle', parent=styles['Normal'], textColor=colors.red)
            story.append(Paragraph(xml_escape(summary_text or "A IA não retornou uma resposta."), error_style))
            return story

        lines = summary_text.split('\n')
        i = 0
        while i < len(lines):
            line = lines[i].strip()
            if line.startswith('|') and line.endswith('|'):
                table_data, table_lines = [], []
                while i < len(lines) and lines[i].strip().startswith('|'):
                    table_lines.append(lines[i].strip())
                    i += 1
                content_lines = [t_line for t_line in table_lines if not re.match(r'^[|: -]+$', t_line)]
                if max((t_line.strip('|').count('|') + 1 for t_line in content_lines), default=0) > PDF_SUMMARY_TABLE_MAX_COLUMNS:
                    for t_line in content_lines:
                        story.append(Paragraph(inline_markup(t_line.strip('|').strip()), styles['Justify']))
                    story.append(Spacer(1, 0.15 * inch))
                    continue
                for idx, t_line in enumerate(table_lines):
                    if re.match(r'^[|: -]+$', t_line):
                        continue
                    if idx == 0:
                        cells = [Paragraph(inline_markup(shorten_middle(cell.strip(), PDF_CELL_LIMIT)), styles['TableCellBold']) for cell in t_line.strip('|').split('|')]
                    else:
                        cells = []
                        for cell in t_line.strip('|').split('|'):
                            cell_text = inline_markup(shorten_middle(cell.strip(), PDF_CELL_LIMIT))
                            if cell.strip().upper() in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'):
                                cells.append(self._severity_cell_style(cell, styles))
                            else:
                                cells.append(Paragraph(cell_text, styles['TableCell']))
                    table_data.append(cells)
                if table_data:
                    pdf_table = Table(table_data, hAlign='LEFT', repeatRows=1, splitInRow=1)
                    table_style = TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), self.COLOR_HEADER_BG),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                        ('GRID', (0, 0), (-1, -1), 0.5, self.COLOR_BORDER),
                        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, self.COLOR_LIGHT_BG]),
                        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                        ('TOPPADDING', (0, 0), (-1, -1), 4),
                        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
                        ('LEFTPADDING', (0, 0), (-1, -1), 6),
                    ])
                    pdf_table.setStyle(table_style)
                    story.append(pdf_table)
                    story.append(Spacer(1, 0.15 * inch))
                continue

            heading = re.match(r'^(#{1,6})\s+(.*)$', line)
            bullet = re.match(r'^[-*•]\s+(.*)$', line)
            numbered = re.match(r'^(\d{1,3})[.)]\s+(.*)$', line)
            if heading:
                level = min(len(heading.group(1)), 3)
                story.append(Paragraph(inline_markup(heading.group(2).strip()), styles[f'h{level}']))
            elif re.match(r'^(-{3,}|\*{3,}|_{3,})$', line):
                story.append(HRFlowable(width="100%", thickness=0.5, color=self.COLOR_BORDER, spaceBefore=4, spaceAfter=4))
            elif bullet:
                p_text = f"&nbsp;&nbsp;•&nbsp;&nbsp;{inline_markup(bullet.group(1))}"
                story.append(Paragraph(p_text, styles['Justify']))
            elif numbered:
                p_text = f"&nbsp;&nbsp;{numbered.group(1)}.&nbsp;&nbsp;{inline_markup(numbered.group(2))}"
                story.append(Paragraph(p_text, styles['Justify']))
            elif line:
                story.append(Paragraph(inline_markup(line), styles['Justify']))
            else:
                story.append(Spacer(1, 0.08 * inch))
            i += 1
        return story

    def _build_ioc_tables_story(self, styles: Dict, font_name_bold: str) -> List:
        """Constrói as tabelas detalhadas de IOCs para o relatório PDF."""
        story = []
        style = TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.navy), ('TEXTCOLOR',(0,0),(-1,0), colors.white),
            ('ALIGN', (0,0), (-1,-1), 'LEFT'), ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('FONTNAME', (0,0), (-1,0), font_name_bold), ('FONTSIZE', (0,0), (-1,0), 9),
            ('BOTTOMPADDING', (0,0), (-1,0), 10), ('BACKGROUND', (0,1), (-1,-1), colors.whitesmoke),
            ('GRID', (0,0), (-1,-1), 1, colors.lightgrey), ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.whitesmoke, (0.9,0.9,0.9)])
        ])

        if self.ip_results:
            story.extend([Paragraph("<b>IPs Analisados</b>", styles['h3']), Spacer(1, 0.1*inch)])
            header = [Paragraph(h, styles['TableCellBold']) for h in ['IP', 'VT Det.', 'Abuse Score', 'País', 'Provedor']]
            data = [header] + [[
                Paragraph(pdf_text(defang_ioc(ip)), styles['TableCell']),
                Paragraph(pdf_text(pdf_detections(res)), styles['TableCell']),
                Paragraph(pdf_text(safe_get(res, 'abuseipdb.data.abuseConfidenceScore', 'N/A')), styles['TableCell']),
                Paragraph(pdf_text(safe_get(res, 'abuseipdb.data.countryCode', 'N/A')), styles['TableCell']),
                Paragraph(pdf_text(safe_get(res, 'virustotal.data.attributes.as_owner', 'N/A')), styles['TableCell'])
            ] for ip, res in self.ip_results.items()]
            table = Table(data, colWidths=[1.2*inch, 0.9*inch, 0.8*inch, 0.5*inch, 2.7*inch], hAlign='LEFT', splitInRow=1); table.setStyle(style)
            story.extend([table, Spacer(1, 0.2*inch)])

        if self.url_results:
            story.extend([Paragraph("<b>URLs Analisadas</b>", styles['h3']), Spacer(1, 0.1*inch)])
            header = [Paragraph(h, styles['TableCellBold']) for h in ['URL', 'VT Det.', 'URLHaus']]
            data = [header]
            for url, res in self.url_results.items():
                url_text = defang_ioc(url)
                if warning_type := self.spoofing_warnings.get(url):
                    url_text = f"⚠️ ({warning_type}) {url_text}"
                
                row = [
                    Paragraph(pdf_text(url_text), styles['TableCell']),
                    Paragraph(pdf_text(pdf_detections(res)), styles['TableCell']),
                    Paragraph(pdf_text(safe_get(res, 'urlhaus.url_status', 'N/A')), styles['TableCell'])
                ]
                data.append(row)
            
            table = Table(data, colWidths=[5.2*inch, 0.9*inch, 0.9*inch], hAlign='LEFT', splitInRow=1); table.setStyle(style)
            story.extend([table, Spacer(1, 0.2*inch)])

        if self.file_results:
            story.extend([Paragraph("<b>Arquivos Analisados</b>", styles['h3']), Spacer(1, 0.1*inch)])
            header = [Paragraph(h, styles['TableCellBold']) for h in ['Arquivo', 'SHA256', 'VT Det.', 'Ameaça (MB)']]
            data = [header] + [[
                Paragraph(pdf_text(defang_ioc(res.get('filename', 'N/A'))), styles['TableCell']),
                Paragraph(pdf_text(f'{f_hash[:20]}...'), styles['TableCell']),
                Paragraph(pdf_text(pdf_detections(res)), styles['TableCell']),
                Paragraph(pdf_text(safe_get(res, 'malwarebazaar.data.0.signature', 'N/A')), styles['TableCell'])
            ] for f_hash, res in self.file_results.items()]
            table = Table(data, colWidths=[2.3*inch, 2.3*inch, 0.9*inch, 1.5*inch], hAlign='LEFT', splitInRow=1); table.setStyle(style)
            story.extend([table, Spacer(1, 0.2*inch)])
        
        return story

    def _build_security_warnings_story(self, styles: Dict) -> List:
        """Constrói uma seção de aviso de segurança para o PDF se URLs suspeitas forem encontradas."""
        if not self.spoofing_warnings:
            return []

        story = [
            PageBreak(),
            Paragraph("⚠️ Avisos de Segurança Importantes", styles['h2']),
            Spacer(1, 0.2 * inch),
        ]

        if any(v == "Punycode/Cyrillic" for v in self.spoofing_warnings.values()):
            story.extend([
                Paragraph("<b>Risco Potencial de Ataque de Homograph (Punycode/Cirílico)</b>", styles['h3']),
                Paragraph("As URLs abaixo usam caracteres não-padrão (cirílicos) ou Punycode ('xn--'). Esta é uma técnica comum para criar URLs maliciosas que se parecem com domínios legítimos.", styles['Justify']),
                Spacer(1, 0.1 * inch)
            ])

        if any(v == "RTLO" for v in self.spoofing_warnings.values()):
            story.extend([
                Paragraph("<b>Risco Potencial de Ofuscação com Right-to-Left Override (RTLO)</b>", styles['h3']),
                Paragraph("As URLs/nomes de arquivo abaixo usam o caractere de controle Unicode RTLO (U+202E), que inverte o texto para mascarar a extensão real de um arquivo (ex: 'fatura_exe.jpg' pode ser um '.exe').", styles['Justify']),
                Spacer(1, 0.1 * inch)
            ])
        
        for url, warning_type in self.spoofing_warnings.items():
            story.append(Paragraph(f"•&nbsp;&nbsp;<b>[{pdf_text(warning_type)}]</b>: {pdf_text(defang_ioc(url))}", styles['Normal']))
            
        story.append(Spacer(1, 0.3 * inch))
        return story

    def _build_pdf_header(self, styles: Dict) -> List:
        header_title_style = ParagraphStyle(
            'HeaderTitle_' + str(id(self)), fontName=styles['h1'].fontName,
            fontSize=14, textColor=colors.white, leading=18)
        header_tlp_style = ParagraphStyle(
            'HeaderTLP_' + str(id(self)), fontName=styles['h1'].fontName,
            fontSize=9, textColor=HexColor('#FCD34D'), alignment=TA_RIGHT, leading=12)
        header_data = [[
            Paragraph("<b>THREATDEFLECT</b>", header_title_style),
            Paragraph("TLP:AMBER", header_tlp_style),
        ]]
        header_table = Table(header_data, colWidths=['70%', '30%'])
        header_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), self.COLOR_HEADER_BG),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (0, 0), 12),
            ('RIGHTPADDING', (-1, -1), (-1, -1), 12),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]))
        return [header_table, Spacer(1, 0.15 * inch)]

    def _build_metadata_box(self, styles: Dict) -> List:
        total_targets = len(self.ip_results) + len(self.url_results) + len(self.file_results) + len(self.repo_results)
        analysis_type = self._analysis_type()

        finding_count = 0
        critical_count = 0
        for repo in self.repo_results:
            for f in repo.get('findings', []):
                if f.get('type') == SCAN_ERROR_TYPE:
                    continue
                finding_count += 1
                if f.get('severity') == 'CRITICAL':
                    critical_count += 1

        meta_items = [
            ("Data/Hora:", self.generation_time),
            ("Tipo de Análise:", analysis_type),
            ("Alvos Analisados:", str(total_targets)),
        ]
        if self.repo_results:
            meta_items.append(("Achados:", f"{finding_count} ({critical_count} críticos)"))
            failed_count = sum(1 for repo in self.repo_results if repo_failure(repo))
            if failed_count:
                meta_items.append(("Repositórios não analisados:", f"{failed_count} de {len(self.repo_results)}"))

        meta_data = []
        for label, value in meta_items:
            meta_data.append([
                Paragraph(label, styles['MetaLabel']),
                Paragraph(value, styles['MetaValue']),
            ])

        meta_table = Table(meta_data, colWidths=['30%', '70%'])
        meta_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), self.COLOR_LIGHT_BG),
            ('BOX', (0, 0), (-1, -1), 0.5, self.COLOR_BORDER),
            ('LEFTPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ]))
        return [meta_table, Spacer(1, 0.2 * inch)]

    def generate_pdf_summary(self, filepath: str, summary_text: str) -> None:
        try:
            doc = SimpleDocTemplate(filepath, topMargin=0.5 * inch, bottomMargin=0.8 * inch)
            _, font_name_bold, styles = self._setup_pdf_styles()

            story = []
            story.extend(self._build_pdf_header(styles))
            story.extend(self._build_metadata_box(styles))

            story.append(HRFlowable(width="100%", thickness=1, color=self.COLOR_ACCENT, spaceBefore=4, spaceAfter=8))
            story.extend(self._build_ai_summary_story(printable_text(summary_text or ""), styles))

            story.extend(self._build_security_warnings_story(styles))

            story.extend([PageBreak()])
            story.extend(self._build_pdf_header(styles))
            story.append(Paragraph("Relatório Detalhado de Indicadores", styles['h2']))
            story.append(Spacer(1, 0.1 * inch))

            story.extend(self._build_repo_table_story(styles, font_name_bold))
            story.extend(self._build_ioc_tables_story(styles, font_name_bold))

            doc.build(story, onFirstPage=self._draw_footer, onLaterPages=self._draw_footer)
        except Exception as e:
            logging.error(f"Falha ao gerar o relatório em PDF: {e}", exc_info=True)
            raise
            
    def _build_repo_table_story(self, styles: Dict, font_name_bold: str) -> List:
        story = []
        if not self.repo_results:
            return story

        story.extend([Paragraph("Achados de Segurança por Repositório", styles['h3']), Spacer(1, 0.1 * inch)])
        header = [Paragraph(h, styles['TableCellBold']) for h in ['Repositório', 'Risco', 'Severidade', 'Descrição', 'Arquivo']]

        table_data = [header]
        row_severity_colors = []

        for res in self.repo_results:
            repo_url = res.get('url', 'N/A')
            risk = res.get('risk_score', 0)
            risk_color = self.SEVERITY_COLORS[risk_band(risk)]
            failure = repo_failure(res)
            risk_text = "-" if failure else f"<font color='{risk_color.hexval()}'><b>{risk}/100</b></font>"
            findings_list = res.get('findings', [])

            if not findings_list:
                table_data.append([
                    Paragraph(pdf_text(defang_ioc(repo_url)), styles['TableCell']),
                    Paragraph(risk_text, styles['TableCell']),
                    Paragraph("-", styles['TableCell']),
                    Paragraph(f"{NOT_ANALYSED_LABEL}: {pdf_text(failure)}" if failure else "Nenhum achado", styles['TableCell']),
                    Paragraph("-", styles['TableCell']),
                ])
                row_severity_colors.append(None)
                continue

            for finding in findings_list:
                severity = finding.get('severity', 'N/A')
                sev_color = self.SEVERITY_COLORS.get(severity, HexColor('#000000'))
                sev_style = f"<font color='{sev_color.hexval()}'><b>{pdf_text(severity)}</b></font>"
                location = str(finding.get('file', 'N/A'))
                if finding.get('line'):
                    location = f"{location}:{finding['line']}"
                detail = f"<b>{pdf_text(finding.get('type', ''))}</b><br/>{pdf_text(finding.get('description', 'N/A'))}"
                if finding.get('evidence'):
                    detail += f"<br/><font size='7' color='#475569'>{pdf_text(finding['evidence'])}</font>"
                table_data.append([
                    Paragraph(pdf_text(defang_ioc(repo_url)), styles['TableCell']),
                    Paragraph(risk_text, styles['TableCell']),
                    Paragraph(sev_style, styles['TableCell']),
                    Paragraph(detail, styles['TableCell']),
                    Paragraph(f"<i>{pdf_text(location)}</i>", styles['TableCell']),
                ])
                row_severity_colors.append(severity)

        base_style = TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.COLOR_HEADER_BG),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('FONTNAME', (0, 0), (-1, 0), font_name_bold),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, self.COLOR_LIGHT_BG]),
            ('GRID', (0, 0), (-1, -1), 0.5, self.COLOR_BORDER),
        ])

        for row_idx, sev in enumerate(row_severity_colors):
            if sev == 'CRITICAL':
                base_style.add('BACKGROUND', (2, row_idx + 1), (2, row_idx + 1), HexColor('#FEF2F2'))

        table = Table(table_data, colWidths=[1.8 * inch, 0.6 * inch, 0.8 * inch, 2.5 * inch, 1.3 * inch], hAlign='LEFT', repeatRows=1, splitInRow=1)
        table.setStyle(base_style)
        story.extend([table, Spacer(1, 0.2 * inch)])
        story.extend(self._build_repo_notes_story(styles))

        return story

    def _build_repo_notes_story(self, styles: Dict) -> List:
        noted = [(res.get('url', 'N/A'), repo_notes(res)) for res in self.repo_results]
        noted = [(repo_url, notes) for repo_url, notes in noted if notes]
        if not noted:
            return []

        story: List = [Paragraph("Observações da Análise", styles['h3']), Spacer(1, 0.1 * inch)]
        for repo_url, notes in noted:
            story.append(Paragraph(f"<b>{pdf_text(defang_ioc(str(repo_url)))}</b>", styles['Normal']))
            story.extend(Paragraph(f"•&nbsp;&nbsp;{pdf_text(note)}", styles['Normal']) for note in notes)
            story.append(Spacer(1, 0.1 * inch))
        return story
