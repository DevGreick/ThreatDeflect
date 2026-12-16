import html
import secrets
from typing import Any, Dict, List, Optional, Sequence, Tuple

from PySide6.QtCore import QRectF, Qt, QTimer
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPaintEvent
from PySide6.QtWidgets import (
    QAbstractItemView, QGraphicsDropShadowEffect, QHBoxLayout, QHeaderView, QLabel, QPlainTextEdit,
    QStackedWidget, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from threatdeflect.core.repository_analyzer import AI_NOT_CONFIGURED_NOTE, AI_NOT_USED_NOTE
from threatdeflect.ui import theme
from threatdeflect.ui.translations import T

_RNG = secrets.SystemRandom()
SEVERITY_CHIPS: Tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
TOOLTIP_MAX_CHARS = 2000


def plain_tooltip(text: str) -> str:
    if not text:
        return ""
    if len(text) > TOOLTIP_MAX_CHARS:
        text = text[:TOOLTIP_MAX_CHARS] + "…"
    return "<qt>" + html.escape(text).replace("\n", "<br>") + "</qt>"


class GlitchTitle(QWidget):
    def __init__(self, text: str, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._text = text
        self._font = theme.display_font(17, spacing=4.0)
        self._shift = 0
        self._band = (0, 0)
        self._frames_left = 0
        metrics = QFontMetrics(self._font)
        self.setMinimumSize(metrics.horizontalAdvance(text) + 28, metrics.height() + 12)
        self.setAccessibleName(text)
        glow = QGraphicsDropShadowEffect(self)
        glow.setBlurRadius(22)
        glow.setOffset(0, 0)
        glow.setColor(QColor(0, 229, 255, 150))
        self.setGraphicsEffect(glow)
        self._idle = QTimer(self)
        self._idle.setSingleShot(True)
        self._idle.timeout.connect(self._start_burst)
        self._frames = QTimer(self)
        self._frames.setInterval(45)
        self._frames.timeout.connect(self._next_frame)
        self._idle.start(_RNG.randint(1200, 2400))

    def _schedule(self) -> None:
        self._idle.start(_RNG.randint(5000, 9500))

    def _start_burst(self) -> None:
        if not self.isVisible():
            self._schedule()
            return
        self._frames_left = _RNG.randint(4, 7)
        self._frames.start()

    def _next_frame(self) -> None:
        if self._frames_left <= 0:
            self._frames.stop()
            self._shift = 0
            self.update()
            self._schedule()
            return
        self._frames_left -= 1
        self._shift = _RNG.choice((-4, -3, -2, 2, 3, 4))
        height = max(self.height(), 6)
        self._band = (_RNG.randint(0, height // 2), _RNG.randint(3, max(height // 3, 4)))
        self.update()

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        painter.setFont(self._font)
        rect = QRectF(self.rect()).adjusted(10, 0, -10, 0)
        flags = int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        if self._shift:
            painter.setPen(QColor(255, 46, 99, 190))
            painter.drawText(rect.translated(-self._shift, 0), flags, self._text)
            painter.setPen(QColor(0, 229, 255, 190))
            painter.drawText(rect.translated(self._shift, 0), flags, self._text)
        painter.setPen(QColor(theme.TEXT))
        painter.drawText(rect, flags, self._text)
        if self._shift:
            top, band_height = self._band
            painter.setClipRect(0, top, self.width(), band_height)
            painter.fillRect(0, top, self.width(), band_height, QColor(theme.BG_WINDOW))
            painter.setPen(QColor(theme.CYAN))
            painter.drawText(rect.translated(self._shift * 2, 0), flags, self._text)
        painter.end()


class PulseDot(QWidget):
    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setFixedSize(14, 14)
        self._active = False
        self._phase = 0
        self._timer = QTimer(self)
        self._timer.setInterval(60)
        self._timer.timeout.connect(self._tick)

    @property
    def active(self) -> bool:
        return self._active

    def set_active(self, active: bool) -> None:
        self._active = active
        self._phase = 0
        if active:
            self._timer.start()
        else:
            self._timer.stop()
        self.update()

    def _tick(self) -> None:
        self._phase = (self._phase + 1) % 30
        self.update()

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        color = QColor(theme.CYAN if self._active else theme.MINT)
        halo = QColor(color)
        if self._active:
            halo.setAlpha(int(35 + 110 * abs(15 - self._phase) / 15))
        else:
            halo.setAlpha(45)
        painter.setBrush(halo)
        painter.drawEllipse(self.rect())
        painter.setBrush(color)
        painter.drawEllipse(self.rect().adjusted(4, 4, -4, -4))
        painter.end()


class ResultsPanel(QWidget):
    MAX_ROWS = 1000
    MAX_UNREAD_LINES = 5
    NOTES_MAX_HEIGHT = 96
    COLUMNS: Tuple[str, ...] = ("cli_col_severity", "cli_col_type", "cli_col_location", "cli_col_evidence", "col_confidence")

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)

        self._chips: Dict[str, QLabel] = {}
        self._chips_bar = QWidget()
        chips_layout = QHBoxLayout(self._chips_bar)
        chips_layout.setContentsMargins(0, 0, 0, 0)
        chips_layout.setSpacing(6)
        for key in (*SEVERITY_CHIPS, "REVIEW", "FILES"):
            chip = QLabel()
            chip.setProperty("chip", "true")
            chip.setProperty("severity", key)
            chip.setFont(theme.mono_font(9))
            self._chips[key] = chip
            chips_layout.addWidget(chip)
        chips_layout.addStretch()
        self._more = QLabel()
        self._more.setObjectName("mutedNote")
        self._more.setFont(theme.mono_font(9))
        chips_layout.addWidget(self._more)
        self._chips_bar.setVisible(False)

        self._unread: List[Tuple[str, str]] = []
        self._repositories: List[Dict[str, Any]] = []
        self._ai_available = False
        self._notice = QLabel()
        self._notice.setObjectName("warningNote")
        self._notice.setTextFormat(Qt.TextFormat.PlainText)
        self._notice.setWordWrap(True)
        self._notice.setFont(theme.mono_font(9))
        self._notice.setVisible(False)

        self._notes = QPlainTextEdit()
        self._notes.setObjectName("scanNotes")
        self._notes.setReadOnly(True)
        self._notes.setFont(theme.mono_font(9))
        self._notes.setMaximumHeight(self.NOTES_MAX_HEIGHT)
        self._notes.setVisible(False)

        self._table = QTableWidget(0, len(self.COLUMNS))
        self._table.setHorizontalHeaderLabels([T(key) for key in self.COLUMNS])
        self._table.verticalHeader().setVisible(False)
        self._table.verticalHeader().setDefaultSectionSize(28)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setAlternatingRowColors(True)
        self._table.setShowGrid(False)
        self._table.setWordWrap(False)
        self._table.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        header = self._table.horizontalHeader()
        header.setFont(theme.label_font(8))
        header.setHighlightSections(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        for column, width in ((0, 104), (1, 230), (2, 320), (4, 104)):
            self._table.setColumnWidth(column, width)

        self._empty = QLabel()
        self._empty.setObjectName("emptyState")
        self._empty.setTextFormat(Qt.TextFormat.PlainText)
        self._empty.setWordWrap(True)
        self._empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._empty.setFont(theme.display_font(11, spacing=3.0))

        self._stack = QStackedWidget()
        self._stack.addWidget(self._table)
        self._stack.addWidget(self._empty)
        layout.addWidget(self._chips_bar)
        layout.addWidget(self._notice)
        layout.addWidget(self._notes)
        layout.addWidget(self._stack, 1)

    @property
    def table(self) -> QTableWidget:
        return self._table

    @property
    def unread_repositories(self) -> List[Tuple[str, str]]:
        return list(self._unread)

    @property
    def notice_text(self) -> str:
        if self._stack.currentWidget() is self._empty:
            return self._empty.text()
        return self._notice.text()

    @property
    def notes_text(self) -> str:
        return self._notes.toPlainText()

    def chip_text(self, key: str) -> str:
        return self._chips[key].text()

    def clear_results(self) -> None:
        self._table.setRowCount(0)
        self._more.clear()
        self._unread = []
        self._repositories = []
        self._notice.clear()
        self._notice.setVisible(False)
        self._notes.clear()
        self._notes.setVisible(False)
        self._chips_bar.setVisible(False)
        self._stack.setCurrentWidget(self._table)

    def show_repo_results(self, results: Dict[str, Any], requested: Optional[Sequence[str]] = None) -> Tuple[int, int]:
        repositories: List[Dict[str, Any]] = results.get("repositories", []) or []
        self._repositories = repositories
        self._unread = unread_repositories(repositories, requested)
        rows: List[Tuple[str, Dict[str, Any]]] = [
            (str(repo.get("url", "")), finding)
            for repo in repositories
            for finding in repo.get("findings", []) or []
        ]
        rows.sort(key=lambda item: (
            theme.SEVERITY_RANK.get(str(item[1].get("severity", "")), 9),
            str(item[1].get("file", "")),
            _as_int(item[1].get("line")),
        ))
        review_total = sum(len(repo.get("review", []) or []) for repo in repositories)
        files_total = sum(_analyzed_files(repo) for repo in repositories)
        counts = {severity: 0 for severity in SEVERITY_CHIPS}
        for _, finding in rows:
            severity = str(finding.get("severity", ""))
            if severity in counts:
                counts[severity] += 1
        for severity, count in counts.items():
            self._set_chip(severity, f"{severity} {count}", count)
        self._set_chip("REVIEW", f"{T('results_review_label')} {review_total}", review_total)
        self._set_chip("FILES", f"{T('results_files_label')} {files_total}", files_total)

        visible = rows[: self.MAX_ROWS]
        hidden = len(rows) - len(visible)
        self._more.setText(T("results_more_rows", count=hidden) if hidden else "")
        self._table.setRowCount(len(visible))
        mono = theme.mono_font(9)
        for row, (repo_url, finding) in enumerate(visible):
            self._fill_row(row, repo_url, finding, mono)
        self._chips_bar.setVisible(True)
        self._render_notes()
        unread_lines = self._unread_lines()
        self._notice.setText("\n".join([T("results_unread_notice", count=len(self._unread)), *unread_lines]) if rows and self._unread else "")
        self._notice.setVisible(bool(rows and self._unread))
        if rows:
            self._stack.setCurrentWidget(self._table)
        else:
            unread_state = bool(self._unread) or not repositories
            self._empty.setText("\n\n".join([T("results_unread_state"), *unread_lines]) if unread_state else T("cli_repo_no_findings"))
            self._empty.setProperty("tone", "warning" if unread_state else "ok")
            theme.repolish(self._empty)
            self._stack.setCurrentWidget(self._empty)
        return len(rows), review_total

    def set_ai_available(self, available: bool) -> None:
        if available != self._ai_available:
            self._ai_available = available
            self._render_notes()

    def _render_notes(self) -> None:
        note_lines = self._note_lines(self._repositories)
        self._notes.setPlainText("\n".join(note_lines))
        self._notes.setVisible(bool(note_lines))

    def _unread_lines(self) -> List[str]:
        lines = [f"{url}: {reason}" if reason else url for url, reason in self._unread[: self.MAX_UNREAD_LINES]]
        hidden = len(self._unread) - len(lines)
        if hidden > 0:
            lines.append(T("results_more_rows", count=hidden))
        return lines

    def _note_lines(self, repositories: List[Dict[str, Any]]) -> List[str]:
        shown_reasons = dict(self._unread[: self.MAX_UNREAD_LINES])
        several = len(repositories) > 1
        lines: List[str] = []
        for repo in repositories:
            url = str(repo.get("url", ""))
            reason = shown_reasons.get(url, "")
            for note in repo.get("notes") or []:
                text = str(note)
                if reason and (text in reason or reason in text):
                    continue
                if self._ai_available:
                    text = text.replace(AI_NOT_CONFIGURED_NOTE, AI_NOT_USED_NOTE)
                lines.append(f"{url}: {text}" if several and url else text)
        return list(dict.fromkeys(lines))

    def _set_chip(self, key: str, text: str, count: int) -> None:
        chip = self._chips[key]
        chip.setText(text)
        chip.setProperty("empty", "true" if count == 0 else "false")
        theme.repolish(chip)

    def _fill_row(self, row: int, repo_url: str, finding: Dict[str, Any], mono: QFont) -> None:
        severity = str(finding.get("severity", ""))
        location = str(finding.get("file", ""))
        if finding.get("line"):
            location = f"{location}:{finding['line']}"
        confidence = finding.get("confidence")
        cells = (
            severity,
            str(finding.get("type", "")),
            location,
            str(finding.get("evidence", "") or ""),
            f"{float(confidence):.2f}" if isinstance(confidence, (int, float)) else "",
        )
        for column, value in enumerate(cells):
            item = QTableWidgetItem(value)
            if column >= 2:
                item.setFont(mono)
            self._table.setItem(row, column, item)
        severity_item = self._table.item(row, 0)
        severity_item.setForeground(QColor(theme.SEVERITY_COLORS.get(severity, theme.TEXT_MUTED)))
        bold = severity_item.font()
        bold.setBold(True)
        severity_item.setFont(bold)
        self._table.item(row, 1).setToolTip(plain_tooltip(str(finding.get("description", "") or "")))
        self._table.item(row, 2).setToolTip(plain_tooltip(f"{repo_url}\n{location}" if repo_url else location))
        self._table.item(row, 3).setToolTip(plain_tooltip(cells[3]))
        self._table.item(row, 4).setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)


def unread_repositories(repositories: List[Dict[str, Any]], requested: Optional[Sequence[str]] = None) -> List[Tuple[str, str]]:
    unread: List[Tuple[str, str]] = []
    for repo in repositories:
        error = repo.get("error")
        if error or _analyzed_files(repo) == 0:
            reason = str(error) if error else " ".join(str(note) for note in repo.get("notes") or [])
            unread.append((str(repo.get("url", "")), reason))
    returned = {str(repo.get("url", "")) for repo in repositories}
    unread.extend((url, "") for url in requested or [] if url not in returned)
    return unread


def _analyzed_files(repo: Dict[str, Any]) -> int:
    stats = repo.get("stats") or {}
    return _as_int(stats.get("files_inspected")) + _as_int(stats.get("files_cached"))


def _as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0
