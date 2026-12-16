import logging
from string import Template
from typing import Dict, Iterable, Tuple

from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication

from threatdeflect.utils.utils import resource_path

BG_WINDOW = "#070b11"
BG_PANEL = "#0b1119"
BG_INPUT = "#05080d"
BG_RAISED = "#101823"
BORDER = "#1a2533"
BORDER_STRONG = "#2a3b50"
TEXT = "#d8e6f3"
TEXT_MUTED = "#7a8ca0"
TEXT_DIM = "#3f4e60"
CYAN = "#00e5ff"
CYAN_SOFT = "#00b3c7"
CYAN_DEEP = "#06303a"
MINT = "#2bffb1"
DANGER = "#ff2e63"

SEVERITY_COLORS: Dict[str, str] = {
    "CRITICAL": "#ff2e63",
    "HIGH": "#ff8c42",
    "MEDIUM": "#ffd166",
    "LOW": "#4cc9f0",
    "INFO": TEXT_MUTED,
}
SEVERITY_RANK: Dict[str, int] = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

DISPLAY_FAMILIES: Tuple[str, ...] = ("Orbitron", "Rajdhani", "Exo 2", "Michroma", "DejaVu Sans")
MONO_FAMILIES: Tuple[str, ...] = (
    "JetBrains Mono", "Fira Code", "Cascadia Code", "Source Code Pro",
    "DejaVu Sans Mono", "Consolas", "Menlo", "Courier New",
)
BODY_FAMILIES: Tuple[str, ...] = ("Segoe UI", "Ubuntu", "Cantarell", "Noto Sans", "Helvetica Neue", "DejaVu Sans")
BUNDLED_FONTS: Tuple[str, ...] = ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf")

_STYLESHEET = Template("""
QMainWindow, QDialog { background-color: $bg_window; }
QWidget { color: $text; }
QToolTip { background-color: $bg_raised; color: $text; border: 1px solid $cyan_soft; padding: 6px; }
QFrame#headerBar { background-color: $bg_window; border: none; border-bottom: 1px solid $border; }
QFrame#divider { background-color: $border; border: none; min-height: 1px; max-height: 1px; }
QFrame#card { background-color: $bg_raised; border: 1px solid $border_strong; border-radius: 4px; }
QFrame#card[tone="accent"] { border-color: $cyan_soft; }
QFrame#card[tone="ok"] { border-color: $mint; }
QLabel#sectionLabel { color: $text_muted; }
QLabel#versionTag { color: $text_dim; }
QLabel#statusText { color: $text_muted; }
QLabel#statusText[active="true"] { color: $cyan; }
QLabel#mutedNote { color: $text_muted; }
QLabel#errorText { color: $danger; }
QLabel#cardTitle { color: $cyan; }
QLabel#cardOk { color: $mint; }
QLabel#emptyState { color: $mint; }
QLabel#emptyState[tone="warning"] { color: $sev_medium; }
QLabel#warningNote { color: $sev_medium; }
QPlainTextEdit#scanNotes { color: $sev_medium; }
QLabel[chip="true"] { background-color: $bg_input; color: $text_muted; border: 1px solid $border_strong; border-radius: 2px; padding: 5px 10px; }
QLabel[chip="true"][severity="CRITICAL"] { color: $sev_critical; border-color: #5c1124; }
QLabel[chip="true"][severity="HIGH"] { color: $sev_high; border-color: #5c3216; }
QLabel[chip="true"][severity="MEDIUM"] { color: $sev_medium; border-color: #5c4b1f; }
QLabel[chip="true"][severity="LOW"] { color: $sev_low; border-color: #1b4a5c; }
QLabel[chip="true"][severity="REVIEW"] { color: $cyan_soft; border-color: $cyan_deep; }
QLabel[chip="true"][empty="true"] { color: $text_dim; border-color: $border; }
QPushButton { background-color: $bg_raised; color: $text; border: 1px solid $border_strong; border-radius: 3px; padding: 8px 16px; }
QPushButton:hover { border-color: $cyan_soft; color: #ffffff; }
QPushButton:pressed { background-color: $cyan_deep; }
QPushButton:focus { border-color: $cyan_soft; }
QPushButton:disabled { background-color: $bg_panel; color: $text_dim; border-color: $border; }
QPushButton[variant="primary"] { background-color: $cyan; color: #00141a; border: 1px solid $cyan; font-weight: 700; }
QPushButton[variant="primary"]:hover { background-color: #6ef3ff; border-color: #6ef3ff; color: #00141a; }
QPushButton[variant="primary"]:pressed { background-color: $cyan_soft; border-color: $cyan_soft; }
QPushButton[variant="primary"]:disabled { background-color: $cyan_deep; border-color: $cyan_deep; color: $text_dim; }
QPushButton[variant="ai"] { background-color: transparent; color: $cyan; border: 1px solid $cyan_soft; }
QPushButton[variant="ai"]:hover { background-color: $cyan_deep; color: #ffffff; }
QPushButton[variant="ai"]:disabled { background-color: transparent; color: $text_dim; border-color: $border; }
QPushButton[variant="danger"] { background-color: transparent; color: $danger; border: 1px solid $danger; font-weight: 700; }
QPushButton[variant="danger"]:hover { background-color: #2a0912; color: #ff6b8f; }
QPushButton[variant="ghost"] { background-color: transparent; color: $text_muted; border: 1px solid transparent; }
QPushButton[variant="ghost"]:hover { color: $text; border-color: $border_strong; }
QTabWidget::pane { background-color: $bg_panel; border: 1px solid $border; top: -1px; }
QTabBar::tab { background: transparent; color: $text_muted; border: none; border-bottom: 2px solid transparent; padding: 9px 18px; margin-right: 6px; }
QTabBar::tab:selected { color: $cyan; border-bottom: 2px solid $cyan; }
QTabBar::tab:hover:!selected { color: $text; border-bottom: 2px solid $border_strong; }
QTabBar::tab:disabled { color: $text_dim; }
QPlainTextEdit, QTextEdit, QLineEdit { background-color: $bg_input; color: $text; border: 1px solid $border; border-radius: 3px; padding: 6px; selection-background-color: $cyan_deep; selection-color: #ffffff; }
QPlainTextEdit:focus, QTextEdit:focus, QLineEdit:focus { border: 1px solid $cyan_soft; }
QComboBox { background-color: $bg_input; color: $text; border: 1px solid $border; border-radius: 3px; padding: 6px 10px; }
QComboBox:hover { border-color: $cyan_soft; }
QComboBox:disabled { color: $text_dim; }
QComboBox::drop-down { border: none; width: 22px; }
QComboBox QAbstractItemView { background-color: $bg_panel; color: $text; border: 1px solid $cyan_soft; selection-background-color: $cyan_deep; selection-color: #ffffff; outline: none; }
QCheckBox { color: $text_muted; spacing: 8px; }
QCheckBox:hover { color: $text; }
QCheckBox:checked { color: $cyan; }
QCheckBox::indicator { width: 14px; height: 14px; border: 1px solid $border_strong; border-radius: 2px; background-color: $bg_input; }
QCheckBox::indicator:hover { border-color: $cyan_soft; }
QCheckBox::indicator:checked { background-color: $cyan; border-color: $cyan; }
QProgressBar { background-color: $bg_input; border: 1px solid $border; border-radius: 2px; color: $text; text-align: center; }
QProgressBar::chunk { background-color: $cyan; }
QTableWidget { background-color: $bg_input; alternate-background-color: #08101a; color: $text; border: 1px solid $border; gridline-color: transparent; selection-background-color: $cyan_deep; selection-color: #ffffff; outline: none; }
QHeaderView::section { background-color: $bg_panel; color: $text_muted; border: none; border-bottom: 1px solid $border_strong; padding: 6px 8px; }
QTableCornerButton::section { background-color: $bg_panel; border: none; }
QScrollBar:vertical { background: transparent; width: 8px; margin: 0; }
QScrollBar::handle:vertical { background: $border_strong; min-height: 30px; border-radius: 4px; }
QScrollBar::handle:vertical:hover { background: $cyan_soft; }
QScrollBar:horizontal { background: transparent; height: 8px; margin: 0; }
QScrollBar::handle:horizontal { background: $border_strong; min-width: 30px; border-radius: 4px; }
QScrollBar::handle:horizontal:hover { background: $cyan_soft; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: none; }
QSplitter::handle { background-color: transparent; }
QSplitter::handle:vertical:hover { background-color: $cyan_deep; }
QStatusBar { background-color: $bg_window; color: $text_muted; border-top: 1px solid $border; }
QStatusBar::item { border: none; }
QMessageBox QLabel { color: $text; }
""")


def stylesheet() -> str:
    return _STYLESHEET.substitute(
        bg_window=BG_WINDOW, bg_panel=BG_PANEL, bg_input=BG_INPUT, bg_raised=BG_RAISED,
        border=BORDER, border_strong=BORDER_STRONG, text=TEXT, text_muted=TEXT_MUTED,
        text_dim=TEXT_DIM, cyan=CYAN, cyan_soft=CYAN_SOFT, cyan_deep=CYAN_DEEP, mint=MINT,
        danger=DANGER, sev_critical=SEVERITY_COLORS["CRITICAL"], sev_high=SEVERITY_COLORS["HIGH"],
        sev_medium=SEVERITY_COLORS["MEDIUM"], sev_low=SEVERITY_COLORS["LOW"],
    )


def first_available(candidates: Iterable[str]) -> str:
    available = set(QFontDatabase.families())
    for family in candidates:
        if family in available:
            return family
    return QFont().defaultFamily()


def display_font(point_size: float, spacing: float = 2.0, weight: QFont.Weight = QFont.Weight.Bold) -> QFont:
    font = QFont(first_available(DISPLAY_FAMILIES))
    font.setPointSizeF(point_size)
    font.setWeight(weight)
    font.setCapitalization(QFont.Capitalization.AllUppercase)
    font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, spacing)
    return font


def label_font(point_size: float = 8.5) -> QFont:
    font = QFont(first_available(BODY_FAMILIES))
    font.setPointSizeF(point_size)
    font.setWeight(QFont.Weight.DemiBold)
    font.setCapitalization(QFont.Capitalization.AllUppercase)
    font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 1.2)
    return font


def mono_font(point_size: float = 9.5) -> QFont:
    font = QFont(first_available(MONO_FAMILIES))
    font.setStyleHint(QFont.StyleHint.TypeWriter)
    font.setPointSizeF(point_size)
    return font


def repolish(widget: object) -> None:
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)


def _palette() -> QPalette:
    palette = QPalette()
    roles = {
        QPalette.ColorRole.Window: BG_WINDOW,
        QPalette.ColorRole.WindowText: TEXT,
        QPalette.ColorRole.Base: BG_INPUT,
        QPalette.ColorRole.AlternateBase: BG_PANEL,
        QPalette.ColorRole.ToolTipBase: BG_RAISED,
        QPalette.ColorRole.ToolTipText: TEXT,
        QPalette.ColorRole.PlaceholderText: TEXT_DIM,
        QPalette.ColorRole.Text: TEXT,
        QPalette.ColorRole.Button: BG_RAISED,
        QPalette.ColorRole.ButtonText: TEXT,
        QPalette.ColorRole.BrightText: CYAN,
        QPalette.ColorRole.Link: CYAN,
        QPalette.ColorRole.Highlight: CYAN_DEEP,
        QPalette.ColorRole.HighlightedText: "#ffffff",
    }
    for role, color in roles.items():
        palette.setColor(role, QColor(color))
    palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, QColor(TEXT_DIM))
    palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, QColor(TEXT_DIM))
    return palette


def apply_theme(app: QApplication) -> None:
    for font_file in BUNDLED_FONTS:
        if QFontDatabase.addApplicationFont(resource_path(font_file)) < 0:
            logging.debug("Fonte embutida indisponível: %s", font_file)
    app.setStyle("Fusion")
    app.setPalette(_palette())
    body = QFont(first_available(BODY_FAMILIES))
    body.setPointSizeF(10)
    app.setFont(body)
    app.setStyleSheet(stylesheet())
