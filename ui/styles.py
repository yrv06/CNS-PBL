"""
UI Styling: Dark cybersecurity theme stylesheet and color constants.
"""

DARK_THEME_QSS = """
/* Global Window & Font Defaults */
QWidget {
    background-color: #0b0f19;
    color: #e2e8f0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    font-size: 13px;
    selection-background-color: #2563eb;
    selection-color: #ffffff;
}

/* Main Background Panes */
QScrollArea {
    border: none;
    background-color: transparent;
}
QScrollArea > QWidget > QWidget {
    background: transparent;
}

/* Header & Sidebar */
QFrame#topHeader {
    background-color: #111827;
    border-bottom: 1px solid #1f2937;
    padding: 6px 16px;
}

QFrame#sidebar {
    background-color: #0f172a;
    border-right: 1px solid #1e293b;
    min-width: 210px;
    max-width: 240px;
}

/* Navigation Buttons */
QPushButton#navBtn {
    background-color: transparent;
    color: #94a3b8;
    text-align: left;
    padding: 10px 16px;
    border: none;
    border-radius: 6px;
    font-size: 13px;
    font-weight: 500;
}
QPushButton#navBtn:hover {
    background-color: #1e293b;
    color: #f8fafc;
}
QPushButton#navBtn[active="true"] {
    background-color: #1e3a8a;
    color: #60a5fa;
    font-weight: 600;
}

/* Primary and Action Buttons */
QPushButton#actionPrimary {
    background-color: #2563eb;
    color: #ffffff;
    border: 1px solid #3b82f6;
    border-radius: 6px;
    padding: 7px 16px;
    font-weight: 600;
}
QPushButton#actionPrimary:hover {
    background-color: #1d4ed8;
}
QPushButton#actionPrimary:pressed {
    background-color: #1e40af;
}

QPushButton#actionSecondary {
    background-color: #1e293b;
    color: #cbd5e1;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 6px 14px;
    font-weight: 500;
}
QPushButton#actionSecondary:hover {
    background-color: #334155;
    color: #ffffff;
}

/* Stat & Content Cards */
QFrame#card {
    background-color: #131c2e;
    border: 1px solid #1e293b;
    border-radius: 8px;
    padding: 14px;
}
QFrame#card:hover {
    border-color: #2e3d55;
}

/* Tables */
QTableWidget, QTableView {
    background-color: #0f172a;
    alternate-background-color: #131e33;
    border: 1px solid #1e293b;
    border-radius: 6px;
    gridline-color: #1e293b;
    color: #e2e8f0;
    selection-background-color: #1e3a8a;
    selection-color: #ffffff;
}
QHeaderView::section {
    background-color: #1e293b;
    color: #94a3b8;
    padding: 6px 10px;
    border: none;
    border-right: 1px solid #0f172a;
    border-bottom: 1px solid #334155;
    font-weight: bold;
    font-size: 11px;
}
QTableCornerButton::section {
    background-color: #1e293b;
    border: none;
}

/* Line Edits & Inputs */
QLineEdit, QComboBox {
    background-color: #0f172a;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 6px 10px;
    color: #f8fafc;
    font-size: 12px;
}
QLineEdit:focus, QComboBox:focus {
    border: 1px solid #3b82f6;
}

/* Scrollbars */
QScrollBar:vertical {
    border: none;
    background: #0b0f19;
    width: 8px;
    margin: 0px;
}
QScrollBar::handle:vertical {
    background: #334155;
    min-height: 20px;
    border-radius: 4px;
}
QScrollBar::handle:vertical:hover {
    background: #475569;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}

/* Tab Widgets */
QTabWidget::pane {
    border: 1px solid #1e293b;
    background-color: #131c2e;
    border-radius: 6px;
}
QTabBar::tab {
    background-color: #0f172a;
    color: #94a3b8;
    border: 1px solid #1e293b;
    border-bottom: none;
    padding: 7px 14px;
    margin-right: 2px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    font-weight: 500;
}
QTabBar::tab:selected {
    background-color: #131c2e;
    color: #38bdf8;
    border-bottom: 2px solid #38bdf8;
    font-weight: bold;
}

/* Status Bar */
QStatusBar {
    background-color: #0f172a;
    color: #94a3b8;
    border-top: 1px solid #1e293b;
    font-size: 11px;
    padding: 3px 8px;
}
"""
