"""
Reusable UI Components: StatCards, Badges, Filter Bars, Info Banners, and Copyable Code Blocks.
"""

from PySide6.QtWidgets import (
    QWidget, QFrame, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QApplication, QLineEdit, QComboBox
)
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor


class StatCard(QFrame):
    """Modern metric card displaying a KPI value and description."""

    def __init__(self, title: str, initial_value: str = "-", subtitle: str = "", accent_color: str = "#3b82f6", parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setStyleSheet(f"""
            QFrame#card {{
                background-color: #131c2e;
                border: 1px solid #1e293b;
                border-left: 4px solid {accent_color};
                border-radius: 8px;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(4)

        self.title_lbl = QLabel(title.upper())
        self.title_lbl.setStyleSheet("color: #94a3b8; font-size: 10px; font-weight: bold; letter-spacing: 0.5px;")
        layout.addWidget(self.title_lbl)

        self.value_lbl = QLabel(initial_value)
        self.value_lbl.setStyleSheet(f"color: #f8fafc; font-size: 20px; font-weight: bold;")
        layout.addWidget(self.value_lbl)

        if subtitle:
            self.sub_lbl = QLabel(subtitle)
            self.sub_lbl.setStyleSheet("color: #64748b; font-size: 11px;")
            layout.addWidget(self.sub_lbl)
        else:
            self.sub_lbl = None

    def set_value(self, val: str, subtitle: str = ""):
        self.value_lbl.setText(val)
        if subtitle and self.sub_lbl:
            self.sub_lbl.setText(subtitle)


class InfoBanner(QFrame):
    """Notice or educational explanation banner with border accent."""

    def __init__(self, text: str, alert_type: str = "info", parent=None):
        super().__init__(parent)
        self.setObjectName("card")

        border_col = "#2563eb"
        bg_col = "#111c33"
        txt_col = "#93c5fd"
        if alert_type == "warning":
            border_col = "#f59e0b"
            bg_col = "#261d11"
            txt_col = "#fde68a"
        elif alert_type == "error":
            border_col = "#ef4444"
            bg_col = "#2b1212"
            txt_col = "#fca5a5"
        elif alert_type == "purple":
            border_col = "#8b5cf6"
            bg_col = "#1f1638"
            txt_col = "#ddd6fe"

        self.setStyleSheet(f"""
            QFrame#card {{
                background-color: {bg_col};
                border: 1px solid {border_col};
                border-radius: 6px;
                padding: 10px 14px;
            }}
        """)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        lbl = QLabel(text)
        lbl.setWordWrap(True)
        lbl.setStyleSheet(f"color: {txt_col}; font-size: 12px; line-height: 1.4;")
        layout.addWidget(lbl)


class CopyableCodeBlock(QFrame):
    """Displays a filter expression or code string with a 1-click Copy button."""

    def __init__(self, code_text: str, label_text: str = "", parent=None):
        super().__init__(parent)
        self.code_text = code_text
        self.setStyleSheet("""
            QFrame {
                background-color: #090d16;
                border: 1px solid #1e293b;
                border-radius: 6px;
            }
        """)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 6, 8, 6)
        layout.setSpacing(10)

        if label_text:
            lbl = QLabel(label_text)
            lbl.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: bold;")
            layout.addWidget(lbl)

        self.code_lbl = QLabel(code_text)
        self.code_lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.code_lbl.setStyleSheet("color: #38bdf8; font-family: monospace; font-size: 12px;")
        layout.addWidget(self.code_lbl, 1)

        self.copy_btn = QPushButton("Copy")
        self.copy_btn.setCursor(Qt.PointingHandCursor)
        self.copy_btn.setStyleSheet("""
            QPushButton {
                background-color: #1e293b;
                color: #e2e8f0;
                border: 1px solid #334155;
                border-radius: 4px;
                padding: 3px 10px;
                font-size: 11px;
            }
            QPushButton:hover {
                background-color: #334155;
                color: #ffffff;
            }
        """)
        self.copy_btn.clicked.connect(self._copy_to_clipboard)
        layout.addWidget(self.copy_btn)

    def set_code(self, code_text: str):
        self.code_text = code_text
        self.code_lbl.setText(code_text)

    def _copy_to_clipboard(self):
        cb = QApplication.clipboard()
        cb.setText(self.code_text)
        self.copy_btn.setText("Copied!")
        self.copy_btn.setStyleSheet("background-color: #065f46; color: #a7f3d0; border: none; border-radius: 4px; padding: 3px 10px; font-size: 11px;")
        from PySide6.QtCore import QTimer
        QTimer.singleShot(1500, self._reset_copy_btn)

    def _reset_copy_btn(self):
        self.copy_btn.setText("Copy")
        self.copy_btn.setStyleSheet("""
            QPushButton {
                background-color: #1e293b;
                color: #e2e8f0;
                border: 1px solid #334155;
                border-radius: 4px;
                padding: 3px 10px;
                font-size: 11px;
            }
            QPushButton:hover {
                background-color: #334155;
                color: #ffffff;
            }
        """)


class EmptyStateWidget(QWidget):
    """Friendly empty state display before a capture is loaded."""

    def __init__(self, title: str, subtitle: str, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignCenter)
        layout.setSpacing(12)

        icon_lbl = QLabel("📡")
        icon_lbl.setStyleSheet("font-size: 36px;")
        icon_lbl.setAlignment(Qt.AlignCenter)
        layout.addWidget(icon_lbl)

        t_lbl = QLabel(title)
        t_lbl.setStyleSheet("color: #f8fafc; font-size: 16px; font-weight: bold;")
        t_lbl.setAlignment(Qt.AlignCenter)
        layout.addWidget(t_lbl)

        s_lbl = QLabel(subtitle)
        s_lbl.setStyleSheet("color: #94a3b8; font-size: 12px; max-width: 400px;")
        s_lbl.setAlignment(Qt.AlignCenter)
        s_lbl.setWordWrap(True)
        layout.addWidget(s_lbl)
