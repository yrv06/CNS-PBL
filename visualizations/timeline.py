"""
Interactive Handshake Timeline Widget.
Displays chronological progression of TLS handshake messages with status badges,
packet references, and click-to-navigate signals.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QScrollArea, QPushButton, QSizePolicy
)
from PySide6.QtCore import Qt, Signal
from typing import List, Dict, Any


class TimelineStepCard(QFrame):
    """Visual card representing a single message in the TLS handshake sequence."""

    step_clicked = Signal(int)  # emits packet_number

    def __init__(self, step: Dict[str, Any], parent=None):
        super().__init__(parent)
        self.step_data = step
        self.packet_num = step.get("packet_number")
        self.setObjectName("timelineStepCard")

        status = step.get("status", "Unknown")
        name = step.get("name", "Unknown Step")
        sender = step.get("sender", "Endpoint")
        tls_ver = step.get("tls_version", "")
        details = step.get("details", "")
        explanation = step.get("explanation", "")

        # Border color based on status
        border_color = "#334155"
        badge_bg = "#1e293b"
        badge_fg = "#94a3b8"

        if status == "Observed":
            border_color = "#10b981"
            badge_bg = "#064e3b"
            badge_fg = "#6ee7b7"
        elif status == "Encrypted":
            border_color = "#8b5cf6"
            badge_bg = "#4c1d95"
            badge_fg = "#c4b5fd"
        elif status == "Not observed":
            border_color = "#475569"
            badge_bg = "#334155"
            badge_fg = "#cbd5e1"
        elif "Alert" in name or status == "Failed":
            border_color = "#ef4444"
            badge_bg = "#7f1d1d"
            badge_fg = "#fca5a5"

        self.setStyleSheet(f"""
            QFrame#timelineStepCard {{
                background-color: #1e293b;
                border: 1px solid {border_color};
                border-radius: 8px;
                padding: 10px;
            }}
            QFrame#timelineStepCard:hover {{
                background-color: #243247;
                border-color: #38bdf8;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setSpacing(6)
        layout.setContentsMargins(12, 10, 12, 10)

        # Header Row: Sender | Name | Version | Status Badge | Jump Button
        header = QHBoxLayout()
        header.setSpacing(8)

        # Sender arrow indicator
        sender_lbl = QLabel(f"[{sender}]")
        sender_lbl.setStyleSheet("color: #38bdf8; font-weight: bold; font-size: 11px;")
        header.addWidget(sender_lbl)

        # Step Title
        title_lbl = QLabel(name)
        title_lbl.setStyleSheet("color: #f8fafc; font-weight: bold; font-size: 13px;")
        header.addWidget(title_lbl)

        if tls_ver:
            ver_lbl = QLabel(f"({tls_ver})")
            ver_lbl.setStyleSheet("color: #94a3b8; font-size: 11px;")
            header.addWidget(ver_lbl)

        header.addStretch()

        # Status Badge
        badge = QLabel(f" {status} ")
        badge.setStyleSheet(f"""
            background-color: {badge_bg};
            color: {badge_fg};
            border-radius: 4px;
            padding: 2px 6px;
            font-size: 10px;
            font-weight: bold;
        """)
        header.addWidget(badge)

        # Jump to Packet Button
        if self.packet_num:
            btn = QPushButton(f"Frame #{self.packet_num} →")
            btn.setCursor(Qt.PointingHandCursor)
            btn.setStyleSheet("""
                QPushButton {
                    background-color: #2563eb;
                    color: white;
                    border: none;
                    border-radius: 4px;
                    padding: 3px 8px;
                    font-size: 11px;
                    font-weight: bold;
                }
                QPushButton:hover {
                    background-color: #1d4ed8;
                }
            """)
            btn.clicked.connect(self._on_btn_clicked)
            header.addWidget(btn)

        layout.addLayout(header)

        # Details Row
        if details:
            dtl_lbl = QLabel(details)
            dtl_lbl.setWordWrap(True)
            dtl_lbl.setStyleSheet("color: #cbd5e1; font-family: monospace; font-size: 11px; background-color: #0f172a; padding: 4px 6px; border-radius: 4px;")
            layout.addWidget(dtl_lbl)

        # Explanation Row
        if explanation:
            exp_lbl = QLabel(explanation)
            exp_lbl.setWordWrap(True)
            exp_lbl.setStyleSheet("color: #94a3b8; font-size: 11px; font-style: italic;")
            layout.addWidget(exp_lbl)

    def _on_btn_clicked(self):
        if self.packet_num:
            self.step_clicked.emit(self.packet_num)

    def mousePressEvent(self, event):
        if self.packet_num:
            self.step_clicked.emit(self.packet_num)
        super().mousePressEvent(event)


class HandshakeTimelineWidget(QWidget):
    """Scrollable container of handshake sequence cards."""

    packet_nav_requested = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)

        self.scroll_area = QScrollArea()
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setStyleSheet("QScrollArea { border: none; background: transparent; }")

        self.container = QWidget()
        self.container_layout = QVBoxLayout(self.container)
        self.container_layout.setSpacing(10)
        self.container_layout.setContentsMargins(4, 4, 4, 4)
        self.container_layout.setAlignment(Qt.AlignTop)

        self.scroll_area.setWidget(self.container)
        main_layout.addWidget(self.scroll_area)

    def set_steps(self, steps: List[Dict[str, Any]]):
        """Clears and re-populates the timeline with steps."""
        # Clear existing
        while self.container_layout.count():
            item = self.container_layout.takeAt(0)
            widget = item.widget()
            if widget:
                widget.deleteLater()

        if not steps:
            empty_lbl = QLabel("Select a TLS Stream above to view its handshake timeline.")
            empty_lbl.setStyleSheet("color: #94a3b8; font-style: italic; padding: 20px;")
            empty_lbl.setAlignment(Qt.AlignCenter)
            self.container_layout.addWidget(empty_lbl)
            return

        for step in steps:
            card = TimelineStepCard(step)
            card.step_clicked.connect(self.packet_nav_requested.emit)
            self.container_layout.addWidget(card)
