"""
Navigation Sidebar Component with 8 distinct views.
"""

from PySide6.QtWidgets import (
    QWidget, QFrame, QVBoxLayout, QPushButton, QLabel, QSpacerItem, QSizePolicy
)
from PySide6.QtCore import Signal, Qt


class Sidebar(QFrame):
    """Left navigation panel with icons and section switching."""

    page_changed = Signal(int)  # emits view index 0..5

    NAV_ITEMS = [
        ("📊 Overview", 0),
        ("📦 Packet Explorer", 1),
        ("🤝 TLS Handshake", 2),
        ("📈 Traffic Analytics", 3),
        ("🔍 Wireshark Verification", 4),
        ("ℹ️ About & Docs", 5),
    ]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("sidebar")
        self.buttons = []
        self.current_idx = 0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 20, 12, 16)
        layout.setSpacing(6)

        # Brand header
        brand_lbl = QLabel("TLS ANALYZER")
        brand_lbl.setStyleSheet("color: #38bdf8; font-weight: 800; font-size: 14px; letter-spacing: 1px; padding-left: 6px;")
        layout.addWidget(brand_lbl)

        sub_brand = QLabel("v2.4 • Academic Edition")
        sub_brand.setStyleSheet("color: #64748b; font-size: 10px; padding-left: 6px; margin-bottom: 12px;")
        layout.addWidget(sub_brand)

        # Nav buttons
        for label, idx in self.NAV_ITEMS:
            btn = QPushButton(label)
            btn.setObjectName("navBtn")
            btn.setCursor(Qt.PointingHandCursor)
            btn.setProperty("active", "true" if idx == 0 else "false")
            btn.clicked.connect(lambda checked=False, i=idx: self._handle_click(i))
            layout.addWidget(btn)
            self.buttons.append(btn)

        layout.addStretch()

        # Engine footer
        footer_box = QFrame()
        footer_box.setStyleSheet("background-color: #111a2e; border: 1px solid #1e293b; border-radius: 6px; padding: 8px;")
        fb_layout = QVBoxLayout(footer_box)
        fb_layout.setContentsMargins(4, 4, 4, 4)
        fb_layout.setSpacing(2)

        engine_title = QLabel("PARSER ENGINE")
        engine_title.setStyleSheet("color: #94a3b8; font-size: 9px; font-weight: bold;")
        fb_layout.addWidget(engine_title)

        self.engine_status = QLabel("TShark Ready")
        self.engine_status.setStyleSheet("color: #10b981; font-size: 11px; font-weight: 600;")
        fb_layout.addWidget(self.engine_status)

        layout.addWidget(footer_box)

    def _handle_click(self, index: int):
        self.set_active_index(index)
        self.page_changed.emit(index)

    def set_active_index(self, index: int):
        self.current_idx = index
        for i, btn in enumerate(self.buttons):
            is_active = (i == index)
            btn.setProperty("active", "true" if is_active else "false")
            # Refresh stylesheet property state
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def set_engine_status(self, text: str, is_ready: bool = True):
        self.engine_status.setText(text)
        color = "#10b981" if is_ready else "#ef4444"
        self.engine_status.setStyleSheet(f"color: {color}; font-size: 11px; font-weight: 600;")
