"""
Overview Page: File upload, Summary KPI Cards, Analysis Metadata, and Classification Chart.
"""

import os
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QFileDialog, QGridLayout, QScrollArea, QSizePolicy
)
from PySide6.QtCore import Qt, Signal
from ui.components import StatCard, InfoBanner
from visualizations.charts import ClassificationChartWidget


class OverviewPage(QWidget):
    """Initial landing dashboard displaying high-level capture statistics."""

    open_file_requested = Signal(str)      # emits file path
    analyze_requested = Signal()           # trigger analysis

    def __init__(self, parent=None):
        super().__init__(parent)
        self.selected_file: str = ""
        self.setAcceptDrops(True)

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(20, 20, 20, 20)
        main_layout.setSpacing(16)

        # 1. Header & File Ingestion Card
        upload_card = QFrame()
        upload_card.setObjectName("card")
        upload_layout = QVBoxLayout(upload_card)
        upload_layout.setSpacing(10)

        top_row = QHBoxLayout()
        title_box = QVBoxLayout()
        title_lbl = QLabel("PCAP / PCAPNG Capture Analysis")
        title_lbl.setStyleSheet("color: #f8fafc; font-size: 16px; font-weight: bold;")
        sub_lbl = QLabel("Load network packet traces to inspect TLS handshakes, cipher parameters, and encrypted sessions.")
        sub_lbl.setStyleSheet("color: #94a3b8; font-size: 12px;")
        title_box.addWidget(title_lbl)
        title_box.addWidget(sub_lbl)
        top_row.addLayout(title_box)
        top_row.addStretch()

        # Action Buttons
        self.open_pcap_btn = QPushButton("Open .pcap")
        self.open_pcap_btn.setObjectName("actionSecondary")
        self.open_pcap_btn.setCursor(Qt.PointingHandCursor)
        self.open_pcap_btn.clicked.connect(self._browse_pcap)
        top_row.addWidget(self.open_pcap_btn)

        self.open_pcapng_btn = QPushButton("Open .pcapng")
        self.open_pcapng_btn.setObjectName("actionSecondary")
        self.open_pcapng_btn.setCursor(Qt.PointingHandCursor)
        self.open_pcapng_btn.clicked.connect(self._browse_pcapng)
        top_row.addWidget(self.open_pcapng_btn)

        self.analyze_btn = QPushButton("▶ Run Analysis")
        self.analyze_btn.setObjectName("actionPrimary")
        self.analyze_btn.setCursor(Qt.PointingHandCursor)
        self.analyze_btn.setEnabled(False)
        self.analyze_btn.clicked.connect(self.analyze_requested.emit)
        top_row.addWidget(self.analyze_btn)

        upload_layout.addLayout(top_row)

        # Selected File Indicator / Drop target info
        self.file_indicator = QLabel("No file loaded. Click 'Open .pcap' or drag and drop a capture file here.")
        self.file_indicator.setStyleSheet("color: #64748b; font-style: italic; background-color: #0b0f19; padding: 8px 12px; border-radius: 6px; border: 1px dashed #334155;")
        upload_layout.addWidget(self.file_indicator)

        main_layout.addWidget(upload_card)

        # 2. Summary KPI Metric Cards (8 cards in 4x2 grid)
        # Note: Initial values are "-" to never show fake values prior to real analysis
        cards_layout = QGridLayout()
        cards_layout.setSpacing(12)

        self.card_total = StatCard("Total Packets", "-", "All captured frames", "#3b82f6")
        self.card_tcp = StatCard("TCP Packets", "-", "Transport layer frames", "#06b6d4")
        self.card_tls = StatCard("TLS Packets", "-", "Identified TLS records", "#8b5cf6")
        self.card_streams = StatCard("TLS Streams", "-", "Reconstructed sessions", "#10b981")
        self.card_ips = StatCard("Unique IP Endpoints", "-", "Active host addresses", "#f59e0b")
        self.card_duration = StatCard("Capture Duration", "-", "Trace timeframe", "#ec4899")
        self.card_handshakes = StatCard("TLS Handshakes", "-", "Identified handshakes", "#38bdf8")
        self.card_bytes = StatCard("Traffic Volume", "-", "Total bytes observed", "#a855f7")

        cards_layout.addWidget(self.card_total, 0, 0)
        cards_layout.addWidget(self.card_tcp, 0, 1)
        cards_layout.addWidget(self.card_tls, 0, 2)
        cards_layout.addWidget(self.card_streams, 0, 3)
        cards_layout.addWidget(self.card_ips, 1, 0)
        cards_layout.addWidget(self.card_duration, 1, 1)
        cards_layout.addWidget(self.card_handshakes, 1, 2)
        cards_layout.addWidget(self.card_bytes, 1, 3)

        main_layout.addLayout(cards_layout)

        # 3. Bottom Row: Analysis Metadata & Classification Chart
        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(16)

        # Analysis Status Box
        status_card = QFrame()
        status_card.setObjectName("card")
        status_card_layout = QVBoxLayout(status_card)
        status_card_layout.setSpacing(10)

        meta_title = QLabel("ANALYSIS OVERVIEW & STATUS")
        meta_title.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: bold; letter-spacing: 0.5px;")
        status_card_layout.addWidget(meta_title)

        self.lbl_meta_file = QLabel("<b>Capture File:</b> None loaded")
        self.lbl_meta_size = QLabel("<b>File Size:</b> -")
        self.lbl_meta_time = QLabel("<b>Capture Time Range:</b> -")
        self.lbl_meta_engine = QLabel("<b>Parser Engine:</b> TShark Native Integration")
        self.lbl_meta_tls = QLabel("<b>TLS Detection Status:</b> Idle")
        self.lbl_meta_state = QLabel("<b>Analysis Status:</b> Ready for input")

        for lbl in (self.lbl_meta_file, self.lbl_meta_size, self.lbl_meta_time,
                    self.lbl_meta_engine, self.lbl_meta_tls, self.lbl_meta_state):
            lbl.setStyleSheet("color: #cbd5e1; font-size: 12px; padding: 2px 0;")
            status_card_layout.addWidget(lbl)

        status_card_layout.addStretch()
        bottom_row.addWidget(status_card, 1)

        # Classification Donut Chart Card
        chart_card = QFrame()
        chart_card.setObjectName("card")
        chart_card_layout = QVBoxLayout(chart_card)
        chart_card_layout.setSpacing(6)

        chart_title = QLabel("PACKET CLASSIFICATION BREAKDOWN")
        chart_title.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: bold; letter-spacing: 0.5px;")
        chart_card_layout.addWidget(chart_title)

        self.chart_widget = ClassificationChartWidget()
        chart_card_layout.addWidget(self.chart_widget)

        bottom_row.addWidget(chart_card, 1)

        main_layout.addLayout(bottom_row)

    def _browse_pcap(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Open PCAP Capture", "", "PCAP Files (*.pcap *.cap);;All Files (*)"
        )
        if file_path:
            self.set_file(file_path)

    def _browse_pcapng(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Open PCAPNG Capture", "", "PCAPNG Files (*.pcapng);;All Files (*)"
        )
        if file_path:
            self.set_file(file_path)

    def set_file(self, filepath: str):
        self.selected_file = filepath
        fname = os.path.basename(filepath)
        fsize = os.path.getsize(filepath)
        self.file_indicator.setText(f"Selected: {fname} ({fsize:,} bytes) - Click 'Run Analysis' to process.")
        self.file_indicator.setStyleSheet("color: #38bdf8; font-weight: bold; background-color: #0b1526; padding: 8px 12px; border-radius: 6px; border: 1px solid #2563eb;")
        self.analyze_btn.setEnabled(True)
        self.lbl_meta_file.setText(f"<b>Capture File:</b> {fname}")
        self.lbl_meta_size.setText(f"<b>File Size:</b> {fsize:,} bytes")
        self.lbl_meta_state.setText("<b>Analysis Status:</b> Ready for analysis")
        self.open_file_requested.emit(filepath)

    def update_analysis_results(self, result):
        """Populate cards and charts with actual extracted values."""
        s = result.summary
        self.card_total.set_value(f"{s.get('total_packets', 0):,}")
        self.card_tcp.set_value(f"{s.get('tcp_packets', 0):,}")
        self.card_tls.set_value(f"{s.get('tls_packets', 0):,}")
        self.card_streams.set_value(f"{s.get('tls_streams', 0):,}")
        self.card_ips.set_value(f"{s.get('unique_ips', 0):,}")
        self.card_duration.set_value(f"{s.get('duration_sec', 0.0):.2f}s")
        self.card_handshakes.set_value(f"{s.get('handshakes_count', 0):,}")
        self.card_bytes.set_value(f"{s.get('total_bytes', 0):,} B", f"{s.get('total_bytes', 0) / 1024:.1f} KB")

        self.lbl_meta_file.setText(f"<b>Capture File:</b> {result.filename}")
        self.lbl_meta_size.setText(f"<b>File Size:</b> {result.filesize:,} bytes")
        self.lbl_meta_time.setText(f"<b>Capture Duration:</b> {s.get('duration_sec', 0.0):.3f} seconds")
        self.lbl_meta_tls.setText(f"<b>TLS Detection:</b> {s.get('tls_packets', 0):,} TLS records across {len(result.streams)} streams")
        self.lbl_meta_state.setText("<b>Analysis Status:</b> Completed successfully")

        # Distribution Chart
        from core.statistics_engine import StatisticsEngine
        dist = StatisticsEngine.get_classification_distribution(result.packets)
        self.chart_widget.update_data(dist)

    # Drag and drop support
    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            urls = event.mimeData().urls()
            if urls and urls[0].toLocalFile().lower().endswith(('.pcap', '.pcapng', '.cap')):
                event.acceptProposedAction()

    def dropEvent(self, event):
        urls = event.mimeData().urls()
        if urls:
            path = urls[0].toLocalFile()
            if os.path.exists(path):
                self.set_file(path)
                event.acceptProposedAction()
