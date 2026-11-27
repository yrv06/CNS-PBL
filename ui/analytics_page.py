"""
Traffic Analytics Page:
Interactive visual analytics dashboard containing 5 distinct charts:
1. Packet Classification Distribution
2. Traffic Rate / Volume Over Time
3. Packet Length Distribution (MTU intervals)
4. Top TLS Streams Comparison
5. Endpoint Communications Breakdown
"""

from typing import List
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel,
    QFrame, QScrollArea
)
from models.packet import PacketData
from models.tls_stream import TLSStream
from visualizations.charts import (
    ClassificationChartWidget,
    TrafficOverTimeWidget,
    PacketLengthWidget,
    StreamComparisonWidget
)
from core.statistics_engine import StatisticsEngine


class AnalyticsPage(QWidget):
    """Full-page visual traffic analytics dashboard."""

    def __init__(self, parent=None):
        super().__init__(parent)

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background: transparent; }")

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(16)

        header_lbl = QLabel("NETWORK & PROTOCOL TRAFFIC ANALYTICS")
        header_lbl.setStyleSheet("color: #38bdf8; font-size: 14px; font-weight: bold; letter-spacing: 0.5px;")
        layout.addWidget(header_lbl)

        # 2x2 Grid for Charts
        grid = QGridLayout()
        grid.setSpacing(14)

        # Chart 1: Packet Classification
        c1_frame = QFrame()
        c1_frame.setObjectName("card")
        c1_lay = QVBoxLayout(c1_frame)
        c1_lbl = QLabel("CHART 1: PACKET PROTOCOL CLASSIFICATION")
        c1_lbl.setStyleSheet("color: #94a3b8; font-size: 10px; font-weight: bold;")
        c1_lay.addWidget(c1_lbl)
        self.chart_dist = ClassificationChartWidget()
        c1_lay.addWidget(self.chart_dist)
        grid.addWidget(c1_frame, 0, 0)

        # Chart 2: Traffic Volume Over Time
        c2_frame = QFrame()
        c2_frame.setObjectName("card")
        c2_lay = QVBoxLayout(c2_frame)
        c2_lbl = QLabel("CHART 2: TRAFFIC RATE & VOLUME OVER TIME")
        c2_lbl.setStyleSheet("color: #94a3b8; font-size: 10px; font-weight: bold;")
        c2_lay.addWidget(c2_lbl)
        self.chart_time = TrafficOverTimeWidget()
        c2_lay.addWidget(self.chart_time)
        grid.addWidget(c2_frame, 0, 1)

        # Chart 3: Packet Length Distribution
        c3_frame = QFrame()
        c3_frame.setObjectName("card")
        c3_lay = QVBoxLayout(c3_frame)
        c3_lbl = QLabel("CHART 3: PACKET SIZE / MTU DISTRIBUTION")
        c3_lbl.setStyleSheet("color: #94a3b8; font-size: 10px; font-weight: bold;")
        c3_lay.addWidget(c3_lbl)
        self.chart_len = PacketLengthWidget()
        c3_lay.addWidget(self.chart_len)
        grid.addWidget(c3_frame, 1, 0)

        # Chart 4: Top TLS Streams
        c4_frame = QFrame()
        c4_frame.setObjectName("card")
        c4_lay = QVBoxLayout(c4_frame)
        c4_lbl = QLabel("CHART 4: TRAFFIC VOLUME BY TLS STREAM")
        c4_lbl.setStyleSheet("color: #94a3b8; font-size: 10px; font-weight: bold;")
        c4_lay.addWidget(c4_lbl)
        self.chart_streams = StreamComparisonWidget()
        c4_lay.addWidget(self.chart_streams)
        grid.addWidget(c4_frame, 1, 1)

        layout.addLayout(grid)

        # Chart 5 / Summary Table: Top IP Endpoints
        c5_frame = QFrame()
        c5_frame.setObjectName("card")
        c5_lay = QVBoxLayout(c5_frame)
        c5_lbl = QLabel("CHART 5: TOP COMMUNICATION ENDPOINTS & BANDWIDTH CONSUMPTION")
        c5_lbl.setStyleSheet("color: #94a3b8; font-size: 10px; font-weight: bold;")
        c5_lay.addWidget(c5_lbl)

        self.endpoints_lbl = QLabel("No endpoint data loaded yet.")
        self.endpoints_lbl.setStyleSheet("color: #cbd5e1; font-family: monospace; font-size: 12px; padding: 6px;")
        c5_lay.addWidget(self.endpoints_lbl)

        layout.addWidget(c5_frame)

        scroll.setWidget(container)
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.addWidget(scroll)

    def update_analytics(self, packets: List[PacketData], streams: List[TLSStream]):
        if not packets:
            return

        # 1. Classification
        dist = StatisticsEngine.get_classification_distribution(packets)
        self.chart_dist.update_data(dist)

        # 2. Time series
        times, pkts, bytes_arr = StatisticsEngine.get_traffic_over_time(packets)
        self.chart_time.update_data(times, pkts, bytes_arr)

        # 3. Packet Lengths
        labels, counts = StatisticsEngine.get_packet_length_distribution(packets)
        self.chart_len.update_data(labels, counts)

        # 4. Streams
        if streams:
            sorted_streams = sorted(streams, key=lambda s: s.total_bytes, reverse=True)[:6]
            stream_labels = [f"St {s.stream_id} ({s.tls_version})" for s in sorted_streams]
            volumes = [s.total_bytes for s in sorted_streams]
            self.chart_streams.update_data(stream_labels, volumes)

        # 5. Endpoints
        top_eps = StatisticsEngine.get_top_endpoints(packets, top_n=6)
        if top_eps:
            lines = ["IP Address               | Packet Count | Total Volume (KB)"]
            lines.append("------------------------------------------------------------")
            for ip, p_cnt, b_vol in top_eps:
                lines.append(f"{ip:<24} | {p_cnt:>12,} | {b_vol / 1024.0:>16.1f} KB")
            self.endpoints_lbl.setText("\n".join(lines))
