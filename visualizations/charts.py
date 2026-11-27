"""
Visualizations: Matplotlib Qt Canvas widgets customized for Dark Theme.
Includes Classification Donut, Time Series, Packet Length Histogram, and Stream Charts.
"""

import os
os.environ["MPLCONFIGDIR"] = "/tmp/matplotlib"

import matplotlib
matplotlib.use("QtAgg")
import matplotlib.pyplot as plt
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure
from PySide6.QtWidgets import QWidget, QVBoxLayout
from typing import Dict, List, Tuple


class DarkThemeCanvas(FigureCanvas):
    """Base Matplotlib canvas styled for the dark cybersecurity interface."""

    def __init__(self, width=5, height=3, dpi=100):
        # Configure dark aesthetic
        plt.style.use("dark_background")
        self.fig = Figure(figsize=(width, height), dpi=dpi, facecolor="#161e2e")
        super().__init__(self.fig)
        self.setStyleSheet("background-color: #161e2e; border-radius: 8px;")


class ClassificationChartWidget(QWidget):
    """Donut chart showing breakdown of TLS and non-TLS packets."""

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.canvas = DarkThemeCanvas(width=4, height=3)
        layout.addWidget(self.canvas)

    def update_data(self, dist: Dict[str, int]):
        self.canvas.fig.clear()
        ax = self.canvas.fig.add_subplot(111)
        ax.set_facecolor("#161e2e")

        # Filter out 0 count entries
        labels = []
        sizes = []
        colors_map = {
            "Client Hello": "#3b82f6",
            "Server Hello": "#10b981",
            "Certificate": "#f59e0b",
            "Encrypted Application Data": "#8b5cf6",
            "TLS Alert": "#ef4444",
            "Other TLS Records": "#06b6d4",
            "Non-TLS": "#475569"
        }
        colors = []

        for k, v in dist.items():
            if v > 0:
                labels.append(k)
                sizes.append(v)
                colors.append(colors_map.get(k, "#64748b"))

        if not sizes:
            ax.text(0.5, 0.5, "No Packet Data Available", color="#94a3b8", ha="center", va="center")
            ax.axis("off")
        else:
            wedges, texts, autotexts = ax.pie(
                sizes,
                labels=labels,
                colors=colors,
                autopct="%1.1f%%",
                startangle=140,
                pctdistance=0.75,
                textprops=dict(color="#cbd5e1", fontsize=8),
                wedgeprops=dict(width=0.45, edgecolor="#0f141c", linewidth=1.5)
            )
            for autotext in autotexts:
                autotext.set_color("#ffffff")
                autotext.set_weight("bold")
                autotext.set_fontsize(8)

        self.canvas.fig.tight_layout()
        self.canvas.draw()


class TrafficOverTimeWidget(QWidget):
    """Line / Filled area plot showing traffic rate over capture duration."""

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.canvas = DarkThemeCanvas(width=6, height=3)
        layout.addWidget(self.canvas)

    def update_data(self, times: List[float], pkt_counts: List[int], byte_counts: List[int]):
        self.canvas.fig.clear()
        ax1 = self.canvas.fig.add_subplot(111)
        ax1.set_facecolor("#161e2e")

        if not times or not pkt_counts:
            ax1.text(0.5, 0.5, "No Capture Data to Plot", color="#94a3b8", ha="center", va="center")
            ax1.axis("off")
        else:
            rel_times = [t - times[0] for t in times]
            # Primary: Packets
            color_pkt = "#3b82f6"
            ax1.set_xlabel("Time from Start (seconds)", color="#94a3b8", fontsize=9)
            ax1.set_ylabel("Packets / Interval", color=color_pkt, fontsize=9)
            line1 = ax1.plot(rel_times, pkt_counts, color=color_pkt, lw=2, marker="o", markersize=3, label="Packets")
            ax1.fill_between(rel_times, pkt_counts, alpha=0.15, color=color_pkt)
            ax1.tick_params(axis="x", labelcolor="#94a3b8", labelsize=8)
            ax1.tick_params(axis="y", labelcolor=color_pkt, labelsize=8)
            ax1.grid(True, color="#334155", linestyle="--", alpha=0.4)

            # Secondary: KB
            ax2 = ax1.twinx()
            color_bytes = "#8b5cf6"
            kb_counts = [b / 1024.0 for b in byte_counts]
            ax2.set_ylabel("Kilobytes / Interval", color=color_bytes, fontsize=9)
            line2 = ax2.plot(rel_times, kb_counts, color=color_bytes, lw=1.5, linestyle=":", label="Data Volume (KB)")
            ax2.tick_params(axis="y", labelcolor=color_bytes, labelsize=8)

        self.canvas.fig.tight_layout()
        self.canvas.draw()


class PacketLengthWidget(QWidget):
    """Bar chart of packet length distributions."""

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.canvas = DarkThemeCanvas(width=4, height=3)
        layout.addWidget(self.canvas)

    def update_data(self, labels: List[str], counts: List[int]):
        self.canvas.fig.clear()
        ax = self.canvas.fig.add_subplot(111)
        ax.set_facecolor("#161e2e")

        if not counts or sum(counts) == 0:
            ax.text(0.5, 0.5, "No Packet Size Data", color="#94a3b8", ha="center", va="center")
            ax.axis("off")
        else:
            bars = ax.bar(labels, counts, color="#06b6d4", edgecolor="#0891b2", width=0.55)
            ax.set_ylabel("Count", color="#94a3b8", fontsize=9)
            ax.tick_params(axis="x", labelcolor="#cbd5e1", labelsize=8, rotation=15)
            ax.tick_params(axis="y", labelcolor="#94a3b8", labelsize=8)
            ax.grid(axis="y", color="#334155", linestyle="--", alpha=0.4)

            # Bar value labels
            for bar in bars:
                h = bar.get_height()
                if h > 0:
                    ax.annotate(f"{h}",
                        xy=(bar.get_x() + bar.get_width() / 2, h),
                        xytext=(0, 2),
                        textcoords="offset points",
                        ha="center", va="bottom",
                        color="#ffffff", fontsize=7
                    )

        self.canvas.fig.tight_layout()
        self.canvas.draw()


class StreamComparisonWidget(QWidget):
    """Bar chart comparing packet / byte volume across TLS streams."""

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.canvas = DarkThemeCanvas(width=5, height=3)
        layout.addWidget(self.canvas)

    def update_data(self, stream_labels: List[str], byte_volumes: List[int]):
        self.canvas.fig.clear()
        ax = self.canvas.fig.add_subplot(111)
        ax.set_facecolor("#161e2e")

        if not byte_volumes or sum(byte_volumes) == 0:
            ax.text(0.5, 0.5, "No Stream Data", color="#94a3b8", ha="center", va="center")
            ax.axis("off")
        else:
            kb_vols = [b / 1024.0 for b in byte_volumes]
            bars = ax.barh(stream_labels, kb_vols, color="#10b981", edgecolor="#059669", height=0.5)
            ax.set_xlabel("Volume (KB)", color="#94a3b8", fontsize=9)
            ax.tick_params(axis="x", labelcolor="#94a3b8", labelsize=8)
            ax.tick_params(axis="y", labelcolor="#cbd5e1", labelsize=8)
            ax.grid(axis="x", color="#334155", linestyle="--", alpha=0.4)

        self.canvas.fig.tight_layout()
        self.canvas.draw()
