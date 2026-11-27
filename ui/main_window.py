"""
Main Application Window:
Coordinates navigation sidebar, top header toolbar, asynchronous packet parsing worker,
and multi-page view stack.
"""

import os
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QHBoxLayout, QVBoxLayout, QFrame,
    QLabel, QPushButton, QStackedWidget, QFileDialog,
    QProgressBar, QMessageBox, QStatusBar
)
from PySide6.QtCore import Qt, QThread, Signal
from ui.styles import DARK_THEME_QSS
from ui.sidebar import Sidebar
from ui.overview_page import OverviewPage
from ui.packet_explorer import PacketExplorer
from ui.handshake_page import HandshakePage
from ui.analytics_page import AnalyticsPage
from ui.verification_page import WiresharkVerificationPage
from ui.about_page import AboutPage
from ui.decryption_dialog import DecryptionDialog
from core.capture_loader import CaptureLoader, CaptureResult
from core.report_generator import ReportGenerator
from core.tshark_engine import TSharkEngine


class AnalysisWorker(QThread):
    """Background worker thread to parse captures without blocking UI event loop."""

    progress_updated = Signal(int, str)
    analysis_finished = Signal(object)
    analysis_failed = Signal(str)

    def __init__(self, pcap_path: str, keylog_path: str = ""):
        super().__init__()
        self.pcap_path = pcap_path
        self.keylog_path = keylog_path
        self.loader = CaptureLoader()

    def run(self):
        try:
            def cb(pct, msg):
                self.progress_updated.emit(pct, msg)

            result = self.loader.load_capture(
                filepath=self.pcap_path,
                keylog_path=self.keylog_path if self.keylog_path else None,
                progress_cb=cb
            )
            self.analysis_finished.emit(result)
        except Exception as e:
            self.analysis_failed.emit(str(e))


class MainWindow(QMainWindow):
    """Primary desktop GUI window for TLS Traffic Analyzer."""

    def __init__(self):
        super().__init__()
        self.setWindowTitle("TLS Traffic Analyzer — Network Security & TLS Packet Analysis")
        self.resize(1280, 820)
        self.setMinimumSize(1024, 680)

        # Apply global stylesheet
        self.setStyleSheet(DARK_THEME_QSS)

        self.current_capture_path = ""
        self.current_keylog_path = ""
        self.capture_result: Optional[CaptureResult] = None
        self.worker: Optional[AnalysisWorker] = None

        # Build UI layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        root_layout = QVBoxLayout(central_widget)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # 1. Top Header Bar
        self.header_frame = QFrame()
        self.header_frame.setObjectName("topHeader")
        hf_layout = QHBoxLayout(self.header_frame)
        hf_layout.setContentsMargins(16, 8, 16, 8)
        hf_layout.setSpacing(12)

        # Brand / Titles
        title_box = QVBoxLayout()
        title_box.setSpacing(1)
        self.app_title = QLabel("TLS Traffic Analyzer")
        self.app_title.setStyleSheet("color: #f8fafc; font-size: 15px; font-weight: bold; letter-spacing: 0.5px;")
        self.app_sub = QLabel("Network Security & Cryptographic Protocol Analysis")
        self.app_sub.setStyleSheet("color: #94a3b8; font-size: 11px;")
        title_box.addWidget(self.app_title)
        title_box.addWidget(self.app_sub)
        hf_layout.addLayout(title_box)

        hf_layout.addStretch()

        # Capture status indicator in header
        self.hdr_file_lbl = QLabel("No Capture Loaded")
        self.hdr_file_lbl.setStyleSheet("color: #cbd5e1; font-size: 12px; font-weight: 500; background-color: #0b111e; padding: 4px 10px; border-radius: 4px; border: 1px solid #1e293b;")
        hf_layout.addWidget(self.hdr_file_lbl)

        # Decrypt Keylog Button
        self.btn_keylog = QPushButton("🔑 TLS Key Log...")
        self.btn_keylog.setObjectName("actionSecondary")
        self.btn_keylog.setCursor(Qt.PointingHandCursor)
        self.btn_keylog.clicked.connect(self._open_decryption_dialog)
        hf_layout.addWidget(self.btn_keylog)

        # Analyze Header Button
        self.btn_analyze = QPushButton("▶ Analyze")
        self.btn_analyze.setObjectName("actionPrimary")
        self.btn_analyze.setCursor(Qt.PointingHandCursor)
        self.btn_analyze.setEnabled(False)
        self.btn_analyze.clicked.connect(self.start_analysis)
        hf_layout.addWidget(self.btn_analyze)

        # Export PDF Report Button
        self.btn_export = QPushButton("📄 Export Report")
        self.btn_export.setObjectName("actionSecondary")
        self.btn_export.setCursor(Qt.PointingHandCursor)
        self.btn_export.setEnabled(False)
        self.btn_export.clicked.connect(self.export_pdf_report)
        hf_layout.addWidget(self.btn_export)

        root_layout.addWidget(self.header_frame)

        # 2. Body: Left Sidebar + Right Stacked Pages
        body_layout = QHBoxLayout()
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(0)

        self.sidebar = Sidebar()
        self.sidebar.page_changed.connect(self._on_nav_changed)
        body_layout.addWidget(self.sidebar)

        # Stacked Pages
        self.stack = QStackedWidget()

        self.page_overview = OverviewPage()
        self.page_overview.open_file_requested.connect(self._on_file_selected)
        self.page_overview.analyze_requested.connect(self.start_analysis)
        self.stack.addWidget(self.page_overview)  # Index 0

        self.page_explorer = PacketExplorer()
        self.stack.addWidget(self.page_explorer)  # Index 1

        self.page_handshake = HandshakePage()
        self.page_handshake.packet_nav_requested.connect(self._jump_to_packet_in_explorer)
        self.stack.addWidget(self.page_handshake)  # Index 2

        self.page_analytics = AnalyticsPage()
        self.stack.addWidget(self.page_analytics)  # Index 3

        self.page_verification = WiresharkVerificationPage()
        self.stack.addWidget(self.page_verification)  # Index 4

        self.page_about = AboutPage()
        self.stack.addWidget(self.page_about)  # Index 5

        body_layout.addWidget(self.stack, 1)
        root_layout.addLayout(body_layout, 1)

        # 3. Status Bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)

        self.status_msg = QLabel("Ready")
        self.status_msg.setStyleSheet("color: #94a3b8; font-size: 11px;")
        self.status_bar.addWidget(self.status_msg, 1)

        self.progress_bar = QProgressBar()
        self.progress_bar.setMaximumWidth(220)
        self.progress_bar.setMaximumHeight(14)
        self.progress_bar.setVisible(False)
        self.progress_bar.setStyleSheet("""
            QProgressBar {
                border: 1px solid #334155;
                border-radius: 3px;
                background-color: #0f172a;
                text-align: center;
                color: white;
                font-size: 9px;
            }
            QProgressBar::chunk {
                background-color: #2563eb;
                border-radius: 2px;
            }
        """)
        self.status_bar.addPermanentWidget(self.progress_bar)

        # Check TShark Availability
        engine = TSharkEngine()
        if engine.is_available():
            self.sidebar.set_engine_status("TShark Active", True)
            self.status_msg.setText(f"TShark engine ready: {engine.version_str}")
        else:
            self.sidebar.set_engine_status("TShark Missing", False)
            self.status_msg.setText("Warning: TShark not found. Install Wireshark for packet parsing.")

    def _on_nav_changed(self, index: int):
        self.stack.setCurrentIndex(index)

    def _jump_to_packet_in_explorer(self, packet_number: int):
        self.sidebar.set_active_index(1)
        self.stack.setCurrentIndex(1)
        self.page_explorer.select_packet_by_number(packet_number)

    def _on_file_selected(self, filepath: str):
        self.current_capture_path = filepath
        fname = os.path.basename(filepath)
        self.hdr_file_lbl.setText(f"Loaded: {fname}")
        self.hdr_file_lbl.setStyleSheet("color: #38bdf8; font-weight: bold; background-color: #0c182b; padding: 4px 10px; border-radius: 4px; border: 1px solid #2563eb;")
        self.btn_analyze.setEnabled(True)
        self.status_msg.setText(f"Loaded capture file: {filepath}")

    def _open_decryption_dialog(self):
        dlg = DecryptionDialog(self.current_keylog_path, self)
        if dlg.exec():
            self.current_keylog_path = dlg.get_keylog_path()
            if self.current_keylog_path:
                self.btn_keylog.setText("🔑 Key Log Active")
                self.btn_keylog.setStyleSheet("background-color: #064e3b; color: #6ee7b7; border: 1px solid #10b981;")
                self.status_msg.setText(f"Configured SSLKEYLOGFILE: {self.current_keylog_path}")
            else:
                self.btn_keylog.setText("🔑 TLS Key Log...")
                self.btn_keylog.setStyleSheet("")
                self.status_msg.setText("TLS key log cleared.")

    def start_analysis(self):
        if not self.current_capture_path:
            QMessageBox.warning(self, "No Capture File", "Please select a PCAP or PCAPNG file first.")
            return

        engine = TSharkEngine()
        if not engine.is_available():
            QMessageBox.critical(
                self, "TShark Missing",
                "TShark binary could not be found.\n\n"
                "Please install Wireshark or run: brew install wireshark\n"
                "Standard macOS Wireshark path: /Applications/Wireshark.app/Contents/MacOS/tshark"
            )
            return

        self.btn_analyze.setEnabled(False)
        self.btn_export.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.progress_bar.setValue(0)
        self.status_msg.setText("Launching TShark background dissection...")

        self.worker = AnalysisWorker(self.current_capture_path, self.current_keylog_path)
        self.worker.progress_updated.connect(self._on_progress_update)
        self.worker.analysis_finished.connect(self._on_analysis_finished)
        self.worker.analysis_failed.connect(self._on_analysis_failed)
        self.worker.start()

    def _on_progress_update(self, pct: int, msg: str):
        self.progress_bar.setValue(pct)
        self.status_msg.setText(msg)

    def _on_analysis_finished(self, result: CaptureResult):
        self.capture_result = result
        self.progress_bar.setVisible(False)
        self.btn_analyze.setEnabled(True)
        self.btn_export.setEnabled(True)

        s = result.summary
        self.status_msg.setText(
            f"Analysis complete: {s.get('total_packets', 0):,} packets, {s.get('tls_packets', 0):,} TLS records, {len(result.streams)} streams."
        )

        # Distribute parsed models across all page views
        self.page_overview.update_analysis_results(result)
        self.page_explorer.set_packets(result.packets)
        self.page_handshake.set_streams(result.streams)
        self.page_analytics.update_analytics(result.packets, result.streams)
        self.page_verification.update_capture_filters(result.packets, result.streams)

    def _on_analysis_failed(self, error_msg: str):
        self.progress_bar.setVisible(False)
        self.btn_analyze.setEnabled(True)
        self.status_msg.setText(f"Analysis failed: {error_msg}")
        QMessageBox.critical(self, "Analysis Error", f"Failed to analyze capture:\n\n{error_msg}")

    def export_pdf_report(self):
        if not self.capture_result:
            QMessageBox.warning(self, "No Analysis Data", "Please load and analyze a capture file before exporting a report.")
            return

        default_name = f"TLS_Analysis_Report_{os.path.splitext(self.capture_result.filename)[0]}.pdf"
        save_path, _ = QFileDialog.getSaveFileName(
            self, "Export Analysis Report (PDF)", default_name, "PDF Documents (*.pdf)"
        )
        if not save_path:
            return

        try:
            self.status_msg.setText("Compiling PDF report with ReportLab...")
            ReportGenerator.generate_pdf(save_path, self.capture_result)
            self.status_msg.setText(f"Report exported: {os.path.basename(save_path)}")
            QMessageBox.information(
                self, "Report Exported",
                f"Analysis report has been successfully generated and saved to:\n\n{save_path}"
            )
        except Exception as e:
            QMessageBox.critical(self, "Export Failed", f"Failed to generate PDF report:\n\n{e}")
            self.status_msg.setText(f"Export error: {e}")
