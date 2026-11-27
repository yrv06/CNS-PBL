"""
TLS Handshake Page:
Interactive visualization of observed handshake exchanges grouped by TCP stream,
timeline navigation, and educational TLS 1.2 vs TLS 1.3 protocol comparison.
"""

from typing import List, Dict, Any, Optional
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QComboBox,
    QFrame, QSplitter, QTableWidget, QTableWidgetItem,
    QHeaderView, QTabWidget, QTextEdit, QScrollArea
)
from PySide6.QtCore import Qt, Signal
from models.tls_stream import TLSStream
from visualizations.timeline import HandshakeTimelineWidget
from ui.components import StatCard, InfoBanner


class HandshakePage(QWidget):
    """View dedicated to exploring TLS handshake sequences."""

    packet_nav_requested = Signal(int)  # jump to packet explorer

    def __init__(self, parent=None):
        super().__init__(parent)
        self.streams: List[TLSStream] = []
        self.current_stream: Optional[TLSStream] = None

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(12)

        # 1. Stream Selector Bar
        top_bar = QFrame()
        top_bar.setObjectName("card")
        tb_layout = QHBoxLayout(top_bar)
        tb_layout.setContentsMargins(10, 8, 10, 8)
        tb_layout.setSpacing(12)

        stream_lbl = QLabel("Select TLS Stream:")
        stream_lbl.setStyleSheet("color: #f8fafc; font-weight: bold; font-size: 13px;")
        tb_layout.addWidget(stream_lbl)

        self.stream_combo = QComboBox()
        self.stream_combo.setMinimumWidth(320)
        self.stream_combo.currentIndexChanged.connect(self._on_stream_changed)
        tb_layout.addWidget(self.stream_combo)
        tb_layout.addStretch()

        self.lbl_stream_status = QLabel("Status: No Stream Selected")
        self.lbl_stream_status.setStyleSheet("color: #94a3b8; font-weight: bold; font-size: 12px;")
        tb_layout.addWidget(self.lbl_stream_status)

        main_layout.addWidget(top_bar)

        # 2. Main Splitter: Left = Stream Info & Handshake Timeline; Right = TLS 1.2 vs 1.3 Educational Matrix
        splitter = QSplitter(Qt.Horizontal)
        splitter.setStyleSheet("QSplitter::handle { background-color: #1e293b; width: 4px; }")

        # Left Panel: Timeline & Observed Evidence
        left_panel = QWidget()
        lp_layout = QVBoxLayout(left_panel)
        lp_layout.setContentsMargins(0, 0, 0, 0)
        lp_layout.setSpacing(10)

        # Stream Parameter Summary Card
        self.stream_card = QFrame()
        self.stream_card.setObjectName("card")
        sc_layout = QVBoxLayout(self.stream_card)
        sc_layout.setSpacing(6)

        sc_title = QLabel("STREAM PARAMETERS")
        sc_title.setStyleSheet("color: #94a3b8; font-size: 10px; font-weight: bold;")
        sc_layout.addWidget(sc_title)

        self.lbl_endpoints = QLabel("Endpoints: -")
        self.lbl_proto = QLabel("Negotiated Version: -")
        self.lbl_cipher = QLabel("Cipher Suite: -")
        self.lbl_sni = QLabel("Server Name (SNI): -")
        self.lbl_alpn = QLabel("ALPN: -")

        for lbl in (self.lbl_endpoints, self.lbl_proto, self.lbl_cipher, self.lbl_sni, self.lbl_alpn):
            lbl.setStyleSheet("color: #cbd5e1; font-size: 12px; font-family: monospace;")
            sc_layout.addWidget(lbl)

        lp_layout.addWidget(self.stream_card)

        # Timeline Header & Widget
        tl_header = QLabel("OBSERVED HANDSHAKE TIMELINE (Click frame to jump)")
        tl_header.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: bold; letter-spacing: 0.5px;")
        lp_layout.addWidget(tl_header)

        self.timeline_widget = HandshakeTimelineWidget()
        self.timeline_widget.packet_nav_requested.connect(self.packet_nav_requested.emit)
        lp_layout.addWidget(self.timeline_widget, 1)

        splitter.addWidget(left_panel)

        # Right Panel: TLS 1.2 vs TLS 1.3 Protocol Comparison & Educational Knowledge Base
        right_panel = QWidget()
        rp_layout = QVBoxLayout(right_panel)
        rp_layout.setContentsMargins(0, 0, 0, 0)
        rp_layout.setSpacing(10)

        info_header = QLabel("TLS 1.2 vs TLS 1.3 ARCHITECTURAL COMPARISON")
        info_header.setStyleSheet("color: #38bdf8; font-size: 12px; font-weight: bold; letter-spacing: 0.5px;")
        rp_layout.addWidget(info_header)

        # Tabbed educational comparison
        self.edu_tabs = QTabWidget()

        # Tab 1: Comparison Table
        tab_comp = QTextEdit()
        tab_comp.setReadOnly(True)
        tab_comp.setHtml("""
        <div style='color: #cbd5e1; font-family: sans-serif; font-size: 12px;'>
            <table width='100%' border='1' cellspacing='0' cellpadding='6' style='border-collapse: collapse; border-color: #334155;'>
                <tr style='background-color: #1e293b; color: #f8fafc;'>
                    <th align='left'>Architectural Feature</th>
                    <th align='left'>TLS 1.2 (RFC 5246)</th>
                    <th align='left'>TLS 1.3 (RFC 8446)</th>
                </tr>
                <tr>
                    <td><b>Handshake Roundtrips</b></td>
                    <td>2-RTT (2 round trips to begin app data)</td>
                    <td>1-RTT (0-RTT resumption supported)</td>
                </tr>
                <tr style='background-color: #111a2e;'>
                    <td><b>Key Exchange Mechanism</b></td>
                    <td>RSA / DHE / ECDHE selected during ServerHello; Client sends key in Step 3</td>
                    <td>Diffie-Hellman Key Share sent immediately in ClientHello</td>
                </tr>
                <tr>
                    <td><b>Certificate Visibility</b></td>
                    <td><span style='color: #f59e0b;'>Cleartext</span> on the wire (vulnerable to passive sniffing)</td>
                    <td><span style='color: #10b981;'>Encrypted</span> under server handshake keys</td>
                </tr>
                <tr style='background-color: #111a2e;'>
                    <td><b>Handshake Encryption</b></td>
                    <td>Only Finished and Application Data encrypted</td>
                    <td>EncryptedExtensions, Certificate, Verify, and Finished encrypted</td>
                </tr>
                <tr>
                    <td><b>Change Cipher Spec</b></td>
                    <td>Required explicit record to activate symmetric cipher</td>
                    <td>Removed (retained only as dummy record for middlebox compatibility)</td>
                </tr>
                <tr style='background-color: #111a2e;'>
                    <td><b>Cryptographic Security</b></td>
                    <td>Allows legacy static RSA, CBC modes, SHA-1, RC4</td>
                    <td>Only AEAD ciphers permitted (AES-GCM, ChaCha20-Poly1305, AES-CCM)</td>
                </tr>
            </table>
        </div>
        """)
        self.edu_tabs.addTab(tab_comp, "Protocol Comparison Matrix")

        # Tab 2: Security & Privacy Analysis
        tab_sec = QTextEdit()
        tab_sec.setReadOnly(True)
        tab_sec.setHtml("""
        <div style='color: #cbd5e1; font-size: 12px; line-height: 1.5;'>
            <h4 style='color: #38bdf8; margin-bottom: 4px;'>Cryptographic Forward Secrecy</h4>
            <p>In TLS 1.3, static RSA key exchange has been completely eliminated. Forward secrecy is mandatory,
            ensuring that even if a server's long-term private key is compromised in the future, past recorded
            sessions cannot be decrypted.</p>

            <h4 style='color: #38bdf8; margin-bottom: 4px;'>Metadata Leakage & Encrypted Client Hello (ECH)</h4>
            <p>While TLS 1.3 successfully encrypts digital certificates, the Server Name Indication (SNI) extension
            in the Client Hello remains visible in standard implementations. Encrypted Client Hello (ECH) is an emerging
            extension standard to encrypt the initial Client Hello parameters, sealing this final cleartext metadata channel.</p>

            <h4 style='color: #38bdf8; margin-bottom: 4px;'>Cipher Suite Simplification</h4>
            <p>TLS 1.2 cipher suite strings conflated authentication, key exchange, bulk encryption, and hash algorithm
            (e.g., <code>TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384</code>). TLS 1.3 decouples these components and uses
            streamlined ciphers like <code>TLS_AES_256_GCM_SHA384</code>.</p>
        </div>
        """)
        self.edu_tabs.addTab(tab_sec, "Security & Privacy Analysis")

        rp_layout.addWidget(self.edu_tabs)
        splitter.addWidget(right_panel)

        splitter.setSizes([500, 420])
        main_layout.addWidget(splitter)

    def set_streams(self, streams: List[TLSStream]):
        self.streams = streams
        self.stream_combo.blockSignals(True)
        self.stream_combo.clear()

        if not streams:
            self.stream_combo.addItem("No TLS streams found in capture")
            self.lbl_stream_status.setText("Status: No Streams")
            self.stream_combo.blockSignals(False)
            self.timeline_widget.set_steps([])
            return

        for s in streams:
            label = f"Stream {s.stream_id}: {s.endpoint_display} ({s.tls_version})"
            self.stream_combo.addItem(label, s.stream_id)

        self.stream_combo.blockSignals(False)
        self.stream_combo.setCurrentIndex(0)
        self._on_stream_changed(0)

    def _on_stream_changed(self, index: int):
        if not self.streams or index < 0 or index >= len(self.streams):
            return
        st = self.streams[index]
        self.current_stream = st

        self.lbl_stream_status.setText(f"Status: {st.handshake_status}")
        status_color = "#10b981" if st.handshake_status == "Completed" else ("#ef4444" if "Alert" in st.handshake_status else "#f59e0b")
        self.lbl_stream_status.setStyleSheet(f"color: {status_color}; font-weight: bold; font-size: 12px;")

        self.lbl_endpoints.setText(f"Endpoints: {st.client_ip}:{st.client_port} → {st.server_ip}:{st.server_port}")
        self.lbl_proto.setText(f"Negotiated Version: {st.tls_version}")
        self.lbl_cipher.setText(f"Cipher Suite: {st.selected_cipher_suite or 'Not Determined / Incomplete'}")
        self.lbl_sni.setText(f"Server Name (SNI): {st.sni or 'None observed'}")
        self.lbl_alpn.setText(f"ALPN Protocol: {st.alpn or 'None observed'}")

        self.timeline_widget.set_steps(st.handshake_steps)
