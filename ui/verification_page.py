"""
Wireshark Verification Page:
Supplies standard protocol filters, capture-specific generated filters, 1-click copy buttons,
and explicit instructions for independent manual verification in Wireshark.
"""

from typing import List, Optional
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QScrollArea, QTableWidget, QTableWidgetItem, QHeaderView,
    QPushButton, QApplication
)
from PySide6.QtCore import Qt
from models.packet import PacketData
from models.tls_stream import TLSStream
from ui.components import InfoBanner, CopyableCodeBlock


class WiresharkVerificationPage(QWidget):
    """View providing Wireshark display filter references and student verification procedures."""

    def __init__(self, parent=None):
        super().__init__(parent)

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background: transparent; }")

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(14)

        # 1. Verification Integrity Banner
        integrity_banner = (
            "<b>ACADEMIC & SECURITY INTEGRITY NOTICE:</b> "
            "In professional cybersecurity investigations and network protocol research, software-assisted "
            "analyses must never be taken on faith. Students and analysts are required to launch Wireshark, "
            "apply the exact display filters listed below, and cross-reference frame numbers, packet bytes, "
            "and extension values directly in the raw dissection tree. The application should never pretend "
            "that software-generated classifications replace independent empirical verification."
        )
        layout.addWidget(InfoBanner(integrity_banner, alert_type="warning"))

        # 2. Capture-Specific Generated Filters Card
        cap_card = QFrame()
        cap_card.setObjectName("card")
        cc_layout = QVBoxLayout(cap_card)
        cc_layout.setSpacing(8)

        cc_title = QLabel("CAPTURE-SPECIFIC VERIFICATION FILTERS (Generated from Current Trace)")
        cc_title.setStyleSheet("color: #38bdf8; font-size: 11px; font-weight: bold; letter-spacing: 0.5px;")
        cc_layout.addWidget(cc_title)

        self.cap_filter_container = QVBoxLayout()
        self.cap_filter_container.setSpacing(6)
        cc_layout.addLayout(self.cap_filter_container)

        self.no_cap_lbl = QLabel("Load and analyze a capture file to generate targeted frame and stream filters.")
        self.no_cap_lbl.setStyleSheet("color: #64748b; font-style: italic;")
        self.cap_filter_container.addWidget(self.no_cap_lbl)

        layout.addWidget(cap_card)

        # 3. Standard Wireshark TLS Display Filters Reference Table
        ref_card = QFrame()
        ref_card.setObjectName("card")
        rc_layout = QVBoxLayout(ref_card)
        rc_layout.setSpacing(10)

        ref_title = QLabel("STANDARD PROTOCOL DISPLAY FILTERS (RFC 5246 & RFC 8446)")
        ref_title.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: bold; letter-spacing: 0.5px;")
        rc_layout.addWidget(ref_title)

        filters = [
            ("All TLS Protocol Traffic", "tls", "Displays any packet parsed as TLS record layer."),
            ("Client Hello", "tls.handshake.type == 1", "Filters client negotiation offers, SNI, ALPN, ciphers."),
            ("Server Hello", "tls.handshake.type == 2", "Filters server parameter selection and cipher agreement."),
            ("Plaintext Certificates", "tls.handshake.type == 11", "Isolates X.509 certificate chains (TLS <= 1.2)."),
            ("All Handshake Messages", "tls.handshake", "Matches any TLS handshake message record."),
            ("Encrypted Application Data", "tls.record.content_type == 23", "Isolates symmetric ciphertext application frames."),
            ("TLS Alert Records", "tls.record.content_type == 21", "Displays session termination and warning/fatal notices."),
            ("Change Cipher Spec", "tls.record.content_type == 20", "Signals cryptographic transition (TLS 1.2)."),
            ("Server Key Exchange", "tls.handshake.type == 12", "Filters ephemeral Diffie-Hellman parameters (TLS 1.2)."),
            ("New Session Ticket", "tls.handshake.type == 4", "Session resumption tickets issued by server.")
        ]

        for desc, code, note in filters:
            row = CopyableCodeBlock(code, f"{desc}:")
            rc_layout.addWidget(row)

        layout.addWidget(ref_card)

        # 4. Step-by-Step Independent Verification Procedure
        guide_card = QFrame()
        guide_card.setObjectName("card")
        gc_layout = QVBoxLayout(guide_card)
        gc_layout.setSpacing(8)

        guide_title = QLabel("STEP-BY-STEP VERIFICATION PROCEDURE FOR STUDENTS")
        guide_title.setStyleSheet("color: #10b981; font-size: 11px; font-weight: bold; letter-spacing: 0.5px;")
        gc_layout.addWidget(guide_title)

        steps_text = QLabel(
            "<b>1. Open Capture in Wireshark:</b> Run <code>wireshark &lt;file.pcap&gt;</code>.<br>"
            "<b>2. Verify Handshake Sequence:</b> Apply filter <code>tls.handshake</code>. Confirm frame order:<br>"
            "&nbsp;&nbsp;&nbsp;&nbsp;• In TLS 1.2: Client Hello → Server Hello → Certificate → Server Key Exchange → Client Key Exchange.<br>"
            "&nbsp;&nbsp;&nbsp;&nbsp;• In TLS 1.3: Client Hello (with Key Share extension) → Server Hello (with selected Key Share).<br>"
            "<b>3. Confirm Certificate Privacy:</b> In TLS 1.3, test filter <code>tls.handshake.type == 11</code>. Observe that 0 frames are returned "
            "because certificates are encrypted inside handshake traffic.<br>"
            "<b>4. Inspect Server Name Indication (SNI):</b> Select the Client Hello frame, expand <i>Transport Layer Security → Handshake Protocol → Extension: server_name</i> "
            "to observe the domain requested in cleartext.<br>"
            "<b>5. Check Application Data Payload:</b> Filter <code>tls.record.content_type == 23</code>. Inspect packet byte pane to confirm bytes are high-entropy ciphertext."
        )
        steps_text.setWordWrap(True)
        steps_text.setStyleSheet("color: #cbd5e1; font-size: 12px; line-height: 1.5;")
        gc_layout.addWidget(steps_text)

        layout.addWidget(guide_card)

        scroll.setWidget(container)
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.addWidget(scroll)

    def update_capture_filters(self, packets: List[PacketData], streams: List[TLSStream]):
        """Dynamically populates capture-specific filters based on actual frames."""
        # Clear previous widgets
        while self.cap_filter_container.count():
            item = self.cap_filter_container.takeAt(0)
            widget = item.widget()
            if widget:
                widget.deleteLater()

        if not packets:
            lbl = QLabel("No packets in loaded capture.")
            lbl.setStyleSheet("color: #64748b; font-style: italic;")
            self.cap_filter_container.addWidget(lbl)
            return

        client_hello = next((p for p in packets if p.tls_handshake_type == 1), None)
        server_hello = next((p for p in packets if p.tls_handshake_type == 2), None)
        cert_pkt = next((p for p in packets if p.tls_handshake_type == 11), None)
        app_pkt = next((p for p in packets if p.tls_content_type == 23), None)

        if client_hello:
            self.cap_filter_container.addWidget(
                CopyableCodeBlock(
                    f"frame.number == {client_hello.number} || tcp.stream eq {client_hello.tcp_stream}",
                    f"Observed Client Hello (Frame #{client_hello.number}, Stream {client_hello.tcp_stream}):"
                )
            )

        if server_hello:
            self.cap_filter_container.addWidget(
                CopyableCodeBlock(
                    f"frame.number == {server_hello.number} || tcp.stream eq {server_hello.tcp_stream}",
                    f"Observed Server Hello (Frame #{server_hello.number}, Stream {server_hello.tcp_stream}):"
                )
            )

        if cert_pkt:
            self.cap_filter_container.addWidget(
                CopyableCodeBlock(
                    f"frame.number == {cert_pkt.number}",
                    f"Observed Cleartext Certificate (Frame #{cert_pkt.number}):"
                )
            )

        if streams:
            st0 = streams[0]
            self.cap_filter_container.addWidget(
                CopyableCodeBlock(
                    f"tcp.stream eq {st0.stream_id} && tls",
                    f"Isolate Primary TLS Stream #{st0.stream_id} ({st0.client_ip} <-> {st0.server_ip}):"
                )
            )

        if app_pkt:
            self.cap_filter_container.addWidget(
                CopyableCodeBlock(
                    f"tcp.stream eq {app_pkt.tcp_stream} && tls.record.content_type == 23",
                    f"Encrypted App Data for Stream #{app_pkt.tcp_stream}:"
                )
            )
