"""
About & Documentation Page:
Presents course information, university cybersecurity project context,
architectural summary, and protocol standards references.
"""

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QFrame, QScrollArea, QTextEdit
)
from ui.components import InfoBanner


class AboutPage(QWidget):
    """View presenting project background, architecture, and references."""

    def __init__(self, parent=None):
        super().__init__(parent)

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background: transparent; }")

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(14)

        header_lbl = QLabel("PROJECT SPECIFICATIONS & DOCUMENTATION")
        header_lbl.setStyleSheet("color: #38bdf8; font-size: 14px; font-weight: bold; letter-spacing: 0.5px;")
        layout.addWidget(header_lbl)

        card = QFrame()
        card.setObjectName("card")
        c_layout = QVBoxLayout(card)
        c_layout.setSpacing(10)

        info = QTextEdit()
        info.setReadOnly(True)
        info.setHtml("""
        <div style='color: #cbd5e1; font-family: sans-serif; font-size: 12px; line-height: 1.6;'>
            <h3 style='color: #f8fafc; margin-top: 0;'>TLS Traffic Analyzer — University Cybersecurity Project</h3>
            <p>This desktop application was engineered as an advanced academic tool for <b>Computer Networks</b> and <b>Cybersecurity</b> courses.
            It provides empirical, packet-level protocol dissection of Transport Layer Security (TLS) traffic captured in real PCAP and PCAPNG traces.</p>

            <h4 style='color: #38bdf8;'>Core Capabilities</h4>
            <ul>
                <li><b>Native Desktop GUI:</b> Built on PySide6 (Qt 6) with a modern dark cybersecurity theme.</li>
                <li><b>TShark Subprocess Integration:</b> Directly interfaces with Wireshark's native TShark dissector engine for 100% standard compliance.</li>
                <li><b>Chronological Handshake Reconstruction:</b> Differentiates observed, encrypted, and missing handshake messages for both TLS 1.2 and TLS 1.3.</li>
                <li><b>Side-Channel Metadata Analysis:</b> Evaluates Server Name Indication (SNI), ALPN, packet length distributions, and traffic flow over time.</li>
                <li><b>X.509 Certificate Inspection:</b> Analyzes subject names, issuer hierarchies, SANs, validity dates, and public key algorithms.</li>
                <li><b>Independent Wireshark Verification:</b> Generates exact display filters for student peer review and grading reproducibility.</li>
                <li><b>Academic PDF Report Generation:</b> Produces structured, publication-grade analysis reports with ReportLab.</li>
            </ul>

            <h4 style='color: #38bdf8;'>Standard RFC References</h4>
            <ul>
                <li><b>RFC 5246:</b> The Transport Layer Security (TLS) Protocol Version 1.2</li>
                <li><b>RFC 8446:</b> The Transport Layer Security (TLS) Protocol Version 1.3</li>
                <li><b>RFC 6066:</b> Transport Layer Security (TLS) Extensions (SNI, Status Request)</li>
                <li><b>RFC 7301:</b> Transport Layer Security (TLS) Application-Layer Protocol Negotiation Extension (ALPN)</li>
                <li><b>RFC 5280:</b> Internet X.509 Public Key Infrastructure Certificate and CRL Profile</li>
            </ul>

            <h4 style='color: #38bdf8;'>Architecture & Technology Stack</h4>
            <table width='100%' border='1' cellspacing='0' cellpadding='5' style='border-color: #334155; border-collapse: collapse;'>
                <tr style='background-color: #1e293b; color: #f8fafc;'>
                    <th>Component</th>
                    <th>Technology</th>
                    <th>Role</th>
                </tr>
                <tr>
                    <td>GUI Framework</td>
                    <td>PySide6 (Qt 6)</td>
                    <td>Desktop interface, responsive dark theme, event loop</td>
                </tr>
                <tr style='background-color: #111a2e;'>
                    <td>Dissection Engine</td>
                    <td>TShark Native CLI</td>
                    <td>RFC-compliant packet dissection and header extraction</td>
                </tr>
                <tr>
                    <td>Visualizations</td>
                    <td>Matplotlib QtAgg</td>
                    <td>Dark-themed charts (Donut, Timeline, Histograms, Bars)</td>
                </tr>
                <tr style='background-color: #111a2e;'>
                    <td>PDF Reports</td>
                    <td>ReportLab</td>
                    <td>Structured, academic PDF generation with tables and statistics</td>
                </tr>
            </table>
        </div>
        """)
        c_layout.addWidget(info)
        layout.addWidget(card)

        scroll.setWidget(container)
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.addWidget(scroll)
