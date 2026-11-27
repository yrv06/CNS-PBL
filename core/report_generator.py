"""
ReportLab PDF Report Generator for TLS Traffic Analysis.
Builds an academic and professional cybersecurity report containing:
- Project Title, Metadata, Executive Summary
- Capture Details & Packet Statistics
- TLS Stream Breakdown
- Handshake Analysis (TLS 1.2 vs TLS 1.3)
- Certificate Extraction & Validation Analysis
- Encrypted Traffic Findings
- Wireshark Verification Guide
- Limitations and Conclusions
"""

import os
from typing import Dict, Any, List
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether, HRFlowable
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY


class ReportGenerator:
    """Generates professional PDF analysis reports."""

    @staticmethod
    def generate_pdf(
        output_filepath: str,
        capture_result: Any  # CaptureResult object
    ) -> str:
        """Constructs and saves PDF document."""
        doc = SimpleDocTemplate(
            output_filepath,
            pagesize=letter,
            rightMargin=40,
            leftMargin=40,
            topMargin=40,
            bottomMargin=40
        )

        styles = getSampleStyleSheet()

        # Custom Styles
        title_style = ParagraphStyle(
            'DocTitle',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=22,
            leading=26,
            textColor=colors.HexColor('#0f172a'),
            alignment=TA_CENTER
        )
        subtitle_style = ParagraphStyle(
            'DocSubtitle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=12,
            leading=16,
            textColor=colors.HexColor('#2563eb'),
            alignment=TA_CENTER
        )
        h1_style = ParagraphStyle(
            'SectionH1',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=14,
            leading=18,
            textColor=colors.HexColor('#1e293b'),
            spaceBefore=14,
            spaceAfter=6
        )
        h2_style = ParagraphStyle(
            'SectionH2',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=11,
            leading=14,
            textColor=colors.HexColor('#334155'),
            spaceBefore=8,
            spaceAfter=4
        )
        body_style = ParagraphStyle(
            'BodyTextCustom',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=9.5,
            leading=13,
            textColor=colors.HexColor('#334155'),
            alignment=TA_JUSTIFY
        )
        code_style = ParagraphStyle(
            'CodeCustom',
            parent=styles['Normal'],
            fontName='Courier',
            fontSize=8.5,
            leading=11,
            textColor=colors.HexColor('#0f172a')
        )

        story = []

        # 1. Header & Title
        story.append(Spacer(1, 10))
        story.append(Paragraph("TLS Traffic Analysis Report", title_style))
        story.append(Spacer(1, 4))
        story.append(Paragraph("Network Security & Cryptographic Protocol Analysis", subtitle_style))
        story.append(Spacer(1, 10))
        story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#2563eb'), spaceBefore=2, spaceAfter=14))

        # 2. Executive Summary
        story.append(Paragraph("1. Executive Summary & Objectives", h1_style))
        summary_text = (
            "This document presents a comprehensive, empirical packet-level security evaluation of "
            "Transport Layer Security (TLS) traffic captured from real-world network communications. "
            "The objective of this analysis is to inspect cryptographic parameters, evaluate "
            "handshake message exchanges across TLS 1.2 and TLS 1.3, analyze stream volume metrics, "
            "and provide reproducible Wireshark verification filters."
        )
        story.append(Paragraph(summary_text, body_style))
        story.append(Spacer(1, 10))

        # 3. Capture Metadata & Summary Metrics Table
        story.append(Paragraph("2. Capture File Information & Global Statistics", h1_style))
        s = capture_result.summary

        meta_data = [
            [Paragraph("<b>Capture File:</b>", body_style), Paragraph(capture_result.filename, body_style),
             Paragraph("<b>File Size:</b>", body_style), Paragraph(f"{capture_result.filesize:,} bytes", body_style)],
            [Paragraph("<b>Total Packets:</b>", body_style), Paragraph(str(s.get("total_packets", 0)), body_style),
             Paragraph("<b>TCP Packets:</b>", body_style), Paragraph(str(s.get("tcp_packets", 0)), body_style)],
            [Paragraph("<b>TLS Packets:</b>", body_style), Paragraph(str(s.get("tls_packets", 0)), body_style),
             Paragraph("<b>TLS Streams:</b>", body_style), Paragraph(str(s.get("tls_streams", 0)), body_style)],
            [Paragraph("<b>Capture Duration:</b>", body_style), Paragraph(f"{s.get('duration_sec', 0.0)} seconds", body_style),
             Paragraph("<b>Unique IP Endpoints:</b>", body_style), Paragraph(str(s.get("unique_ips", 0)), body_style)],
            [Paragraph("<b>Total Volume:</b>", body_style), Paragraph(f"{s.get('total_bytes', 0):,} bytes", body_style),
             Paragraph("<b>Avg Frame Size:</b>", body_style), Paragraph(f"{s.get('avg_packet_size', 0.0)} bytes", body_style)]
        ]

        t_meta = Table(meta_data, colWidths=[120, 140, 120, 140])
        t_meta.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
            ('PADDING', (0, 0), (-1, -1), 4),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(t_meta)
        story.append(Spacer(1, 14))

        # 4. TLS Streams Table
        story.append(Paragraph("3. Observed TLS Streams", h1_style))
        if not capture_result.streams:
            story.append(Paragraph("<i>No active TLS streams observed in this capture.</i>", body_style))
        else:
            stream_headers = ["Stream ID", "Client Endpoint", "Server Endpoint", "Version", "SNI", "Handshake Status"]
            stream_rows = [[Paragraph(f"<b>{h}</b>", body_style) for h in stream_headers]]

            for st in capture_result.streams[:10]:  # limit to top 10
                stream_rows.append([
                    Paragraph(f"Stream {st.stream_id}", body_style),
                    Paragraph(f"{st.client_ip}:{st.client_port}", body_style),
                    Paragraph(f"{st.server_ip}:{st.server_port}", body_style),
                    Paragraph(st.tls_version, body_style),
                    Paragraph(st.sni or "None", body_style),
                    Paragraph(st.handshake_status, body_style),
                ])

            t_streams = Table(stream_rows, colWidths=[60, 105, 105, 55, 105, 90])
            t_streams.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e2e8f0')),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
                ('PADDING', (0, 0), (-1, -1), 4),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.append(t_streams)

        story.append(Spacer(1, 14))

        # 5. Handshake Analysis
        story.append(Paragraph("4. Handshake Analysis & Protocol Comparison", h1_style))
        handshake_text = (
            "TLS handshakes establish mutual parameter agreements and authentication before encrypting "
            "application protocols. In <b>TLS 1.2</b> (RFC 5246), the full handshake requires 2 full round-trips (2-RTT), "
            "and digital certificates, key exchange parameters, and extensions are transmitted in unencrypted cleartext. "
            "In <b>TLS 1.3</b> (RFC 8446), the handshake latency is reduced to 1 round-trip (1-RTT) by piggybacking key share "
            "parameters directly within the Client Hello. Crucially, all handshake messages after the Server Hello "
            "(including EncryptedExtensions, Certificate, CertificateVerify, and Finished) are encrypted under ephemeral "
            "handshake keys, hiding the server's identity from passive eavesdroppers."
        )
        story.append(Paragraph(handshake_text, body_style))
        story.append(Spacer(1, 8))

        # Add observed handshake steps for first stream if available
        if capture_result.streams:
            st0 = capture_result.streams[0]
            story.append(Paragraph(f"<b>Detailed Sequence for Stream {st0.stream_id} ({st0.tls_version}):</b>", h2_style))
            hs_headers = ["Message", "Status", "Sender", "Frame #", "Parameters / Role"]
            hs_rows = [[Paragraph(f"<b>{h}</b>", body_style) for h in hs_headers]]

            for step in st0.handshake_steps:
                pkt_num_str = f"#{step.get('packet_number')}" if step.get('packet_number') else "-"
                hs_rows.append([
                    Paragraph(step.get("name", ""), body_style),
                    Paragraph(step.get("status", ""), body_style),
                    Paragraph(step.get("sender", ""), body_style),
                    Paragraph(pkt_num_str, body_style),
                    Paragraph(step.get("details", "") or step.get("explanation", ""), body_style)
                ])

            t_hs = Table(hs_rows, colWidths=[95, 70, 55, 50, 250])
            t_hs.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e2e8f0')),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
                ('PADDING', (0, 0), (-1, -1), 3),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ]))
            story.append(t_hs)

        story.append(Spacer(1, 14))

        # 5. Wireshark Independent Verification
        story.append(Paragraph("5. Wireshark Independent Verification Instructions", h1_style))
        wireshark_text = (
            "To uphold rigorous cybersecurity analysis principles, all metrics and message classifications "
            "must be verified independently inside Wireshark. The filters below can be applied directly into "
            "Wireshark's display filter bar to inspect the raw network frames:"
        )
        story.append(Paragraph(wireshark_text, body_style))
        story.append(Spacer(1, 6))

        filters_data = [
            [Paragraph("<b>Traffic Target</b>", body_style), Paragraph("<b>Wireshark Display Filter</b>", body_style), Paragraph("<b>Verification Purpose</b>", body_style)],
            [Paragraph("All TLS Traffic", body_style), Paragraph("<code>tls</code>", code_style), Paragraph("Isolate all TLS protocol records", body_style)],
            [Paragraph("Client Hello", body_style), Paragraph("<code>tls.handshake.type == 1</code>", code_style), Paragraph("Inspect offered ciphers, SNI, ALPN, key shares", body_style)],
            [Paragraph("Server Hello", body_style), Paragraph("<code>tls.handshake.type == 2</code>", code_style), Paragraph("Inspect chosen cipher suite and selected version", body_style)],
            [Paragraph("TLS Handshakes", body_style), Paragraph("<code>tls.handshake</code>", code_style), Paragraph("Filter all handshake negotiation records", body_style)],
            [Paragraph("TLS Alerts", body_style), Paragraph("<code>tls.record.content_type == 21</code>", code_style), Paragraph("Inspect closure notices or handshake failures", body_style)]
        ]

        t_filters = Table(filters_data, colWidths=[120, 160, 240])
        t_filters.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e2e8f0')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
            ('PADDING', (0, 0), (-1, -1), 4),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        story.append(t_filters)
        story.append(Spacer(1, 14))

        # 6. Limitations & Conclusion
        story.append(Paragraph("6. Project Limitations & Ethical Verification", h1_style))
        limits_text = (
            "<b>Limitations:</b> Passive TLS analysis cannot view encrypted application payloads without the matching "
            "ephemeral session keys (e.g. via SSLKEYLOGFILE). Furthermore, Encrypted Client Hello (ECH) where deployed "
            "obscures the Server Name Indication (SNI). Real-world network captures may experience packet loss or missing SYN packets, "
            "which may prevent full stream reconstruction. Always corroborate findings with raw Wireshark frame inspection."
        )
        story.append(Paragraph(limits_text, body_style))
        story.append(Spacer(1, 10))

        # Build PDF
        doc.build(story)
        return output_filepath
