"""
Capture Loader:
Coordinates the end-to-end extraction and modeling of PCAP and PCAPNG files.
Builds streams, handshakes, certificates, and metrics.
Supports progress callbacks for Qt worker threads.
"""

import os
from typing import Optional, Callable, Dict, Any, List
from models.packet import PacketData
from models.tls_stream import TLSStream
from core.tshark_engine import TSharkEngine
from core.packet_parser import PacketParser
from core.handshake_analyzer import HandshakeAnalyzer
from core.certificate_parser import CertificateParser
from core.statistics_engine import StatisticsEngine


class CaptureResult:
    """Container holding all parsed analysis data from a capture file."""
    def __init__(
        self,
        filepath: str,
        filesize: int,
        packets: List[PacketData],
        streams: List[TLSStream],
        certificates: List[Dict[str, Any]],
        summary: Dict[str, Any],
        keylog_used: bool = False
    ):
        self.filepath = filepath
        self.filename = os.path.basename(filepath)
        self.filesize = filesize
        self.packets = packets
        self.streams = streams
        self.certificates = certificates
        self.summary = summary
        self.keylog_used = keylog_used


class CaptureLoader:
    """Loads and analyzes PCAP / PCAPNG packet captures."""

    def __init__(self, tshark_path: Optional[str] = None):
        self.engine = TSharkEngine(tshark_path)
        self.parser = PacketParser()

    def load_capture(
        self,
        filepath: str,
        keylog_path: Optional[str] = None,
        progress_cb: Optional[Callable[[int, str], None]] = None
    ) -> CaptureResult:
        """
        Executes capture extraction pipeline with progress feedback.
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Capture file not found: {filepath}")

        filesize = os.path.getsize(filepath)

        if progress_cb:
            progress_cb(10, f"Spawning TShark process for {os.path.basename(filepath)}...")

        self.parser.reset()

        # Step 1: Run TShark
        raw_packets = self.engine.run_tshark_json(
            pcap_path=filepath,
            keylog_path=keylog_path
        )

        total_raw = len(raw_packets)
        if progress_cb:
            progress_cb(40, f"Extracted {total_raw} frames. Parsing protocol headers...")

        # Step 2: Parse packets
        packets: List[PacketData] = []
        for i, raw_pkt in enumerate(raw_packets):
            parsed = self.parser.parse_tshark_packet(raw_pkt)
            if parsed:
                packets.append(parsed)
            if progress_cb and total_raw > 0 and i % 500 == 0:
                pct = 40 + int(25 * (i / total_raw))
                progress_cb(pct, f"Classifying frame {i+1} of {total_raw}...")

        if progress_cb:
            progress_cb(70, "Reconstructing TCP and TLS streams...")

        # Step 3: Reconstruct TLS streams
        streams_dict: Dict[int, TLSStream] = {}
        for pkt in packets:
            stream_id = pkt.tcp_stream
            if stream_id is None:
                continue

            if stream_id not in streams_dict:
                streams_dict[stream_id] = TLSStream(
                    stream_id=stream_id,
                    client_ip=pkt.src_ip,
                    server_ip=pkt.dst_ip,
                    client_port=pkt.src_port or 0,
                    server_port=pkt.dst_port or 0,
                    start_time=pkt.timestamp,
                    end_time=pkt.timestamp
                )

            st = streams_dict[stream_id]
            st.packet_numbers.append(pkt.number)
            st.total_packets += 1
            st.total_bytes += pkt.length
            st.end_time = max(st.end_time, pkt.timestamp)
            st.duration = max(0.0, st.end_time - st.start_time)

            # Metadata aggregation
            if pkt.sni and not st.sni:
                st.sni = pkt.sni
            if pkt.alpn and not st.alpn:
                st.alpn = pkt.alpn
            if pkt.cipher_suite and not st.selected_cipher_suite:
                st.selected_cipher_suite = pkt.cipher_suite
            if pkt.tls_version and st.tls_version == "Unknown":
                st.tls_version = pkt.tls_version

            # Handshake flags
            if pkt.tls_handshake_type == 1:
                st.has_client_hello = True
            elif pkt.tls_handshake_type == 2:
                st.has_server_hello = True
            elif pkt.tls_handshake_type == 11 or pkt.certificates:
                st.has_certificate = True
            elif pkt.tls_handshake_type in (12, 16):
                st.has_key_exchange = True
            elif pkt.tls_handshake_type == 20:
                st.has_finished = True
            elif pkt.tls_content_type == 23:
                st.has_app_data = True
                st.app_data_packets += 1
                st.app_data_bytes += pkt.length
                if pkt.direction.startswith("Client"):
                    st.client_app_data_bytes += pkt.length
                else:
                    st.server_app_data_bytes += pkt.length
            elif pkt.tls_content_type == 21:
                st.has_alert = True
                st.alert_info = f"{pkt.alert_level or 'Notice'}: {pkt.alert_description or 'Alert'}"

        # Determine handshake status and build timeline for each stream
        streams = list(streams_dict.values())
        for st in streams:
            if st.has_alert:
                st.handshake_status = "Failed (Alert)"
            elif st.has_app_data:
                st.handshake_status = "Completed"
            elif st.has_server_hello:
                st.handshake_status = "In Progress"
            elif st.has_client_hello:
                st.handshake_status = "Initiated"
            else:
                st.handshake_status = "No Handshake"

            st.handshake_steps = [
                step.__dict__ for step in HandshakeAnalyzer.analyze_stream_handshake(st, packets)
            ]

        if progress_cb:
            progress_cb(85, "Extracting X.509 digital certificates and validation chains...")

        # Step 4: Extract certificates
        certificates = CertificateParser.extract_certificates_from_packets(packets)

        if progress_cb:
            progress_cb(95, "Calculating global analytics and distribution metrics...")

        # Step 5: Summary metrics
        summary = StatisticsEngine.compute_capture_summary(packets, streams)

        if progress_cb:
            progress_cb(100, "Analysis complete.")

        return CaptureResult(
            filepath=filepath,
            filesize=filesize,
            packets=packets,
            streams=streams,
            certificates=certificates,
            summary=summary,
            keylog_used=bool(keylog_path and os.path.exists(keylog_path))
        )
