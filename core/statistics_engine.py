"""
Capture Statistics Engine:
Aggregates packet metrics, protocol breakdowns, temporal volume series,
packet length distributions, and stream summaries.
"""

from typing import List, Dict, Any, Tuple
import math
from models.packet import PacketData
from models.tls_stream import TLSStream


class StatisticsEngine:
    """Computes comprehensive metrics from processed packet lists."""

    @staticmethod
    def compute_capture_summary(packets: List[PacketData], streams: List[TLSStream]) -> Dict[str, Any]:
        """Calculates global capture metrics."""
        total_packets = len(packets)
        if total_packets == 0:
            return {
                "total_packets": 0,
                "tcp_packets": 0,
                "tls_packets": 0,
                "tls_streams": 0,
                "unique_ips": 0,
                "duration_sec": 0.0,
                "handshakes_count": 0,
                "app_data_packets": 0,
                "app_data_bytes": 0,
                "total_bytes": 0,
                "avg_packet_size": 0.0,
            }

        tcp_packets = sum(1 for p in packets if "tcp" in p.protocol.lower() or p.tcp_stream is not None)
        tls_packets = sum(1 for p in packets if p.is_tls)
        app_data_pkts = [p for p in packets if p.tls_content_type == 23]
        app_data_count = len(app_data_pkts)
        app_data_bytes = sum(p.length for p in app_data_pkts)
        total_bytes = sum(p.length for p in packets)

        unique_ips = set()
        for p in packets:
            if p.src_ip and p.src_ip != "0.0.0.0":
                unique_ips.add(p.src_ip)
            if p.dst_ip and p.dst_ip != "0.0.0.0":
                unique_ips.add(p.dst_ip)

        min_time = min(p.timestamp for p in packets)
        max_time = max(p.timestamp for p in packets)
        duration = max(0.0, max_time - min_time)

        handshakes_count = sum(1 for s in streams if s.has_client_hello or s.has_server_hello)

        return {
            "total_packets": total_packets,
            "tcp_packets": tcp_packets,
            "tls_packets": tls_packets,
            "tls_streams": len(streams),
            "unique_ips": len(unique_ips),
            "duration_sec": round(duration, 3),
            "handshakes_count": handshakes_count,
            "app_data_packets": app_data_count,
            "app_data_bytes": app_data_bytes,
            "total_bytes": total_bytes,
            "avg_packet_size": round(total_bytes / total_packets, 1) if total_packets else 0.0,
        }

    @staticmethod
    def get_classification_distribution(packets: List[PacketData]) -> Dict[str, int]:
        """Counts packets by classification category."""
        dist = {
            "Client Hello": 0,
            "Server Hello": 0,
            "Certificate": 0,
            "Encrypted Application Data": 0,
            "TLS Alert": 0,
            "Other TLS Records": 0,
            "Non-TLS": 0
        }
        for p in packets:
            c = p.tls_classification
            if c == "Client Hello":
                dist["Client Hello"] += 1
            elif c == "Server Hello":
                dist["Server Hello"] += 1
            elif c == "Certificate":
                dist["Certificate"] += 1
            elif "Application Data" in c:
                dist["Encrypted Application Data"] += 1
            elif "Alert" in c:
                dist["TLS Alert"] += 1
            elif p.is_tls:
                dist["Other TLS Records"] += 1
            else:
                dist["Non-TLS"] += 1
        return dist

    @staticmethod
    def get_traffic_over_time(packets: List[PacketData], bins: int = 25) -> Tuple[List[float], List[int], List[int]]:
        """
        Groups traffic into time buckets.
        Returns (timestamps, packet_counts, byte_counts).
        """
        if not packets:
            return [], [], []

        start_t = min(p.timestamp for p in packets)
        end_t = max(p.timestamp for p in packets)
        duration = max(end_t - start_t, 0.001)

        bucket_size = duration / max(bins, 1)
        times = [start_t + (i * bucket_size) for i in range(bins)]
        pkt_counts = [0] * bins
        byte_counts = [0] * bins

        for p in packets:
            idx = int((p.timestamp - start_t) / bucket_size)
            if idx >= bins:
                idx = bins - 1
            if idx < 0:
                idx = 0
            pkt_counts[idx] += 1
            byte_counts[idx] += p.length

        return times, pkt_counts, byte_counts

    @staticmethod
    def get_packet_length_distribution(packets: List[PacketData]) -> Tuple[List[str], List[int]]:
        """Categorizes packet lengths into standard MTU/network intervals."""
        labels = ["< 128 B", "128-512 B", "512-1024 B", "1024-1460 B", "> 1460 B"]
        counts = [0, 0, 0, 0, 0]

        for p in packets:
            length = p.length
            if length < 128:
                counts[0] += 1
            elif length <= 512:
                counts[1] += 1
            elif length <= 1024:
                counts[2] += 1
            elif length <= 1460:
                counts[3] += 1
            else:
                counts[4] += 1

        return labels, counts

    @staticmethod
    def get_top_endpoints(packets: List[PacketData], top_n: int = 5) -> List[Tuple[str, int, int]]:
        """Returns top IP endpoints with (ip, packet_count, byte_volume)."""
        stats: Dict[str, List[int]] = {}  # ip -> [pkts, bytes]
        for p in packets:
            for ip in (p.src_ip, p.dst_ip):
                if not ip or ip == "0.0.0.0":
                    continue
                if ip not in stats:
                    stats[ip] = [0, 0]
                stats[ip][0] += 1
                stats[ip][1] += p.length

        sorted_endpoints = sorted(stats.items(), key=lambda x: x[1][1], reverse=True)
        return [(ip, vals[0], vals[1]) for ip, vals in sorted_endpoints[:top_n]]
