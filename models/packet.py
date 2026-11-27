"""
Data models representing individual packets, TLS classifications, and metadata.
"""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List


@dataclass
class PacketData:
    """Represents a single packet extracted from a capture file."""
    number: int
    timestamp: float
    time_str: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    length: int
    tcp_stream: Optional[int] = None
    tcp_flags: Optional[str] = None
    direction: str = "Client -> Server"  # or "Server -> Client" / "Unknown"

    # TLS specific fields
    is_tls: bool = False
    tls_content_type: Optional[int] = None      # 20: ChangeCipherSpec, 21: Alert, 22: Handshake, 23: AppData, 24: Heartbeat
    tls_record_version: Optional[str] = None    # e.g., TLS 1.0, TLS 1.2
    tls_handshake_type: Optional[int] = None    # 1: ClientHello, 2: ServerHello, 11: Certificate, etc.
    tls_version: Optional[str] = None           # e.g. "TLS 1.2", "TLS 1.3"
    tls_classification: str = "Non-TLS"         # Client Hello, Server Hello, Certificate, Encrypted Application Data, TLS Alert, etc.
    
    # Handshake metadata
    sni: Optional[str] = None                   # Server Name Indication
    alpn: Optional[str] = None                  # Application-Layer Protocol Negotiation
    cipher_suite: Optional[str] = None          # e.g., TLS_AES_256_GCM_SHA384
    cipher_suites_offered: List[str] = field(default_factory=list)
    session_id: Optional[str] = None
    random_bytes: Optional[str] = None
    supported_versions: List[str] = field(default_factory=list)
    signature_algorithms: List[str] = field(default_factory=list)

    # Certificate metadata (if in this packet)
    certificates: List[Dict[str, Any]] = field(default_factory=list)

    # Alert details
    alert_level: Optional[str] = None           # Warning, Fatal
    alert_description: Optional[str] = None     # e.g. Close Notify, Handshake Failure

    # Raw details / extras
    raw_info: Dict[str, Any] = field(default_factory=dict)
    explanation: str = ""

    def get_wireshark_frame_filter(self) -> str:
        return f"frame.number == {self.number}"

    def get_wireshark_stream_filter(self) -> str:
        if self.tcp_stream is not None:
            return f"tcp.stream eq {self.tcp_stream}"
        return f"ip.addr == {self.src_ip} && ip.addr == {self.dst_ip}"

    def get_category_color(self) -> str:
        """Returns hex color code for UI highlighting based on classification."""
        c = self.tls_classification.lower()
        if "client hello" in c:
            return "#3b82f6"  # Blue
        elif "server hello" in c:
            return "#10b981"  # Green
        elif "certificate" in c:
            return "#f59e0b"  # Amber / Orange
        elif "encrypted application data" in c or "application data" in c:
            return "#8b5cf6"  # Purple
        elif "alert" in c:
            return "#ef4444"  # Red
        elif "change cipher spec" in c or "handshake" in c or "key exchange" in c:
            return "#06b6d4"  # Cyan
        elif self.is_tls:
            return "#64748b"  # Neutral Slate
        else:
            return "#475569"  # Dim Slate
