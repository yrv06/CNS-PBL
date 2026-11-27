"""
Data model representing a reconstructed TLS session / TCP stream.
"""

from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any
from models.packet import PacketData


@dataclass
class TLSStream:
    """Represents an analyzed TCP stream containing TLS traffic."""
    stream_id: int
    client_ip: str
    server_ip: str
    client_port: int
    server_port: int
    
    # Packets belonging to this stream
    packet_numbers: List[int] = field(default_factory=list)
    total_packets: int = 0
    total_bytes: int = 0
    start_time: float = 0.0
    end_time: float = 0.0
    duration: float = 0.0
    
    # TLS properties
    tls_version: str = "Unknown"
    sni: Optional[str] = None
    alpn: Optional[str] = None
    selected_cipher_suite: Optional[str] = None
    client_random: Optional[str] = None
    server_random: Optional[str] = None
    session_id: Optional[str] = None
    
    # Handshake summary
    handshake_status: str = "Incomplete"  # "Completed", "Incomplete", "Failed (Alert)", "No Handshake"
    has_client_hello: bool = False
    has_server_hello: bool = False
    has_certificate: bool = False
    has_key_exchange: bool = False
    has_finished: bool = False
    has_app_data: bool = False
    has_alert: bool = False
    alert_info: Optional[str] = None
    
    # Handshake timeline items
    handshake_steps: List[Dict[str, Any]] = field(default_factory=list)
    
    # Certificates found in this stream
    certificates: List[Dict[str, Any]] = field(default_factory=list)
    
    # App data metrics
    app_data_packets: int = 0
    app_data_bytes: int = 0
    client_app_data_bytes: int = 0
    server_app_data_bytes: int = 0
    
    @property
    def endpoint_display(self) -> str:
        sni_str = f" ({self.sni})" if self.sni else ""
        return f"{self.client_ip}:{self.client_port} -> {self.server_ip}:{self.server_port}{sni_str}"
