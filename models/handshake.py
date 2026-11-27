"""
Models for TLS handshake steps, timelines, and status classifications.
"""

from dataclasses import dataclass
from typing import Optional, List


@dataclass
class HandshakeStep:
    """Represents a specific message in a TLS handshake sequence."""
    name: str                           # e.g., "Client Hello", "Server Hello", "Certificate"
    status: str                         # "Observed", "Not observed", "Encrypted", "Unknown"
    packet_number: Optional[int] = None # Packet frame number in capture if observed
    timestamp: Optional[float] = None
    sender: str = "Client"              # "Client", "Server", "Both"
    tls_version: Optional[str] = None
    details: str = ""                   # Key parameters (cipher, extensions, key share, etc.)
    explanation: str = ""               # Protocol role explanation
    is_critical: bool = True

    @property
    def badge_color(self) -> str:
        if self.status == "Observed":
            return "#10b981"  # Green
        elif self.status == "Encrypted":
            return "#8b5cf6"  # Purple
        elif self.status == "Not observed":
            return "#64748b"  # Muted slate
        else:
            return "#f59e0b"  # Amber
