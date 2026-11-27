"""
TLS Handshake Analyzer:
Reconstructs handshake message timelines per stream for both TLS 1.2 and TLS 1.3.
Accurately categorizes steps as Observed, Not Observed, Encrypted, or Unknown based
on actual packet evidence and protocol specifications (RFC 5246 vs RFC 8446).
"""

from typing import List, Dict, Any, Optional
from models.packet import PacketData
from models.tls_stream import TLSStream
from models.handshake import HandshakeStep


class HandshakeAnalyzer:
    """Analyzes TLS handshake progressions per TCP stream."""

    @staticmethod
    def analyze_stream_handshake(
        stream: TLSStream,
        packets: List[PacketData]
    ) -> List[HandshakeStep]:
        """
        Builds a chronological handshake timeline based on actual packet evidence.
        Distinguishes TLS 1.2 from TLS 1.3 semantics.
        """
        # Filter packets belonging to this stream
        stream_pkts = [p for p in packets if p.tcp_stream == stream.stream_id]
        if not stream_pkts:
            return []

        # Find observed messages
        client_hello = next((p for p in stream_pkts if p.tls_handshake_type == 1), None)
        server_hello = next((p for p in stream_pkts if p.tls_handshake_type == 2), None)
        certificate = next((p for p in stream_pkts if p.tls_handshake_type == 11), None)
        server_key_exchange = next((p for p in stream_pkts if p.tls_handshake_type == 12), None)
        server_hello_done = next((p for p in stream_pkts if p.tls_handshake_type == 14), None)
        client_key_exchange = next((p for p in stream_pkts if p.tls_handshake_type == 16), None)
        change_cipher_spec = next((p for p in stream_pkts if p.tls_content_type == 20), None)
        finished = next((p for p in stream_pkts if p.tls_handshake_type == 20), None)
        new_session_ticket = next((p for p in stream_pkts if p.tls_handshake_type == 4), None)
        first_app_data = next((p for p in stream_pkts if p.tls_content_type == 23), None)
        alert_pkt = next((p for p in stream_pkts if p.tls_content_type == 21), None)

        # Detect negotiated TLS version
        is_tls13 = False
        if server_hello:
            if server_hello.tls_version == "TLS 1.3" or "TLS 1.3" in server_hello.supported_versions:
                is_tls13 = True
        elif stream.tls_version == "TLS 1.3":
            is_tls13 = True

        timeline: List[HandshakeStep] = []

        # Step 1: Client Hello
        if client_hello:
            details = []
            if client_hello.sni:
                details.append(f"SNI: {client_hello.sni}")
            if client_hello.alpn:
                details.append(f"ALPN: {client_hello.alpn}")
            if client_hello.cipher_suites_offered:
                details.append(f"{len(client_hello.cipher_suites_offered)} Ciphers offered")
            if client_hello.supported_versions:
                details.append(f"Supported: {', '.join(client_hello.supported_versions)}")
            timeline.append(HandshakeStep(
                name="Client Hello",
                status="Observed",
                packet_number=client_hello.number,
                timestamp=client_hello.timestamp,
                sender="Client",
                tls_version=client_hello.tls_version or "TLS 1.2 / 1.3",
                details=" | ".join(details) if details else "Initial handshake parameters",
                explanation="Client advertises supported protocol versions, cipher suites, random nonce, and extensions."
            ))
        else:
            timeline.append(HandshakeStep(
                name="Client Hello",
                status="Not observed",
                sender="Client",
                explanation="Client Hello packet was not captured or missing from stream."
            ))

        # Step 2: Server Hello
        if server_hello:
            details = []
            if server_hello.cipher_suite:
                details.append(f"Selected: {server_hello.cipher_suite}")
            if server_hello.tls_version:
                details.append(f"Negotiated: {server_hello.tls_version}")
            timeline.append(HandshakeStep(
                name="Server Hello",
                status="Observed",
                packet_number=server_hello.number,
                timestamp=server_hello.timestamp,
                sender="Server",
                tls_version=server_hello.tls_version or ("TLS 1.3" if is_tls13 else "TLS 1.2"),
                details=" | ".join(details) if details else "Cryptographic parameters chosen",
                explanation="Server selects cryptographic cipher, protocol version, and key share."
            ))
        else:
            timeline.append(HandshakeStep(
                name="Server Hello",
                status="Not observed",
                sender="Server",
                explanation="Server Hello packet was not observed in the captured packets."
            ))

        # Branch for TLS 1.3 vs TLS 1.2
        if is_tls13:
            # In TLS 1.3, EncryptedExtensions, Certificate, CertificateVerify, and Finished are ENCRYPTED!
            # If we don't have decrypted keys, they are concealed inside handshake/app-data records
            
            # Encrypted Extensions
            timeline.append(HandshakeStep(
                name="Encrypted Extensions",
                status="Encrypted" if not certificate else "Observed",
                sender="Server",
                tls_version="TLS 1.3",
                details="Concealed under server handshake traffic keys",
                explanation="In TLS 1.3, extension parameters not required to establish cryptographic keys are encrypted."
            ))

            # Certificate (Server)
            if certificate:
                timeline.append(HandshakeStep(
                    name="Certificate",
                    status="Observed",
                    packet_number=certificate.number,
                    timestamp=certificate.timestamp,
                    sender="Server",
                    tls_version="TLS 1.3",
                    details=f"{len(certificate.certificates)} certificate(s) visible (Decrypted)",
                    explanation="X.509 certificate chain transmitted by server."
                ))
            else:
                timeline.append(HandshakeStep(
                    name="Certificate",
                    status="Encrypted",
                    sender="Server",
                    tls_version="TLS 1.3",
                    details="Concealed under server handshake traffic keys",
                    explanation="In standard TLS 1.3, certificates are encrypted on the wire to prevent eavesdroppers from discovering host identities."
                ))

            # Certificate Verify
            timeline.append(HandshakeStep(
                name="Certificate Verify",
                status="Encrypted",
                sender="Server",
                tls_version="TLS 1.3",
                details="Concealed under server handshake traffic keys",
                explanation="Cryptographic signature proving server owns the private key corresponding to the certificate."
            ))

            # Server Finished
            timeline.append(HandshakeStep(
                name="Server Finished",
                status="Encrypted",
                sender="Server",
                tls_version="TLS 1.3",
                details="Concealed under server handshake traffic keys",
                explanation="HMAC authentication confirming integrity of all prior handshake messages."
            ))

        else:
            # TLS 1.2 Classic Handshake
            # Step: Certificate
            if certificate:
                timeline.append(HandshakeStep(
                    name="Certificate",
                    status="Observed",
                    packet_number=certificate.number,
                    timestamp=certificate.timestamp,
                    sender="Server",
                    tls_version="TLS 1.2",
                    details=f"{len(certificate.certificates)} certificate(s) observed in plaintext",
                    explanation="In TLS 1.2, X.509 certificates are sent in cleartext, revealing server identity and public keys."
                ))
            else:
                timeline.append(HandshakeStep(
                    name="Certificate",
                    status="Not observed",
                    sender="Server",
                    tls_version="TLS 1.2",
                    explanation="Server Certificate packet not detected in this capture."
                ))

            # Step: Server Key Exchange
            if server_key_exchange:
                timeline.append(HandshakeStep(
                    name="Server Key Exchange",
                    status="Observed",
                    packet_number=server_key_exchange.number,
                    timestamp=server_key_exchange.timestamp,
                    sender="Server",
                    tls_version="TLS 1.2",
                    details="Ephemeral Diffie-Hellman / ECDHE parameters",
                    explanation="Server supplies cryptographic public key parameters for forward secrecy."
                ))
            else:
                timeline.append(HandshakeStep(
                    name="Server Key Exchange",
                    status="Not observed",
                    sender="Server",
                    tls_version="TLS 1.2",
                    details="Optional for static RSA key exchange; expected for (EC)DHE",
                    explanation="Not observed in capture or not needed for the negotiated cipher."
                ))

            # Step: Server Hello Done
            if server_hello_done:
                timeline.append(HandshakeStep(
                    name="Server Hello Done",
                    status="Observed",
                    packet_number=server_hello_done.number,
                    timestamp=server_hello_done.timestamp,
                    sender="Server",
                    tls_version="TLS 1.2",
                    explanation="Server signals conclusion of its initial negotiation phase."
                ))
            else:
                timeline.append(HandshakeStep(
                    name="Server Hello Done",
                    status="Not observed",
                    sender="Server",
                    tls_version="TLS 1.2",
                    explanation="Server Hello Done message was not observed."
                ))

            # Step: Client Key Exchange
            if client_key_exchange:
                timeline.append(HandshakeStep(
                    name="Client Key Exchange",
                    status="Observed",
                    packet_number=client_key_exchange.number,
                    timestamp=client_key_exchange.timestamp,
                    sender="Client",
                    tls_version="TLS 1.2",
                    details="Client ephemeral public key or pre-master secret",
                    explanation="Client provides its contribution to shared secret generation."
                ))
            else:
                timeline.append(HandshakeStep(
                    name="Client Key Exchange",
                    status="Not observed",
                    sender="Client",
                    tls_version="TLS 1.2",
                    explanation="Client Key Exchange was not captured in this stream."
                ))

            # Step: Change Cipher Spec
            if change_cipher_spec:
                timeline.append(HandshakeStep(
                    name="Change Cipher Spec",
                    status="Observed",
                    packet_number=change_cipher_spec.number,
                    timestamp=change_cipher_spec.timestamp,
                    sender="Both" if change_cipher_spec else "Client",
                    tls_version="TLS 1.2",
                    explanation="Notifies peer that subsequent records are encrypted under negotiated session keys."
                ))
            else:
                timeline.append(HandshakeStep(
                    name="Change Cipher Spec",
                    status="Not observed",
                    sender="Both",
                    tls_version="TLS 1.2",
                    explanation="Change Cipher Spec record not captured."
                ))

            # Step: Finished
            if finished:
                timeline.append(HandshakeStep(
                    name="Finished",
                    status="Observed",
                    packet_number=finished.number,
                    timestamp=finished.timestamp,
                    sender="Both",
                    tls_version="TLS 1.2",
                    explanation="Verifies handshake integrity and key derivation."
                ))
            else:
                timeline.append(HandshakeStep(
                    name="Finished",
                    status="Encrypted",
                    sender="Both",
                    tls_version="TLS 1.2",
                    details="Finished messages are encrypted under newly active symmetric cipher",
                    explanation="Encrypted under the newly established symmetric session keys."
                ))

        # Check for Session Ticket
        if new_session_ticket:
            timeline.append(HandshakeStep(
                name="New Session Ticket",
                status="Observed",
                packet_number=new_session_ticket.number,
                timestamp=new_session_ticket.timestamp,
                sender="Server",
                tls_version="TLS 1.3" if is_tls13 else "TLS 1.2",
                details="Resumption ticket issued by server",
                explanation="Allows fast session resumption in subsequent connections."
            ))

        # Check for Encrypted Application Data
        if first_app_data:
            timeline.append(HandshakeStep(
                name="Application Data",
                status="Observed",
                packet_number=first_app_data.number,
                timestamp=first_app_data.timestamp,
                sender=first_app_data.direction.split(" ")[0],
                tls_version="TLS 1.3" if is_tls13 else "TLS 1.2",
                details=f"First encrypted application frame (Len: {first_app_data.length} bytes)",
                explanation="Secure transmission of encrypted application protocol data (e.g. HTTPS, HTTP/2, HTTP/3)."
            ))

        # Alert if present
        if alert_pkt:
            timeline.append(HandshakeStep(
                name=f"TLS Alert ({alert_pkt.alert_level or 'Notice'})",
                status="Observed",
                packet_number=alert_pkt.number,
                timestamp=alert_pkt.timestamp,
                sender=alert_pkt.direction.split(" ")[0],
                tls_version=alert_pkt.tls_version,
                details=alert_pkt.alert_description or "Alert received",
                explanation="Alert message signalling closure, warning, or fatal error in TLS session."
            ))

        return timeline
