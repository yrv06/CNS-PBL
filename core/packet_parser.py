"""
Packet Parser: converts raw TShark JSON records into clean PacketData objects.
Handles missing fields, multiple values, hex formatting, and directional tracking.
"""

from typing import Dict, Any, List, Optional
from models.packet import PacketData
from core.tls_classifier import (
    classify_tls_packet,
    parse_version_int,
    CIPHER_SUITES,
    ALERT_LEVELS,
    ALERT_DESCRIPTIONS
)


def _get_val(fields: Dict[str, Any], key: str) -> Optional[Any]:
    """Helper to extract single value from tshark json fields."""
    if key not in fields:
        return None
    val = fields[key]
    if isinstance(val, list):
        if len(val) > 0:
            return val[0]
        return None
    return val


def _get_list(fields: Dict[str, Any], key: str) -> List[Any]:
    """Helper to extract list of values from tshark json fields."""
    if key not in fields:
        return []
    val = fields[key]
    if isinstance(val, list):
        return val
    return [val]


class PacketParser:
    """Parses tshark JSON frame objects into structured PacketData instances."""

    def __init__(self):
        # Cache client endpoints per TCP stream to assign packet direction
        self.stream_clients: Dict[int, str] = {}

    def reset(self):
        self.stream_clients.clear()

    def parse_tshark_packet(self, raw_pkt: Dict[str, Any]) -> Optional[PacketData]:
        """Convert a single tshark JSON packet object into PacketData."""
        layers = raw_pkt.get("_source", {}).get("layers", {})
        if not layers:
            return None

        # Basic frame fields
        frame_num_str = _get_val(layers, "frame.number")
        if frame_num_str is None:
            return None
        packet_number = int(frame_num_str)

        time_epoch = float(_get_val(layers, "frame.time_epoch") or 0.0)
        time_str = str(_get_val(layers, "frame.time") or "")
        length = int(_get_val(layers, "frame.len") or 0)

        # IP layer (IPv4 or IPv6)
        src_ip = _get_val(layers, "ip.src") or _get_val(layers, "ipv6.src") or "0.0.0.0"
        dst_ip = _get_val(layers, "ip.dst") or _get_val(layers, "ipv6.dst") or "0.0.0.0"

        # TCP layer
        src_port_val = _get_val(layers, "tcp.srcport")
        dst_port_val = _get_val(layers, "tcp.dstport")
        src_port = int(src_port_val) if src_port_val else None
        dst_port = int(dst_port_val) if dst_port_val else None

        stream_val = _get_val(layers, "tcp.stream")
        tcp_stream = int(stream_val) if stream_val is not None else None
        tcp_flags = _get_val(layers, "tcp.flags.str") or ""
        protocol = _get_val(layers, "_ws.col.Protocol") or ("TLS" if "tls.record.content_type" in layers else "TCP")

        # Direction detection
        direction = "Client -> Server"
        if tcp_stream is not None:
            if tcp_stream not in self.stream_clients:
                # First packet seen in stream defines client endpoint
                self.stream_clients[tcp_stream] = src_ip
            if self.stream_clients[tcp_stream] == src_ip:
                direction = "Client -> Server"
            else:
                direction = "Server -> Client"

        # TLS Fields
        content_type_val = _get_val(layers, "tls.record.content_type")
        is_tls = content_type_val is not None or "tls.handshake.type" in layers or "tls" in protocol.lower()

        content_type: Optional[int] = None
        if content_type_val is not None:
            try:
                content_type = int(content_type_val)
            except ValueError:
                pass

        handshake_type_val = _get_val(layers, "tls.handshake.type")
        handshake_type: Optional[int] = None
        if handshake_type_val is not None:
            try:
                handshake_type = int(handshake_type_val)
            except ValueError:
                pass

        # TLS Version
        raw_rec_ver = _get_val(layers, "tls.record.version")
        raw_hs_ver = _get_val(layers, "tls.handshake.version")
        tls_record_version = parse_version_int(raw_rec_ver)
        tls_hs_version = parse_version_int(raw_hs_ver)

        # Check supported versions extension (RFC 8446 TLS 1.3)
        sup_versions_raw = _get_list(layers, "tls.handshake.extensions.supported_version") or _get_list(layers, "tls.handshake.supported_version")
        supported_versions = [parse_version_int(v) for v in sup_versions_raw if parse_version_int(v)]

        tls_version = None
        if "TLS 1.3" in supported_versions and handshake_type == 2:
            tls_version = "TLS 1.3"
        elif tls_hs_version:
            tls_version = tls_hs_version
        elif tls_record_version:
            tls_version = tls_record_version

        # Cipher suite
        cipher_val = _get_val(layers, "tls.handshake.ciphersuite")
        cipher_suite = None
        if cipher_val is not None:
            try:
                c_int = int(cipher_val, 16) if isinstance(cipher_val, str) and cipher_val.startswith("0x") else int(cipher_val)
                cipher_suite = CIPHER_SUITES.get(c_int, f"0x{c_int:04x}")
            except (ValueError, TypeError):
                cipher_suite = str(cipher_val)

        ciphers_offered_raw = _get_list(layers, "tls.handshake.ciphersuites")
        ciphers_offered = []
        for c in ciphers_offered_raw:
            try:
                c_int = int(c, 16) if isinstance(c, str) and c.startswith("0x") else int(c)
                ciphers_offered.append(CIPHER_SUITES.get(c_int, f"0x{c_int:04x}"))
            except Exception:
                ciphers_offered.append(str(c))

        # Extensions
        sni = _get_val(layers, "tls.handshake.extensions_server_name")
        alpn = _get_val(layers, "tls.handshake.extensions_alpn_str")
        session_id = _get_val(layers, "tls.handshake.session_id")
        random_bytes = _get_val(layers, "tls.handshake.random")

        # Signature algorithms
        sig_algos_raw = _get_list(layers, "tls.handshake.sig_hash_alg")
        signature_algorithms = [str(s) for s in sig_algos_raw]

        # Alert details
        alert_lvl_val = _get_val(layers, "tls.alert_message.level")
        alert_desc_val = _get_val(layers, "tls.alert_message.desc")
        alert_level = None
        alert_desc = None
        if alert_lvl_val is not None:
            try:
                alert_level = ALERT_LEVELS.get(int(alert_lvl_val), str(alert_lvl_val))
            except Exception:
                alert_level = str(alert_lvl_val)
        if alert_desc_val is not None:
            try:
                alert_desc = ALERT_DESCRIPTIONS.get(int(alert_desc_val), str(alert_desc_val))
            except Exception:
                alert_desc = str(alert_desc_val)

        # Certificates
        certs = []
        raw_cert_list = _get_list(layers, "tls.handshake.certificate")
        for raw_c in raw_cert_list:
            if not raw_c:
                continue
            try:
                clean_hex = str(raw_c).replace(":", "")
                der_bytes = bytes.fromhex(clean_hex)
                from cryptography import x509
                cert_obj = x509.load_der_x509_certificate(der_bytes)
                
                # Subject / Issuer
                subject_str = cert_obj.subject.rfc4514_string()
                issuer_str = cert_obj.issuer.rfc4514_string()
                
                # Validity
                try:
                    nb = cert_obj.not_valid_before_utc.strftime("%Y-%m-%d %H:%M:%S UTC")
                    na = cert_obj.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S UTC")
                except AttributeError:
                    nb = str(cert_obj.not_valid_before)
                    na = str(cert_obj.not_valid_after)

                # SANs
                sans = []
                try:
                    san_ext = cert_obj.extensions.get_extension_for_oid(x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                    sans = san_ext.value.get_values_for_type(x509.DNSName)
                except Exception:
                    pass

                # Public Key & Signature
                algo_name = type(cert_obj.public_key()).__name__
                sig_hash = cert_obj.signature_hash_algorithm.name if cert_obj.signature_hash_algorithm else "Unknown"

                certs.append({
                    "subject": subject_str,
                    "issuer": issuer_str,
                    "sans": sans if sans else [subject_str],
                    "not_before": nb,
                    "not_after": na,
                    "algorithm": algo_name,
                    "signature_algo": f"{sig_hash}With{algo_name}",
                    "packet_number": packet_number,
                    "stream": tcp_stream
                })
            except Exception:
                # If DER parsing fails or partial cert bytes
                certs.append({
                    "subject": f"Certificate (Frame #{packet_number})",
                    "issuer": "Undisclosed / Encrypted Chain",
                    "sans": ["Not specified"],
                    "not_before": "Not Available",
                    "not_after": "Not Available",
                    "algorithm": "X.509 ASN.1",
                    "packet_number": packet_number,
                    "stream": tcp_stream
                })

        if not certs and handshake_type == 11:
            certs.append({
                "subject": f"Certificate (Frame #{packet_number})",
                "issuer": "Undisclosed / Chain",
                "sans": ["Not specified"],
                "not_before": "Not Available",
                "not_after": "Not Available",
                "algorithm": "X.509",
                "packet_number": packet_number,
                "stream": tcp_stream
            })

        # Classification
        classification, explanation = classify_tls_packet(
            is_tls=is_tls,
            content_type=content_type,
            handshake_type=handshake_type,
            tls_version=tls_version
        )

        return PacketData(
            number=packet_number,
            timestamp=time_epoch,
            time_str=time_str,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            length=length,
            tcp_stream=tcp_stream,
            tcp_flags=tcp_flags,
            direction=direction,
            is_tls=is_tls,
            tls_content_type=content_type,
            tls_record_version=tls_record_version,
            tls_handshake_type=handshake_type,
            tls_version=tls_version,
            tls_classification=classification,
            sni=sni,
            alpn=alpn,
            cipher_suite=cipher_suite,
            cipher_suites_offered=ciphers_offered,
            session_id=session_id,
            random_bytes=random_bytes,
            supported_versions=supported_versions,
            signature_algorithms=signature_algorithms,
            certificates=certs,
            alert_level=alert_level,
            alert_description=alert_desc,
            raw_info=layers,
            explanation=explanation
        )
