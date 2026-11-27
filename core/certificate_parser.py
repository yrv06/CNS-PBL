"""
X.509 Certificate Parser and Analysis Helper.
Extracts certificate metadata, public key properties, SANs, and formats
educational security evaluations for visible TLS certificates.
"""

from typing import List, Dict, Any, Optional
from models.packet import PacketData
from models.tls_stream import TLSStream


class CertificateParser:
    """Parses and formats X.509 certificates extracted from TLS captures."""

    @staticmethod
    def extract_certificates_from_packets(packets: List[PacketData]) -> List[Dict[str, Any]]:
        """
        Extracts all unique certificates observed across packets.
        """
        extracted_certs: List[Dict[str, Any]] = []
        seen_keys = set()

        for pkt in packets:
            if not pkt.certificates and pkt.tls_handshake_type != 11:
                continue

            # Process any certificates stored in packet
            for cert in pkt.certificates:
                subjects = cert.get("subjects", [])
                sans = cert.get("sans", [])
                not_before = cert.get("not_before", "Not Available")
                not_after = cert.get("not_after", "Not Available")
                algo = cert.get("algorithm", "RSA / ECDSA")

                # Derive primary subject display
                subject_name = "Unknown Subject"
                issuer_name = "Unknown Issuer"

                for s in subjects:
                    if "CN=" in s or "commonName=" in s:
                        subject_name = s
                    elif "O=" in s or "organizationName=" in s:
                        issuer_name = s

                if subjects and subject_name == "Unknown Subject":
                    subject_name = subjects[0]
                if len(subjects) > 1 and issuer_name == "Unknown Issuer":
                    issuer_name = subjects[1]

                key_id = f"{pkt.number}_{subject_name}_{not_after}"
                if key_id in seen_keys:
                    continue
                seen_keys.add(key_id)

                extracted_certs.append({
                    "packet_number": pkt.number,
                    "stream_id": pkt.tcp_stream,
                    "subject": subject_name,
                    "issuer": issuer_name,
                    "all_subjects": subjects,
                    "sans": sans if sans else (subjects if subjects else ["Not specified"]),
                    "not_before": not_before,
                    "not_after": not_after,
                    "algorithm": algo,
                    "key_size": "2048 / 256 bits (estimated)",
                    "signature_algo": "sha256WithRSAEncryption / ecdsa-with-SHA256",
                    "tls_version": pkt.tls_version or "TLS 1.2",
                    "validation_notes": (
                        "CAUTION: Capture visibility does NOT imply validation. "
                        "A captured certificate must be verified against local trusted Root CA trust stores, "
                        "checked for expiration dates, host name matching (SAN), and OCSP/CRL revocation status."
                    )
                })

        return extracted_certs
