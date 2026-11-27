"""
TLS Protocol Classification and Mapping Utilities.
Translates numeric types, hex codes, and field combinations into standard TLS descriptions.
"""

from typing import Optional, Tuple, Dict, Any

# TLS Content Types (RFC 5246, RFC 8446)
TLS_CONTENT_TYPES: Dict[int, str] = {
    20: "Change Cipher Spec",
    21: "Alert",
    22: "Handshake",
    23: "Application Data",
    24: "Heartbeat",
}

# TLS Handshake Message Types (RFC 5246, RFC 8446)
TLS_HANDSHAKE_TYPES: Dict[int, str] = {
    0: "Hello Request",
    1: "Client Hello",
    2: "Server Hello",
    4: "New Session Ticket",
    5: "End of Early Data",
    6: "Encrypted Extensions",
    11: "Certificate",
    12: "Server Key Exchange",
    13: "Certificate Request",
    14: "Server Hello Done",
    15: "Certificate Verify",
    16: "Client Key Exchange",
    20: "Finished",
    21: "Certificate URL",
    22: "Certificate Status",
    23: "Supplemental Data",
    24: "Key Update",
}

# TLS Protocol Versions (Record and Handshake)
TLS_VERSIONS: Dict[int, str] = {
    0x0200: "SSL 2.0",
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
    # Known drafts for TLS 1.3
    0x7f10: "TLS 1.3 (Draft 16)",
    0x7f12: "TLS 1.3 (Draft 18)",
    0x7f17: "TLS 1.3 (Draft 23)",
    0x7f18: "TLS 1.3 (Draft 24)",
    0x7f1a: "TLS 1.3 (Draft 26)",
    0x7f1c: "TLS 1.3 (Draft 28)",
}

# TLS Alert Levels
ALERT_LEVELS: Dict[int, str] = {
    1: "Warning",
    2: "Fatal",
}

# TLS Alert Descriptions
ALERT_DESCRIPTIONS: Dict[int, str] = {
    0: "Close Notify",
    10: "Unexpected Message",
    20: "Bad Record MAC",
    21: "Decryption Failed (Reserved)",
    22: "Record Overflow",
    30: "Decompression Failure",
    40: "Handshake Failure",
    41: "No Certificate (SSL 3.0)",
    42: "Bad Certificate",
    43: "Unsupported Certificate",
    44: "Certificate Revoked",
    45: "Certificate Expired",
    46: "Certificate Unknown",
    47: "Illegal Parameter",
    48: "Unknown CA",
    49: "Access Denied",
    50: "Decode Error",
    51: "Decrypt Error",
    60: "Export Restriction (Reserved)",
    70: "Protocol Version",
    71: "Insufficient Security",
    80: "Internal Error",
    86: "Inappropriate Fallback",
    90: "User Canceled",
    100: "No Renegotiation",
    109: "Missing Extension",
    110: "Unsupported Extension",
    111: "Certificate Unobtainable",
    112: "Unrecognized Name",
    113: "Bad Certificate Status Response",
    114: "Bad Certificate Hash Value",
    115: "Unknown PSK Identity",
    116: "Certificate Required",
    120: "No Application Protocol (ALPN)",
}

# Well known cipher suite mappings
CIPHER_SUITES: Dict[int, str] = {
    # TLS 1.3 Ciphers
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
    # TLS 1.2 / 1.0 Ciphers
    0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xcca9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
}


def parse_version_int(ver_val: Any) -> Optional[str]:
    """Parse integer or hex string to TLS version string."""
    if ver_val is None:
        return None
    try:
        if isinstance(ver_val, str):
            if ver_val.startswith("0x") or ver_val.startswith("0X"):
                v_int = int(ver_val, 16)
            elif ver_val.isdigit():
                v_int = int(ver_val)
            else:
                return ver_val  # already parsed string like "TLS 1.2"
        else:
            v_int = int(ver_val)
        return TLS_VERSIONS.get(v_int, f"TLS 0x{v_int:04x}")
    except (ValueError, TypeError):
        return str(ver_val)


def classify_tls_packet(
    is_tls: bool,
    content_type: Optional[int],
    handshake_type: Optional[int],
    tls_version: Optional[str] = None
) -> Tuple[str, str]:
    """
    Returns (classification_title, detailed_explanation).
    """
    if not is_tls:
        return ("Non-TLS", "Packet does not contain recognized TLS Record Layer headers.")

    if content_type == 23:
        ver_info = f" ({tls_version})" if tls_version else ""
        return (
            "Encrypted Application Data",
            f"TLS Application Data{ver_info}. Payload is encrypted with symmetric session keys negotiated during handshake."
        )

    if content_type == 21:
        return (
            "TLS Alert",
            "TLS Alert record used to signal warnings or fatal errors (e.g. handshake failure, close notify)."
        )

    if content_type == 20:
        return (
            "Change Cipher Spec",
            "Signals transition to newly negotiated cipher spec and cryptographic keys (TLS 1.2 and compatibility mode in TLS 1.3)."
        )

    if content_type == 22:
        if handshake_type == 1:
            return (
                "Client Hello",
                "Client initiates TLS handshake: offers supported TLS versions, cipher suites, random nonce, and extensions (SNI, ALPN, key shares)."
            )
        elif handshake_type == 2:
            return (
                "Server Hello",
                "Server responds to Client Hello: selects TLS version, chosen cipher suite, server random nonce, and key share."
            )
        elif handshake_type == 11:
            return (
                "Certificate",
                "Server (or client) transmits X.509 digital certificate chain to establish identity and public key (visible in TLS <= 1.2, encrypted in TLS 1.3)."
            )
        elif handshake_type == 12:
            return (
                "Server Key Exchange",
                "Provides ephemeral Diffie-Hellman parameters signed by server's private key (TLS 1.2)."
            )
        elif handshake_type == 14:
            return (
                "Server Hello Done",
                "Indicates server has finished transmitting its initial handshake messages (TLS 1.2)."
            )
        elif handshake_type == 16:
            return (
                "Client Key Exchange",
                "Client transmits public key share or encrypted pre-master secret (TLS 1.2)."
            )
        elif handshake_type == 4:
            return (
                "New Session Ticket",
                "Server sends session resumption ticket for fast 0-RTT or 1-RTT reconnection."
            )
        elif handshake_type == 6:
            return (
                "Encrypted Extensions",
                "TLS 1.3 encrypted handshake message specifying server extensions not needed for cryptographic parameter agreement."
            )
        elif handshake_type == 15:
            return (
                "Certificate Verify",
                "Signature over entire handshake transcript using certificate private key to prove ownership (TLS 1.3 or client auth)."
            )
        elif handshake_type == 20:
            return (
                "Finished",
                "HMAC/MAC over all previous handshake messages to verify integrity and key agreement."
            )
        elif handshake_type is not None:
            name = TLS_HANDSHAKE_TYPES.get(handshake_type, f"Handshake ({handshake_type})")
            return (name, f"TLS Handshake message of type {handshake_type} ({name}).")
        else:
            return ("TLS Handshake", "TLS Handshake record layer message.")

    if content_type == 24:
        return ("TLS Heartbeat", "TLS Heartbeat extension record (keepalive).")

    return ("TLS Record", f"TLS Record layer frame (Content-Type: {content_type}).")
