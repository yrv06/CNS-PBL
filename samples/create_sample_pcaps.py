"""
Sample PCAP Generator:
Generates RFC-compliant synthetic network captures for TLS 1.2, TLS 1.3, and plain HTTP.
These serve as standard test vectors for verification, automated testing, and demonstrations.
"""

import os
from scapy.all import (
    wrpcap, Ether, IP, TCP, Raw
)

# Standard TLS record structures in bytes
def make_tls_record(content_type: int, version: int, payload: bytes) -> bytes:
    """Encapsulates payload into standard 5-byte TLS Record Layer Header."""
    length = len(payload)
    return bytes([content_type, (version >> 8) & 0xFF, version & 0xFF, (length >> 8) & 0xFF, length & 0xFF]) + payload

def make_handshake_message(msg_type: int, body: bytes) -> bytes:
    """Encapsulates handshake body into standard 4-byte Handshake Header."""
    length = len(body)
    return bytes([msg_type, (length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF]) + body

def generate_samples(output_dir: str):
    os.makedirs(output_dir, exist_ok=True)

    # -------------------------------------------------------------
    # 1. TLS 1.2 Capture Sample (samples/tls12_sample.pcap)
    # -------------------------------------------------------------
    pkts_12 = []
    t = 1700000000.0
    client_ip = "192.168.1.105"
    server_ip = "104.16.132.229"
    c_port = 54321
    s_port = 443

    # TCP 3-Way Handshake
    syn = Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=c_port, dport=s_port, flags="S", seq=1000)
    syn.time = t; pkts_12.append(syn)
    
    synack = Ether()/IP(src=server_ip, dst=client_ip)/TCP(sport=s_port, dport=c_port, flags="SA", seq=2000, ack=1001)
    synack.time = t + 0.02; pkts_12.append(synack)

    ack = Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=c_port, dport=s_port, flags="A", seq=1001, ack=2001)
    ack.time = t + 0.04; pkts_12.append(ack)

    # Client Hello (TLS 1.2, version 0x0303, SNI: "api.university-secure.org")
    # Client Hello structure: version(2) + random(32) + session_id_len(1) + ciphers_len(2) + ciphers + comp_len(1) + 0 + ext_len(2) + extensions
    sni_data = b"api.university-secure.org"
    sni_ext = b"\x00\x00" + bytes([(len(sni_data)+5) >> 8, (len(sni_data)+5) & 0xFF]) + \
              bytes([(len(sni_data)+3) >> 8, (len(sni_data)+3) & 0xFF]) + b"\x00" + \
              bytes([len(sni_data) >> 8, len(sni_data) & 0xFF]) + sni_data
    
    ch_body = b"\x03\x03" + (b"\x11" * 32) + b"\x00" + \
              b"\x00\x04\xc0\x2f\xc0\x30" + \
              b"\x01\x00" + \
              bytes([len(sni_ext) >> 8, len(sni_ext) & 0xFF]) + sni_ext
    ch_hs = make_handshake_message(1, ch_body)
    ch_record = make_tls_record(22, 0x0303, ch_hs)

    pkt_ch = Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=c_port, dport=s_port, flags="PA", seq=1001, ack=2001)/Raw(ch_record)
    pkt_ch.time = t + 0.06; pkts_12.append(pkt_ch)

    # Server Hello (TLS 1.2, cipher 0xc02f TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    sh_body = b"\x03\x03" + (b"\x22" * 32) + b"\x00" + b"\xc0\x2f" + b"\x00" + b"\x00\x00"
    sh_hs = make_handshake_message(2, sh_body)
    sh_record = make_tls_record(22, 0x0303, sh_hs)

    pkt_sh = Ether()/IP(src=server_ip, dst=client_ip)/TCP(sport=s_port, dport=c_port, flags="A", seq=2001, ack=1001 + len(ch_record))/Raw(sh_record)
    pkt_sh.time = t + 0.10; pkts_12.append(pkt_sh)

    # Certificate message (TLS 1.2 Certificate frame)
    dummy_cert = b"\x30\x82\x01\x0a" + (b"\xaa" * 250)  # ASN.1 DER structure simulation
    cert_list = bytes([(len(dummy_cert) >> 16) & 0xFF, (len(dummy_cert) >> 8) & 0xFF, len(dummy_cert) & 0xFF]) + dummy_cert
    cert_body = bytes([(len(cert_list) >> 16) & 0xFF, (len(cert_list) >> 8) & 0xFF, len(cert_list) & 0xFF]) + cert_list
    cert_hs = make_handshake_message(11, cert_body)
    cert_record = make_tls_record(22, 0x0303, cert_hs)

    pkt_cert = Ether()/IP(src=server_ip, dst=client_ip)/TCP(sport=s_port, dport=c_port, flags="PA", seq=2001 + len(sh_record), ack=1001 + len(ch_record))/Raw(cert_record)
    pkt_cert.time = t + 0.11; pkts_12.append(pkt_cert)

    # Server Key Exchange & Server Hello Done
    ske_body = b"\x03\x00\x17\x41" + (b"\x33" * 65) + b"\x04\x01\x00\x40" + (b"\x44" * 64)
    ske_hs = make_handshake_message(12, ske_body)
    shd_hs = make_handshake_message(14, b"")
    ske_shd_record = make_tls_record(22, 0x0303, ske_hs + shd_hs)

    pkt_ske = Ether()/IP(src=server_ip, dst=client_ip)/TCP(sport=s_port, dport=c_port, flags="PA", seq=2001 + len(sh_record) + len(cert_record), ack=1001 + len(ch_record))/Raw(ske_shd_record)
    pkt_ske.time = t + 0.12; pkts_12.append(pkt_ske)

    # Client Key Exchange + Change Cipher Spec + Finished
    cke_hs = make_handshake_message(16, b"\x41" + (b"\x55" * 65))
    cke_rec = make_tls_record(22, 0x0303, cke_hs)
    ccs_rec = make_tls_record(20, 0x0303, b"\x01")
    fin_rec = make_tls_record(22, 0x0303, b"\x14\x00\x00\x0c" + (b"\x66" * 12))

    pkt_cke = Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=c_port, dport=s_port, flags="PA", seq=1001 + len(ch_record), ack=2001 + len(sh_record) + len(cert_record) + len(ske_shd_record))/Raw(cke_rec + ccs_rec + fin_rec)
    pkt_cke.time = t + 0.16; pkts_12.append(pkt_cke)

    # Encrypted Application Data records (HTTP request & response encrypted)
    app_data_req = make_tls_record(23, 0x0303, b"\xee" * 480)
    pkt_app1 = Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=c_port, dport=s_port, flags="PA", seq=1500, ack=2500)/Raw(app_data_req)
    pkt_app1.time = t + 0.20; pkts_12.append(pkt_app1)

    app_data_resp = make_tls_record(23, 0x0303, b"\xff" * 1240)
    pkt_app2 = Ether()/IP(src=server_ip, dst=client_ip)/TCP(sport=s_port, dport=c_port, flags="PA", seq=2500, ack=1980)/Raw(app_data_resp)
    pkt_app2.time = t + 0.24; pkts_12.append(pkt_app2)

    tls12_path = os.path.join(output_dir, "tls12_sample.pcap")
    wrpcap(tls12_path, pkts_12)
    print(f"[+] Created TLS 1.2 sample capture: {tls12_path} ({len(pkts_12)} packets)")

    # -------------------------------------------------------------
    # 2. TLS 1.3 Capture Sample (samples/tls13_sample.pcap)
    # -------------------------------------------------------------
    pkts_13 = []
    t = 1700000100.0
    c_port = 55432
    s_port = 443

    # TCP 3-Way Handshake
    pkts_13.append(Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=c_port, dport=s_port, flags="S", seq=100))
    pkts_13[-1].time = t
    pkts_13.append(Ether()/IP(src=server_ip, dst=client_ip)/TCP(sport=s_port, dport=c_port, flags="SA", seq=200, ack=101))
    pkts_13[-1].time = t + 0.015
    pkts_13.append(Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=c_port, dport=s_port, flags="A", seq=101, ack=201))
    pkts_13[-1].time = t + 0.030

    # Client Hello with TLS 1.3 supported_versions extension (0x002b -> 0x0304)
    # and Key Share extension (0x0033)
    sup_ver_ext = b"\x00\x2b\x00\x03\x02\x03\x04"  # supported_versions: TLS 1.3
    sni_data = b"secure-banking.portal.edu"
    sni_ext = b"\x00\x00" + bytes([(len(sni_data)+5) >> 8, (len(sni_data)+5) & 0xFF]) + \
              bytes([(len(sni_data)+3) >> 8, (len(sni_data)+3) & 0xFF]) + b"\x00" + \
              bytes([len(sni_data) >> 8, len(sni_data) & 0xFF]) + sni_data
    key_share_ext = b"\x00\x33\x00\x24\x00\x22\x00\x1d\x00\x20" + (b"\x77" * 32)
    exts = sup_ver_ext + sni_ext + key_share_ext

    ch13_body = b"\x03\x03" + (b"\x13" * 32) + b"\x00" + \
                b"\x00\x04\x13\x02\x13\x01" + \
                b"\x01\x00" + \
                bytes([len(exts) >> 8, len(exts) & 0xFF]) + exts
    ch13_hs = make_handshake_message(1, ch13_body)
    ch13_rec = make_tls_record(22, 0x0301, ch13_hs)  # TLS 1.3 record header often uses 0x0301/0x0303 for middlebox compatibility

    pkt_ch13 = Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=c_port, dport=s_port, flags="PA", seq=101, ack=201)/Raw(ch13_rec)
    pkt_ch13.time = t + 0.05; pkts_13.append(pkt_ch13)

    # Server Hello (TLS 1.3 negotiated via supported_versions 0x002b -> 0x0304, cipher 0x1302 TLS_AES_256_GCM_SHA384)
    sh13_ext = b"\x00\x2b\x00\x02\x03\x04" + b"\x00\x33\x00\x24\x00\x1d\x00\x20" + (b"\x88" * 32)
    sh13_body = b"\x03\x03" + (b"\x99" * 32) + b"\x00" + b"\x13\x02" + b"\x00" + \
                bytes([len(sh13_ext) >> 8, len(sh13_ext) & 0xFF]) + sh13_ext
    sh13_hs = make_handshake_message(2, sh13_body)
    sh13_rec = make_tls_record(22, 0x0303, sh13_hs)

    # ChangeCipherSpec dummy record for middlebox compatibility
    ccs_dummy = make_tls_record(20, 0x0303, b"\x01")

    # TLS 1.3 Encrypted Handshake Records (Encrypted Extensions, Certificate, Verify, Finished all disguised as AppData or Handshake ciphertext)
    enc_hs_record = make_tls_record(23, 0x0303, b"\xab" * 840)

    pkt_sh13 = Ether()/IP(src=server_ip, dst=client_ip)/TCP(sport=s_port, dport=c_port, flags="PA", seq=201, ack=101 + len(ch13_rec))/Raw(sh13_rec + ccs_dummy + enc_hs_record)
    pkt_sh13.time = t + 0.08; pkts_13.append(pkt_sh13)

    # Encrypted Application Data (Client and Server)
    app13_1 = make_tls_record(23, 0x0303, b"\xcd" * 620)
    pkt_app13_1 = Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=c_port, dport=s_port, flags="PA", seq=600, ack=1200)/Raw(app13_1)
    pkt_app13_1.time = t + 0.12; pkts_13.append(pkt_app13_1)

    app13_2 = make_tls_record(23, 0x0303, b"\xef" * 1380)
    pkt_app13_2 = Ether()/IP(src=server_ip, dst=client_ip)/TCP(sport=s_port, dport=c_port, flags="PA", seq=1200, ack=1220)/Raw(app13_2)
    pkt_app13_2.time = t + 0.15; pkts_13.append(pkt_app13_2)

    tls13_path = os.path.join(output_dir, "tls13_sample.pcap")
    wrpcap(tls13_path, pkts_13)
    print(f"[+] Created TLS 1.3 sample capture: {tls13_path} ({len(pkts_13)} packets)")

    # -------------------------------------------------------------
    # 3. Plain HTTP Non-TLS Capture Sample (samples/http_sample.pcap)
    # -------------------------------------------------------------
    pkts_http = []
    t = 1700000200.0
    h_cport = 49152
    h_sport = 80

    pkts_http.append(Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=h_cport, dport=h_sport, flags="S", seq=500))
    pkts_http[-1].time = t
    pkts_http.append(Ether()/IP(src=server_ip, dst=client_ip)/TCP(sport=h_sport, dport=h_cport, flags="SA", seq=600, ack=501))
    pkts_http[-1].time = t + 0.01
    pkts_http.append(Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=h_cport, dport=h_sport, flags="A", seq=501, ack=601))
    pkts_http[-1].time = t + 0.02

    req = b"GET /index.html HTTP/1.1\r\nHost: example.edu\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
    pkts_http.append(Ether()/IP(src=client_ip, dst=server_ip)/TCP(sport=h_cport, dport=h_sport, flags="PA", seq=501, ack=601)/Raw(req))
    pkts_http[-1].time = t + 0.03

    resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 45\r\n\r\n<html><body><h1>Cleartext HTTP</h1></body></html>"
    pkts_http.append(Ether()/IP(src=server_ip, dst=client_ip)/TCP(sport=h_sport, dport=h_cport, flags="PA", seq=601, ack=501 + len(req))/Raw(resp))
    pkts_http[-1].time = t + 0.05

    http_path = os.path.join(output_dir, "http_sample.pcap")
    wrpcap(http_path, pkts_http)
    print(f"[+] Created HTTP non-TLS sample capture: {http_path} ({len(pkts_http)} packets)")


if __name__ == "__main__":
    generate_samples("samples")
