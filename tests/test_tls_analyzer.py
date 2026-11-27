"""
Automated Unit and Integration Tests for TLS Traffic Analyzer.
Tests core models, TShark execution, packet parser, handshake reconstruction,
statistics, and edge case handling (empty captures, missing files, corrupted files).
"""

import os
import pytest
from core.tshark_engine import TSharkEngine
from core.packet_parser import PacketParser
from core.tls_classifier import classify_tls_packet, parse_version_int
from core.handshake_analyzer import HandshakeAnalyzer
from core.certificate_parser import CertificateParser
from core.statistics_engine import StatisticsEngine
from core.capture_loader import CaptureLoader
from models.packet import PacketData
from models.tls_stream import TLSStream


@pytest.fixture
def sample_tls12_path():
    return "samples/tls12_sample.pcap"


@pytest.fixture
def sample_tls13_path():
    return "samples/tls13_sample.pcap"


@pytest.fixture
def sample_http_path():
    return "samples/http_sample.pcap"


class TestTSharkEngine:
    def test_engine_discovery(self):
        engine = TSharkEngine()
        assert engine.is_available() is True, "TShark binary should be located on system"
        assert "TShark" in engine.version_str or "Wireshark" in engine.version_str

    def test_invalid_capture_file(self):
        engine = TSharkEngine()
        with pytest.raises(Exception):
            engine.run_tshark_json("non_existent_file.pcap")


class TestPacketParser:
    def test_classifier_mapping(self):
        # Client Hello
        name, exp = classify_tls_packet(is_tls=True, content_type=22, handshake_type=1)
        assert name == "Client Hello"
        assert "initiates" in exp.lower()

        # Server Hello
        name, exp = classify_tls_packet(is_tls=True, content_type=22, handshake_type=2)
        assert name == "Server Hello"

        # Encrypted Application Data
        name, exp = classify_tls_packet(is_tls=True, content_type=23, handshake_type=None)
        assert name == "Encrypted Application Data"
        assert "symmetric" in exp.lower() or "encrypted" in exp.lower()

        # TLS Alert
        name, exp = classify_tls_packet(is_tls=True, content_type=21, handshake_type=None)
        assert name == "TLS Alert"

        # Non TLS
        name, exp = classify_tls_packet(is_tls=False, content_type=None, handshake_type=None)
        assert name == "Non-TLS"

    def test_version_parsing(self):
        assert parse_version_int(0x0303) == "TLS 1.2"
        assert parse_version_int(0x0304) == "TLS 1.3"
        assert parse_version_int(0x0301) == "TLS 1.0"
        assert parse_version_int("0x0303") == "TLS 1.2"


class TestCaptureLoader:
    def test_load_tls12_capture(self, sample_tls12_path):
        loader = CaptureLoader()
        result = loader.load_capture(sample_tls12_path)

        assert len(result.packets) > 0
        assert result.summary["total_packets"] >= 10
        assert result.summary["tls_packets"] >= 5
        assert len(result.streams) == 1

        st = result.streams[0]
        assert st.has_client_hello is True
        assert st.has_server_hello is True

        # Check handshake steps
        step_names = [s["name"] for s in st.handshake_steps]
        assert "Client Hello" in step_names
        assert "Server Hello" in step_names
        assert "Certificate" in step_names

        # Check observed status
        ch_step = next(s for s in st.handshake_steps if s["name"] == "Client Hello")
        assert ch_step["status"] == "Observed"
        assert ch_step["packet_number"] is not None

    def test_load_tls13_capture(self, sample_tls13_path):
        loader = CaptureLoader()
        result = loader.load_capture(sample_tls13_path)

        assert len(result.packets) > 0
        assert len(result.streams) == 1
        st = result.streams[0]

        # In TLS 1.3, certificates and verify are encrypted
        enc_step = next((s for s in st.handshake_steps if s["name"] == "Certificate"), None)
        assert enc_step is not None
        assert enc_step["status"] == "Encrypted", "In TLS 1.3, Certificate must be categorized as Encrypted"

    def test_load_http_non_tls_capture(self, sample_http_path):
        loader = CaptureLoader()
        result = loader.load_capture(sample_http_path)

        assert len(result.packets) == 5
        assert result.summary["tls_packets"] == 0
        assert result.summary["app_data_packets"] == 0

    def test_empty_or_missing_file(self):
        loader = CaptureLoader()
        with pytest.raises(FileNotFoundError):
            loader.load_capture("definitely_missing_capture.pcap")


class TestStatisticsEngine:
    def test_summary_empty(self):
        s = StatisticsEngine.compute_capture_summary([], [])
        assert s["total_packets"] == 0
        assert s["duration_sec"] == 0.0

    def test_packet_distribution(self):
        pkts = [
            PacketData(number=1, timestamp=1.0, time_str="1.0", src_ip="1.1.1.1", dst_ip="2.2.2.2",
                       src_port=1000, dst_port=443, protocol="TLS", length=100, is_tls=True,
                       tls_classification="Client Hello", tls_content_type=22, tls_handshake_type=1),
            PacketData(number=2, timestamp=2.0, time_str="2.0", src_ip="2.2.2.2", dst_ip="1.1.1.1",
                       src_port=443, dst_port=1000, protocol="TLS", length=1200, is_tls=True,
                       tls_classification="Encrypted Application Data", tls_content_type=23),
            PacketData(number=3, timestamp=3.0, time_str="3.0", src_ip="1.1.1.1", dst_ip="2.2.2.2",
                       src_port=1000, dst_port=80, protocol="TCP", length=60, is_tls=False,
                       tls_classification="Non-TLS")
        ]
        dist = StatisticsEngine.get_classification_distribution(pkts)
        assert dist["Client Hello"] == 1
        assert dist["Encrypted Application Data"] == 1
        assert dist["Non-TLS"] == 1
        assert dist["Server Hello"] == 0
