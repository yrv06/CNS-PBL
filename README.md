# TLS Traffic Analyzer — Native Desktop Application

An academic, professional-grade desktop GUI application for in-depth **Transport Layer Security (TLS)** traffic analysis, network security research, and protocol dissection.

Built for **Computer Networks** and **Cybersecurity** coursework and research, this application directly parses actual `.pcap` and `.pcapng` network packet traces using native **Wireshark TShark** engine integration, **PySide6 (Qt 6)**, and **Matplotlib**.

> **Note:** This is a 100% native desktop application. It does not run in a web browser, does not use Streamlit/Flask/Django/HTML dashboards, and launches directly into a high-performance native desktop window from Terminal.

---

## Table of Contents

1. [Features](#features)
2. [Technology Stack](#technology-stack)
3. [Architecture Overview](#architecture-overview)
4. [Prerequisites & System Requirements](#prerequisites--system-requirements)
5. [Installation & Setup](#installation--setup)
6. [Launch Methods](#launch-methods)
7. [Application Views & Capabilities](#application-views--capabilities)
   - [Overview Dashboard](#1-overview-dashboard)
   - [Packet Explorer](#2-packet-explorer)
   - [TLS Handshake Timeline](#3-tls-handshake-timeline)
   - [TLS 1.2 vs TLS 1.3 Analysis](#4-tls-12-vs-tls-13-analysis)
   - [Traffic Analytics Dashboard](#5-traffic-analytics-dashboard)
   - [Wireshark Verification Guide](#6-wireshark-verification-guide)
   - [Academic PDF Report Export](#7-academic-pdf-report-export)
8. [Sample Captures & Demonstration](#sample-captures--demonstration)
9. [Capturing Real-World TLS Traffic](#capturing-real-world-tls-traffic)
10. [Optional TLS Decryption (SSLKEYLOGFILE)](#optional-tls-decryption-sslkeylogfile)
11. [Automated Testing](#automated-testing)
12. [Troubleshooting](#troubleshooting)
13. [Limitations & Ethical Considerations](#limitations--ethical-considerations)

---

## Features

- **Native Qt Desktop Interface:** Dark cybersecurity theme styled with custom Qt style sheets (QSS), card layouts, status badges, responsive splitters, and Retina display support.
- **TShark Dissection Engine:** Full protocol conformance via Wireshark's TShark dissector subprocess, extracting TLS records, extensions, handshake types, cipher suites, SNI, and ALPN.
- **Interactive Handshake Timeline:** Visualizes chronological message exchanges per TCP stream, explicitly distinguishing **Observed**, **Not observed**, **Encrypted** (e.g. TLS 1.3 handshake encryption), and **Alert** states.
- **Deep Packet Explorer:** Virtualized, sortable, and searchable table color-coded by packet classification with deep frame inspector and 1-click filter copying.
- **Traffic Analytics:** Five integrated Matplotlib charts:
  1. Packet Classification Donut
  2. Traffic Volume & Rate Over Time
  3. Packet Length / MTU Distribution Histogram
  4. TLS Stream Volume Comparison
  5. Top Endpoints & Bandwidth Talkers
- **Wireshark Independent Verification:** Generates exact capture-specific and standard RFC display filters so students can independently verify results directly in Wireshark.
- **Academic PDF Report Generator:** Produces structured, publication-grade analysis reports with ReportLab.

---

## Technology Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Desktop GUI** | **PySide6 (Qt 6.12)** | Native windowing, event loop, widgets, dark styling |
| **Dissection Engine** | **Wireshark TShark** | RFC-compliant packet parsing and field extraction |
| **Visualizations** | **Matplotlib (QtAgg)** | Native embedded charts with custom dark theme |
| **Data Structuring** | **Pandas & Python Dataclasses** | Metrics aggregation, stream modeling, and indexing |
| **Cryptography** | **Python Cryptography** | X.509 certificate decoding, DER parsing, SAN extraction |
| **PDF Reporting** | **ReportLab** | Academic report compilation with tables and statistics |
| **Test Harness** | **Pytest & Scapy** | Automated unit tests and synthetic capture fixtures |

---

## Architecture Overview

The application follows a clean modular separation of concerns:

```
tls_analyzer/
│
├── main.py                     # Application entry point & CLI parser
├── run.sh                      # Shell launch and auto-environment setup script
├── requirements.txt            # Python dependencies
├── pytest.ini                  # Pytest configuration
├── README.md                   # Complete documentation
│
├── core/                       # Core analysis & processing engines
│   ├── tshark_engine.py        # Subprocess manager & TShark binary discovery
│   ├── packet_parser.py        # Translates TShark JSON into typed PacketData
│   ├── tls_classifier.py       # RFC 5246 / RFC 8446 content & handshake mapping
│   ├── handshake_analyzer.py   # Chronological handshake reconstruction
│   ├── certificate_parser.py   # X.509 certificate and SAN extractor
│   ├── statistics_engine.py    # Temporal and classification metrics
│   ├── capture_loader.py       # Async capture ingestion coordinator
│   └── report_generator.py     # ReportLab PDF report compiler
│
├── models/                     # Immutable domain models
│   ├── packet.py               # PacketData model with category color mappings
│   ├── tls_stream.py           # TLSStream model with stream metrics
│   └── handshake.py            # HandshakeStep and timeline structures
│
├── visualizations/             # Data visualization widgets
│   ├── charts.py               # Matplotlib Qt canvas widgets (dark theme)
│   └── timeline.py             # Interactive handshake timeline card widgets
│
├── ui/                         # Desktop GUI components (PySide6)
│   ├── main_window.py          # Top header, QStackedWidget, async worker
│   ├── sidebar.py              # 6-item navigation sidebar
│   ├── styles.py               # Dark cybersecurity QSS stylesheet
│   ├── components.py           # StatCard, InfoBanner, CopyableCodeBlock
│   ├── overview_page.py        # Landing dashboard, KPI cards, drop target
│   ├── packet_explorer.py      # Virtual table, search, tabbed inspector
│   ├── handshake_page.py       # Stream selector & protocol comparison
│   ├── analytics_page.py       # 5-chart dashboard layout
│   ├── verification_page.py    # Wireshark filter table & verification guide
│   ├── about_page.py           # Course specs, RFC references & metadata
│   └── decryption_dialog.py    # SSLKEYLOGFILE import configuration dialog
│
├── samples/                    # Sample PCAP captures for verification
│   ├── create_sample_pcaps.py  # Synthetic PCAP generation script
│   ├── tls12_sample.pcap       # TLS 1.2 handshake, certificates, app data
│   ├── tls13_sample.pcap       # TLS 1.3 handshake, encrypted certs, app data
│   └── http_sample.pcap        # Plain HTTP non-TLS capture
│
└── tests/                      # Automated test suite
    └── test_tls_analyzer.py    # Pytest unit & integration tests
```

---

## Prerequisites & System Requirements

### 1. Operating System
- **Primary:** macOS (Apple Silicon M1/M2/M3/M4 or Intel x86_64).
- **Secondary:** Ubuntu/Debian Linux, Windows 10/11.

### 2. Wireshark / TShark
TShark is required to parse raw PCAP/PCAPNG packet headers:
- **macOS (Homebrew):**
  ```bash
  brew install wireshark
  ```
- **macOS (DMG Installer):**
  Download Wireshark from [https://www.wireshark.org](https://www.wireshark.org). The application automatically checks `/Applications/Wireshark.app/Contents/MacOS/tshark`.
- **Ubuntu / Debian:**
  ```bash
  sudo apt update && sudo apt install -y tshark
  ```
- **Windows:**
  Install Wireshark and ensure `tshark.exe` is located at `C:\Program Files\Wireshark\tshark.exe`.

### 3. Python 3
- Python 3.10, 3.11, or 3.12 (Python 3.12 recommended).

---

## Installation & Setup

1. Clone or extract the project into your desired workspace:
   ```bash
   cd /path/to/Cns
   ```

2. Create and activate a Python virtual environment:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

3. Install required dependencies:
   ```bash
   pip install --upgrade pip
   pip install -r requirements.txt
   ```

---

## Launch Methods

### Method 1: Direct Python Execution
```bash
python3 main.py
```
Or specify a capture to load and analyze automatically upon launch:
```bash
python3 main.py samples/tls12_sample.pcap
```

### Method 2: Convenience Shell Script
The `run.sh` script automatically verifies your environment, ensures the virtual environment exists, validates dependencies, checks TShark, and launches the desktop window:
```bash
chmod +x run.sh
./run.sh
```

You can also pass a PCAP file to `run.sh`:
```bash
./run.sh samples/tls13_sample.pcap
```

---

## Application Views & Capabilities

### 1. Overview Dashboard
- **File Ingestion:** Drag and drop PCAP/PCAPNG files directly into the window or use the **Open .pcap** / **Open .pcapng** buttons.
- **Summary Cards (8 KPIs):** Displays extracted counts for Total Packets, TCP Packets, TLS Packets, TLS Streams, Unique IPs, Capture Duration, TLS Handshakes, and Total Traffic Volume.
- **Classification Chart:** Interactive donut chart categorizing Handshakes, Application Data, TLS Alerts, Other TLS Records, and Non-TLS traffic.
- **Analysis Metadata:** Shows file size, parser status, and engine health.

### 2. Packet Explorer
- **Interactive Packet Table:** Displays Frame No., Time, Source, Destination, Protocol, Length, Stream ID, TLS Classification, and TLS Version.
- **Color Coding:**
  - `Client Hello`: Blue (`#3b82f6`)
  - `Server Hello`: Green (`#10b981`)
  - `TLS Alert`: Red (`#ef4444`)
  - `Other TLS / Application Data`: Purple (`#8b5cf6`)
- **Fast Filtering & Search:** Search by IP address, domain/SNI, cipher suite, or filter by TLS classification and stream ID.
- **Detail Inspector:** Tabbed inspector displaying detailed TLS protocol headers, TCP flags, network layers, and 1-click Wireshark filter copying.

### 3. TLS Handshake Timeline
- **Stream Selector:** Group and inspect individual TCP streams.
- **Chronological Timeline:** Displays the sequence of handshake messages with status badges:
  - `Observed`: Identified directly in capture frames.
  - `Not observed`: Expected or relevant message not captured.
  - `Encrypted`: Message exists but is protected under cryptographic keys.
  - `Unknown`: Unrecognized or unparsed record.
- **Click to Navigate:** Clicking any handshake card jumps straight to that frame in the Packet Explorer.

### 4. TLS 1.2 vs TLS 1.3 Analysis
An educational knowledge base directly comparing:
- **Roundtrip Latency:** 2-RTT (TLS 1.2) vs 1-RTT / 0-RTT (TLS 1.3).
- **Key Exchange:** Ephemeral Diffie-Hellman in ClientHello key shares vs ServerKeyExchange.
- **Handshake Encryption:** Cleartext wire transmission in TLS 1.2 vs mandatory encryption under handshake traffic keys in TLS 1.3.
- **Symmetric Ciphers:** Deprecation of static RSA, RC4, CBC, and SHA-1 in favor of authenticated AEAD ciphers (AES-GCM, ChaCha20-Poly1305).

### 5. Traffic Analytics Dashboard
Five high-resolution dark-themed Matplotlib charts:
- **Chart 1:** Packet Protocol Classification Donut
- **Chart 2:** Traffic Rate (Packets & Kilobytes) Over Time
- **Chart 3:** Packet Size / MTU Distribution
- **Chart 4:** Traffic Volume by TLS Stream
- **Chart 5:** Top Communication Endpoints & Bandwidth

### 6. Wireshark Verification Guide
- Reference table of standard Wireshark display filters (`tls`, `tls.handshake.type == 1`, `tls.handshake.type == 2`, `tls.handshake`).
- **Dynamic Capture-Specific Filters:** Automatically constructs targeted filters matching the frames observed in the loaded trace (e.g. `frame.number == 4 || tcp.stream eq 0`).
- Provides a step-by-step verification procedure for students and graders.

### 7. Academic PDF Report Export
- Click **Export Report** in the top header.
- Compiles a publication-grade PDF report using ReportLab containing the executive summary, capture metadata, stream breakdowns, handshake analysis, Wireshark verification filters, and project limitations.

---

## Sample Captures & Demonstration

The project includes pre-built sample captures in the `samples/` directory:

| Capture File | Description | Key Observations |
| :--- | :--- | :--- |
| `samples/tls12_sample.pcap` | Standard TLS 1.2 Session | Client Hello, Server Hello, plaintext Certificate, Server Key Exchange, Client Key Exchange, Encrypted Application Data |
| `samples/tls13_sample.pcap` | Standard TLS 1.3 Session | 1-RTT Handshake, Key Share extension, encrypted certificates, Application Data |
| `samples/http_sample.pcap` | Plain HTTP Session | Cleartext TCP three-way handshake, HTTP GET request, HTTP 200 OK |

To test immediately:
```bash
./run.sh samples/tls12_sample.pcap
```

---

## Capturing Real-World TLS Traffic

To capture live HTTPS traffic from your own machine for analysis:

### Using tcpdump (macOS / Linux)
```bash
sudo tcpdump -i any -s 0 -w my_capture.pcap "tcp port 443"
```
In another terminal, trigger HTTPS requests:
```bash
curl -v https://www.google.com
```
Stop `tcpdump` with `Ctrl+C` and load `my_capture.pcap` into the analyzer.

### Using Wireshark GUI
1. Open Wireshark and select your active network interface (e.g., `en0` on macOS).
2. Set capture filter: `tcp port 443`.
3. Start capture, browse several secure websites, and stop capture.
4. Save as `.pcap` or `.pcapng` and load into TLS Traffic Analyzer.

---

## Optional TLS Decryption (SSLKEYLOGFILE)

The analyzer includes an optional NSS key log import feature to inspect decrypted traffic:
1. Export the SSLKEYLOGFILE variable before launching your browser or curl:
   ```bash
   export SSLKEYLOGFILE="$HOME/sslkeylog.txt"
   open -a "Google Chrome" --args --ssl-key-log-file="$HOME/sslkeylog.txt"
   ```
2. In the analyzer window, click **🔑 TLS Key Log...** in the top header.
3. Select your `sslkeylog.txt` file and click **Apply & Close**.
4. Click **Run Analysis**. TShark will decrypt handshake extensions and application data using the supplied session secrets.

---

## Automated Testing

Run the full automated test suite using pytest:
```bash
PYTHONPATH=. ./venv/bin/pytest -v
```

All 10 test vectors verify:
- TShark binary discovery and error handling
- Classification mapping of TLS Content Types and Handshake Types
- Protocol version string extraction
- TLS 1.2 full handshake reconstruction
- TLS 1.3 encrypted certificate classification
- Non-TLS HTTP traffic handling
- Empty and invalid capture handling
- Statistical summary calculations

---

## Troubleshooting

### 1. `TShark Missing` Warning
- Verify Wireshark or TShark is installed:
  ```bash
  which tshark || ls -la /Applications/Wireshark.app/Contents/MacOS/tshark
  ```
- If missing on macOS, run:
  ```bash
  brew install wireshark
  ```

### 2. Matplotlib Font Cache Warning
On the first launch, Matplotlib may build its local font cache:
```
Matplotlib is building the font cache; this may take a moment.
```
This is a standard one-time operation. Subsequent launches will start instantaneously.

### 3. Permission Denied on BPF / Capture Interfaces
When capturing live traffic with `tcpdump`, administrator permissions (`sudo`) are required. Analyzing pre-recorded `.pcap` files does **not** require root privileges.

---

## Limitations & Ethical Considerations

- **Passive Analysis Boundaries:** Without the matching ephemeral session keys, TLS encrypted application payloads cannot and should not be decrypted. The analyzer strictly focuses on observable metadata, header negotiation, and side-channel characteristics.
- **Encrypted Client Hello (ECH):** Where ECH is enabled, the SNI extension is encrypted inside an outer Client Hello, preventing passive domain name extraction.
- **Independent Verification:** Software analysis tools should always be corroborated with direct frame inspection in Wireshark. Never rely exclusively on automated classifications for forensic or graded evaluations.
