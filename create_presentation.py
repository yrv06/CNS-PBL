"""
Generates a professional 5-slide PowerPoint deck (.pptx)
for the TLS Traffic Analyzer University Desktop Application project.
"""

import os
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.enum.shapes import MSO_SHAPE

def create_deck():
    prs = Presentation()
    # 16:9 Widescreen dimensions
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    # Color Palette
    C_BG = RGBColor(11, 15, 25)         # #0b0f19 Dark Navy
    C_CARD = RGBColor(19, 28, 46)       # #131c2e Card Dark
    C_CARD_ALT = RGBColor(24, 37, 60)   # #18253c Card Header
    C_BORDER = RGBColor(30, 41, 59)     # #1e293b Border
    C_BLUE = RGBColor(56, 189, 248)     # #38bdf8 Primary Accent Blue
    C_BLUE_DARK = RGBColor(37, 99, 235) # #2563eb Deep Blue
    C_GREEN = RGBColor(16, 185, 129)    # #10b981 Success Green
    C_AMBER = RGBColor(245, 158, 11)    # #f59e0b Warning Amber
    C_PURPLE = RGBColor(139, 92, 246)   # #8b5cf6 Purple
    C_TEXT = RGBColor(248, 250, 252)    # #f8fafc Primary Text
    C_MUTED = RGBColor(148, 163, 184)   # #94a3b8 Muted Text

    def set_slide_background(slide):
        bg = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, prs.slide_height)
        bg.fill.solid()
        bg.fill.fore_color.rgb = C_BG
        bg.line.fill.background()
        return bg

    def add_card(slide, left, top, width, height, bg_color=C_CARD, border_color=C_BORDER):
        card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
        card.fill.solid()
        card.fill.fore_color.rgb = bg_color
        card.line.color.rgb = border_color
        card.line.width = Pt(1.2)
        return card

    def add_header(slide, title_text, subtitle_text, slide_num_str):
        # Header title box
        tb = slide.shapes.add_textbox(Inches(0.8), Inches(0.4), Inches(10.5), Inches(1.1))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0
        
        p1 = tf.paragraphs[0]
        p1.text = title_text.upper()
        p1.font.bold = True
        p1.font.size = Pt(20)
        p1.font.color.rgb = C_BLUE
        
        p2 = tf.add_paragraph()
        p2.text = subtitle_text
        p2.font.size = Pt(12)
        p2.font.color.rgb = C_MUTED
        p2.space_before = Pt(3)

        # Slide Number Badge
        nb = slide.shapes.add_textbox(Inches(11.5), Inches(0.4), Inches(1.0), Inches(0.5))
        ntf = nb.text_frame
        np = ntf.paragraphs[0]
        np.alignment = PP_ALIGN.RIGHT
        np.text = slide_num_str
        np.font.bold = True
        np.font.size = Pt(12)
        np.font.color.rgb = C_MUTED

    # =========================================================================
    # SLIDE 1: Title & Executive Overview
    # =========================================================================
    s1 = prs.slides.add_slide(blank_layout)
    set_slide_background(s1)

    # Title Hero Box
    hero = add_card(s1, Inches(0.8), Inches(0.6), Inches(11.733), Inches(2.2), bg_color=C_CARD_ALT, border_color=C_BLUE_DARK)
    htb = s1.shapes.add_textbox(Inches(1.1), Inches(0.8), Inches(11.1), Inches(1.8))
    htf = htb.text_frame
    htf.word_wrap = True
    
    p = htf.paragraphs[0]
    p.text = "TLS TRAFFIC ANALYZER"
    p.font.bold = True
    p.font.size = Pt(28)
    p.font.color.rgb = C_BLUE

    p2 = htf.add_paragraph()
    p2.text = "Native Desktop Application for Cryptographic Protocol & Packet-Level Security Inspection"
    p2.font.size = Pt(14)
    p2.font.color.rgb = C_TEXT
    p2.space_before = Pt(4)

    p3 = htf.add_paragraph()
    p3.text = "Computer Networks & Cybersecurity Capstone Project  |  Primary Target: macOS Apple Silicon, Linux & Windows"
    p3.font.size = Pt(11)
    p3.font.color.rgb = C_MUTED
    p3.space_before = Pt(6)

    # 3 Summary Cards
    card_w = Inches(3.75)
    card_h = Inches(4.0)
    top_pos = Inches(3.0)

    # Card 1: Objective
    add_card(s1, Inches(0.8), Inches(3.0), card_w, card_h)
    tb1 = s1.shapes.add_textbox(Inches(1.0), Inches(3.2), Inches(3.35), Inches(3.6))
    tf1 = tb1.text_frame
    tf1.word_wrap = True
    p = tf1.paragraphs[0]
    p.text = "PROJECT OBJECTIVE"
    p.font.bold = True
    p.font.size = Pt(13)
    p.font.color.rgb = C_GREEN
    bullets1 = [
        "Empirical Protocol Analysis: Extract and analyze real-world TLS packets from standard .pcap and .pcapng captures.",
        "Educational & Forensic Rigor: Demystify TLS 1.2 vs TLS 1.3 handshake state machines and encrypted records.",
        "Zero Web Bloat: 100% native desktop GUI. No Streamlit, no browser redirects, and no hosted web dashboards.",
        "Terminal Launchable: Instant execution via ./run.sh or python3 main.py with automatic venv setup."
    ]
    for b in bullets1:
        bp = tf1.add_paragraph()
        bp.text = f"•  {b}"
        bp.font.size = Pt(10.5)
        bp.font.color.rgb = C_TEXT
        bp.space_before = Pt(8)

    # Card 2: Core Philosophy
    add_card(s1, Inches(4.791), Inches(3.0), card_w, card_h)
    tb2 = s1.shapes.add_textbox(Inches(4.991), Inches(3.2), Inches(3.35), Inches(3.6))
    tf2 = tb2.text_frame
    tf2.word_wrap = True
    p = tf2.paragraphs[0]
    p.text = "CORE PHILOSOPHY"
    p.font.bold = True
    p.font.size = Pt(13)
    p.font.color.rgb = C_BLUE
    bullets2 = [
        "Standard Compliance: Uses native Wireshark TShark subprocess for RFC-compliant dissection.",
        "Evidence-Based: Reconstructs handshakes strictly from observed packets—never hardcoding ideal sequences.",
        "Explicit State Taxonomy: Clearly categorizes messages as Observed, Not Observed, or Encrypted.",
        "Independent Verification: Empowers students to cross-examine findings directly in Wireshark."
    ]
    for b in bullets2:
        bp = tf2.add_paragraph()
        bp.text = f"•  {b}"
        bp.font.size = Pt(10.5)
        bp.font.color.rgb = C_TEXT
        bp.space_before = Pt(8)

    # Card 3: Key Features
    add_card(s1, Inches(8.783), Inches(3.0), card_w, card_h)
    tb3 = s1.shapes.add_textbox(Inches(8.983), Inches(3.2), Inches(3.35), Inches(3.6))
    tf3 = tb3.text_frame
    tf3.word_wrap = True
    p = tf3.paragraphs[0]
    p.text = "KEY CAPABILITIES"
    p.font.bold = True
    p.font.size = Pt(13)
    p.font.color.rgb = C_PURPLE
    bullets3 = [
        "Deep Packet Explorer: Virtualized, sortable table with category color coding and frame inspector.",
        "Handshake Timeline: Step-by-step chronological visual timeline with 1-click frame jumping.",
        "Analytics Dashboard: 5 embedded dark-themed Matplotlib charts for bandwidth and MTU trends.",
        "Academic PDF Reports: One-click export of structured evaluation reports with ReportLab."
    ]
    for b in bullets3:
        bp = tf3.add_paragraph()
        bp.text = f"•  {b}"
        bp.font.size = Pt(10.5)
        bp.font.color.rgb = C_TEXT
        bp.space_before = Pt(8)

    # =========================================================================
    # SLIDE 2: Problem Statement & Technology Stack
    # =========================================================================
    s2 = prs.slides.add_slide(blank_layout)
    set_slide_background(s2)
    add_header(s2, "Architecture & Technology Stack", "System components, engineering motivation, and technical framework", "02 / 05")

    # Left Column: Problem & Challenges
    add_card(s2, Inches(0.8), Inches(1.6), Inches(5.6), Inches(5.4))
    tb_left = s2.shapes.add_textbox(Inches(1.05), Inches(1.8), Inches(5.1), Inches(5.0))
    tf_l = tb_left.text_frame
    tf_l.word_wrap = True
    p = tf_l.paragraphs[0]
    p.text = "ENGINEERING CHALLENGES SOLVED"
    p.font.bold = True
    p.font.size = Pt(14)
    p.font.color.rgb = C_AMBER

    challenges = [
        ("Web Dashboard Disconnect", "Tools like Streamlit or Flask create local web servers, browsers, and port conflicts, making them unsuitable for native system tasks and lab evaluations."),
        ("Wireshark Dissection Complexity", "Raw Wireshark displays thousands of isolated frames. Beginners struggle to correlate fragmented TCP streams and map multi-packet TLS state machines."),
        ("The TLS 1.3 Encryption Paradigm", "Unlike TLS 1.2, TLS 1.3 encrypts handshake extensions, certificates, and finished records on the wire. Tools often fail to explain why certificates are invisible."),
        ("Performance on Large Captures", "Parsing megabyte/gigabyte PCAP files freezes single-threaded UIs. Background thread dispatch and lazy table virtualization are essential.")
    ]
    for title, desc in challenges:
        tp = tf_l.add_paragraph()
        tp.text = f"•  {title}:"
        tp.font.bold = True
        tp.font.size = Pt(11)
        tp.font.color.rgb = C_TEXT
        tp.space_before = Pt(10)
        dp = tf_l.add_paragraph()
        dp.text = f"    {desc}"
        dp.font.size = Pt(9.5)
        dp.font.color.rgb = C_MUTED
        dp.space_before = Pt(1)

    # Right Column: Technology Stack Table
    add_card(s2, Inches(6.8), Inches(1.6), Inches(5.733), Inches(5.4))
    tb_right = s2.shapes.add_textbox(Inches(7.05), Inches(1.8), Inches(5.2), Inches(5.0))
    tf_r = tb_right.text_frame
    tf_r.word_wrap = True
    p = tf_r.paragraphs[0]
    p.text = "TECHNOLOGY STACK & ROLES"
    p.font.bold = True
    p.font.size = Pt(14)
    p.font.color.rgb = C_BLUE

    techs = [
        ("PySide6 (Qt 6.12)", "Core Desktop GUI", "Provides native desktop windowing, responsive layouts, dark QSS styling, and QThread background concurrency."),
        ("Wireshark TShark", "Dissection Engine", "Native command-line dissector extracting RFC 5246/8446 fields, SNI, ALPN, cipher suites, and SSLKEYLOGFILE decryption."),
        ("Matplotlib (QtAgg)", "Visual Analytics", "Embedded Qt canvas widgets rendering dark-themed donut charts, temporal rate graphs, and MTU histograms."),
        ("Pandas & Dataclasses", "Data Modeling", "High-performance structured models (PacketData, TLSStream, HandshakeStep) and statistical aggregations."),
        ("ReportLab", "PDF Generation", "Compiles publication-grade PDF reports with metadata tables, stream summaries, and verification guides."),
        ("Pytest & Scapy", "Verification Suite", "Automated unit tests validating parsing, stream grouping, synthetic capture generation, and error handling.")
    ]
    for name, role, desc in techs:
        tp = tf_r.add_paragraph()
        tp.text = f"•  {name} — {role}"
        tp.font.bold = True
        tp.font.size = Pt(11)
        tp.font.color.rgb = C_GREEN
        tp.space_before = Pt(8)
        dp = tf_r.add_paragraph()
        dp.text = f"    {desc}"
        dp.font.size = Pt(9.5)
        dp.font.color.rgb = C_MUTED
        dp.space_before = Pt(1)

    # =========================================================================
    # SLIDE 3: End-to-End Workflow & Data Pipeline
    # =========================================================================
    s3 = prs.slides.add_slide(blank_layout)
    set_slide_background(s3)
    add_header(s3, "End-to-End Data Pipeline & Workflow", "Step-by-step packet extraction, state reconstruction, and UI dispatching", "03 / 05")

    # 5 Horizontal Workflow Cards
    step_w = Inches(2.18)
    step_h = Inches(5.3)
    step_gap = Inches(0.2)
    start_x = Inches(0.8)

    steps = [
        ("STAGE 1", "Capture Ingestion", C_BLUE, [
            "Input: .pcap or .pcapng trace file.",
            "Drag-and-Drop or File Dialog selection.",
            "Validation: Checks existence, extension, and file size.",
            "Optional: User selects NSS SSLKEYLOGFILE for session decryption."
        ]),
        ("STAGE 2", "TShark Dissection", C_GREEN, [
            "Engine: Spawns headless TShark subprocess.",
            "Parameters: Extracts structured JSON (-T json).",
            "Dissection Fields: Frame number, epoch, TCP stream, record type, handshake type, SNI, ALPN, ciphers.",
            "Robustness: Graceful fallback and error reporting."
        ]),
        ("STAGE 3", "Packet Parsing", C_AMBER, [
            "Normalization: Maps raw values into typed PacketData objects.",
            "Direction Tracking: Client -> Server vs Server -> Client based on initial SYN/ACK.",
            "Protocol Classification: Client Hello, Server Hello, Alert, App Data.",
            "Missing Fields: Differentiates Not Available vs Encrypted."
        ]),
        ("STAGE 4", "Stream & Handshake", C_PURPLE, [
            "Reconstruction: Groups packets into TLSStream sessions by stream ID.",
            "Handshake State Machine: Analyzes chronological progression.",
            "Protocol Branching: TLS 1.2 (2-RTT) vs TLS 1.3 (1-RTT) state logic.",
            "State Categorization: Observed, Not Observed, Encrypted, Alert."
        ]),
        ("STAGE 5", "UI Dispatch", C_BLUE_DARK, [
            "Threading: Background QThread emits finished signals.",
            "Zero UI Freezing: Main thread event loop stays 100% responsive.",
            "View Distribution: Updates Overview KPIs, Explorer table, Timeline, and Analytics.",
            "Ready for Export: Prepares structured ReportLab PDF document."
        ])
    ]

    for i, (badge, title, color, points) in enumerate(steps):
        x = start_x + i * (step_w + step_gap)
        add_card(s3, x, Inches(1.6), step_w, step_h)
        tb = s3.shapes.add_textbox(x + Inches(0.12), Inches(1.8), step_w - Inches(0.24), step_h - Inches(0.4))
        tf = tb.text_frame
        tf.word_wrap = True
        
        # Badge
        p_b = tf.paragraphs[0]
        p_b.text = badge
        p_b.font.bold = True
        p_b.font.size = Pt(10)
        p_b.font.color.rgb = color
        
        # Title
        p_t = tf.add_paragraph()
        p_t.text = title
        p_t.font.bold = True
        p_t.font.size = Pt(12)
        p_t.font.color.rgb = C_TEXT
        p_t.space_before = Pt(2)

        for pt in points:
            p_pt = tf.add_paragraph()
            p_pt.text = f"• {pt}"
            p_pt.font.size = Pt(9.5)
            p_pt.font.color.rgb = C_MUTED
            p_pt.space_before = Pt(8)

    # =========================================================================
    # SLIDE 4: Core Capabilities & Protocol Deep Dive
    # =========================================================================
    s4 = prs.slides.add_slide(blank_layout)
    set_slide_background(s4)
    add_header(s4, "Core Capabilities & Protocol Deep Dive", "Overview dashboard, interactive packet explorer, and TLS 1.2 vs 1.3 analysis", "04 / 05")

    # Left: UI Modules (2 Cards)
    add_card(s4, Inches(0.8), Inches(1.6), Inches(5.6), Inches(2.6))
    tb_m1 = s4.shapes.add_textbox(Inches(1.0), Inches(1.8), Inches(5.2), Inches(2.2))
    tf1 = tb_m1.text_frame
    tf1.word_wrap = True
    p = tf1.paragraphs[0]
    p.text = "OVERVIEW DASHBOARD & METRICS"
    p.font.bold = True
    p.font.size = Pt(13)
    p.font.color.rgb = C_BLUE
    b_m1 = [
        "8 Real-Time KPI Cards: Total Packets, TCP Packets, TLS Packets, TLS Streams, Unique IPs, Duration, Handshakes, and Traffic Volume.",
        "Zero Fake Data: Cards remain clean and unpopulated until actual PCAP is parsed.",
        "Classification Donut: High-level visual breakdown of Handshake vs Application Data vs Alerts."
    ]
    for b in b_m1:
        bp = tf1.add_paragraph()
        bp.text = f"• {b}"
        bp.font.size = Pt(10)
        bp.font.color.rgb = C_TEXT
        bp.space_before = Pt(4)

    add_card(s4, Inches(0.8), Inches(4.4), Inches(5.6), Inches(2.6))
    tb_m2 = s4.shapes.add_textbox(Inches(1.0), Inches(4.6), Inches(5.2), Inches(2.2))
    tf2 = tb_m2.text_frame
    tf2.word_wrap = True
    p = tf2.paragraphs[0]
    p.text = "PACKET EXPLORER & DETAIL INSPECTOR"
    p.font.bold = True
    p.font.size = Pt(13)
    p.font.color.rgb = C_GREEN
    b_m2 = [
        "Color-Coded Protocol Classification: Client Hello (Blue), Server Hello (Green), Alert (Red), Application Data (Purple).",
        "Virtualized Table: Instant sorting, multi-criteria filtering, and pagination handling large captures.",
        "Tabbed Detail Inspector: Deep inspection of TLS extensions, TCP headers, and 1-click Wireshark filter copying."
    ]
    for b in b_m2:
        bp = tf2.add_paragraph()
        bp.text = f"• {b}"
        bp.font.size = Pt(10)
        bp.font.color.rgb = C_TEXT
        bp.space_before = Pt(4)

    # Right: TLS 1.2 vs 1.3 Matrix Card
    add_card(s4, Inches(6.8), Inches(1.6), Inches(5.733), Inches(5.4))
    tb_m3 = s4.shapes.add_textbox(Inches(7.05), Inches(1.8), Inches(5.2), Inches(5.0))
    tf3 = tb_m3.text_frame
    tf3.word_wrap = True
    p = tf3.paragraphs[0]
    p.text = "TLS 1.2 vs TLS 1.3 PROTOCOL COMPARISON"
    p.font.bold = True
    p.font.size = Pt(14)
    p.font.color.rgb = C_PURPLE

    comparisons = [
        ("Handshake Latency", "TLS 1.2 requires 2 full roundtrips (2-RTT) before application data flows.", "TLS 1.3 reduces initial handshake latency to 1-RTT (and 0-RTT for session resumption)."),
        ("Key Exchange Mechanism", "Negotiated during ServerHello; client sends key share in Step 3.", "Diffie-Hellman Key Share extension sent immediately in Client Hello."),
        ("Handshake Wire Privacy", "Certificates and extensions transmitted in plaintext on the wire.", "All handshake messages after Server Hello are encrypted under handshake keys."),
        ("Change Cipher Spec", "Explicit record mandatory to transition to symmetric cipher.", "Removed in TLS 1.3 (retained solely as dummy record for middlebox compatibility)."),
        ("Cryptographic Ciphers", "Permitted static RSA, CBC modes, SHA-1, and RC4.", "Strictly AEAD ciphers only (AES-GCM, ChaCha20-Poly1305, AES-CCM); static RSA eliminated.")
    ]
    for feat, t12, t13 in comparisons:
        tp = tf3.add_paragraph()
        tp.text = f"• {feat}:"
        tp.font.bold = True
        tp.font.size = Pt(10.5)
        tp.font.color.rgb = C_BLUE
        tp.space_before = Pt(6)
        dp = tf3.add_paragraph()
        dp.text = f"   TLS 1.2: {t12}\n   TLS 1.3: {t13}"
        dp.font.size = Pt(9.5)
        dp.font.color.rgb = C_MUTED
        dp.space_before = Pt(1)

    # =========================================================================
    # SLIDE 5: Wireshark Verification, Reporting & Conclusion
    # =========================================================================
    s5 = prs.slides.add_slide(blank_layout)
    set_slide_background(s5)
    add_header(s5, "Verification, Reporting & Project Outcomes", "Academic integrity, Wireshark validation, automated testing, and conclusions", "05 / 05")

    # 4 Quadrants
    quad_w = Inches(5.6)
    quad_h = Inches(2.6)

    # Q1: Wireshark Verification
    add_card(s5, Inches(0.8), Inches(1.6), quad_w, quad_h)
    tb_q1 = s5.shapes.add_textbox(Inches(1.0), Inches(1.8), Inches(5.2), Inches(2.2))
    tf_q1 = tb_q1.text_frame
    tf_q1.word_wrap = True
    p = tf_q1.paragraphs[0]
    p.text = "WIRESHARK INDEPENDENT VERIFICATION"
    p.font.bold = True
    p.font.size = Pt(13)
    p.font.color.rgb = C_AMBER
    bullets_q1 = [
        "Academic Principle: Software-assisted findings must always be verified empirically in Wireshark.",
        "Standard Display Filters: Dedicated reference table for tls, tls.handshake.type == 1, tls.handshake, etc.",
        "Capture-Specific Filters: Dynamically generates exact frame and stream filters with 1-click copy buttons (e.g. frame.number == 4 || tcp.stream eq 0)."
    ]
    for b in bullets_q1:
        bp = tf_q1.add_paragraph()
        bp.text = f"• {b}"
        bp.font.size = Pt(9.5)
        bp.font.color.rgb = C_TEXT
        bp.space_before = Pt(4)

    # Q2: PDF Report Generation
    add_card(s5, Inches(6.8), Inches(1.6), Inches(5.733), quad_h)
    tb_q2 = s5.shapes.add_textbox(Inches(7.05), Inches(1.8), Inches(5.3), Inches(2.2))
    tf_q2 = tb_q2.text_frame
    tf_q2.word_wrap = True
    p = tf_q2.paragraphs[0]
    p.text = "ACADEMIC PDF REPORT GENERATION"
    p.font.bold = True
    p.font.size = Pt(13)
    p.font.color.rgb = C_BLUE
    bullets_q2 = [
        "One-Click Compilation: Uses ReportLab to generate structured, academic PDF analysis reports.",
        "Structured Documentation: Includes Executive Summary, Capture Metadata, Stream Tables, and Handshake Progressions.",
        "Verification Artifact: Incorporates explicit Wireshark filter tables and research limitations for peer review and grading."
    ]
    for b in bullets_q2:
        bp = tf_q2.add_paragraph()
        bp.text = f"• {b}"
        bp.font.size = Pt(9.5)
        bp.font.color.rgb = C_TEXT
        bp.space_before = Pt(4)

    # Q3: Automated Testing
    add_card(s5, Inches(0.8), Inches(4.4), quad_w, quad_h)
    tb_q3 = s5.shapes.add_textbox(Inches(1.0), Inches(4.6), Inches(5.2), Inches(2.2))
    tf_q3 = tb_q3.text_frame
    tf_q3.word_wrap = True
    p = tf_q3.paragraphs[0]
    p.text = "TESTING & QUALITY ASSURANCE"
    p.font.bold = True
    p.font.size = Pt(13)
    p.font.color.rgb = C_GREEN
    bullets_q3 = [
        "100% Passing Test Suite: 10 automated unit & integration tests run via pytest in 1.35 seconds.",
        "Comprehensive Test Coverage: Engine discovery, invalid captures, version parsing, TLS 1.2 vs 1.3 rules, and HTTP traces.",
        "Included Synthetic Captures: Pre-built standard test fixtures (samples/tls12_sample.pcap, tls13_sample.pcap, http_sample.pcap)."
    ]
    for b in bullets_q3:
        bp = tf_q3.add_paragraph()
        bp.text = f"• {b}"
        bp.font.size = Pt(9.5)
        bp.font.color.rgb = C_TEXT
        bp.space_before = Pt(4)

    # Q4: Project Conclusions
    add_card(s5, Inches(6.8), Inches(4.4), Inches(5.733), quad_h)
    tb_q4 = s5.shapes.add_textbox(Inches(7.05), Inches(4.6), Inches(5.3), Inches(2.2))
    tf_q4 = tb_q4.text_frame
    tf_q4.word_wrap = True
    p = tf_q4.paragraphs[0]
    p.text = "KEY TAKEAWAYS & PROJECT IMPACT"
    p.font.bold = True
    p.font.size = Pt(13)
    p.font.color.rgb = C_PURPLE
    bullets_q4 = [
        "Native Performance & Clean Design: Modern dark theme UI delivers a serious cybersecurity tool experience without web overhead.",
        "Educational & Forensic Value: Bridges high-level networking theory with low-level packet reality for students and instructors.",
        "Extensible Architecture: Clean separation between GUI, packet parsing engine, domain models, and visualization layers."
    ]
    for b in bullets_q4:
        bp = tf_q4.add_paragraph()
        bp.text = f"• {b}"
        bp.font.size = Pt(9.5)
        bp.font.color.rgb = C_TEXT
        bp.space_before = Pt(4)

    # Save presentation
    output_path = os.path.abspath("TLS_Traffic_Analyzer_Presentation.pptx")
    prs.save(output_path)
    print(f"[+] Presentation saved successfully to: {output_path}")
    return output_path

if __name__ == "__main__":
    create_deck()
