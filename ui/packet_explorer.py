"""
Packet Explorer:
Interactive, sortable, searchable packet table with protocol color coding,
pagination/performance optimizations, and comprehensive frame detail inspection panel.
"""

from typing import List, Optional
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QComboBox, QTableWidget, QTableWidgetItem, QSplitter,
    QFrame, QTabWidget, QTextEdit, QPushButton, QHeaderView,
    QApplication
)
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont
from models.packet import PacketData
from ui.components import CopyableCodeBlock


class PacketExplorer(QWidget):
    """Deep packet inspection view with filtering and detail inspector."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.all_packets: List[PacketData] = []
        self.filtered_packets: List[PacketData] = []
        self.page_size = 500  # Virtual page size for smooth rendering
        self.current_page = 0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        # 1. Search and Filter Bar
        filter_box = QFrame()
        filter_box.setObjectName("card")
        fb_layout = QHBoxLayout(filter_box)
        fb_layout.setContentsMargins(8, 6, 8, 6)
        fb_layout.setSpacing(10)

        search_lbl = QLabel("Filter:")
        search_lbl.setStyleSheet("color: #94a3b8; font-weight: bold;")
        fb_layout.addWidget(search_lbl)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search IP, SNI, cipher, protocol, text...")
        self.search_input.textChanged.connect(self._apply_filters)
        fb_layout.addWidget(self.search_input, 2)

        cat_lbl = QLabel("Category:")
        cat_lbl.setStyleSheet("color: #94a3b8; font-weight: bold;")
        fb_layout.addWidget(cat_lbl)

        self.category_combo = QComboBox()
        self.category_combo.addItems([
            "All Categories",
            "Client Hello",
            "Server Hello",
            "Certificate",
            "Encrypted Application Data",
            "TLS Alert",
            "All TLS Traffic",
            "Non-TLS Traffic"
        ])
        self.category_combo.currentIndexChanged.connect(self._apply_filters)
        fb_layout.addWidget(self.category_combo, 1)

        stream_lbl = QLabel("Stream:")
        stream_lbl.setStyleSheet("color: #94a3b8; font-weight: bold;")
        fb_layout.addWidget(stream_lbl)

        self.stream_combo = QComboBox()
        self.stream_combo.addItem("All Streams")
        self.stream_combo.currentIndexChanged.connect(self._apply_filters)
        fb_layout.addWidget(self.stream_combo, 1)

        self.reset_filter_btn = QPushButton("Reset")
        self.reset_filter_btn.setObjectName("actionSecondary")
        self.reset_filter_btn.setCursor(Qt.PointingHandCursor)
        self.reset_filter_btn.clicked.connect(self._reset_filters)
        fb_layout.addWidget(self.reset_filter_btn)

        layout.addWidget(filter_box)

        # 2. Main Splitter: Packet Table (Top) + Detail Inspector (Bottom)
        splitter = QSplitter(Qt.Vertical)
        splitter.setStyleSheet("QSplitter::handle { background-color: #1e293b; height: 4px; }")

        # Top: Table Container with Pagination
        table_container = QWidget()
        tc_layout = QVBoxLayout(table_container)
        tc_layout.setContentsMargins(0, 0, 0, 0)
        tc_layout.setSpacing(6)

        self.table = QTableWidget()
        self.table.setColumnCount(9)
        self.table.setHorizontalHeaderLabels([
            "No.", "Time", "Source", "Destination", "Protocol",
            "Length", "TCP Stream", "TLS Classification", "TLS Version"
        ])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(self._on_row_selected)
        tc_layout.addWidget(self.table)

        # Table Pagination bar
        pag_layout = QHBoxLayout()
        pag_layout.setContentsMargins(4, 2, 4, 2)
        self.lbl_page_info = QLabel("Showing 0 packets")
        self.lbl_page_info.setStyleSheet("color: #94a3b8; font-size: 11px;")
        pag_layout.addWidget(self.lbl_page_info)
        pag_layout.addStretch()

        self.btn_prev_page = QPushButton("◀ Prev")
        self.btn_prev_page.setObjectName("actionSecondary")
        self.btn_prev_page.clicked.connect(self._prev_page)
        self.btn_prev_page.setEnabled(False)
        pag_layout.addWidget(self.btn_prev_page)

        self.btn_next_page = QPushButton("Next ▶")
        self.btn_next_page.setObjectName("actionSecondary")
        self.btn_next_page.clicked.connect(self._next_page)
        self.btn_next_page.setEnabled(False)
        pag_layout.addWidget(self.btn_next_page)

        tc_layout.addLayout(pag_layout)
        splitter.addWidget(table_container)

        # Bottom: Detail Inspector Panel
        self.detail_card = QFrame()
        self.detail_card.setObjectName("card")
        dc_layout = QVBoxLayout(self.detail_card)
        dc_layout.setContentsMargins(12, 10, 12, 10)
        dc_layout.setSpacing(8)

        # Header with quick copy actions
        detail_header = QHBoxLayout()
        self.lbl_detail_title = QLabel("Select a packet to view frame details and cryptographic parameters")
        self.lbl_detail_title.setStyleSheet("color: #f8fafc; font-weight: bold; font-size: 13px;")
        detail_header.addWidget(self.lbl_detail_title)
        detail_header.addStretch()

        self.btn_copy_frame = QPushButton("Copy Frame Filter")
        self.btn_copy_frame.setObjectName("actionSecondary")
        self.btn_copy_frame.setCursor(Qt.PointingHandCursor)
        self.btn_copy_frame.setEnabled(False)
        self.btn_copy_frame.clicked.connect(self._copy_frame_filter)
        detail_header.addWidget(self.btn_copy_frame)

        self.btn_copy_stream = QPushButton("Copy Stream Filter")
        self.btn_copy_stream.setObjectName("actionSecondary")
        self.btn_copy_stream.setCursor(Qt.PointingHandCursor)
        self.btn_copy_stream.setEnabled(False)
        self.btn_copy_stream.clicked.connect(self._copy_stream_filter)
        detail_header.addWidget(self.btn_copy_stream)

        dc_layout.addLayout(detail_header)

        # Tabbed Inspector: TLS Info, Network & TCP, Wireshark Filter, Raw Layer
        self.tabs = QTabWidget()

        self.tab_tls = QTextEdit()
        self.tab_tls.setReadOnly(True)
        self.tab_tls.setStyleSheet("background-color: #0b111e; color: #cbd5e1; font-family: monospace; font-size: 12px; border: none;")
        self.tabs.addTab(self.tab_tls, "TLS Protocol Details")

        self.tab_net = QTextEdit()
        self.tab_net.setReadOnly(True)
        self.tab_net.setStyleSheet("background-color: #0b111e; color: #cbd5e1; font-family: monospace; font-size: 12px; border: none;")
        self.tabs.addTab(self.tab_net, "TCP & IP Layers")

        self.tab_filters = QWidget()
        tf_layout = QVBoxLayout(self.tab_filters)
        tf_layout.setSpacing(8)
        self.code_frame = CopyableCodeBlock("frame.number == 1", "Frame Filter:")
        self.code_stream = CopyableCodeBlock("tcp.stream eq 0", "Stream Filter:")
        self.code_tls = CopyableCodeBlock("tls", "TLS Filter:")
        tf_layout.addWidget(self.code_frame)
        tf_layout.addWidget(self.code_stream)
        tf_layout.addWidget(self.code_tls)
        tf_layout.addStretch()
        self.tabs.addTab(self.tab_filters, "Wireshark Verification Filters")

        dc_layout.addWidget(self.tabs)
        splitter.addWidget(self.detail_card)

        # Set default splitter proportions (60% table, 40% inspector)
        splitter.setSizes([380, 240])

        layout.addWidget(splitter)
        self.current_selected_packet: Optional[PacketData] = None

    def set_packets(self, packets: List[PacketData]):
        self.all_packets = packets
        self.filtered_packets = list(packets)
        self.current_page = 0

        # Populate stream dropdown
        self.stream_combo.blockSignals(True)
        self.stream_combo.clear()
        self.stream_combo.addItem("All Streams")
        streams_seen = sorted(list({p.tcp_stream for p in packets if p.tcp_stream is not None}))
        for s in streams_seen:
            self.stream_combo.addItem(f"Stream {s}", s)
        self.stream_combo.blockSignals(False)

        self._render_current_page()

    def _apply_filters(self):
        query = self.search_input.text().strip().lower()
        cat = self.category_combo.currentText()
        stream_val = self.stream_combo.currentData()

        filtered = []
        for p in self.all_packets:
            # Stream filter
            if stream_val is not None and p.tcp_stream != stream_val:
                continue

            # Category filter
            if cat == "Client Hello" and p.tls_classification != "Client Hello":
                continue
            elif cat == "Server Hello" and p.tls_classification != "Server Hello":
                continue
            elif cat == "Certificate" and p.tls_classification != "Certificate":
                continue
            elif cat == "Encrypted Application Data" and "Application Data" not in p.tls_classification:
                continue
            elif cat == "TLS Alert" and "Alert" not in p.tls_classification:
                continue
            elif cat == "All TLS Traffic" and not p.is_tls:
                continue
            elif cat == "Non-TLS Traffic" and p.is_tls:
                continue

            # Text query
            if query:
                haystack = f"{p.number} {p.src_ip} {p.dst_ip} {p.protocol} {p.tls_classification} {p.sni or ''} {p.cipher_suite or ''}".lower()
                if query not in haystack:
                    continue

            filtered.append(p)

        self.filtered_packets = filtered
        self.current_page = 0
        self._render_current_page()

    def _reset_filters(self):
        self.search_input.clear()
        self.category_combo.setCurrentIndex(0)
        self.stream_combo.setCurrentIndex(0)
        self.filtered_packets = list(self.all_packets)
        self.current_page = 0
        self._render_current_page()

    def _render_current_page(self):
        total = len(self.filtered_packets)
        start_idx = self.current_page * self.page_size
        end_idx = min(start_idx + self.page_size, total)
        page_items = self.filtered_packets[start_idx:end_idx]

        self.table.setRowCount(len(page_items))

        # Colors for TLS classifications
        for row, p in enumerate(page_items):
            cat_color = QColor(p.get_category_color())

            item_no = QTableWidgetItem(str(p.number))
            item_no.setData(Qt.UserRole, p)
            item_time = QTableWidgetItem(f"{p.timestamp:.4f}")
            item_src = QTableWidgetItem(f"{p.src_ip}:{p.src_port or '-'}")
            item_dst = QTableWidgetItem(f"{p.dst_ip}:{p.dst_port or '-'}")
            item_proto = QTableWidgetItem(p.protocol)
            item_len = QTableWidgetItem(str(p.length))
            item_stream = QTableWidgetItem(str(p.tcp_stream) if p.tcp_stream is not None else "-")
            item_class = QTableWidgetItem(p.tls_classification)
            item_ver = QTableWidgetItem(p.tls_version or "-")

            # Style classification item
            item_class.setForeground(cat_color)
            font = item_class.font()
            font.setBold(True)
            item_class.setFont(font)

            self.table.setItem(row, 0, item_no)
            self.table.setItem(row, 1, item_time)
            self.table.setItem(row, 2, item_src)
            self.table.setItem(row, 3, item_dst)
            self.table.setItem(row, 4, item_proto)
            self.table.setItem(row, 5, item_len)
            self.table.setItem(row, 6, item_stream)
            self.table.setItem(row, 7, item_class)
            self.table.setItem(row, 8, item_ver)

        self.lbl_page_info.setText(f"Showing packets {start_idx+1 if total else 0} - {end_idx} of {total:,} matches (Total: {len(self.all_packets):,})")
        self.btn_prev_page.setEnabled(self.current_page > 0)
        self.btn_next_page.setEnabled(end_idx < total)

    def _prev_page(self):
        if self.current_page > 0:
            self.current_page -= 1
            self._render_current_page()

    def _next_page(self):
        if (self.current_page + 1) * self.page_size < len(self.filtered_packets):
            self.current_page += 1
            self._render_current_page()

    def select_packet_by_number(self, packet_num: int):
        """Programmatically select and jump to a packet frame number."""
        # Find index in filtered or all packets
        for i, p in enumerate(self.filtered_packets):
            if p.number == packet_num:
                page = i // self.page_size
                if page != self.current_page:
                    self.current_page = page
                    self._render_current_page()
                row_in_page = i % self.page_size
                self.table.selectRow(row_in_page)
                self.table.scrollToItem(self.table.item(row_in_page, 0))
                return

        # If not in filtered, reset filter and jump
        self._reset_filters()
        for i, p in enumerate(self.all_packets):
            if p.number == packet_num:
                self.current_page = i // self.page_size
                self._render_current_page()
                row_in_page = i % self.page_size
                self.table.selectRow(row_in_page)
                self.table.scrollToItem(self.table.item(row_in_page, 0))
                return

    def _on_row_selected(self):
        rows = self.table.selectedItems()
        if not rows:
            return
        item = self.table.item(rows[0].row(), 0)
        if not item:
            return
        p: PacketData = item.data(Qt.UserRole)
        if not p:
            return

        self.current_selected_packet = p
        self.lbl_detail_title.setText(f"Packet #{p.number} — {p.tls_classification} ({p.protocol})")
        self.btn_copy_frame.setEnabled(True)
        self.btn_copy_stream.setEnabled(p.tcp_stream is not None)

        # Populate TLS tab
        tls_text = []
        tls_text.append(f"Classification:   {p.tls_classification}")
        tls_text.append(f"Explanation:      {p.explanation}")
        tls_text.append(f"Is TLS Record:    {p.is_tls}")
        tls_text.append(f"Content Type:     {p.tls_content_type or 'None'}")
        tls_text.append(f"Record Version:   {p.tls_record_version or 'Not specified'}")
        tls_text.append(f"Handshake Type:   {p.tls_handshake_type or 'None'}")
        tls_text.append(f"Negotiated Ver:   {p.tls_version or 'Not determined'}")
        if p.sni:
            tls_text.append(f"Server Name (SNI): {p.sni}")
        if p.alpn:
            tls_text.append(f"ALPN Protocol:    {p.alpn}")
        if p.cipher_suite:
            tls_text.append(f"Selected Cipher:  {p.cipher_suite}")
        if p.cipher_suites_offered:
            tls_text.append(f"Offered Ciphers ({len(p.cipher_suites_offered)}):")
            for c in p.cipher_suites_offered[:10]:
                tls_text.append(f"   • {c}")
        if p.alert_level:
            tls_text.append(f"Alert Level:      {p.alert_level}")
            tls_text.append(f"Alert Desc:       {p.alert_description}")
        self.tab_tls.setPlainText("\n".join(tls_text))

        # Populate Network / TCP tab
        net_text = []
        net_text.append(f"Frame Number:     {p.number}")
        net_text.append(f"Timestamp:        {p.time_str} (Epoch: {p.timestamp})")
        net_text.append(f"Frame Length:     {p.length} bytes")
        net_text.append(f"Source IP/Port:   {p.src_ip}:{p.src_port or '-'}")
        net_text.append(f"Dest IP/Port:     {p.dst_ip}:{p.dst_port or '-'}")
        net_text.append(f"Direction:        {p.direction}")
        net_text.append(f"TCP Stream ID:    {p.tcp_stream if p.tcp_stream is not None else 'N/A'}")
        net_text.append(f"TCP Flags:        {p.tcp_flags or 'None'}")
        self.tab_net.setPlainText("\n".join(net_text))

        # Populate Wireshark Filters tab
        self.code_frame.set_code(f"frame.number == {p.number}")
        if p.tcp_stream is not None:
            self.code_stream.set_code(f"tcp.stream eq {p.tcp_stream}")
        else:
            self.code_stream.set_code(f"ip.addr == {p.src_ip} && ip.addr == {p.dst_ip}")

        if p.tls_classification == "Client Hello":
            self.code_tls.set_code("tls.handshake.type == 1")
        elif p.tls_classification == "Server Hello":
            self.code_tls.set_code("tls.handshake.type == 2")
        elif p.tls_classification == "Certificate":
            self.code_tls.set_code("tls.handshake.type == 11")
        elif "Application Data" in p.tls_classification:
            self.code_tls.set_code("tls.record.content_type == 23")
        elif "Alert" in p.tls_classification:
            self.code_tls.set_code("tls.record.content_type == 21")
        else:
            self.code_tls.set_code("tls")

    def _copy_frame_filter(self):
        if self.current_selected_packet:
            QApplication.clipboard().setText(f"frame.number == {self.current_selected_packet.number}")

    def _copy_stream_filter(self):
        if self.current_selected_packet and self.current_selected_packet.tcp_stream is not None:
            QApplication.clipboard().setText(f"tcp.stream eq {self.current_selected_packet.tcp_stream}")
