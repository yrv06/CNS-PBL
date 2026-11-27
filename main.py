#!/usr/bin/env python3
"""
TLS Traffic Analyzer - University Desktop Application
Launch entry point: starts native PySide6 desktop GUI window.
"""

import sys
import os
import argparse

# Ensure local directories are in python search path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

# Set Matplotlib cache directory to avoid permission warnings
os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib")

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt
from ui.main_window import MainWindow


def main():
    parser = argparse.ArgumentParser(
        description="TLS Traffic Analyzer - Network Security & Cryptographic Protocol Analysis Desktop Application"
    )
    parser.add_argument("capture", nargs="?", help="Optional path to .pcap or .pcapng file to preload")
    parser.add_argument("--keylog", help="Optional path to SSLKEYLOGFILE for TLS decryption")
    args = parser.parse_args()

    # Create Qt Application
    app = QApplication(sys.argv)
    app.setApplicationName("TLS Traffic Analyzer")
    app.setOrganizationName("Computer Networks & Cybersecurity")

    window = MainWindow()

    # Preload capture if passed on CLI
    if args.capture and os.path.exists(args.capture):
        window.page_overview.set_file(os.path.abspath(args.capture))
        if args.keylog and os.path.exists(args.keylog):
            window.current_keylog_path = os.path.abspath(args.keylog)
        window.start_analysis()

    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
