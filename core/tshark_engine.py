"""
TShark Execution and Subprocess Engine.
Discovers tshark on macOS/Linux/Windows, runs queries with structured output,
and supports SSLKEYLOGFILE decryption.
"""

import os
import shutil
import subprocess
import json
from typing import Optional, List, Dict, Any, Generator, Tuple


class TSharkEngine:
    """Interface to invoke TShark safely and extract network capture fields."""

    # Standard candidate paths for tshark across macOS, Linux, and Windows
    CANDIDATE_PATHS = [
        "/Applications/Wireshark.app/Contents/MacOS/tshark",
        "/opt/homebrew/bin/tshark",
        "/usr/local/bin/tshark",
        "/usr/bin/tshark",
        "tshark",
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
    ]

    def __init__(self, custom_path: Optional[str] = None):
        self.tshark_path = self._locate_tshark(custom_path)
        self.version_str = self._get_version() if self.tshark_path else None

    def _locate_tshark(self, custom_path: Optional[str] = None) -> Optional[str]:
        """Locates the tshark binary."""
        if custom_path and os.path.exists(custom_path) and os.access(custom_path, os.X_OK):
            return custom_path

        # Check system PATH
        which_path = shutil.which("tshark")
        if which_path:
            return which_path

        # Check standard known directories
        for path in self.CANDIDATE_PATHS:
            if os.path.exists(path) and os.access(path, os.X_OK):
                return path

        return None

    def is_available(self) -> bool:
        """Returns True if tshark binary was found and is executable."""
        return self.tshark_path is not None

    def _get_version(self) -> str:
        """Extracts TShark version string."""
        if not self.tshark_path:
            return "Not Installed"
        try:
            res = subprocess.run(
                [self.tshark_path, "-v"],
                capture_output=True,
                text=True,
                timeout=5
            )
            first_line = res.stdout.splitlines()[0] if res.stdout else "Unknown"
            return first_line
        except Exception as e:
            return f"Error detecting version: {e}"

    def build_extract_command(
        self,
        pcap_path: str,
        keylog_path: Optional[str] = None,
        display_filter: Optional[str] = None,
        max_packets: Optional[int] = None
    ) -> List[str]:
        """
        Builds command line to extract all relevant TCP/TLS fields as JSON.
        Using -T json allows extracting full TLS protocol trees including
        extensions, certificates, alerts, and handshake headers.
        """
        cmd = [self.tshark_path, "-r", pcap_path]

        # Decryption keylog support
        if keylog_path and os.path.exists(keylog_path):
            cmd.extend(["-o", f"tls.keylog_file:{keylog_path}"])

        # Display filter (e.g. "tcp" or "tls")
        if display_filter:
            cmd.extend(["-Y", display_filter])

        # Limit packet count if requested
        if max_packets:
            cmd.extend(["-c", str(max_packets)])

        # Request structured JSON format
        cmd.extend([
            "-T", "json",
            "-e", "frame.number",
            "-e", "frame.time_epoch",
            "-e", "frame.time",
            "-e", "frame.len",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "ipv6.src",
            "-e", "ipv6.dst",
            "-e", "tcp.srcport",
            "-e", "tcp.dstport",
            "-e", "tcp.stream",
            "-e", "tcp.flags.str",
            "-e", "_ws.col.Protocol",
            "-e", "tls.record.content_type",
            "-e", "tls.record.version",
            "-e", "tls.handshake.type",
            "-e", "tls.handshake.version",
            "-e", "tls.handshake.ciphersuite",
            "-e", "tls.handshake.ciphersuites",
            "-e", "tls.handshake.extensions_server_name",
            "-e", "tls.handshake.extensions_alpn_str",
            "-e", "tls.handshake.session_id",
            "-e", "tls.handshake.random",
            "-e", "tls.handshake.extensions.supported_version",
            "-e", "tls.handshake.sig_hash_alg",
            "-e", "tls.alert_message.level",
            "-e", "tls.alert_message.desc",
            "-e", "tls.handshake.certificate",
            "-e", "tls.app_data"
        ])

        return cmd

    def run_tshark_json(
        self,
        pcap_path: str,
        keylog_path: Optional[str] = None,
        display_filter: Optional[str] = None,
        max_packets: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """
        Executes TShark and parses JSON packets.
        """
        if not self.is_available():
            raise FileNotFoundError(
                "TShark binary could not be found. Please install Wireshark or tshark."
            )

        cmd = self.build_extract_command(
            pcap_path,
            keylog_path=keylog_path,
            display_filter=display_filter,
            max_packets=max_packets
        )

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False
        )

        if proc.returncode != 0 and not proc.stdout:
            err = proc.stderr.strip() or "Unknown error running tshark"
            raise RuntimeError(f"TShark execution failed (code {proc.returncode}): {err}")

        stdout = proc.stdout.strip()
        if not stdout:
            return []

        try:
            return json.loads(stdout)
        except json.JSONDecodeError as e:
            raise ValueError(f"Failed to parse TShark JSON output: {e}\nRaw output excerpt: {stdout[:200]}")

    def run_capinfos(self, pcap_path: str) -> Dict[str, str]:
        """
        Extracts summary metadata using capinfos if available.
        """
        capinfos_path = None
        if self.tshark_path:
            dir_name = os.path.dirname(self.tshark_path)
            candidate = os.path.join(dir_name, "capinfos")
            if os.path.exists(candidate) and os.access(candidate, os.X_OK):
                capinfos_path = candidate
        if not capinfos_path:
            capinfos_path = shutil.which("capinfos")

        if not capinfos_path:
            return {}

        try:
            res = subprocess.run(
                [capinfos_path, "-m", pcap_path],
                capture_output=True,
                text=True,
                timeout=5
            )
            meta = {}
            for line in res.stdout.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    meta[k.strip()] = v.strip()
            return meta
        except Exception:
            return {}
