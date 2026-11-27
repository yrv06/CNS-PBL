#!/usr/bin/env bash
# ==============================================================================
# TLS Traffic Analyzer - Desktop Application Launcher Script
# ==============================================================================

set -e

# 1. Detect project directory
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

echo "======================================================================"
echo "          TLS Traffic Analyzer - Desktop Application Launcher         "
echo "======================================================================"
echo "[+] Project directory: $PROJECT_DIR"

# 2. Check Python availability (prefer python3.12 or python3)
PYTHON_BIN=""
if [ -x "$PROJECT_DIR/venv/bin/python" ]; then
    PYTHON_BIN="$PROJECT_DIR/venv/bin/python"
    echo "[+] Using existing virtual environment: $PROJECT_DIR/venv"
elif command -v python3.12 >/dev/null 2>&1; then
    PYTHON_BIN="python3.12"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
else
    echo "[-] ERROR: Python 3 is not installed or not in PATH."
    echo "    Please install Python 3 (3.10, 3.11, or 3.12 recommended)."
    exit 1
fi

# 3. Check / create virtual environment if not present
if [ ! -d "$PROJECT_DIR/venv" ]; then
    echo "[*] Virtual environment not detected. Creating ./venv..."
    $PYTHON_BIN -m venv "$PROJECT_DIR/venv"
    PYTHON_BIN="$PROJECT_DIR/venv/bin/python"
    echo "[+] Virtual environment created successfully."
    echo "[*] Installing dependencies into ./venv..."
    "$PROJECT_DIR/venv/bin/pip" install --upgrade pip
    "$PROJECT_DIR/venv/bin/pip" install -r "$PROJECT_DIR/requirements.txt"
fi

# Activate virtual environment
source "$PROJECT_DIR/venv/bin/activate"
PYTHON_EXEC="$PROJECT_DIR/venv/bin/python"

# 4. Check dependencies
echo "[*] Verifying Python dependencies..."
$PYTHON_EXEC -c "import PySide6, pandas, matplotlib, reportlab, cryptography" 2>/dev/null || {
    echo "[-] Missing dependencies. Installing from requirements.txt..."
    pip install -r "$PROJECT_DIR/requirements.txt"
}
echo "[+] Dependencies verified."

# 5. Check TShark
TSHARK_FOUND=0
if command -v tshark >/dev/null 2>&1; then
    TSHARK_FOUND=1
    echo "[+] TShark binary located in system PATH: $(command -v tshark)"
elif [ -x "/Applications/Wireshark.app/Contents/MacOS/tshark" ]; then
    TSHARK_FOUND=1
    echo "[+] TShark binary located at /Applications/Wireshark.app/Contents/MacOS/tshark"
elif [ -x "/opt/homebrew/bin/tshark" ]; then
    TSHARK_FOUND=1
    echo "[+] TShark binary located at /opt/homebrew/bin/tshark"
elif [ -x "/usr/local/bin/tshark" ]; then
    TSHARK_FOUND=1
    echo "[+] TShark binary located at /usr/local/bin/tshark"
fi

if [ $TSHARK_FOUND -eq 0 ]; then
    echo "[!] WARNING: TShark was not found in PATH or standard Wireshark locations."
    echo "    To enable packet parsing, install Wireshark:"
    echo "    macOS: brew install wireshark   (or download from https://www.wireshark.org)"
    echo "    Linux: sudo apt install tshark"
fi

# 6. Launch Desktop Application
echo "[+] Launching TLS Traffic Analyzer Desktop Window..."
export MPLCONFIGDIR="/tmp/matplotlib"
exec $PYTHON_EXEC "$PROJECT_DIR/main.py" "$@"
