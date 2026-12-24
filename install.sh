#!/usr/bin/env bash
# NetRecon installer for Linux
set -e

echo "[*] Installing system dependency: nmap"
if command -v apt-get >/dev/null; then
    sudo apt-get update && sudo apt-get install -y nmap python3-pip python3-tk
elif command -v dnf >/dev/null; then
    sudo dnf install -y nmap python3-pip python3-tkinter
elif command -v yum >/dev/null; then
    sudo yum install -y nmap python3-pip python3-tkinter
elif command -v pacman >/dev/null; then
    sudo pacman -Sy --noconfirm nmap python-pip tk
else
    echo "Unsupported package manager. Install nmap manually, then re-run this script."
    exit 1
fi

echo "[*] Installing Python dependencies"
pip3 install -r requirements.txt

echo "[*] Making CLI executable"
chmod +x netrecon_cli.py

echo "[+] Done. Run it with: python3 netrecon_cli.py -t <target> --web"
echo "[+] Or add an alias:  alias netrecon='python3 $(pwd)/netrecon_cli.py'"
