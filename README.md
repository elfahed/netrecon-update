# NetRecon

A command-line network & web recon tool for authorized security testing / bug bounty work.
It scans a target with `nmap` (service/version detection, optional NSE vuln scripts),
runs basic web-layer checks (missing security headers, TLS certificate issues), and
compiles everything into a structured Word (`.docx`) report with severity ratings.

> **Only scan systems you own or have explicit written authorization to test**
> (e.g. a program's HackerOne/Bugcrowd scope). Scanning systems without permission
> may be illegal in your jurisdiction.

## Features
- Port & service scan via nmap (quick / default / deep intensity)
- Optional nmap NSE `vuln` scripts for known-CVE banner matching
- Web checks: missing `Strict-Transport-Security`, `CSP`, `X-Frame-Options`, etc.,
  server banner disclosure, HTTP-only sites, TLS certificate expiry/validity
- Auto-generated Word report with a severity summary table (Critical → Info)
- One-command dependency check / install for Linux

## Install (Linux)
```bash
git clone <your-repo-url>
cd netrecon
chmod +x install.sh
./install.sh
```

Or manually:
```bash
sudo apt install nmap
pip3 install -r requirements.txt
```

## Usage
```bash
# Port scan only
python3 netrecon_cli.py -t 10.10.10.5

# Port scan + web checks, deeper nmap vuln scripts
python3 netrecon_cli.py -t example.com --web --intensity deep

# Custom port range and output file
python3 netrecon_cli.py -t 10.10.10.5 -p 1-65535 -o scan_report.docx

# Check / install required tools
python3 netrecon_cli.py --check-deps
python3 netrecon_cli.py --install-deps
```

## GUI
A simple desktop GUI is included: enter a target and click Start Scan.
```bash
python3 netrecon_gui.py
```
It supports the same options as the CLI (port scan on/off, intensity, web checks,
and an optional HackerOne username to auto-add the `X-Bug-Bounty` header some
programs require). The generated `.docx` report can be opened straight from the window.

## Web UI (enter a URL and click a button)
```bash
pip3 install -r requirements.txt
python3 app.py
```
Then open **http://127.0.0.1:5000** in your browser, type a target URL/domain/IP,
tick which checks to run, and click "Run scan". Results appear in the page and
a Word report becomes downloadable when the scan finishes.

The UI binds to `127.0.0.1` only (not reachable from other machines) by default —
this is a local control panel for the tool, not meant to be exposed on a network as-is.

## Use it as a global tool
```bash
sudo ln -s "$(pwd)/netrecon_cli.py" /usr/local/bin/netrecon
netrecon -t example.com --web
```

## How findings are generated
- Open ports are matched against a table of commonly risky services (databases,
  RDP, Telnet, SMB, etc.) with a default severity and remediation note.
- `--intensity deep` adds nmap's built-in `vuln` script category, which checks
  service banners/versions against publicly known vulnerability signatures —
  this is detection only, not exploitation.
- Web checks are plain HTTP(S) requests, equivalent to what a browser sends.

All findings should be manually verified before being included in a report to a
bug bounty program — this tool flags *indicators*, not confirmed vulnerabilities.

## License
MIT
