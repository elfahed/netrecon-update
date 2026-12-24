"""
NetRecon - Port & service scanning engine (wraps nmap).
"""
import subprocess
import shutil
import xml.etree.ElementTree as ET
import tempfile
import os


SEVERITY_PORT_HINTS = {
    21: ("FTP exposed", "Medium", "Anonymous FTP or weak credentials can expose files. Verify auth is required and consider disabling if unused."),
    22: ("SSH exposed", "Info", "Ensure strong auth (key-based), disable root login, and keep OpenSSH patched."),
    23: ("Telnet exposed", "High", "Telnet transmits credentials in cleartext. Replace with SSH."),
    25: ("SMTP exposed", "Low", "Check for open relay and verify STARTTLS is enforced."),
    80: ("HTTP exposed", "Info", "Plain HTTP found — verify a redirect to HTTPS exists."),
    110: ("POP3 exposed", "Medium", "Cleartext POP3 should be replaced with POP3S."),
    135: ("MSRPC exposed", "Medium", "Commonly abused for lateral movement; restrict to trusted networks."),
    139: ("NetBIOS exposed", "Medium", "Legacy SMB/NetBIOS service; restrict exposure to the internet."),
    443: ("HTTPS exposed", "Info", "Verify TLS configuration and certificate validity."),
    445: ("SMB exposed", "High", "SMB internet-exposure is a common ransomware entry vector. Restrict access."),
    1433: ("MSSQL exposed", "High", "Database should not be internet-facing; restrict to app servers only."),
    3306: ("MySQL exposed", "High", "Database should not be internet-facing; restrict to app servers only."),
    3389: ("RDP exposed", "High", "RDP is a top target for brute-force and ransomware; use VPN/MFA, never expose directly."),
    5432: ("PostgreSQL exposed", "High", "Database should not be internet-facing; restrict to app servers only."),
    5900: ("VNC exposed", "High", "VNC often has weak/no auth; avoid direct internet exposure."),
    6379: ("Redis exposed", "Critical", "Redis frequently has no auth by default and allows remote code execution via misconfig."),
    9200: ("Elasticsearch exposed", "High", "Unauthenticated Elasticsearch instances commonly leak entire datasets."),
    27017: ("MongoDB exposed", "Critical", "Unauthenticated MongoDB instances are routinely scraped and ransomed."),
}


def check_nmap_installed():
    return shutil.which("nmap") is not None


def install_nmap():
    """Attempt to install nmap on common Linux distros. Returns (ok, message)."""
    candidates = [
        (["apt-get", "update"], ["apt-get", "install", "-y", "nmap"]),
        (None, ["dnf", "install", "-y", "nmap"]),
        (None, ["yum", "install", "-y", "nmap"]),
        (None, ["pacman", "-Sy", "--noconfirm", "nmap"]),
    ]
    for update_cmd, install_cmd in candidates:
        if shutil.which(install_cmd[0]):
            try:
                if update_cmd:
                    subprocess.run(["sudo"] + update_cmd, check=False, timeout=120)
                subprocess.run(["sudo"] + install_cmd, check=True, timeout=180)
                return True, f"Installed nmap via {install_cmd[0]}."
            except Exception as e:
                return False, f"Failed installing via {install_cmd[0]}: {e}"
    return False, "No supported package manager found (apt/dnf/yum/pacman). Install nmap manually."


def run_nmap_scan(target, ports="1-1024", intensity="default", timeout=600):
    """
    Run nmap with service/version detection and default-safe vuln scripts.
    intensity: 'quick' | 'default' | 'deep'
    Returns parsed results dict.
    """
    if not check_nmap_installed():
        raise RuntimeError("nmap is not installed. Run with --install-deps first.")

    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
        xml_path = tmp.name

    args = ["nmap", "-sV", "-Pn", "-p", ports, "-oX", xml_path]
    if intensity == "quick":
        args += ["-T4"]
    elif intensity == "deep":
        # --script vuln runs nmap's safe, publicly-documented vulnerability
        # detection scripts (version/banner based checks), not exploits.
        args += ["-T4", "--script", "vuln,default"]
    else:
        args += ["-T4", "--script", "default"]

    args.append(target)

    try:
        subprocess.run(args, check=True, timeout=timeout,
                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"nmap failed: {e.stderr.decode(errors='ignore')}")
    except subprocess.TimeoutExpired:
        raise RuntimeError("nmap scan timed out.")

    result = _parse_nmap_xml(xml_path)
    os.unlink(xml_path)
    return result


def _parse_nmap_xml(xml_path):
    tree = ET.parse(xml_path)
    root = tree.getroot()
    host_data = {"host": None, "state": None, "ports": [], "scripts": []}

    host_el = root.find("host")
    if host_el is None:
        return host_data

    status = host_el.find("status")
    host_data["state"] = status.get("state") if status is not None else "unknown"

    addr = host_el.find("address")
    host_data["host"] = addr.get("addr") if addr is not None else None

    ports_el = host_el.find("ports")
    if ports_el is not None:
        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            service_el = port_el.find("service")
            port_info = {
                "port": int(port_el.get("portid")),
                "protocol": port_el.get("protocol"),
                "service": service_el.get("name") if service_el is not None else "unknown",
                "product": service_el.get("product", "") if service_el is not None else "",
                "version": service_el.get("version", "") if service_el is not None else "",
                "scripts": [],
            }
            for script_el in port_el.findall("script"):
                port_info["scripts"].append({
                    "id": script_el.get("id"),
                    "output": script_el.get("output", "").strip(),
                })
            host_data["ports"].append(port_info)

    return host_data


def build_findings(scan_result):
    """Turn raw scan data into a findings list with severity + recommendation."""
    findings = []
    for p in scan_result.get("ports", []):
        hint = SEVERITY_PORT_HINTS.get(p["port"])
        title = hint[0] if hint else f"Open port {p['port']}/{p['protocol']} ({p['service']})"
        severity = hint[1] if hint else "Info"
        recommendation = hint[2] if hint else "Review whether this service needs to be internet-facing."
        detail = f"{p['service']} {p['product']} {p['version']}".strip()
        findings.append({
            "title": title,
            "severity": severity,
            "port": p["port"],
            "protocol": p["protocol"],
            "detail": detail,
            "recommendation": recommendation,
        })
        for script in p["scripts"]:
            if script["output"]:
                findings.append({
                    "title": f"nmap script: {script['id']} (port {p['port']})",
                    "severity": "Review",
                    "port": p["port"],
                    "protocol": p["protocol"],
                    "detail": script["output"][:1000],
                    "recommendation": "Review the script output above for a concrete vulnerability indication.",
                })
    return findings
