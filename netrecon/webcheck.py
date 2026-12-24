"""
NetRecon - lightweight web/application layer checks.
Only performs read-only HTTP(S) requests the way a normal browser would.
"""
import ssl
import socket
import datetime
import requests

SECURITY_HEADERS = {
    "Strict-Transport-Security": ("Medium", "Missing HSTS header allows protocol downgrade attacks. Add Strict-Transport-Security."),
    "X-Frame-Options": ("Low", "Missing X-Frame-Options/clickjacking protection. Add X-Frame-Options or a frame-ancestors CSP directive."),
    "X-Content-Type-Options": ("Low", "Missing X-Content-Type-Options allows MIME-sniffing. Add 'nosniff'."),
    "Content-Security-Policy": ("Medium", "No Content-Security-Policy found, increasing XSS impact. Define a CSP."),
    "Referrer-Policy": ("Info", "No Referrer-Policy set; referrer data may leak to third parties."),
}


def check_headers(url, timeout=10, extra_headers=None):
    findings = []
    req_headers = {"User-Agent": "NetRecon/1.0"}
    if extra_headers:
        req_headers.update(extra_headers)
    try:
        resp = requests.get(url, timeout=timeout, allow_redirects=True,
                             headers=req_headers)
    except requests.RequestException as e:
        return [{"title": "HTTP request failed", "severity": "Info",
                 "detail": str(e), "recommendation": "Verify the URL is reachable."}]

    headers = resp.headers
    for header, (severity, rec) in SECURITY_HEADERS.items():
        if header not in headers:
            findings.append({
                "title": f"Missing security header: {header}",
                "severity": severity,
                "detail": f"HTTP {resp.status_code} response from {url} did not include {header}.",
                "recommendation": rec,
            })

    server = headers.get("Server")
    if server:
        findings.append({
            "title": "Server banner disclosed",
            "severity": "Info",
            "detail": f"Server header: {server}",
            "recommendation": "Consider suppressing or genericizing the Server header to reduce fingerprinting.",
        })

    if url.startswith("http://"):
        findings.append({
            "title": "Site served over plain HTTP",
            "severity": "Medium",
            "detail": f"{url} is not using TLS.",
            "recommendation": "Serve all traffic over HTTPS and redirect HTTP to HTTPS.",
        })

    return findings


def check_tls_cert(hostname, port=443, timeout=10):
    findings = []
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        not_after = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days_left = (not_after - datetime.datetime.utcnow()).days
        if days_left < 0:
            findings.append({
                "title": "TLS certificate expired",
                "severity": "High",
                "detail": f"Certificate expired on {not_after}.",
                "recommendation": "Renew the TLS certificate immediately.",
            })
        elif days_left < 30:
            findings.append({
                "title": "TLS certificate expiring soon",
                "severity": "Low",
                "detail": f"Certificate expires in {days_left} days ({not_after}).",
                "recommendation": "Renew the TLS certificate before it expires.",
            })
    except ssl.SSLCertVerificationError as e:
        findings.append({
            "title": "TLS certificate validation failed",
            "severity": "High",
            "detail": str(e),
            "recommendation": "Fix the certificate chain or hostname mismatch.",
        })
    except Exception as e:
        findings.append({
            "title": "TLS check could not complete",
            "severity": "Info",
            "detail": str(e),
            "recommendation": "Verify port 443 is open and serving TLS.",
        })
    return findings
