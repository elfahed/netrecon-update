#!/usr/bin/env python3
"""
NetRecon - network & web vulnerability recon tool.

Usage:
  python3 netrecon_cli.py -t 192.168.1.10
  python3 netrecon_cli.py -t example.com --web --intensity deep
  python3 netrecon_cli.py --install-deps
  python3 netrecon_cli.py --check-deps

Only scan systems you own or are explicitly authorized to test.
"""
import argparse
import sys
import shutil

from netrecon import scanner, webcheck, report


def check_deps():
    print("[*] Checking required tools...")
    ok = scanner.check_nmap_installed()
    print(f"  nmap: {'OK' if ok else 'MISSING'}")
    try:
        import docx  # noqa
        print("  python-docx: OK")
    except ImportError:
        print("  python-docx: MISSING (pip install python-docx)")
    try:
        import requests  # noqa
        print("  requests: OK")
    except ImportError:
        print("  requests: MISSING (pip install requests)")
    return ok


def install_deps():
    print("[*] Attempting to install nmap (requires sudo)...")
    ok, msg = scanner.install_nmap()
    print(f"  {msg}")
    return ok


def main():
    parser = argparse.ArgumentParser(
        description="NetRecon - network & web vulnerability recon tool. "
                    "Use only against systems you own or are authorized to test.")
    parser.add_argument("-t", "--target", help="Target IP or domain")
    parser.add_argument("-p", "--ports", default="1-1024", help="Port range (default 1-1024)")
    parser.add_argument("--intensity", choices=["quick", "default", "deep"], default="default",
                         help="Scan intensity (deep runs nmap vuln scripts)")
    parser.add_argument("--web", action="store_true",
                         help="Also run HTTP header + TLS checks (target must be a domain or reachable over HTTP/S)")
    parser.add_argument("--ports-only", action="store_true",
                         help="Skip the nmap port scan and only run --web checks (useful when a scope only allows web-layer testing)")
    parser.add_argument("--h1-username", default=None,
                         help="Your HackerOne username. When set, all HTTP requests include "
                              "the header 'X-Bug-Bounty: HackerOne-<username>' as many programs require.")
    parser.add_argument("-o", "--output", default=None, help="Output .docx report path")
    parser.add_argument("--check-deps", action="store_true", help="Check required tools are installed")
    parser.add_argument("--install-deps", action="store_true", help="Attempt to install missing tools (Linux)")
    args = parser.parse_args()

    if args.check_deps:
        check_deps()
        return

    if args.install_deps:
        install_deps()
        return

    if not args.target:
        parser.error("--target is required unless using --check-deps/--install-deps")

    extra_headers = None
    if args.h1_username:
        extra_headers = {"X-Bug-Bounty": f"HackerOne-{args.h1_username}"}
        print(f"[+] Sending X-Bug-Bounty: HackerOne-{args.h1_username} on all HTTP requests.")

    port_findings = []
    if not args.ports_only:
        if not shutil.which("nmap"):
            print("[!] nmap not found. Run with --install-deps or install it manually.")
            sys.exit(1)

        print(f"[+] Scanning {args.target} (ports {args.ports}, intensity={args.intensity}) ...")
        try:
            scan_result = scanner.run_nmap_scan(args.target, ports=args.ports, intensity=args.intensity)
        except RuntimeError as e:
            print(f"[!] {e}")
            sys.exit(1)

        port_findings = scanner.build_findings(scan_result)
        print(f"[+] {len(scan_result.get('ports', []))} open port(s) found.")

    web_findings = []
    if args.web:
        for scheme in ("https://", "http://"):
            url = args.target if args.target.startswith("http") else f"{scheme}{args.target}"
            print(f"[+] Checking HTTP headers: {url}")
            web_findings += webcheck.check_headers(url, extra_headers=extra_headers)
            if scheme == "https://":
                web_findings += webcheck.check_tls_cert(args.target.replace("https://", "").replace("http://", ""))
            break  # try https first; if it fails check_headers reports it

    output_path = args.output or f"{args.target.replace('/', '_').replace(':', '_')}_report.docx"
    report.generate_report(args.target, port_findings, web_findings, output_path)
    print(f"[+] Report written to {output_path}")


if __name__ == "__main__":
    main()
