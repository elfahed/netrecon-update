#!/usr/bin/env python3
"""
NetRecon Web UI - a small local Flask front-end.
Enter a target URL/IP, run checks, view findings in the browser,
and download the generated .docx report.

Run with:
    python3 app.py
Then open http://127.0.0.1:5000 in your browser.

This binds to localhost only by default - it is a local control panel
for the CLI tool, not something to expose on the internet as-is.
"""
import os
import re
import shutil
import uuid
import threading

from flask import Flask, request, render_template, send_from_directory, redirect, url_for, flash

from netrecon import scanner, webcheck, report

app = Flask(__name__)
app.secret_key = os.environ.get("NETRECON_SECRET", "dev-secret-change-me")

REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

# in-memory job store: job_id -> {"status":..., "findings":..., "report":...}
JOBS = {}


def clean_target(raw):
    raw = raw.strip()
    raw = re.sub(r"^https?://", "", raw)
    raw = raw.split("/")[0]
    return raw


def run_scan_job(job_id, target_input, do_ports, intensity, do_web, h1_username):
    JOBS[job_id]["status"] = "running"
    bare_target = clean_target(target_input)
    extra_headers = {"X-Bug-Bounty": f"HackerOne-{h1_username}"} if h1_username else None

    port_findings = []
    if do_ports:
        if not scanner.check_nmap_installed():
            JOBS[job_id]["status"] = "error"
            JOBS[job_id]["error"] = "nmap is not installed on this machine. Install it, or uncheck 'Port scan'."
            return
        try:
            scan_result = scanner.run_nmap_scan(bare_target, intensity=intensity)
            port_findings = scanner.build_findings(scan_result)
        except RuntimeError as e:
            JOBS[job_id]["status"] = "error"
            JOBS[job_id]["error"] = str(e)
            return

    web_findings = []
    if do_web:
        url = target_input if target_input.startswith("http") else f"https://{bare_target}"
        web_findings += webcheck.check_headers(url, extra_headers=extra_headers)
        web_findings += webcheck.check_tls_cert(bare_target)

    report_name = f"{job_id}_{bare_target.replace(':', '_')}_report.docx"
    report_path = os.path.join(REPORTS_DIR, report_name)
    report.generate_report(target_input, port_findings, web_findings, report_path)

    JOBS[job_id].update({
        "status": "done",
        "target": target_input,
        "port_findings": port_findings,
        "web_findings": web_findings,
        "report_name": report_name,
    })


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", nmap_installed=scanner.check_nmap_installed())


@app.route("/scan", methods=["POST"])
def scan():
    target = request.form.get("target", "").strip()
    if not target:
        flash("Please enter a target URL, domain or IP.")
        return redirect(url_for("index"))

    do_ports = request.form.get("do_ports") == "on"
    do_web = request.form.get("do_web") == "on"
    intensity = request.form.get("intensity", "quick")
    h1_username = request.form.get("h1_username", "").strip()

    job_id = uuid.uuid4().hex[:12]
    JOBS[job_id] = {"status": "pending"}

    thread = threading.Thread(target=run_scan_job,
                               args=(job_id, target, do_ports, intensity, do_web, h1_username),
                               daemon=True)
    thread.start()

    return redirect(url_for("job_status", job_id=job_id))


@app.route("/job/<job_id>")
def job_status(job_id):
    job = JOBS.get(job_id)
    if not job:
        flash("Unknown job.")
        return redirect(url_for("index"))
    return render_template("job.html", job_id=job_id, job=job)


@app.route("/reports/<path:filename>")
def download_report(filename):
    return send_from_directory(REPORTS_DIR, filename, as_attachment=True)


if __name__ == "__main__":
    # Local-only by default. Change host to "0.0.0.0" only if you understand
    # the exposure implications of running this on a network-reachable interface.
    app.run(host="127.0.0.1", port=5000, debug=False)
