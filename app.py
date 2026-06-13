import os
import re
import ssl
import socket
import datetime
import requests
from urllib.parse import urlparse, urljoin
from flask import Flask, render_template, request, send_file, jsonify
from fpdf import FPDF

app = Flask(__name__)
requests.packages.urllib3.disable_warnings()

REPORT_DIR = os.path.join(os.path.dirname(__file__), "reports")
os.makedirs(REPORT_DIR, exist_ok=True)

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Missing HSTS header - site may be vulnerable to downgrade attacks.",
    "Content-Security-Policy": "Missing CSP header - increases risk of XSS attacks.",
    "X-Frame-Options": "Missing X-Frame-Options - site may be vulnerable to clickjacking.",
    "X-Content-Type-Options": "Missing X-Content-Type-Options - MIME sniffing attacks possible.",
    "Referrer-Policy": "Missing Referrer-Policy - may leak referrer info.",
    "Permissions-Policy": "Missing Permissions-Policy header.",
}

XSS_PAYLOAD = "<script>alert('XSS_TEST')</script>"
SQLI_PAYLOADS = ["'", "' OR '1'='1", "\" OR \"1\"=\"1", "' OR 1=1--"]
SQL_ERRORS = [
    "sql syntax", "mysql", "syntax error", "unclosed quotation",
    "odbc", "ora-", "sqlite", "postgresql", "warning: mysql"
]


def normalize_url(url):
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url
    return url


def check_headers(url):
    findings = []
    try:
        resp = requests.get(url, timeout=8, verify=False)
        headers = resp.headers
        for h, msg in SECURITY_HEADERS.items():
            if h not in headers:
                findings.append({"severity": "Medium", "category": "Security Headers",
                                  "title": f"Missing {h}", "detail": msg})
        server = headers.get("Server")
        if server:
            findings.append({"severity": "Low", "category": "Information Disclosure",
                              "title": "Server header exposed",
                              "detail": f"Server header reveals: {server}"})
        powered = headers.get("X-Powered-By")
        if powered:
            findings.append({"severity": "Low", "category": "Information Disclosure",
                              "title": "X-Powered-By header exposed",
                              "detail": f"X-Powered-By reveals: {powered}"})
    except Exception as e:
        findings.append({"severity": "Info", "category": "Connection",
                          "title": "Could not fetch headers", "detail": str(e)})
    return findings


def check_ssl(url):
    findings = []
    parsed = urlparse(url)
    if parsed.scheme != "https":
        findings.append({"severity": "High", "category": "SSL/TLS",
                          "title": "Site not served over HTTPS",
                          "detail": "Traffic may be intercepted or modified in transit."})
        return findings
    host = parsed.hostname
    port = parsed.port or 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_left = (expiry - datetime.datetime.utcnow()).days
                if days_left < 0:
                    findings.append({"severity": "Critical", "category": "SSL/TLS",
                                      "title": "SSL certificate expired",
                                      "detail": f"Certificate expired on {not_after}."})
                elif days_left < 30:
                    findings.append({"severity": "Medium", "category": "SSL/TLS",
                                      "title": "SSL certificate expiring soon",
                                      "detail": f"Certificate expires in {days_left} days ({not_after})."})
    except ssl.SSLCertVerificationError as e:
        findings.append({"severity": "High", "category": "SSL/TLS",
                          "title": "SSL certificate verification failed",
                          "detail": str(e)})
    except Exception as e:
        findings.append({"severity": "Info", "category": "SSL/TLS",
                          "title": "Could not verify SSL configuration",
                          "detail": str(e)})
    return findings


def get_forms(url, html):
    forms = re.findall(r"<form.*?>.*?</form>", html, re.DOTALL | re.IGNORECASE)
    return forms


def check_xss(url):
    findings = []
    try:
        test_url = url + ("&" if "?" in url else "?") + f"q={requests.utils.quote(XSS_PAYLOAD)}"
        resp = requests.get(test_url, timeout=8, verify=False)
        if XSS_PAYLOAD in resp.text:
            findings.append({"severity": "High", "category": "Cross-Site Scripting (XSS)",
                              "title": "Reflected XSS detected via query parameter",
                              "detail": "Input is reflected unescaped in the response, indicating potential reflected XSS."})
    except Exception:
        pass
    return findings


def check_sqli(url):
    findings = []
    for payload in SQLI_PAYLOADS:
        try:
            test_url = url + ("&" if "?" in url else "?") + f"id={requests.utils.quote(payload)}"
            resp = requests.get(test_url, timeout=8, verify=False)
            body_lower = resp.text.lower()
            for err in SQL_ERRORS:
                if err in body_lower:
                    findings.append({"severity": "Critical", "category": "SQL Injection",
                                      "title": "Possible SQL Injection vulnerability",
                                      "detail": f"Database error pattern '{err}' returned when sending payload: {payload}"})
                    return findings
        except Exception:
            continue
    return findings


def check_open_redirect(url):
    findings = []
    try:
        test_url = url + ("&" if "?" in url else "?") + "next=https://example.com"
        resp = requests.get(test_url, timeout=8, allow_redirects=False, verify=False)
        loc = resp.headers.get("Location", "")
        if "example.com" in loc:
            findings.append({"severity": "Medium", "category": "Open Redirect",
                              "title": "Possible open redirect",
                              "detail": "The 'next' parameter appears to control redirect destination without validation."})
    except Exception:
        pass
    return findings


def check_directory_listing(url):
    findings = []
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    common_paths = ["/admin/", "/backup/", "/.git/", "/uploads/", "/config/"]
    for path in common_paths:
        try:
            resp = requests.get(urljoin(base, path), timeout=6, verify=False)
            if resp.status_code == 200 and ("Index of" in resp.text or "<title>Index of" in resp.text):
                findings.append({"severity": "Medium", "category": "Information Disclosure",
                                  "title": f"Directory listing enabled at {path}",
                                  "detail": "Directory contents are publicly browsable."})
            elif resp.status_code == 200 and path == "/.git/":
                findings.append({"severity": "High", "category": "Information Disclosure",
                                  "title": ".git directory exposed",
                                  "detail": "Source repository metadata may be publicly accessible."})
        except Exception:
            continue
    return findings


def check_cookies(url):
    findings = []
    try:
        resp = requests.get(url, timeout=8, verify=False)
        for cookie in resp.cookies:
            issues = []
            if not cookie.secure:
                issues.append("missing Secure flag")
            if not cookie.has_nonstandard_attr("HttpOnly") and "httponly" not in str(cookie).lower():
                issues.append("missing HttpOnly flag")
            if issues:
                findings.append({"severity": "Low", "category": "Cookie Security",
                                  "title": f"Cookie '{cookie.name}' misconfigured",
                                  "detail": f"Issues: {', '.join(issues)}."})
    except Exception:
        pass
    return findings


def run_full_scan(target_url):
    target_url = normalize_url(target_url)
    all_findings = []
    all_findings += check_headers(target_url)
    all_findings += check_ssl(target_url)
    all_findings += check_xss(target_url)
    all_findings += check_sqli(target_url)
    all_findings += check_open_redirect(target_url)
    all_findings += check_directory_listing(target_url)
    all_findings += check_cookies(target_url)

    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    all_findings.sort(key=lambda f: severity_order.get(f["severity"], 5))

    summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in all_findings:
        summary[f["severity"]] = summary.get(f["severity"], 0) + 1

    return {
        "target": target_url,
        "scanned_at": datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "findings": all_findings,
        "summary": summary,
        "total": len(all_findings),
    }


def generate_pdf_report(result):
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 12, "Web Vulnerability Scan Report", ln=True, align="C")
    pdf.set_font("Helvetica", "", 11)
    pdf.ln(4)
    pdf.cell(0, 8, f"Target: {result['target']}", ln=True)
    pdf.cell(0, 8, f"Scanned at: {result['scanned_at']}", ln=True)
    pdf.cell(0, 8, f"Total findings: {result['total']}", ln=True)
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 10, "Summary by Severity", ln=True)
    pdf.set_font("Helvetica", "", 11)
    for sev, count in result["summary"].items():
        pdf.cell(0, 7, f"{sev}: {count}", ln=True)
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 10, "Detailed Findings", ln=True)
    pdf.set_font("Helvetica", "", 10)

    if not result["findings"]:
        pdf.cell(0, 8, "No issues detected.", ln=True)
    else:
        for i, f in enumerate(result["findings"], 1):
            pdf.set_font("Helvetica", "B", 11)
            pdf.multi_cell(0, 7, f"{i}. [{f['severity']}] {f['title']} ({f['category']})")
            pdf.set_font("Helvetica", "", 10)
            pdf.multi_cell(0, 6, f"   {f['detail']}")
            pdf.ln(1)

    filename = f"scan_report_{datetime.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
    filepath = os.path.join(REPORT_DIR, filename)
    pdf.output(filepath)
    return filename


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json()
    target = data.get("target", "").strip()
    if not target:
        return jsonify({"error": "No target URL provided"}), 400
    try:
        result = run_full_scan(target)
        pdf_name = generate_pdf_report(result)
        result["pdf"] = pdf_name
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/download/<filename>")
def download(filename):
    filepath = os.path.join(REPORT_DIR, filename)
    if os.path.exists(filepath):
        return send_file(filepath, as_attachment=True)
    return "File not found", 404


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
