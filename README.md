# Web Vulnerability Scanner (Flask)

A simple web-based vulnerability scanner with a dashboard UI and downloadable PDF reports.

## Features
- Security header checks (HSTS, CSP, X-Frame-Options, etc.)
- SSL/TLS certificate validation & expiry check
- Reflected XSS detection
- Basic SQL Injection detection (error-based)
- Open redirect detection
- Directory listing / .git exposure checks
- Cookie security flag checks (Secure / HttpOnly)
- Severity-based dashboard (Critical/High/Medium/Low/Info)
- One-click PDF report generation & download

## Setup (Local)

```bash
pip install -r requirements.txt
python app.py
```

Open your browser at: **http://localhost:5000**

## Usage
1. Enter a target URL (e.g. `https://example.com`)
2. Click **Scan**
3. View categorized findings on the dashboard
4. Click **Download PDF Report** to save a full report

## Deploy

### Option 1: Run with Gunicorn (production)
```bash
pip install gunicorn
gunicorn -w 2 -b 0.0.0.0:5000 app:app
```

### Option 2: Docker
Create a `Dockerfile`:
```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY . .
RUN pip install -r requirements.txt
EXPOSE 5000
CMD ["gunicorn", "-w", "2", "-b", "0.0.0.0:5000", "app:app"]
```

Build & run:
```bash
docker build -t vuln-scanner .
docker run -p 5000:5000 vuln-scanner
```

### Option 3: Render / Railway / Heroku
- Push this folder to a GitHub repo
- Set the start command to: `gunicorn -w 2 -b 0.0.0.0:$PORT app:app`
- Add `requirements.txt` (already included)

## ⚠️ Legal Notice
Only scan websites/systems you own or have explicit written permission to test.
Unauthorized scanning may be illegal under computer misuse laws in your jurisdiction.
