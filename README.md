# 🛡️ CyberAudit Pro — Multi-Client Cybersecurity Audit Framework

> **A production-ready, menu-driven cybersecurity audit platform for penetration testers and security consultants.**

---

## ✨ Features

| Category | Capabilities |
|---|---|
| 🌐 **Network** | Host discovery, port scanning, service detection, CVE checks via Nmap |
| 🕸️ **Web / API** | OWASP Top 10, HTTP headers, SSL/TLS, directory enumeration, Nikto |
| 🖥️ **Host** | OS hardening, SSH config, user auditing, firewall, patch management |
| 🔑 **Credentials** | Default creds, weak passwords, SSH auth, DB access, cookie security |
| ☁️ **Cloud / Email** | SPF/DKIM/DMARC, public S3 buckets, DNS zone transfer, DNSSEC |
| 📄 **Reports** | Professional HTML + PDF reports with CVSS scores and remediation |
| 👥 **Multi-Client** | Manage unlimited clients, isolated data, per-client reports |
| 📧 **Email** | Optional automated report delivery via SMTP |

---

## 🚀 Quick Start

### 1. Clone / Extract

```bash
unzip cyberaudit-pro.zip
cd cyberaudit-pro
```

### 2. Run Setup

```bash
chmod +x setup.sh
./setup.sh
```

This will:
- Check Python 3.8+
- Install Python dependencies (`pip install -r requirements.txt`)
- Install system tools (nmap, nikto, sslscan, etc.)
- Create directory structure
- Add a sample client for testing

### 3. Launch

```bash
python3 main.py
```

---

## 📋 Usage

### Interactive Menu (Recommended)

```bash
python3 main.py
```

Navigate with number keys:

```
[ MAIN MENU ]
  [1] Client Management
  [2] Run Audit
  [3] View / Export Reports
  [4] Settings & Configuration
  [5] Tool Health Check
  [q] Exit
```

### Command-Line Mode (Automation)

```bash
# Full audit on a client
python3 main.py --client acme_corp --full

# Specific module only
python3 main.py --client acme_corp --module network
python3 main.py --client acme_corp --module web

# HTML report only
python3 main.py --client acme_corp --full --output-format html

# List all clients
python3 main.py --list-clients

# Skip report generation
python3 main.py --client acme_corp --full --no-report
```

---

## 🐳 Docker Deployment

### Build and run with Docker Compose

```bash
docker-compose up --build
```

### Or with plain Docker

```bash
docker build -t cyberaudit-pro .
docker run -it --network host \
  -v $(pwd)/clients:/cyberaudit/clients \
  -v $(pwd)/reports:/cyberaudit/reports \
  cyberaudit-pro
```

---

## 📁 Project Structure

```
cyberaudit-pro/
├── main.py                    # Entry point
├── config.yaml                # Configuration
├── requirements.txt
├── setup.sh                   # Install script
├── Dockerfile
├── docker-compose.yml
│
├── core/                      # Core framework
│   ├── menu.py                # Interactive terminal UI
│   ├── config.py              # Config manager
│   ├── audit_engine.py        # Orchestration
│   ├── client_manager.py      # Client CRUD
│   ├── report_generator.py    # HTML/PDF reports
│   ├── report_manager.py      # Report listing/email
│   ├── progress.py            # Terminal progress
│   └── logger.py              # Logging
│
├── modules/                   # Audit modules
│   ├── network/scanner.py     # Nmap, ports, CVEs
│   ├── web/scanner.py         # OWASP, headers, SSL
│   ├── host/scanner.py        # OS hardening, SSH
│   ├── credentials/scanner.py # Auth, default creds
│   └── cloud/scanner.py       # SPF/DKIM, S3, DNS
│
├── clients/                   # Per-client data (auto-created)
│   └── <client_name>/
│       ├── client.json
│       ├── reports/
│       │   ├── audit_20250101_120000.html
│       │   ├── audit_20250101_120000.pdf
│       │   └── audit_20250101_120000.json
│       ├── scans/
│       └── logs/
│
└── logs/
    └── cyberaudit.log
```

---

## ⚙️ Configuration (`config.yaml`)

```yaml
general:
  timeout: 300          # Scan timeout per module (seconds)
  max_threads: 10       # Parallel operations

scan:
  nmap_timing: T4       # T1 (slow/stealthy) to T5 (aggressive)
  port_range: 1-10000   # Use 1-65535 for full scan
  user_agent: CyberAudit-Pro/1.0

reporting:
  company_name: "My Security Firm"  # Appears on all reports
  pdf_engine: weasyprint             # or wkhtmltopdf

email:
  enabled: true
  smtp_host: smtp.gmail.com
  smtp_port: 587
  smtp_user: you@gmail.com
  smtp_password: your_app_password
```

---

## 🔧 Adding a Client

**Via Menu:**
1. Main Menu → `[1] Client Management` → `[2] Add new client`
2. Enter client name (slug), full company name, target IPs/domains

**Via API:**
```python
from core.config import Config
from core.client_manager import ClientManager

config = Config()
cm = ClientManager(config)
cm.save_client("acme_corp", {
    "name": "acme_corp",
    "full_name": "Acme Corporation",
    "targets": ["192.168.1.0/24", "acme.com", "app.acme.com"],
    "contact_email": "security@acme.com",
    "notes": "Annual security audit Q1 2025"
})
```

---

## 🛠️ Required Tools

| Tool | Purpose | Install |
|---|---|---|
| `nmap` | Network/port scanning | `apt install nmap` |
| `nikto` | Web vulnerability scanning | `apt install nikto` |
| `sslscan` | SSL/TLS analysis | `apt install sslscan` |
| `dig` | DNS queries | `apt install dnsutils` |
| `curl` | HTTP testing | `apt install curl` |
| `whois` | Domain info | `apt install whois` |
| `weasyprint` | PDF generation | `pip install weasyprint` |

**Optional:**
- `wkhtmltopdf` — Alternative PDF engine
- `hydra` — Password brute force (use with permission only)
- `openvas` — Full vulnerability scanner integration

---

## 📄 Report Format

Reports are saved per-client with timestamps:

```
clients/acme_corp/reports/
├── audit_20250115_143022.html    # Interactive HTML report
├── audit_20250115_143022.pdf     # PDF version
└── audit_20250115_143022.json    # Raw findings data
```

### Report Contents
- Executive risk score (0–100)
- Severity summary (Critical / High / Medium / Low / Info)
- Full engagement details
- Every finding with:
  - CVSS score
  - Description
  - Actionable remediation steps
  - OWASP category mapping

---

## ⚖️ Legal & Ethics

> **⚠️ IMPORTANT:** Only run this tool against systems you own or have **explicit written permission** to audit. Unauthorized scanning is illegal in most jurisdictions.

- The sample client uses `scanme.nmap.org` which is authorized for testing
- All client data is stored locally with restricted file permissions
- No data is sent to external services (except your configured SMTP for email reports)

---

## 🔒 Security Considerations

- Client configs are stored with `chmod 600` (owner read/write only)
- No hardcoded credentials — all secrets stay in `config.yaml`
- Audit logs record all actions with timestamps
- Docker deployment isolates the tool from your host system

---

## 📞 Support & Customization

Extend the framework by:

1. **Adding modules:** Create `modules/<name>/scanner.py` with a class having a `run(targets, client)` method
2. **Custom report templates:** Modify `core/report_generator.py`
3. **Automated scheduling:** Use `cron` + CLI mode

```bash
# Crontab: Full audit every Monday at 2 AM
0 2 * * 1 cd /opt/cyberaudit && python3 main.py --client acme_corp --full --output-format pdf
```

---

*CyberAudit Pro — Professional Security Assessment Framework*
