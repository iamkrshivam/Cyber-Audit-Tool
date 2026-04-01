#!/usr/bin/env python3
"""
Professional Report Generator for CyberAudit Pro.
Generates HTML and PDF reports with severity ratings and remediation steps.
"""

import subprocess
import shutil
from datetime import datetime
from pathlib import Path
from core.logger import get_logger


SEVERITY_CONFIG = {
    "critical": {"color": "#dc2626", "bg": "#fef2f2", "badge": "#dc2626", "score_min": 9.0, "icon": "🔴"},
    "high":     {"color": "#ea580c", "bg": "#fff7ed", "badge": "#ea580c", "score_min": 7.0, "icon": "🟠"},
    "medium":   {"color": "#ca8a04", "bg": "#fefce8", "badge": "#ca8a04", "score_min": 4.0, "icon": "🟡"},
    "low":      {"color": "#16a34a", "bg": "#f0fdf4", "badge": "#16a34a", "score_min": 0.1, "icon": "🟢"},
    "info":     {"color": "#2563eb", "bg": "#eff6ff", "badge": "#2563eb", "score_min": 0.0, "icon": "ℹ️"},
}

OWASP_CATEGORIES = [
    "A01: Broken Access Control",
    "A02: Cryptographic Failures",
    "A03: Injection",
    "A04: Insecure Design",
    "A05: Security Misconfiguration",
    "A06: Vulnerable Components",
    "A07: Auth Failures",
    "A08: Data Integrity Failures",
    "A09: Logging Failures",
    "A10: SSRF",
]


class ReportGenerator:
    def __init__(self, config, logger=None):
        self.config = config
        self.logger = logger or get_logger()
        self.company_name = config.get("reporting", "company_name", default="CyberAudit Pro")

    def generate_html(self, findings, output_path):
        """Generate a professional HTML audit report."""
        html = self._build_html(findings)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        self.logger.info(f"HTML report: {output_path}")
        return output_path

    def generate_pdf(self, findings, output_path):
        """Generate PDF from HTML using weasyprint or wkhtmltopdf."""
        html_path = str(output_path).replace(".pdf", "_tmp.html")
        self.generate_html(findings, html_path)

        # Try weasyprint
        if shutil.which("weasyprint"):
            try:
                subprocess.run(
                    ["weasyprint", html_path, str(output_path)],
                    capture_output=True, timeout=120, check=True
                )
                Path(html_path).unlink(missing_ok=True)
                self.logger.info(f"PDF report: {output_path}")
                return output_path
            except Exception as e:
                self.logger.warning(f"weasyprint failed: {e}")

        # Try wkhtmltopdf
        if shutil.which("wkhtmltopdf"):
            try:
                subprocess.run(
                    ["wkhtmltopdf", "--quiet", html_path, str(output_path)],
                    capture_output=True, timeout=120, check=True
                )
                Path(html_path).unlink(missing_ok=True)
                self.logger.info(f"PDF report: {output_path}")
                return output_path
            except Exception as e:
                self.logger.warning(f"wkhtmltopdf failed: {e}")

        # Fallback: keep HTML as the deliverable, rename for clarity
        Path(html_path).rename(output_path.with_suffix(".html"))
        self.logger.warning("PDF engine not available. Saved as HTML.")
        return output_path.with_suffix(".html")

    def _build_html(self, findings):
        client = findings.get("client", {})
        summary = findings.get("summary", {})
        all_issues = []
        for mod_name, mod_data in findings.get("findings", {}).items():
            for issue in mod_data.get("issues", []):
                issue["_module"] = mod_name
                all_issues.append(issue)

        # Sort by severity
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        all_issues.sort(key=lambda x: sev_order.get(x.get("severity", "info").lower(), 5))

        audit_date = datetime.now().strftime("%B %d, %Y at %H:%M")
        audit_start = findings.get("audit_start", "")
        audit_end = findings.get("audit_end", "")
        duration = findings.get("duration_seconds", 0)

        issues_html = ""
        for i, issue in enumerate(all_issues, 1):
            issues_html += self._render_issue(i, issue)

        risk_score = self._calculate_risk_score(summary)
        risk_color, risk_label = self._risk_rating(risk_score)

        modules_run = findings.get("modules_run", [])
        targets = findings.get("targets", [])
        errors = findings.get("errors", [])

        errors_html = ""
        if errors:
            errors_html = f"""
            <div class="errors-section">
              <h3>⚠️ Scan Errors ({len(errors)})</h3>
              <ul>{"".join(f'<li>{e}</li>' for e in errors)}</ul>
            </div>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Security Audit Report — {client.get('full_name', client.get('name', 'Client'))}</title>
  <style>
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #f8fafc; color: #1e293b; }}
    
    /* Cover Page */
    .cover {{ background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 50%, #0f172a 100%);
              color: white; padding: 80px 60px; min-height: 300px; position: relative; overflow: hidden; }}
    .cover::before {{ content: ''; position: absolute; top: -50%; right: -20%; width: 600px; height: 600px;
                       background: radial-gradient(circle, rgba(59,130,246,0.2) 0%, transparent 70%); }}
    .cover-logo {{ font-size: 13px; letter-spacing: 3px; text-transform: uppercase; 
                   color: #60a5fa; margin-bottom: 40px; font-weight: 600; }}
    .cover-title {{ font-size: 42px; font-weight: 700; line-height: 1.2; margin-bottom: 16px; }}
    .cover-subtitle {{ font-size: 20px; color: #94a3b8; margin-bottom: 40px; }}
    .cover-meta {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-top: 40px; }}
    .cover-meta-item {{ background: rgba(255,255,255,0.05); border: 1px solid rgba(255,255,255,0.1);
                         border-radius: 8px; padding: 16px 20px; }}
    .cover-meta-label {{ font-size: 11px; letter-spacing: 2px; text-transform: uppercase; color: #64748b; margin-bottom: 4px; }}
    .cover-meta-value {{ font-size: 16px; font-weight: 600; color: #e2e8f0; }}
    
    /* Main Content */
    .container {{ max-width: 1100px; margin: 0 auto; padding: 40px 30px; }}
    
    /* Risk Score Widget */
    .risk-widget {{ display: flex; align-items: center; gap: 30px; background: white;
                     border-radius: 16px; padding: 30px; margin: 30px 0;
                     box-shadow: 0 1px 3px rgba(0,0,0,0.1); border: 1px solid #e2e8f0; }}
    .risk-score-circle {{ width: 120px; height: 120px; border-radius: 50%;
                           background: conic-gradient({risk_color} {int(risk_score)}%, #e2e8f0 0%);
                           display: flex; align-items: center; justify-content: center;
                           flex-shrink: 0; }}
    .risk-score-inner {{ width: 90px; height: 90px; border-radius: 50%; background: white;
                          display: flex; flex-direction: column; align-items: center; justify-content: center; }}
    .risk-score-num {{ font-size: 26px; font-weight: 800; color: {risk_color}; }}
    .risk-score-label {{ font-size: 10px; color: #64748b; text-transform: uppercase; letter-spacing: 1px; }}
    .risk-rating-label {{ font-size: 28px; font-weight: 700; color: {risk_color}; }}
    .risk-desc {{ color: #64748b; margin-top: 6px; }}

    /* Severity Summary Cards */
    .summary-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 16px; margin: 30px 0; }}
    .sev-card {{ background: white; border-radius: 12px; padding: 20px; text-align: center;
                  box-shadow: 0 1px 3px rgba(0,0,0,0.08); border-top: 4px solid; }}
    .sev-count {{ font-size: 36px; font-weight: 800; line-height: 1; }}
    .sev-label {{ font-size: 12px; text-transform: uppercase; letter-spacing: 1px; color: #64748b; margin-top: 6px; }}

    /* Section headers */
    h2 {{ font-size: 22px; font-weight: 700; color: #0f172a; margin: 40px 0 20px;
           padding-bottom: 12px; border-bottom: 2px solid #e2e8f0; }}
    h3 {{ font-size: 16px; font-weight: 600; color: #374151; margin: 20px 0 10px; }}

    /* Findings */
    .finding {{ background: white; border-radius: 12px; margin-bottom: 16px;
                 border: 1px solid #e2e8f0; overflow: hidden;
                 box-shadow: 0 1px 3px rgba(0,0,0,0.06); }}
    .finding-header {{ display: flex; align-items: center; padding: 16px 20px; gap: 14px; cursor: pointer; }}
    .finding-header:hover {{ background: #f8fafc; }}
    .badge {{ display: inline-flex; align-items: center; padding: 4px 12px; border-radius: 999px;
               font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px;
               color: white; white-space: nowrap; }}
    .finding-num {{ font-size: 13px; color: #94a3b8; font-weight: 600; min-width: 30px; }}
    .finding-title {{ font-size: 15px; font-weight: 600; color: #1e293b; flex: 1; }}
    .finding-meta {{ display: flex; gap: 10px; align-items: center; }}
    .finding-target {{ font-size: 11px; color: #64748b; background: #f1f5f9; 
                        padding: 3px 8px; border-radius: 4px; font-family: monospace; }}
    .cvss-badge {{ font-size: 11px; font-weight: 700; color: #374151; background: #f1f5f9;
                    padding: 3px 8px; border-radius: 4px; }}
    .finding-body {{ padding: 0 20px 20px; border-top: 1px solid #f1f5f9; }}
    .finding-body p {{ color: #475569; line-height: 1.6; margin: 12px 0 8px; font-size: 14px; }}
    .finding-body .label {{ font-size: 11px; font-weight: 700; text-transform: uppercase;
                             letter-spacing: 1px; color: #94a3b8; margin-top: 16px; }}
    .remediation {{ background: #f0fdf4; border-left: 3px solid #22c55e; border-radius: 0 8px 8px 0;
                     padding: 12px 16px; margin-top: 8px; font-size: 13px; color: #166534; line-height: 1.5; }}

    /* Info table */
    .info-table {{ width: 100%; border-collapse: collapse; background: white;
                    border-radius: 12px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
    .info-table td {{ padding: 12px 20px; border-bottom: 1px solid #f1f5f9; font-size: 14px; }}
    .info-table td:first-child {{ font-weight: 600; color: #374151; width: 200px; background: #f8fafc; }}
    .info-table tr:last-child td {{ border-bottom: none; }}

    /* Module tags */
    .module-tag {{ display: inline-block; background: #dbeafe; color: #1d4ed8; font-size: 10px;
                    font-weight: 600; padding: 2px 8px; border-radius: 4px; text-transform: uppercase;
                    letter-spacing: 0.5px; }}

    /* Footer */
    .footer {{ text-align: center; color: #94a3b8; font-size: 12px; margin-top: 60px;
                padding: 30px; border-top: 1px solid #e2e8f0; }}

    .errors-section {{ background: #fff7ed; border: 1px solid #fed7aa; border-radius: 8px;
                         padding: 16px; margin: 20px 0; }}
    .errors-section h3 {{ color: #c2410c; margin-bottom: 8px; }}
    .errors-section li {{ color: #9a3412; font-size: 13px; margin-left: 16px; }}

    @media print {{
      body {{ background: white; }}
      .cover {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
      .finding {{ break-inside: avoid; }}
    }}
  </style>
</head>
<body>

<!-- Cover -->
<div class="cover">
  <div class="cover-logo">🛡️ {self.company_name} — Confidential Security Report</div>
  <div class="cover-title">Cybersecurity Audit Report</div>
  <div class="cover-subtitle">{client.get('full_name', client.get('name', 'Client'))}</div>
  <div class="cover-meta">
    <div class="cover-meta-item">
      <div class="cover-meta-label">Audit Date</div>
      <div class="cover-meta-value">{audit_date}</div>
    </div>
    <div class="cover-meta-item">
      <div class="cover-meta-label">Targets Assessed</div>
      <div class="cover-meta-value">{', '.join(targets[:3])}{'...' if len(targets) > 3 else ''}</div>
    </div>
    <div class="cover-meta-item">
      <div class="cover-meta-label">Modules Run</div>
      <div class="cover-meta-value">{', '.join(m.capitalize() for m in modules_run)}</div>
    </div>
    <div class="cover-meta-item">
      <div class="cover-meta-label">Total Findings</div>
      <div class="cover-meta-value">{summary.get('total', 0)} Issues Identified</div>
    </div>
  </div>
</div>

<div class="container">

  <!-- Risk Score -->
  <div class="risk-widget">
    <div class="risk-score-circle">
      <div class="risk-score-inner">
        <div class="risk-score-num">{risk_score}</div>
        <div class="risk-score-label">/ 100</div>
      </div>
    </div>
    <div>
      <div class="risk-rating-label">{risk_label} Risk</div>
      <div class="risk-desc">Overall risk score based on identified vulnerabilities and their severity ratings.</div>
    </div>
  </div>

  <!-- Summary Cards -->
  <div class="summary-grid">
    <div class="sev-card" style="border-color: #dc2626;">
      <div class="sev-count" style="color:#dc2626;">{summary.get('critical', 0)}</div>
      <div class="sev-label">Critical</div>
    </div>
    <div class="sev-card" style="border-color: #ea580c;">
      <div class="sev-count" style="color:#ea580c;">{summary.get('high', 0)}</div>
      <div class="sev-label">High</div>
    </div>
    <div class="sev-card" style="border-color: #ca8a04;">
      <div class="sev-count" style="color:#ca8a04;">{summary.get('medium', 0)}</div>
      <div class="sev-label">Medium</div>
    </div>
    <div class="sev-card" style="border-color: #16a34a;">
      <div class="sev-count" style="color:#16a34a;">{summary.get('low', 0)}</div>
      <div class="sev-label">Low</div>
    </div>
    <div class="sev-card" style="border-color: #2563eb;">
      <div class="sev-count" style="color:#2563eb;">{summary.get('info', 0)}</div>
      <div class="sev-label">Info</div>
    </div>
  </div>

  <!-- Engagement Info -->
  <h2>📋 Engagement Details</h2>
  <table class="info-table">
    <tr><td>Client</td><td>{client.get('full_name', client.get('name', 'N/A'))}</td></tr>
    <tr><td>Client ID</td><td>{client.get('name', 'N/A')}</td></tr>
    <tr><td>Targets</td><td>{', '.join(targets)}</td></tr>
    <tr><td>Audit Started</td><td>{audit_start}</td></tr>
    <tr><td>Audit Completed</td><td>{audit_end}</td></tr>
    <tr><td>Duration</td><td>{duration}s ({duration//60}m {duration%60}s)</td></tr>
    <tr><td>Modules</td><td>{', '.join(m.capitalize() for m in modules_run)}</td></tr>
    <tr><td>Contact</td><td>{client.get('contact_email', 'N/A')}</td></tr>
    <tr><td>Report Generated By</td><td>{self.company_name}</td></tr>
  </table>

  {errors_html}

  <!-- Findings -->
  <h2>🔍 Vulnerability Findings ({len(all_issues)} Total)</h2>
  {issues_html if issues_html else '<p style="color:#64748b; padding: 20px;">No issues found during this audit.</p>'}

  <!-- Footer -->
  <div class="footer">
    <p><strong>{self.company_name}</strong> — Confidential Security Audit Report</p>
    <p style="margin-top:6px;">This report contains sensitive security information. Handle with care and distribute on a need-to-know basis only.</p>
    <p style="margin-top:6px;">Generated: {audit_date}</p>
  </div>

</div>
</body>
</html>"""

    def _render_issue(self, num, issue):
        severity = issue.get("severity", "info").lower()
        cfg = SEVERITY_CONFIG.get(severity, SEVERITY_CONFIG["info"])
        title = issue.get("title", "Untitled Finding")
        description = issue.get("description", "No description provided.")
        remediation = issue.get("remediation", "No remediation provided.")
        target = issue.get("target", "")
        cvss = issue.get("cvss", 0.0)
        module = issue.get("_module", issue.get("module", ""))
        category = issue.get("category", "")
        cve = issue.get("cve", "")

        cve_html = f'<span class="finding-target">📋 {cve}</span>' if cve else ""
        cat_html = f'<span class="finding-target">{category}</span>' if category else ""

        return f"""
    <div class="finding">
      <div class="finding-header">
        <span class="finding-num">#{num:03d}</span>
        <span class="badge" style="background:{cfg['badge']};">{cfg['icon']} {severity.upper()}</span>
        <span class="finding-title">{self._escape(title)}</span>
        <div class="finding-meta">
          {cve_html}
          <span class="module-tag">{module}</span>
          <span class="cvss-badge">CVSS {cvss:.1f}</span>
        </div>
      </div>
      <div class="finding-body">
        {f'<div style="margin-bottom:6px;">{cat_html}</div>' if category else ''}
        {'<div class="label">Target</div><div class="finding-target" style="display:inline-block;margin:4px 0;">' + self._escape(target) + '</div>' if target else ''}
        <div class="label">Description</div>
        <p>{self._escape(description)}</p>
        <div class="label">Remediation</div>
        <div class="remediation">✅ {self._escape(remediation)}</div>
      </div>
    </div>"""

    def _calculate_risk_score(self, summary):
        score = (
            summary.get("critical", 0) * 25 +
            summary.get("high", 0) * 15 +
            summary.get("medium", 0) * 5 +
            summary.get("low", 0) * 2
        )
        return min(score, 100)

    def _risk_rating(self, score):
        if score >= 75:
            return "#dc2626", "Critical"
        elif score >= 50:
            return "#ea580c", "High"
        elif score >= 25:
            return "#ca8a04", "Medium"
        elif score > 0:
            return "#16a34a", "Low"
        else:
            return "#2563eb", "Minimal"

    def _escape(self, text):
        return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
