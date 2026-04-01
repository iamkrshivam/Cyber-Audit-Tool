#!/usr/bin/env python3
"""Report management and email delivery."""

import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email.mime.text import MIMEText
from email import encoders
from pathlib import Path
from core.logger import get_logger


class ReportManager:
    def __init__(self, config):
        self.config = config
        self.logger = get_logger()

    def list_all_reports(self):
        """List all reports across all clients."""
        clients_dir = self.config.clients_dir
        reports = {}
        for client_dir in sorted(clients_dir.iterdir()):
            if client_dir.is_dir():
                report_dir = client_dir / "reports"
                if report_dir.exists():
                    files = sorted(report_dir.glob("audit_*.*"), reverse=True)
                    if files:
                        reports[client_dir.name] = [f.name for f in files[:5]]
        return reports

    def get_latest_report(self, client_name, fmt="html"):
        """Get path to the latest report for a client."""
        report_dir = self.config.clients_dir / client_name / "reports"
        if not report_dir.exists():
            return None
        files = sorted(report_dir.glob(f"audit_*.{fmt}"), reverse=True)
        return files[0] if files else None


def send_report_email(config, client, report_path, recipient_email):
    """Send audit report via email."""
    logger = get_logger()

    if not config.get("email", "enabled"):
        logger.warning("Email not enabled in config")
        return False

    smtp_host = config.get("email", "smtp_host")
    smtp_port = config.get("email", "smtp_port", default=587)
    smtp_user = config.get("email", "smtp_user")
    smtp_pass = config.get("email", "smtp_password")
    from_addr = config.get("email", "from_address") or smtp_user

    try:
        msg = MIMEMultipart()
        msg["Subject"] = f"Security Audit Report — {client.get('full_name', client.get('name'))}"
        msg["From"] = from_addr
        msg["To"] = recipient_email

        body = f"""
Dear {client.get('full_name', 'Client')},

Please find attached the security audit report for your systems.

This report contains the findings from our recent assessment, including:
- Identified vulnerabilities with severity ratings
- Actionable remediation recommendations
- Technical details for each finding

Please review this report carefully and prioritize remediation based on severity.

Best regards,
{config.get('reporting', 'company_name', default='CyberAudit Pro')}

---
CONFIDENTIAL: This report contains sensitive security information.
        """
        msg.attach(MIMEText(body, "plain"))

        # Attach report
        with open(report_path, "rb") as f:
            attachment = MIMEBase("application", "octet-stream")
            attachment.set_payload(f.read())
            encoders.encode_base64(attachment)
            attachment.add_header("Content-Disposition", f"attachment; filename={Path(report_path).name}")
            msg.attach(attachment)

        context = ssl.create_default_context()
        with smtplib.SMTP(smtp_host, smtp_port) as server:
            server.starttls(context=context)
            server.login(smtp_user, smtp_pass)
            server.sendmail(from_addr, recipient_email, msg.as_string())

        logger.info(f"Report emailed to {recipient_email}")
        return True

    except Exception as e:
        logger.error(f"Email failed: {e}")
        return False
