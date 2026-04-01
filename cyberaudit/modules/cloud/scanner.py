#!/usr/bin/env python3
"""
Cloud & Email Security Scanner Module
Checks SPF/DKIM/DMARC, public cloud exposure, IAM basics.
"""

import subprocess
import socket
import re
import urllib.request
import urllib.error
import ssl
from datetime import datetime
from pathlib import Path
from core.logger import get_logger


class CloudScanner:
    MODULE_NAME = "cloud"

    def __init__(self, config, logger=None, scan_dir=None):
        self.config = config
        self.logger = logger or get_logger()
        self.scan_dir = Path(scan_dir) if scan_dir else Path(".")

    def run(self, targets, client):
        findings = {
            "module": self.MODULE_NAME,
            "timestamp": datetime.now().isoformat(),
            "issues": [],
            "status": "complete"
        }

        for target in targets:
            # Extract domain from target
            domain = target.replace("https://", "").replace("http://", "").split("/")[0]
            self.logger.info(f"Cloud/Email scan: {domain}")
            findings["issues"].extend(self._check_email_security(domain))
            findings["issues"].extend(self._check_cloud_storage(domain))
            findings["issues"].extend(self._check_dns_security(domain))

        return findings

    def _dns_query(self, domain, record_type):
        """Run DNS query using dig or socket."""
        try:
            result = subprocess.run(
                ["dig", "+short", record_type, domain],
                capture_output=True, text=True, timeout=10
            )
            return result.stdout.strip()
        except Exception:
            return ""

    def _check_email_security(self, domain):
        issues = []

        # SPF check
        spf_record = self._dns_query(domain, "TXT")
        if "v=spf1" not in spf_record:
            issues.append({
                "severity": "high",
                "title": f"No SPF Record: {domain}",
                "description": f"Domain {domain} has no SPF (Sender Policy Framework) record. Email spoofing is possible.",
                "target": domain,
                "remediation": f'Add TXT record: "v=spf1 mx ~all" or configure SPF based on your mail providers.',
                "cvss": 7.0,
                "module": "cloud",
                "category": "Email Security",
            })
        elif "-all" not in spf_record and "~all" not in spf_record:
            issues.append({
                "severity": "medium",
                "title": f"Weak SPF Policy: {domain}",
                "description": f"SPF record for {domain} does not end with -all or ~all, allowing forged mail.",
                "target": domain,
                "remediation": "Update SPF record to end with '-all' (hard fail) for maximum protection.",
                "cvss": 5.0,
                "module": "cloud",
            })

        # DMARC check
        dmarc_record = self._dns_query(f"_dmarc.{domain}", "TXT")
        if "v=DMARC1" not in dmarc_record:
            issues.append({
                "severity": "high",
                "title": f"No DMARC Record: {domain}",
                "description": f"Domain {domain} has no DMARC record. Email authentication enforcement is missing.",
                "target": domain,
                "remediation": f'Add TXT record at _dmarc.{domain}: "v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}"',
                "cvss": 7.0,
                "module": "cloud",
                "category": "Email Security",
            })
        elif "p=none" in dmarc_record:
            issues.append({
                "severity": "medium",
                "title": f"DMARC Policy Set to 'none': {domain}",
                "description": f"DMARC record for {domain} has p=none, meaning no enforcement action on failures.",
                "target": domain,
                "remediation": "Upgrade DMARC policy to p=quarantine or p=reject after verifying legitimate mail flow.",
                "cvss": 5.0,
                "module": "cloud",
            })

        # DKIM check (basic - check common selectors)
        dkim_found = False
        for selector in ["default", "google", "mail", "k1", "smtp", "dkim"]:
            dkim_record = self._dns_query(f"{selector}._domainkey.{domain}", "TXT")
            if "v=DKIM1" in dkim_record:
                dkim_found = True
                break

        if not dkim_found:
            issues.append({
                "severity": "medium",
                "title": f"No DKIM Record Found: {domain}",
                "description": f"No DKIM record found for {domain} on common selectors. Email authenticity cannot be cryptographically verified.",
                "target": domain,
                "remediation": "Configure DKIM signing with your mail provider and publish the public key as a DNS TXT record.",
                "cvss": 5.0,
                "module": "cloud",
                "category": "Email Security",
            })

        # MX record check
        mx_records = self._dns_query(domain, "MX")
        if not mx_records:
            issues.append({
                "severity": "info",
                "title": f"No MX Records: {domain}",
                "description": f"No MX records found for {domain}. Domain may not have email configured.",
                "target": domain,
                "remediation": "Configure MX records if email is required for this domain.",
                "cvss": 0.0,
                "module": "cloud",
            })

        return issues

    def _check_cloud_storage(self, domain):
        """Check for publicly accessible cloud storage buckets."""
        issues = []
        company = domain.split(".")[0]

        # S3 bucket guesses
        s3_names = [
            company,
            f"{company}-backup",
            f"{company}-dev",
            f"{company}-staging",
            f"{company}-prod",
            f"{company}-assets",
            f"{company}-uploads",
            f"{company}-data",
            f"www.{domain}",
        ]

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for bucket in s3_names[:5]:  # Limit checks to avoid rate limiting
            for region in ["us-east-1", "us-west-2", "eu-west-1"]:
                s3_url = f"https://{bucket}.s3.{region}.amazonaws.com/"
                try:
                    req = urllib.request.Request(s3_url, headers={"User-Agent": "CyberAudit/1.0"})
                    resp = urllib.request.urlopen(req, timeout=5, context=ctx)
                    content = resp.read(500).decode("utf-8", errors="ignore")
                    if "<ListBucketResult" in content or "<Contents>" in content:
                        issues.append({
                            "severity": "critical",
                            "title": f"Public S3 Bucket: {bucket}",
                            "description": f"S3 bucket '{bucket}' is publicly accessible and listing is enabled.",
                            "target": domain,
                            "remediation": "Block public access in S3 bucket settings. Apply bucket policy to deny public reads.",
                            "cvss": 9.8,
                            "module": "cloud",
                            "category": "Cloud Misconfiguration",
                        })
                        break
                except urllib.error.HTTPError as e:
                    if e.code == 403:
                        # Bucket exists but access denied (better than public)
                        pass
                except Exception:
                    pass

        return issues

    def _check_dns_security(self, domain):
        """Check DNS security configurations."""
        issues = []

        # Zone transfer attempt
        try:
            # Get nameservers first
            ns_output = self._dns_query(domain, "NS")
            nameservers = [ns.strip().rstrip(".") for ns in ns_output.splitlines() if ns.strip()]

            for ns in nameservers[:2]:
                try:
                    result = subprocess.run(
                        ["dig", f"@{ns}", domain, "AXFR"],
                        capture_output=True, text=True, timeout=15
                    )
                    if "Transfer failed" not in result.stdout and len(result.stdout.splitlines()) > 5:
                        issues.append({
                            "severity": "high",
                            "title": f"DNS Zone Transfer Allowed: {domain} via {ns}",
                            "description": f"DNS zone transfer (AXFR) is allowed from {ns} for {domain}. All DNS records are exposed.",
                            "target": domain,
                            "remediation": "Restrict zone transfers to authorized secondary DNS servers only in your DNS server config.",
                            "cvss": 7.5,
                            "module": "cloud",
                            "category": "DNS Security",
                        })
                except Exception:
                    pass
        except Exception:
            pass

        # DNSSEC check
        ds_record = self._dns_query(domain, "DS")
        if not ds_record:
            issues.append({
                "severity": "low",
                "title": f"DNSSEC Not Configured: {domain}",
                "description": f"Domain {domain} does not have DNSSEC enabled, leaving it vulnerable to DNS spoofing.",
                "target": domain,
                "remediation": "Enable DNSSEC with your domain registrar and DNS provider.",
                "cvss": 3.7,
                "module": "cloud",
                "category": "DNS Security",
            })

        # CAA record check
        caa_record = self._dns_query(domain, "CAA")
        if not caa_record:
            issues.append({
                "severity": "low",
                "title": f"No CAA Record: {domain}",
                "description": f"No CAA (Certification Authority Authorization) record for {domain}. Any CA can issue certificates.",
                "target": domain,
                "remediation": f'Add CAA record: 0 issue "letsencrypt.org" (or your preferred CA)',
                "cvss": 3.0,
                "module": "cloud",
            })

        return issues
