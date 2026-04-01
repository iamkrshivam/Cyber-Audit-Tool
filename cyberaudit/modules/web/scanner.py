#!/usr/bin/env python3
"""
Web Application & API Security Scanner Module
Checks OWASP Top 10, HTTP headers, SSL/TLS, directory enumeration.
"""

import subprocess
import urllib.request
import urllib.error
import ssl
import socket
import re
import json
import shutil
from datetime import datetime
from pathlib import Path

from core.logger import get_logger


class WebScanner:
    MODULE_NAME = "web"

    SECURITY_HEADERS = {
        "Strict-Transport-Security": ("high", "HSTS not set - site vulnerable to SSL stripping attacks"),
        "Content-Security-Policy": ("high", "CSP missing - increases XSS risk"),
        "X-Frame-Options": ("medium", "Clickjacking protection missing"),
        "X-Content-Type-Options": ("medium", "MIME sniffing protection missing"),
        "Referrer-Policy": ("low", "Referrer-Policy not set"),
        "Permissions-Policy": ("low", "Permissions-Policy not set"),
        "X-XSS-Protection": ("low", "Legacy XSS protection header missing"),
    }

    DANGEROUS_HEADERS = {
        "Server": "Server header reveals software version",
        "X-Powered-By": "X-Powered-By reveals technology stack",
        "X-AspNet-Version": "ASP.NET version disclosed",
        "X-Generator": "CMS/framework disclosed via header",
    }

    def __init__(self, config, logger=None, scan_dir=None):
        self.config = config
        self.logger = logger or get_logger()
        self.scan_dir = Path(scan_dir) if scan_dir else Path(".")
        self.user_agent = config.get("scan", "user_agent", default="CyberAudit-Pro/1.0")

    def run(self, targets, client):
        findings = {
            "module": self.MODULE_NAME,
            "timestamp": datetime.now().isoformat(),
            "issues": [],
            "web_targets": [],
            "status": "complete"
        }

        # Filter and construct web targets
        web_targets = self._resolve_web_targets(targets)

        for url in web_targets:
            self.logger.info(f"Web scan: {url}")
            url_findings = self._scan_url(url)
            findings["web_targets"].append({"url": url, "findings": url_findings})
            findings["issues"].extend(url_findings.get("issues", []))

        return findings

    def _resolve_web_targets(self, targets):
        """Build list of http/https URLs from targets."""
        urls = []
        for t in targets:
            if t.startswith("http://") or t.startswith("https://"):
                urls.append(t)
            else:
                # Try both http and https
                for scheme in ["https", "http"]:
                    url = f"{scheme}://{t}"
                    try:
                        ctx = ssl.create_default_context()
                        ctx.check_hostname = False
                        ctx.verify_mode = ssl.CERT_NONE
                        req = urllib.request.Request(url, headers={"User-Agent": self.user_agent})
                        urllib.request.urlopen(req, timeout=5, context=ctx)
                        urls.append(url)
                        break
                    except Exception:
                        pass
        return urls or [f"https://{t}" for t in targets]

    def _scan_url(self, url):
        """Run all web checks on a URL."""
        result = {"url": url, "issues": []}

        # 1. HTTP headers check
        headers_data = self._fetch_headers(url)
        if headers_data:
            result["issues"].extend(self._check_security_headers(url, headers_data))
            result["issues"].extend(self._check_dangerous_headers(url, headers_data))
            result["issues"].extend(self._check_https_redirect(url, headers_data))

        # 2. SSL/TLS check
        if url.startswith("https://") or self._has_ssl(url):
            result["issues"].extend(self._check_ssl(url))

        # 3. Common sensitive paths
        result["issues"].extend(self._check_sensitive_paths(url))

        # 4. Run Nikto if available
        if shutil.which("nikto"):
            result["issues"].extend(self._run_nikto(url))

        # 5. Run sslscan if available
        if shutil.which("sslscan") and "https" in url:
            result["issues"].extend(self._run_sslscan(url))

        # 6. Cookie security
        if headers_data:
            result["issues"].extend(self._check_cookies(url, headers_data))

        return result

    def _fetch_headers(self, url):
        """Fetch HTTP response headers."""
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(
                url,
                headers={"User-Agent": self.user_agent}
            )
            response = urllib.request.urlopen(req, timeout=10, context=ctx)
            return dict(response.headers)
        except Exception as e:
            self.logger.warning(f"Could not fetch headers for {url}: {e}")
            return {}

    def _check_security_headers(self, url, headers):
        """Check for missing security headers."""
        issues = []
        headers_lower = {k.lower(): v for k, v in headers.items()}

        for header, (severity, desc) in self.SECURITY_HEADERS.items():
            if header.lower() not in headers_lower:
                issues.append({
                    "severity": severity,
                    "title": f"Missing Security Header: {header}",
                    "description": f"{url} is missing the '{header}' HTTP response header. {desc}",
                    "target": url,
                    "remediation": self._header_remediation(header),
                    "cvss": {"high": 7.0, "medium": 5.0, "low": 2.5}.get(severity, 0),
                    "module": "web",
                    "category": "OWASP A05: Security Misconfiguration",
                })

        # Check HSTS max-age if present
        hsts = headers_lower.get("strict-transport-security", "")
        if hsts and "max-age" in hsts:
            try:
                max_age = int(re.search(r"max-age=(\d+)", hsts).group(1))
                if max_age < 31536000:
                    issues.append({
                        "severity": "low",
                        "title": "HSTS max-age Too Short",
                        "description": f"HSTS max-age is {max_age}s. Recommended minimum is 31536000 (1 year).",
                        "target": url,
                        "remediation": "Set HSTS max-age to at least 31536000 seconds.",
                        "cvss": 2.5,
                        "module": "web",
                    })
            except Exception:
                pass

        return issues

    def _check_dangerous_headers(self, url, headers):
        """Check for headers that leak version/technology info."""
        issues = []
        for header, desc in self.DANGEROUS_HEADERS.items():
            if header in headers:
                issues.append({
                    "severity": "low",
                    "title": f"Information Disclosure via Header: {header}",
                    "description": f"{url} exposes '{header}: {headers[header]}'. {desc}",
                    "target": url,
                    "remediation": f"Remove or obscure the '{header}' response header in your web server config.",
                    "cvss": 2.5,
                    "module": "web",
                    "category": "OWASP A01: Broken Access Control / Info Disclosure",
                })
        return issues

    def _check_https_redirect(self, url, headers):
        """Check if HTTP redirects to HTTPS."""
        issues = []
        if url.startswith("http://"):
            location = headers.get("Location", "")
            if not location.startswith("https://"):
                issues.append({
                    "severity": "high",
                    "title": "No HTTPS Redirect",
                    "description": f"{url} does not redirect HTTP traffic to HTTPS. Data in transit is unencrypted.",
                    "target": url,
                    "remediation": "Configure your web server to redirect all HTTP traffic to HTTPS (301 redirect).",
                    "cvss": 7.0,
                    "module": "web",
                    "category": "OWASP A02: Cryptographic Failures",
                })
        return issues

    def _check_ssl(self, url):
        """Check SSL/TLS configuration."""
        issues = []
        hostname = url.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        port = 443

        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as s:
                s.settimeout(10)
                s.connect((hostname, port))
                cert = s.getpeercert()
                cipher = s.cipher()
                version = s.version()

                # Check cert expiry
                import datetime as dt
                expire_str = cert.get("notAfter", "")
                if expire_str:
                    expire = dt.datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z")
                    days_left = (expire - dt.datetime.utcnow()).days
                    if days_left < 30:
                        sev = "critical" if days_left < 7 else "high"
                        issues.append({
                            "severity": sev,
                            "title": f"SSL Certificate Expiring Soon ({days_left} days)",
                            "description": f"The SSL certificate for {hostname} expires in {days_left} days ({expire_str}).",
                            "target": url,
                            "remediation": "Renew the SSL certificate immediately. Consider using Let's Encrypt with auto-renewal.",
                            "cvss": 8.0 if days_left < 7 else 6.5,
                            "module": "web",
                        })

                # Check protocol version
                if version in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
                    issues.append({
                        "severity": "high",
                        "title": f"Weak TLS Protocol: {version}",
                        "description": f"{hostname} supports {version} which is deprecated and has known vulnerabilities.",
                        "target": url,
                        "remediation": "Disable TLS 1.0 and 1.1. Only allow TLS 1.2 and TLS 1.3.",
                        "cvss": 7.5,
                        "module": "web",
                        "category": "OWASP A02: Cryptographic Failures",
                    })

                # Weak cipher check
                if cipher and any(w in str(cipher[0]).upper() for w in ["RC4", "DES", "NULL", "EXPORT", "MD5"]):
                    issues.append({
                        "severity": "high",
                        "title": f"Weak Cipher Suite: {cipher[0]}",
                        "description": f"{hostname} uses weak cipher suite: {cipher[0]}",
                        "target": url,
                        "remediation": "Configure strong cipher suites only. Use Mozilla's SSL Configuration Generator.",
                        "cvss": 7.0,
                        "module": "web",
                    })

        except ssl.SSLCertVerificationError:
            issues.append({
                "severity": "high",
                "title": "Invalid or Self-Signed SSL Certificate",
                "description": f"{hostname} has an invalid or self-signed SSL certificate. Browsers will show security warnings.",
                "target": url,
                "remediation": "Install a valid SSL certificate from a trusted Certificate Authority (e.g., Let's Encrypt).",
                "cvss": 7.0,
                "module": "web",
            })
        except Exception as e:
            self.logger.debug(f"SSL check error for {hostname}: {e}")

        return issues

    def _check_sensitive_paths(self, url):
        """Check for exposed sensitive files/directories."""
        issues = []
        sensitive_paths = [
            ("/.git/HEAD", "critical", "Git repository exposed - source code may be accessible"),
            ("/.env", "critical", ".env file exposed - may contain credentials and API keys"),
            ("/wp-admin/", "medium", "WordPress admin panel exposed"),
            ("/admin/", "medium", "Admin panel path exposed"),
            ("/phpmyadmin/", "high", "phpMyAdmin exposed to public"),
            ("/backup/", "high", "Backup directory may be publicly accessible"),
            ("/.htaccess", "medium", "Apache config file accessible"),
            ("/config.php", "high", "Configuration file may be publicly accessible"),
            ("/server-status", "medium", "Apache server-status exposed"),
            ("/robots.txt", "info", "robots.txt can reveal hidden paths"),
            ("/.DS_Store", "low", "macOS DS_Store file leaks directory structure"),
            ("/crossdomain.xml", "low", "Flash cross-domain policy file present"),
            ("/api/swagger.json", "medium", "Swagger/OpenAPI spec exposed publicly"),
            ("/api/v1/", "info", "API endpoint discovered"),
        ]

        base_url = url.rstrip("/")
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path, severity, desc in sensitive_paths:
            try:
                req = urllib.request.Request(
                    f"{base_url}{path}",
                    headers={"User-Agent": self.user_agent}
                )
                resp = urllib.request.urlopen(req, timeout=5, context=ctx)
                status = resp.getcode()
                if status in (200, 403):
                    issues.append({
                        "severity": severity,
                        "title": f"Sensitive Path Accessible: {path}",
                        "description": f"{base_url}{path} returned HTTP {status}. {desc}",
                        "target": url,
                        "path": path,
                        "status_code": status,
                        "remediation": f"Restrict access to '{path}' via web server config or .htaccess rules.",
                        "cvss": {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}.get(severity, 0),
                        "module": "web",
                        "category": "OWASP A01: Broken Access Control",
                    })
            except urllib.error.HTTPError as e:
                if e.code == 403:
                    # 403 on .git is still a finding (server knows it's there)
                    if ".git" in path:
                        issues.append({
                            "severity": "medium",
                            "title": f"Potential Git Exposure (403): {path}",
                            "description": f"{base_url}{path} returned 403. The .git directory may exist but be access-restricted.",
                            "target": url,
                            "remediation": "Remove the .git directory from web root entirely.",
                            "cvss": 5.0,
                            "module": "web",
                        })
            except Exception:
                pass

        return issues

    def _check_cookies(self, url, headers):
        """Check cookie security flags."""
        issues = []
        set_cookie = headers.get("Set-Cookie", "")
        if not set_cookie:
            return issues

        if "Secure" not in set_cookie and url.startswith("https"):
            issues.append({
                "severity": "medium",
                "title": "Cookie Missing Secure Flag",
                "description": f"A cookie at {url} is missing the 'Secure' flag. It may be transmitted over HTTP.",
                "target": url,
                "remediation": "Set the 'Secure' flag on all cookies to ensure they are only sent over HTTPS.",
                "cvss": 5.0,
                "module": "web",
                "category": "OWASP A05: Security Misconfiguration",
            })

        if "HttpOnly" not in set_cookie:
            issues.append({
                "severity": "medium",
                "title": "Cookie Missing HttpOnly Flag",
                "description": f"A cookie at {url} is missing the 'HttpOnly' flag, making it accessible to JavaScript (XSS risk).",
                "target": url,
                "remediation": "Set the 'HttpOnly' flag on session cookies to prevent JavaScript access.",
                "cvss": 5.0,
                "module": "web",
                "category": "OWASP A03: Injection / XSS",
            })

        if "SameSite" not in set_cookie:
            issues.append({
                "severity": "low",
                "title": "Cookie Missing SameSite Attribute",
                "description": f"Cookie at {url} missing 'SameSite' attribute, potentially enabling CSRF attacks.",
                "target": url,
                "remediation": "Set 'SameSite=Strict' or 'SameSite=Lax' on cookies to prevent CSRF.",
                "cvss": 4.3,
                "module": "web",
            })

        return issues

    def _run_nikto(self, url):
        """Run Nikto web scanner."""
        issues = []
        output_file = self.scan_dir / f"nikto_{url.replace('://', '_').replace('/', '_')[:50]}.txt"
        try:
            proc = subprocess.run(
                ["nikto", "-h", url, "-o", str(output_file), "-Format", "txt", "-nointeractive"],
                capture_output=True, text=True, timeout=180
            )
            output = proc.stdout + (open(output_file).read() if output_file.exists() else "")

            for line in output.splitlines():
                if "+ " in line and any(kw in line.lower() for kw in ["vuln", "outdated", "dangerous", "osvdb", "cve"]):
                    issues.append({
                        "severity": "medium",
                        "title": f"Nikto Finding",
                        "description": line.strip(),
                        "target": url,
                        "remediation": "Review the Nikto finding and apply appropriate remediation.",
                        "cvss": 5.0,
                        "module": "web",
                        "category": "OWASP - Web Vulnerability",
                    })
        except subprocess.TimeoutExpired:
            self.logger.warning("Nikto scan timed out")
        except Exception as e:
            self.logger.debug(f"Nikto error: {e}")

        return issues[:10]  # Limit to 10 nikto findings

    def _run_sslscan(self, url):
        """Run sslscan for detailed TLS analysis."""
        issues = []
        hostname = url.replace("https://", "").split("/")[0]
        try:
            proc = subprocess.run(
                ["sslscan", "--no-colour", hostname],
                capture_output=True, text=True, timeout=60
            )
            output = proc.stdout

            if "SSLv2" in output and "enabled" in output.lower():
                issues.append({
                    "severity": "critical",
                    "title": "SSLv2 Enabled",
                    "description": f"SSLv2 is enabled on {hostname}. This protocol is completely broken.",
                    "target": url,
                    "remediation": "Disable SSLv2 immediately.",
                    "cvss": 9.8,
                    "module": "web",
                })

            if "POODLE" in output or "SSLv3" in output.lower():
                issues.append({
                    "severity": "high",
                    "title": "SSLv3 / POODLE Vulnerability",
                    "description": f"{hostname} may be vulnerable to POODLE attack via SSLv3.",
                    "target": url,
                    "remediation": "Disable SSLv3.",
                    "cvss": 7.5,
                    "module": "web",
                })

            if "Heartbleed" in output:
                issues.append({
                    "severity": "critical",
                    "title": "Heartbleed (CVE-2014-0160) Detected",
                    "description": f"{hostname} is vulnerable to Heartbleed.",
                    "target": url,
                    "remediation": "Upgrade OpenSSL immediately and rotate all certificates and private keys.",
                    "cvss": 9.8,
                    "module": "web",
                })

        except Exception as e:
            self.logger.debug(f"sslscan error: {e}")

        return issues

    def _has_ssl(self, url):
        """Check if a host responds on port 443."""
        hostname = url.replace("https://", "").replace("http://", "").split("/")[0]
        try:
            sock = socket.socket()
            sock.settimeout(3)
            sock.connect((hostname, 443))
            sock.close()
            return True
        except Exception:
            return False

    def _header_remediation(self, header):
        remediations = {
            "Strict-Transport-Security": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            "Content-Security-Policy": "Implement a CSP policy. Start with: Content-Security-Policy: default-src 'self'",
            "X-Frame-Options": "Add: X-Frame-Options: DENY or SAMEORIGIN",
            "X-Content-Type-Options": "Add: X-Content-Type-Options: nosniff",
            "Referrer-Policy": "Add: Referrer-Policy: strict-origin-when-cross-origin",
            "Permissions-Policy": "Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
            "X-XSS-Protection": "Add: X-XSS-Protection: 1; mode=block (legacy support)",
        }
        return remediations.get(header, f"Add the '{header}' HTTP response header to your web server configuration.")
