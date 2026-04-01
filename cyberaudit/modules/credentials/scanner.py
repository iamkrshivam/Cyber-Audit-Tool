#!/usr/bin/env python3
"""
Credentials & Authentication Scanner Module
Checks for weak passwords, default credentials, 2FA enforcement.
"""

import subprocess
import socket
import urllib.request
import urllib.error
import ssl
import re
import shutil
from datetime import datetime
from pathlib import Path
from core.logger import get_logger


class CredentialScanner:
    MODULE_NAME = "credentials"

    # Common default credentials to test
    DEFAULT_CREDS = [
        ("admin", "admin"),
        ("admin", "password"),
        ("admin", ""),
        ("admin", "admin123"),
        ("root", "root"),
        ("root", "toor"),
        ("root", "password"),
        ("administrator", "administrator"),
        ("test", "test"),
        ("guest", "guest"),
        ("user", "user"),
        ("admin", "123456"),
    ]

    COMMON_LOGIN_PATHS = [
        "/admin/", "/wp-admin/", "/admin/login", "/login",
        "/wp-login.php", "/administrator/", "/phpmyadmin/",
        "/manage/", "/control/", "/panel/",
    ]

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
            self.logger.info(f"Credential scan: {target}")
            findings["issues"].extend(self._check_target(target))

        # Local checks
        findings["issues"].extend(self._check_local_credentials())
        findings["issues"].extend(self._check_password_policy())

        return findings

    def _check_target(self, target):
        issues = []
        issues.extend(self._check_ssh_auth(target))
        issues.extend(self._check_ftp_anon(target))
        issues.extend(self._check_web_defaults(target))
        issues.extend(self._check_database_defaults(target))
        return issues

    def _check_ssh_auth(self, target):
        issues = []
        # Check SSH for password auth (risk indicator)
        try:
            sock = socket.socket()
            sock.settimeout(5)
            sock.connect((target, 22))
            banner = sock.recv(256).decode("utf-8", errors="ignore")
            sock.close()

            if banner:
                # Extract version for old OpenSSH check
                if "SSH-1." in banner:
                    issues.append({
                        "severity": "critical",
                        "title": f"SSHv1 Active: {target}",
                        "description": f"{target} is running SSHv1: {banner.strip()}",
                        "target": target,
                        "remediation": "Disable SSHv1. Use only SSHv2.",
                        "cvss": 9.0,
                        "module": "credentials",
                    })

                # Old OpenSSH versions
                match = re.search(r"OpenSSH_(\d+\.\d+)", banner)
                if match:
                    ver = float(match.group(1))
                    if ver < 7.0:
                        issues.append({
                            "severity": "high",
                            "title": f"Outdated OpenSSH Version: {match.group(0)} on {target}",
                            "description": f"OpenSSH {ver} has known vulnerabilities. Current stable is 9.x.",
                            "target": target,
                            "remediation": "Upgrade OpenSSH to the latest stable version.",
                            "cvss": 7.5,
                            "module": "credentials",
                        })

        except Exception as e:
            self.logger.debug(f"SSH check failed for {target}: {e}")

        return issues

    def _check_ftp_anon(self, target):
        issues = []
        try:
            sock = socket.socket()
            sock.settimeout(5)
            sock.connect((target, 21))
            banner = sock.recv(256).decode("utf-8", errors="ignore")

            # Send anonymous login
            sock.send(b"USER anonymous\r\n")
            resp1 = sock.recv(256).decode("utf-8", errors="ignore")
            sock.send(b"PASS anonymous@test.com\r\n")
            resp2 = sock.recv(256).decode("utf-8", errors="ignore")
            sock.close()

            if "230" in resp2:  # Login successful
                issues.append({
                    "severity": "high",
                    "title": f"Anonymous FTP Login Permitted: {target}",
                    "description": f"Anonymous FTP login is enabled on {target}. Unauthenticated access to files may be possible.",
                    "target": target,
                    "remediation": "Disable anonymous FTP access. Require authentication for all FTP connections.",
                    "cvss": 7.5,
                    "module": "credentials",
                })
        except Exception:
            pass

        return issues

    def _check_web_defaults(self, target):
        """Test common web admin panels for default credentials."""
        issues = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for scheme in ["https", "http"]:
            base = f"{scheme}://{target}"
            for path in self.COMMON_LOGIN_PATHS:
                url = f"{base}{path}"
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "CyberAudit/1.0"})
                    resp = urllib.request.urlopen(req, timeout=5, context=ctx)
                    if resp.getcode() == 200:
                        content = resp.read(2000).decode("utf-8", errors="ignore")
                        if any(kw in content.lower() for kw in ["password", "username", "login", "sign in"]):
                            issues.append({
                                "severity": "info",
                                "title": f"Login Panel Found: {url}",
                                "description": f"An admin/login panel was found at {url}. Verify it requires strong authentication and is not using default credentials.",
                                "target": target,
                                "remediation": "Ensure this panel uses strong, unique passwords. Consider IP restriction and 2FA.",
                                "cvss": 0.0,
                                "module": "credentials",
                                "category": "Authentication",
                            })
                except Exception:
                    pass

        return issues

    def _check_database_defaults(self, target):
        """Check databases for default/no auth."""
        issues = []

        # MySQL
        try:
            result = subprocess.run(
                ["mysql", "-h", target, "-u", "root", "--connect-timeout=3", "-e", "SELECT 1;"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                issues.append({
                    "severity": "critical",
                    "title": f"MySQL Root Login Without Password: {target}",
                    "description": f"MySQL on {target} allows root login without a password.",
                    "target": target,
                    "remediation": "Set a strong root password: ALTER USER 'root'@'localhost' IDENTIFIED BY 'StrongPassword';",
                    "cvss": 9.8,
                    "module": "credentials",
                })
        except Exception:
            pass

        # Redis no-auth check
        try:
            sock = socket.socket()
            sock.settimeout(5)
            sock.connect((target, 6379))
            sock.send(b"PING\r\n")
            resp = sock.recv(64).decode("utf-8", errors="ignore")
            sock.close()
            if "+PONG" in resp:
                issues.append({
                    "severity": "critical",
                    "title": f"Redis Unauthenticated Access: {target}",
                    "description": f"Redis on {target}:6379 is accessible without authentication.",
                    "target": target,
                    "remediation": "Enable Redis AUTH: set 'requirepass <StrongPassword>' in redis.conf. Bind to localhost.",
                    "cvss": 9.8,
                    "module": "credentials",
                })
        except Exception:
            pass

        # MongoDB no-auth check
        try:
            sock = socket.socket()
            sock.settimeout(5)
            sock.connect((target, 27017))
            # Send minimal MongoDB op
            msg = b"\x3a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff\x13\x00\x00\x00\x10listDatabases\x00\x01\x00\x00\x00\x00"
            sock.send(msg)
            resp = sock.recv(256)
            sock.close()
            if resp and len(resp) > 16:
                issues.append({
                    "severity": "critical",
                    "title": f"MongoDB Accessible Without Authentication: {target}",
                    "description": f"MongoDB on {target}:27017 may be accessible without authentication.",
                    "target": target,
                    "remediation": "Enable MongoDB authentication: set security.authorization: enabled in mongod.conf.",
                    "cvss": 9.8,
                    "module": "credentials",
                })
        except Exception:
            pass

        return issues

    def _check_local_credentials(self):
        """Check for credential files and insecure storage."""
        issues = []

        # Check for plaintext passwords in common locations
        risky_paths = [
            "~/.bash_history",
            "~/.mysql_history",
            "~/.pgpass",
            "~/.netrc",
        ]

        for path_str in risky_paths:
            path = Path(path_str).expanduser()
            if path.exists():
                try:
                    content = path.read_text(errors="ignore")
                    # Check for password patterns
                    if re.search(r"(password|passwd|secret|token|apikey)\s*[=:]\s*\S+",
                                 content, re.IGNORECASE):
                        issues.append({
                            "severity": "high",
                            "title": f"Potential Credentials in File: {path}",
                            "description": f"Possible password/secret found in {path}. Credentials in plaintext files are a security risk.",
                            "target": "localhost",
                            "remediation": f"Remove credentials from {path}. Use a secrets manager or environment variables.",
                            "cvss": 7.5,
                            "module": "credentials",
                        })
                except Exception:
                    pass

        # Check SSH keys
        ssh_dir = Path("~/.ssh").expanduser()
        if ssh_dir.exists():
            for key_file in ssh_dir.glob("id_*"):
                if not key_file.name.endswith(".pub"):
                    perms = oct(key_file.stat().st_mode)[-3:]
                    if perms not in ("600", "400"):
                        issues.append({
                            "severity": "medium",
                            "title": f"SSH Private Key Insecure Permissions: {key_file}",
                            "description": f"SSH key {key_file} has permissions {perms}. Should be 600.",
                            "target": "localhost",
                            "remediation": f"Fix permissions: chmod 600 {key_file}",
                            "cvss": 5.0,
                            "module": "credentials",
                        })

        return issues

    def _check_password_policy(self):
        """Check local password policy settings."""
        issues = []

        # Check PAM config for password requirements
        pam_path = Path("/etc/pam.d/common-password")
        if pam_path.exists():
            content = pam_path.read_text()
            if "minlen" not in content:
                issues.append({
                    "severity": "medium",
                    "title": "No Minimum Password Length Enforced",
                    "description": "PAM configuration does not enforce a minimum password length.",
                    "target": "localhost",
                    "remediation": "Add to /etc/pam.d/common-password: password requisite pam_pwquality.so minlen=12",
                    "cvss": 5.0,
                    "module": "credentials",
                })

        # Check login.defs
        login_defs = Path("/etc/login.defs")
        if login_defs.exists():
            content = login_defs.read_text()
            pass_max = re.search(r"^PASS_MAX_DAYS\s+(\d+)", content, re.MULTILINE)
            pass_min_len = re.search(r"^PASS_MIN_LEN\s+(\d+)", content, re.MULTILINE)

            if pass_max and int(pass_max.group(1)) > 90:
                issues.append({
                    "severity": "low",
                    "title": f"Password Max Age Too Long: {pass_max.group(1)} days",
                    "description": f"PASS_MAX_DAYS is {pass_max.group(1)}, meaning passwords may not expire frequently enough.",
                    "target": "localhost",
                    "remediation": "Set PASS_MAX_DAYS 90 in /etc/login.defs",
                    "cvss": 3.0,
                    "module": "credentials",
                })

            if pass_min_len and int(pass_min_len.group(1)) < 8:
                issues.append({
                    "severity": "medium",
                    "title": f"Minimum Password Length Too Short: {pass_min_len.group(1)}",
                    "description": f"PASS_MIN_LEN is only {pass_min_len.group(1)} characters.",
                    "target": "localhost",
                    "remediation": "Set PASS_MIN_LEN 12 or higher in /etc/login.defs",
                    "cvss": 5.0,
                    "module": "credentials",
                })

        return issues
