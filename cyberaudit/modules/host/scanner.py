#!/usr/bin/env python3
"""
Host & System Security Scanner Module
Checks OS hardening, users, patch status, malware indicators.
"""

import subprocess
import platform
import os
import re
from datetime import datetime
from pathlib import Path

from core.logger import get_logger


class HostScanner:
    MODULE_NAME = "host"

    def __init__(self, config, logger=None, scan_dir=None):
        self.config = config
        self.logger = logger or get_logger()
        self.scan_dir = Path(scan_dir) if scan_dir else Path(".")
        self._is_local = True  # Assume local for now; extend with SSH for remote

    def run(self, targets, client):
        findings = {
            "module": self.MODULE_NAME,
            "timestamp": datetime.now().isoformat(),
            "issues": [],
            "host_info": {},
            "status": "complete"
        }

        # Local host checks
        if self._is_local:
            local_findings = self._scan_local_host()
            findings["host_info"]["localhost"] = local_findings
            findings["issues"].extend(local_findings.get("issues", []))

        # Remote host checks (via nmap scripts)
        for target in targets:
            if target not in ("localhost", "127.0.0.1"):
                remote_findings = self._scan_remote_host(target)
                findings["issues"].extend(remote_findings)

        return findings

    def _scan_local_host(self):
        """Run checks on the local machine."""
        result = {"issues": [], "system_info": {}}

        result["system_info"] = {
            "os": platform.system(),
            "version": platform.version(),
            "machine": platform.machine(),
            "hostname": platform.node(),
        }

        result["issues"].extend(self._check_users())
        result["issues"].extend(self._check_ssh_config())
        result["issues"].extend(self._check_sudoers())
        result["issues"].extend(self._check_world_writable())
        result["issues"].extend(self._check_suid_files())
        result["issues"].extend(self._check_cron_jobs())
        result["issues"].extend(self._check_listening_services())
        result["issues"].extend(self._check_firewall())
        result["issues"].extend(self._check_updates())

        return result

    def _run_cmd(self, cmd, timeout=30):
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=isinstance(cmd, str))
            return result.stdout.strip()
        except Exception as e:
            self.logger.debug(f"Command failed: {cmd}: {e}")
            return ""

    def _check_users(self):
        issues = []
        passwd = self._run_cmd("cat /etc/passwd")
        for line in passwd.splitlines():
            parts = line.split(":")
            if len(parts) >= 7:
                username, _, uid, gid, _, home, shell = parts[:7]
                uid = int(uid) if uid.isdigit() else -1

                # UID 0 accounts besides root
                if uid == 0 and username != "root":
                    issues.append({
                        "severity": "critical",
                        "title": f"Non-root Account with UID 0: {username}",
                        "description": f"Account '{username}' has UID 0 (root-level access).",
                        "target": "localhost",
                        "remediation": f"Remove UID 0 from '{username}' unless explicitly required.",
                        "cvss": 9.8,
                        "module": "host",
                    })

                # Shell for system accounts
                if uid > 0 and uid < 1000 and shell not in ("/usr/sbin/nologin", "/bin/false", "/sbin/nologin"):
                    if username not in ("root", "sync", "shutdown", "halt"):
                        issues.append({
                            "severity": "medium",
                            "title": f"System Account with Login Shell: {username}",
                            "description": f"System account '{username}' has shell '{shell}'. System accounts should not have login shells.",
                            "target": "localhost",
                            "remediation": f"Set shell to /usr/sbin/nologin for '{username}': usermod -s /usr/sbin/nologin {username}",
                            "cvss": 5.0,
                            "module": "host",
                        })

        # Check for empty passwords
        shadow = self._run_cmd("sudo cat /etc/shadow 2>/dev/null || cat /etc/shadow 2>/dev/null")
        for line in shadow.splitlines():
            parts = line.split(":")
            if len(parts) >= 2 and parts[1] in ("", "!!", "*"):
                if parts[1] == "":
                    issues.append({
                        "severity": "critical",
                        "title": f"Account with Empty Password: {parts[0]}",
                        "description": f"Account '{parts[0]}' has no password set.",
                        "target": "localhost",
                        "remediation": f"Set a strong password or lock account: passwd -l {parts[0]}",
                        "cvss": 9.8,
                        "module": "host",
                    })

        return issues

    def _check_ssh_config(self):
        issues = []
        ssh_config_paths = ["/etc/ssh/sshd_config", "/etc/openssh/sshd_config"]

        for cfg_path in ssh_config_paths:
            if not Path(cfg_path).exists():
                continue
            content = self._run_cmd(f"cat {cfg_path}")
            config = {}
            for line in content.splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    parts = line.split(None, 1)
                    if len(parts) == 2:
                        config[parts[0].lower()] = parts[1].lower()

            checks = [
                ("permitrootlogin", "yes", "critical", "SSH root login is permitted",
                 "Set PermitRootLogin no in /etc/ssh/sshd_config", 9.8),
                ("passwordauthentication", "yes", "high", "SSH password authentication enabled (brute force risk)",
                 "Set PasswordAuthentication no and use key-based auth only", 7.5),
                ("permitemptypasswords", "yes", "critical", "SSH allows empty passwords",
                 "Set PermitEmptyPasswords no in sshd_config", 9.8),
                ("x11forwarding", "yes", "medium", "SSH X11 forwarding enabled",
                 "Set X11Forwarding no unless required", 5.0),
                ("usedns", "no", "low", "SSH DNS lookup disabled (minor)",
                 "Consider enabling UseDNS for logging", 2.0),
            ]

            for key, bad_val, severity, desc, remediation, cvss in checks:
                if config.get(key) == bad_val:
                    issues.append({
                        "severity": severity,
                        "title": f"Insecure SSH Config: {key}={bad_val}",
                        "description": f"{desc}. Found in {cfg_path}",
                        "target": "localhost",
                        "remediation": remediation,
                        "cvss": cvss,
                        "module": "host",
                    })

            # Protocol version
            if config.get("protocol") == "1":
                issues.append({
                    "severity": "critical",
                    "title": "SSH Protocol 1 Enabled",
                    "description": "SSHv1 is obsolete and has known cryptographic weaknesses.",
                    "target": "localhost",
                    "remediation": "Remove 'Protocol 1' from sshd_config. Use Protocol 2 only.",
                    "cvss": 9.0,
                    "module": "host",
                })

        return issues

    def _check_sudoers(self):
        issues = []
        sudoers = self._run_cmd("sudo cat /etc/sudoers 2>/dev/null")
        if "NOPASSWD: ALL" in sudoers:
            issues.append({
                "severity": "high",
                "title": "Sudo NOPASSWD:ALL Configured",
                "description": "One or more accounts can run all commands as root without a password.",
                "target": "localhost",
                "remediation": "Remove NOPASSWD:ALL entries from /etc/sudoers. Grant only specific commands.",
                "cvss": 8.0,
                "module": "host",
            })
        return issues

    def _check_world_writable(self):
        issues = []
        output = self._run_cmd("find /etc /usr /bin /sbin -type f -perm -002 2>/dev/null | head -20", timeout=30)
        if output:
            files = output.splitlines()
            issues.append({
                "severity": "high",
                "title": f"World-Writable Files in System Directories ({len(files)} found)",
                "description": f"World-writable files found: {', '.join(files[:5])}{'...' if len(files) > 5 else ''}",
                "target": "localhost",
                "remediation": "Remove world-write permissions: chmod o-w <file>",
                "cvss": 7.0,
                "module": "host",
            })
        return issues

    def _check_suid_files(self):
        issues = []
        known_suid = {"/usr/bin/sudo", "/usr/bin/passwd", "/bin/su", "/usr/bin/pkexec"}
        output = self._run_cmd("find / -perm -4000 -type f 2>/dev/null | grep -v proc | head -30", timeout=45)
        if output:
            suid_files = set(output.splitlines())
            unexpected = suid_files - known_suid
            if unexpected:
                issues.append({
                    "severity": "medium",
                    "title": f"Unexpected SUID Binaries ({len(unexpected)} found)",
                    "description": f"Unexpected SUID binaries: {', '.join(list(unexpected)[:5])}",
                    "target": "localhost",
                    "remediation": "Review SUID binaries. Remove SUID bit if not required: chmod u-s <file>",
                    "cvss": 5.5,
                    "module": "host",
                })
        return issues

    def _check_cron_jobs(self):
        issues = []
        cron_dirs = ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/var/spool/cron"]
        for cron_dir in cron_dirs:
            if Path(cron_dir).exists():
                output = self._run_cmd(f"ls -la {cron_dir} 2>/dev/null")
                for line in output.splitlines():
                    if "-rwxrwxrwx" in line or "-rw-rw-rw-" in line:
                        fname = line.split()[-1] if line.split() else "unknown"
                        issues.append({
                            "severity": "high",
                            "title": f"World-Writable Cron Job: {fname}",
                            "description": f"Cron job {cron_dir}/{fname} is world-writable - potential privilege escalation.",
                            "target": "localhost",
                            "remediation": "Set correct permissions on cron files: chmod 644",
                            "cvss": 7.5,
                            "module": "host",
                        })
        return issues

    def _check_listening_services(self):
        issues = []
        # Check for services listening on 0.0.0.0
        netstat = self._run_cmd("ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null")
        for line in netstat.splitlines():
            if "0.0.0.0" in line or ":::" in line:
                parts = line.split()
                if parts:
                    addr = next((p for p in parts if "0.0.0.0:" in p or ":::" in p), "")
                    if addr:
                        port = addr.split(":")[-1]
                        try:
                            port_num = int(port)
                            if port_num < 1024:
                                issues.append({
                                    "severity": "info",
                                    "title": f"Service Listening on All Interfaces: port {port_num}",
                                    "description": f"A service is listening on 0.0.0.0:{port_num}, accessible from any network interface.",
                                    "target": "localhost",
                                    "remediation": f"Bind service on port {port_num} to specific interfaces if external access not needed.",
                                    "cvss": 0.0,
                                    "module": "host",
                                })
                        except ValueError:
                            pass
        return issues[:10]

    def _check_firewall(self):
        issues = []
        # Check iptables / ufw / firewalld
        iptables = self._run_cmd("sudo iptables -L 2>/dev/null | head -5")
        ufw = self._run_cmd("sudo ufw status 2>/dev/null")
        firewalld = self._run_cmd("sudo firewall-cmd --state 2>/dev/null")

        has_firewall = (
            (iptables and "Chain INPUT" in iptables and "DROP" in iptables) or
            (ufw and "active" in ufw.lower()) or
            (firewalld and "running" in firewalld.lower())
        )

        if not has_firewall:
            issues.append({
                "severity": "high",
                "title": "No Active Firewall Detected",
                "description": "No active firewall (iptables/ufw/firewalld) was detected on the host.",
                "target": "localhost",
                "remediation": "Enable and configure a host-based firewall: 'sudo ufw enable' or configure iptables rules.",
                "cvss": 7.0,
                "module": "host",
            })

        return issues

    def _check_updates(self):
        issues = []
        # Check for pending updates
        apt_updates = self._run_cmd("apt list --upgradable 2>/dev/null | wc -l")
        try:
            count = int(apt_updates) - 1  # subtract header line
            if count > 0:
                severity = "high" if count > 50 else "medium"
                issues.append({
                    "severity": severity,
                    "title": f"{count} Pending System Updates",
                    "description": f"The system has {count} packages with available updates, including potential security patches.",
                    "target": "localhost",
                    "remediation": "Apply updates: sudo apt update && sudo apt upgrade -y",
                    "cvss": 6.0 if count > 50 else 4.0,
                    "module": "host",
                })
        except Exception:
            pass

        # Check for unattended-upgrades
        auto_update = self._run_cmd("systemctl is-active unattended-upgrades 2>/dev/null")
        if "active" not in auto_update:
            issues.append({
                "severity": "medium",
                "title": "Automatic Security Updates Not Enabled",
                "description": "unattended-upgrades is not active. Security patches are not automatically applied.",
                "target": "localhost",
                "remediation": "Install and enable unattended-upgrades: sudo apt install unattended-upgrades && sudo dpkg-reconfigure unattended-upgrades",
                "cvss": 4.5,
                "module": "host",
            })

        return issues

    def _scan_remote_host(self, target):
        """Remote host checks via nmap scripts."""
        issues = []
        import shutil
        if not shutil.which("nmap"):
            return issues

        # Run OS detection and specific scripts
        cmd = ["nmap", "-O", "--script", "smb-security-mode,ssh2-enum-algos,ftp-anon",
               "-oN", str(self.scan_dir / f"host_{target}.txt"), target]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            output = proc.stdout

            if "ftp-anon: Anonymous FTP login allowed" in output:
                issues.append({
                    "severity": "high",
                    "title": f"Anonymous FTP Login Allowed: {target}",
                    "description": f"Anonymous FTP access is enabled on {target}.",
                    "target": target,
                    "remediation": "Disable anonymous FTP access in your FTP server configuration.",
                    "cvss": 7.5,
                    "module": "host",
                })

            if "message_signing: disabled" in output.lower():
                issues.append({
                    "severity": "high",
                    "title": f"SMB Signing Disabled: {target}",
                    "description": f"SMB message signing is disabled on {target}. Vulnerable to relay attacks.",
                    "target": target,
                    "remediation": "Enable SMB signing in Group Policy or smb.conf: 'server signing = mandatory'",
                    "cvss": 7.5,
                    "module": "host",
                })

        except Exception as e:
            self.logger.debug(f"Remote host scan error: {e}")

        return issues
