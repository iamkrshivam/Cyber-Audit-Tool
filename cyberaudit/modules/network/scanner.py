#!/usr/bin/env python3
"""
Network & Infrastructure Scanner Module
Performs host discovery, port scanning, service detection, and CVE lookup.
"""

import subprocess
import json
import re
import socket
from datetime import datetime
from pathlib import Path

from core.logger import get_logger


class NetworkScanner:
    MODULE_NAME = "network"

    # Known dangerous/default ports to flag
    RISKY_PORTS = {
        21: ("FTP", "medium", "FTP transmits data in cleartext"),
        23: ("Telnet", "high", "Telnet is unencrypted; use SSH instead"),
        25: ("SMTP", "low", "SMTP open relay risk if misconfigured"),
        53: ("DNS", "low", "Exposed DNS may allow zone transfer"),
        69: ("TFTP", "high", "TFTP has no authentication"),
        110: ("POP3", "medium", "Cleartext email protocol"),
        111: ("rpcbind", "medium", "Can expose RPC services"),
        135: ("MSRPC", "high", "Microsoft RPC - common attack vector"),
        137: ("NetBIOS", "high", "NetBIOS can leak system information"),
        139: ("SMB", "high", "SMB - EternalBlue and related vulnerabilities"),
        445: ("SMB", "critical", "SMB Direct - high risk for ransomware"),
        512: ("rexec", "high", "Remote execution without encryption"),
        513: ("rlogin", "high", "Unencrypted remote login"),
        514: ("RSH", "high", "Remote shell without authentication"),
        1433: ("MSSQL", "high", "Database exposed to network"),
        1521: ("Oracle DB", "high", "Database exposed to network"),
        2049: ("NFS", "high", "NFS can expose filesystem data"),
        3306: ("MySQL", "high", "Database exposed to network"),
        3389: ("RDP", "high", "RDP exposed - brute force target"),
        4444: ("Metasploit", "critical", "Known backdoor/malware port"),
        5432: ("PostgreSQL", "high", "Database exposed to network"),
        5900: ("VNC", "high", "VNC remote desktop exposed"),
        6379: ("Redis", "critical", "Redis often has no auth by default"),
        8080: ("HTTP-Alt", "low", "Alternative HTTP port"),
        27017: ("MongoDB", "critical", "MongoDB often unauthenticated"),
    }

    def __init__(self, config, logger=None, scan_dir=None):
        self.config = config
        self.logger = logger or get_logger()
        self.scan_dir = Path(scan_dir) if scan_dir else Path(".")

    def run(self, targets, client):
        """Main entry point - run all network checks."""
        findings = {
            "module": self.MODULE_NAME,
            "timestamp": datetime.now().isoformat(),
            "targets": targets,
            "issues": [],
            "host_data": {},
            "open_ports": {},
            "status": "complete"
        }

        for target in targets:
            self.logger.info(f"Network scan: {target}")
            host_findings = self._scan_host(target)
            findings["host_data"][target] = host_findings
            findings["issues"].extend(host_findings.get("issues", []))
            findings["open_ports"][target] = host_findings.get("open_ports", [])

        return findings

    def _scan_host(self, target):
        """Full scan of a single host/network."""
        result = {
            "target": target,
            "open_ports": [],
            "services": [],
            "issues": [],
            "os_guess": None,
            "hostname": None,
        }

        # DNS resolution
        try:
            result["hostname"] = socket.gethostbyaddr(target)[0]
        except Exception:
            pass

        # Port scan
        nmap_data = self._run_nmap(target)
        if nmap_data:
            result["open_ports"] = nmap_data.get("ports", [])
            result["services"] = nmap_data.get("services", [])
            result["os_guess"] = nmap_data.get("os", None)
            result["issues"].extend(self._analyze_ports(target, nmap_data.get("ports", [])))

        # Firewall / host protection checks
        result["issues"].extend(self._check_host_exposure(target, result))

        return result

    def _run_nmap(self, target):
        """Execute nmap and parse results."""
        nmap_args = self.config.get("scan", "nmap_args", default="-sV -sC --open")
        timing = self.config.get("scan", "nmap_timing", default="T4")
        port_range = self.config.get("scan", "port_range", default="1-65535")

        # Fast top-1000 ports for speed, then full range
        cmd = [
            "nmap", f"-{timing}", "-sV", "-sC", "--open",
            "-p", port_range,
            "--script", "vuln,default,safe",
            "-oX", str(self.scan_dir / f"nmap_{target.replace('/', '_')}.xml"),
            target
        ]

        # Fallback: if nmap not available, do basic socket scan
        if not self._tool_available("nmap"):
            self.logger.warning("nmap not found - using basic socket scanner")
            return self._basic_port_scan(target)

        try:
            self.logger.info(f"Running: {' '.join(cmd)}")
            proc = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.config.get("general", "timeout", default=300)
            )
            return self._parse_nmap_xml(str(self.scan_dir / f"nmap_{target.replace('/', '_')}.xml"))
        except subprocess.TimeoutExpired:
            self.logger.warning(f"nmap timed out for {target}")
            return self._basic_port_scan(target)
        except Exception as e:
            self.logger.error(f"nmap error: {e}")
            return self._basic_port_scan(target)

    def _parse_nmap_xml(self, xml_path):
        """Parse nmap XML output."""
        try:
            import xml.etree.ElementTree as ET
            tree = ET.parse(xml_path)
            root = tree.getroot()
            ports = []
            services = []
            os_guess = None

            for host in root.findall("host"):
                # OS detection
                for osmatch in host.findall(".//osmatch"):
                    os_guess = osmatch.get("name", "")
                    break

                for port_el in host.findall(".//port"):
                    port_num = int(port_el.get("portid", 0))
                    proto = port_el.get("protocol", "tcp")
                    state_el = port_el.find("state")
                    state = state_el.get("state", "") if state_el is not None else ""

                    if state == "open":
                        svc_el = port_el.find("service")
                        service = ""
                        version = ""
                        if svc_el is not None:
                            service = svc_el.get("name", "")
                            product = svc_el.get("product", "")
                            ver = svc_el.get("version", "")
                            version = f"{product} {ver}".strip()

                        port_info = {
                            "port": port_num,
                            "protocol": proto,
                            "state": state,
                            "service": service,
                            "version": version,
                        }
                        ports.append(port_info)
                        services.append(f"{port_num}/{proto} {service} {version}".strip())

                        # Script output (vuln scripts)
                        for script in port_el.findall("script"):
                            script_id = script.get("id", "")
                            script_out = script.get("output", "")
                            if "VULNERABLE" in script_out.upper() or "CVE" in script_out.upper():
                                port_info["vulnerabilities"] = script_out[:500]

            return {"ports": ports, "services": services, "os": os_guess}

        except Exception as e:
            self.logger.warning(f"Failed to parse nmap XML: {e}")
            return {"ports": [], "services": [], "os": None}

    def _basic_port_scan(self, target):
        """Fallback basic port scanner using sockets."""
        common_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
            443, 445, 993, 995, 1433, 1521, 2049, 3306, 3389,
            4444, 5432, 5900, 6379, 8080, 8443, 8888, 27017
        ]
        ports = []
        for port in common_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((target, port))
                if result == 0:
                    service = self.RISKY_PORTS.get(port, (str(port), "", ""))[0]
                    ports.append({"port": port, "protocol": "tcp", "state": "open", "service": service, "version": ""})
                sock.close()
            except Exception:
                pass
        return {"ports": ports, "services": [f"{p['port']}/tcp {p['service']}" for p in ports], "os": None}

    def _analyze_ports(self, target, ports):
        """Generate findings based on open ports."""
        issues = []
        open_port_nums = {p["port"] for p in ports}

        # Check risky ports
        for port_info in ports:
            pnum = port_info["port"]
            if pnum in self.RISKY_PORTS:
                name, severity, reason = self.RISKY_PORTS[pnum]
                version = port_info.get("version", "")
                issues.append({
                    "severity": severity,
                    "title": f"Risky Port Open: {pnum}/{name}",
                    "description": f"Port {pnum} ({name}) is open on {target}. {reason}. Version: {version or 'Unknown'}",
                    "target": target,
                    "port": pnum,
                    "service": name,
                    "remediation": self._get_port_remediation(pnum, name),
                    "cvss": self._port_cvss(severity),
                    "module": "network",
                })

            # Check for vulnerabilities in script output
            if port_info.get("vulnerabilities"):
                cves = re.findall(r"CVE-\d{4}-\d+", port_info["vulnerabilities"])
                for cve in cves:
                    issues.append({
                        "severity": "high",
                        "title": f"CVE Detected: {cve} on port {pnum}",
                        "description": f"Nmap detected {cve} on {target}:{pnum}. Script output: {port_info['vulnerabilities'][:200]}",
                        "target": target,
                        "port": pnum,
                        "cve": cve,
                        "remediation": f"Patch the service on port {pnum}. Check {cve} at https://nvd.nist.gov/vuln/detail/{cve}",
                        "cvss": 7.5,
                        "module": "network",
                    })

        # Check for SSH on port 22 (OK, but flag if version old)
        ssh_ports = [p for p in ports if p.get("service", "").lower() == "ssh"]
        for sp in ssh_ports:
            ver = sp.get("version", "")
            if ver and any(old in ver for old in ["OpenSSH 5", "OpenSSH 6", "OpenSSH 4"]):
                issues.append({
                    "severity": "medium",
                    "title": f"Outdated SSH Version: {ver}",
                    "description": f"An outdated SSH server ({ver}) is running on {target}:{sp['port']}. Old versions may have known vulnerabilities.",
                    "target": target,
                    "remediation": "Upgrade OpenSSH to the latest stable version.",
                    "cvss": 5.3,
                    "module": "network",
                })

        # Too many ports open
        if len(ports) > 20:
            issues.append({
                "severity": "medium",
                "title": f"Large Attack Surface: {len(ports)} Open Ports",
                "description": f"{target} has {len(ports)} open ports, significantly increasing the attack surface.",
                "target": target,
                "remediation": "Apply firewall rules to restrict access to only necessary ports. Follow the principle of least privilege.",
                "cvss": 5.0,
                "module": "network",
            })

        return issues

    def _check_host_exposure(self, target, result):
        """Check for broad host exposure issues."""
        issues = []
        # Ping check
        try:
            ping = subprocess.run(["ping", "-c", "1", "-W", "2", target],
                                  capture_output=True, timeout=5)
            if ping.returncode != 0:
                issues.append({
                    "severity": "info",
                    "title": "Host Not Responding to ICMP",
                    "description": f"{target} does not respond to ICMP ping. May be firewalled or offline.",
                    "target": target,
                    "remediation": "No action needed if intentionally blocked.",
                    "cvss": 0.0,
                    "module": "network",
                })
        except Exception:
            pass

        return issues

    def _get_port_remediation(self, port, service):
        remediations = {
            21: "Disable FTP. Use SFTP or SCP instead. If FTP is required, use FTPS.",
            23: "Disable Telnet immediately. Use SSH for remote administration.",
            445: "Disable SMBv1. Apply MS17-010 patch. Restrict SMB to internal networks only.",
            3389: "Restrict RDP access via VPN or IP allowlist. Enable NLA. Apply latest patches.",
            6379: "Configure Redis authentication with a strong password. Bind to localhost only.",
            27017: "Enable MongoDB authentication. Bind to localhost or internal network only.",
            4444: "Investigate immediately - this port is commonly used by backdoors and malware.",
            3306: "Restrict MySQL to localhost or internal network. Use strong passwords.",
            5432: "Restrict PostgreSQL to localhost or internal network. Enable SSL connections.",
        }
        return remediations.get(port, f"Assess whether port {port} ({service}) needs to be exposed. Restrict with firewall if not required.")

    def _port_cvss(self, severity):
        return {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}.get(severity, 0.0)

    def _tool_available(self, tool):
        import shutil
        return shutil.which(tool) is not None
