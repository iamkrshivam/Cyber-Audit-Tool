#!/usr/bin/env python3
"""
Configuration management for CyberAudit Pro.
"""

import os
import yaml
from pathlib import Path


DEFAULT_CONFIG = {
    "general": {
        "project_root": str(Path(__file__).parent.parent),
        "clients_dir": "clients",
        "reports_dir": "reports",
        "logs_dir": "logs",
        "max_threads": 10,
        "timeout": 300,
    },
    "scan": {
        "nmap_args": "-sV -sC -O --open",
        "nmap_timing": "T4",
        "port_range": "1-65535",
        "web_scan_depth": 3,
        "max_urls": 500,
        "ssl_check": True,
        "headers_check": True,
        "follow_redirects": True,
        "user_agent": "CyberAudit-Pro/1.0",
    },
    "reporting": {
        "company_name": "CyberAudit Pro",
        "company_logo": "",
        "include_remediation": True,
        "include_cvss": True,
        "watermark": False,
        "pdf_engine": "weasyprint",
    },
    "email": {
        "enabled": False,
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 587,
        "smtp_user": "",
        "smtp_password": "",
        "from_address": "",
        "use_tls": True,
    },
    "thresholds": {
        "critical_cvss": 9.0,
        "high_cvss": 7.0,
        "medium_cvss": 4.0,
        "low_cvss": 0.1,
    },
    "modules": {
        "network": True,
        "web": True,
        "host": True,
        "credentials": True,
        "cloud": False,
    }
}


class Config:
    def __init__(self, config_path=None):
        self.project_root = Path(__file__).parent.parent
        if config_path:
            self.config_path = Path(config_path)
        else:
            self.config_path = self.project_root / "config.yaml"

        self._data = self._load()

    def _load(self):
        if self.config_path.exists():
            with open(self.config_path) as f:
                loaded = yaml.safe_load(f) or {}
            # Merge with defaults
            return self._deep_merge(DEFAULT_CONFIG.copy(), loaded)
        else:
            self._save(DEFAULT_CONFIG)
            return DEFAULT_CONFIG.copy()

    def _save(self, data):
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.config_path, "w") as f:
            yaml.dump(data, f, default_flow_style=False, sort_keys=False)

    def _deep_merge(self, base, override):
        for key, val in override.items():
            if isinstance(val, dict) and key in base and isinstance(base[key], dict):
                self._deep_merge(base[key], val)
            else:
                base[key] = val
        return base

    def get(self, *keys, default=None):
        data = self._data
        for key in keys:
            if isinstance(data, dict):
                data = data.get(key, default)
            else:
                return default
        return data

    def set(self, keys, value):
        data = self._data
        for key in keys[:-1]:
            data = data.setdefault(key, {})
        data[keys[-1]] = value
        self._save(self._data)

    @property
    def clients_dir(self):
        return self.project_root / self.get("general", "clients_dir", default="clients")

    @property
    def reports_dir(self):
        return self.project_root / self.get("general", "reports_dir", default="reports")

    @property
    def logs_dir(self):
        return self.project_root / self.get("general", "logs_dir", default="logs")
