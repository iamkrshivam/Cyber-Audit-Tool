#!/usr/bin/env python3
"""
Client management for CyberAudit Pro.
Handles creating, reading, updating, and deleting client configurations.
"""

import json
import shutil
from pathlib import Path
from datetime import datetime


class ClientManager:
    def __init__(self, config):
        self.config = config
        self.clients_dir = config.clients_dir
        self.clients_dir.mkdir(parents=True, exist_ok=True)

    def list_clients(self):
        """Return sorted list of client names."""
        return sorted([
            d.name for d in self.clients_dir.iterdir()
            if d.is_dir() and (d / "client.json").exists()
        ])

    def client_exists(self, name):
        return (self.clients_dir / name / "client.json").exists()

    def load_client(self, name):
        """Load client config from JSON."""
        path = self.clients_dir / name / "client.json"
        if not path.exists():
            return None
        with open(path) as f:
            return json.load(f)

    def save_client(self, name, data):
        """Save client config to JSON with secure permissions."""
        client_dir = self.clients_dir / name
        client_dir.mkdir(parents=True, exist_ok=True)
        # Create subdirectories
        (client_dir / "reports").mkdir(exist_ok=True)
        (client_dir / "logs").mkdir(exist_ok=True)
        (client_dir / "scans").mkdir(exist_ok=True)

        path = client_dir / "client.json"
        with open(path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        # Restrict permissions (owner read/write only)
        path.chmod(0o600)

    def delete_client(self, name):
        """Remove client directory."""
        client_dir = self.clients_dir / name
        if client_dir.exists():
            shutil.rmtree(client_dir)

    def get_client_dir(self, name):
        return self.clients_dir / name

    def get_report_dir(self, name):
        d = self.clients_dir / name / "reports"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def get_scan_dir(self, name):
        d = self.clients_dir / name / "scans"
        d.mkdir(parents=True, exist_ok=True)
        return d
