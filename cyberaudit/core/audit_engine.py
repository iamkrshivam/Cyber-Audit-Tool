#!/usr/bin/env python3
"""
Core audit engine for CyberAudit Pro.
Orchestrates all scanning modules and aggregates results.
"""

import time
import traceback
from datetime import datetime
from pathlib import Path

from core.logger import get_logger
from core.client_manager import ClientManager
from core.progress import ProgressReporter


class AuditEngine:
    MODULE_ORDER = ["network", "web", "host", "credentials", "cloud"]

    def __init__(self, config, logger=None):
        self.config = config
        self.logger = logger or get_logger()
        self.client_manager = ClientManager(config)

    def _load_module(self, module_name):
        """Dynamically load audit module."""
        module_map = {
            "network": ("modules.network.scanner", "NetworkScanner"),
            "web":     ("modules.web.scanner",     "WebScanner"),
            "host":    ("modules.host.scanner",    "HostScanner"),
            "credentials": ("modules.credentials.scanner", "CredentialScanner"),
            "cloud":   ("modules.cloud.scanner",   "CloudScanner"),
        }
        if module_name not in module_map:
            raise ValueError(f"Unknown module: {module_name}")
        mod_path, class_name = module_map[module_name]
        import importlib
        mod = importlib.import_module(mod_path)
        return getattr(mod, class_name)

    def run_audit(self, client, modules=None, generate_report=True, report_format="both"):
        """
        Run audit for a client.
        Returns aggregated findings dict.
        """
        client_name = client["name"]
        targets = client.get("targets", [])
        if not targets:
            self.logger.error(f"No targets for client {client_name}")
            print(f"  [!] No targets configured for client '{client_name}'.")
            return None

        audit_start = datetime.now()
        scan_dir = self.client_manager.get_scan_dir(client_name)
        report_dir = self.client_manager.get_report_dir(client_name)

        # Which modules to run
        run_modules = modules if modules else self.MODULE_ORDER

        all_findings = {
            "client": client,
            "audit_start": audit_start.isoformat(),
            "audit_end": None,
            "targets": targets,
            "modules_run": run_modules,
            "findings": {},
            "summary": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0,
                "total": 0,
            },
            "errors": []
        }

        progress = ProgressReporter(run_modules)
        progress.start()

        for module_name in run_modules:
            progress.update(module_name)
            self.logger.info(f"Running module: {module_name} for {client_name}")

            try:
                ScannerClass = self._load_module(module_name)
                scanner = ScannerClass(self.config, self.logger, scan_dir)
                findings = scanner.run(targets, client)

                all_findings["findings"][module_name] = findings

                # Aggregate severity counts
                for finding in findings.get("issues", []):
                    sev = finding.get("severity", "info").lower()
                    if sev in all_findings["summary"]:
                        all_findings["summary"][sev] += 1
                    all_findings["summary"]["total"] += 1

                self.logger.info(f"Module {module_name} complete: {len(findings.get('issues', []))} findings")

            except Exception as e:
                err_msg = f"Module '{module_name}' failed: {str(e)}"
                self.logger.error(err_msg)
                self.logger.debug(traceback.format_exc())
                all_findings["errors"].append(err_msg)
                all_findings["findings"][module_name] = {
                    "status": "error",
                    "error": str(e),
                    "issues": []
                }

        audit_end = datetime.now()
        all_findings["audit_end"] = audit_end.isoformat()
        all_findings["duration_seconds"] = (audit_end - audit_start).seconds

        progress.finish()

        # Generate reports
        if generate_report:
            self._generate_reports(all_findings, report_dir, report_format)

        self._print_summary(all_findings)
        return all_findings

    def _generate_reports(self, findings, report_dir, fmt):
        print(f"\n  Generating reports...")
        from core.report_generator import ReportGenerator
        rg = ReportGenerator(self.config)

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        client_name = findings["client"]["name"]

        if fmt in ("html", "both"):
            html_path = report_dir / f"audit_{ts}.html"
            rg.generate_html(findings, html_path)
            print(f"  [✔] HTML report: {html_path}")

        if fmt in ("pdf", "both"):
            pdf_path = report_dir / f"audit_{ts}.pdf"
            rg.generate_pdf(findings, pdf_path)
            print(f"  [✔] PDF report:  {pdf_path}")

        # Always save raw JSON
        import json
        json_path = report_dir / f"audit_{ts}.json"
        with open(json_path, "w") as f:
            json.dump(findings, f, indent=2, default=str)

    def _print_summary(self, findings):
        s = findings["summary"]
        dur = findings.get("duration_seconds", 0)
        print(f"""
  ╔══════════════════════════════════╗
  ║         AUDIT SUMMARY            ║
  ╠══════════════════════════════════╣
  ║  🔴 Critical : {s['critical']:<18}║
  ║  🟠 High     : {s['high']:<18}║
  ║  🟡 Medium   : {s['medium']:<18}║
  ║  🟢 Low      : {s['low']:<18}║
  ║  ℹ  Info     : {s['info']:<18}║
  ╠══════════════════════════════════╣
  ║  Total Issues: {s['total']:<18}║
  ║  Duration    : {str(dur)+'s':<18}║
  ╚══════════════════════════════════╝""")
