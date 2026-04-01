#!/usr/bin/env python3
"""
CyberAudit Pro - Multi-Client Cybersecurity Audit Framework
============================================================
Main entry point with interactive menu system.
"""

import os
import sys
import signal
import argparse
from pathlib import Path

# Ensure project root is in path
PROJECT_ROOT = Path(__file__).parent.absolute()
sys.path.insert(0, str(PROJECT_ROOT))

from core.menu import MainMenu
from core.logger import setup_logger
from core.config import Config


def signal_handler(sig, frame):
    print("\n\n[!] Audit interrupted by user. Cleaning up...")
    sys.exit(0)


def parse_args():
    parser = argparse.ArgumentParser(
        description="CyberAudit Pro - Multi-Client Cybersecurity Audit Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 main.py                          # Interactive menu
  python3 main.py --client acme --full     # Full audit on 'acme' client
  python3 main.py --client acme --module network  # Network audit only
  python3 main.py --list-clients           # List all configured clients
        """
    )
    parser.add_argument("--client", help="Client name to audit (non-interactive)")
    parser.add_argument("--full", action="store_true", help="Run full audit")
    parser.add_argument("--module", choices=["network", "web", "host", "credentials", "cloud"],
                        help="Run specific module only")
    parser.add_argument("--list-clients", action="store_true", help="List all clients")
    parser.add_argument("--no-report", action="store_true", help="Skip report generation")
    parser.add_argument("--output-format", choices=["html", "pdf", "both"], default="both",
                        help="Report output format")
    parser.add_argument("--config", default=str(PROJECT_ROOT / "config.yaml"),
                        help="Path to config file")
    return parser.parse_args()


def main():
    signal.signal(signal.SIGINT, signal_handler)

    args = parse_args()

    # Setup logging
    logger = setup_logger(PROJECT_ROOT / "logs" / "cyberaudit.log")
    logger.info("CyberAudit Pro starting up")

    # Load config
    config = Config(args.config)

    # Non-interactive mode
    if args.list_clients:
        from core.client_manager import ClientManager
        cm = ClientManager(config)
        clients = cm.list_clients()
        if clients:
            print("\nConfigured Clients:")
            for c in clients:
                print(f"  - {c}")
        else:
            print("No clients configured yet.")
        return

    if args.client and (args.full or args.module):
        from core.audit_engine import AuditEngine
        from core.client_manager import ClientManager
        cm = ClientManager(config)
        client = cm.load_client(args.client)
        if not client:
            print(f"[!] Client '{args.client}' not found.")
            sys.exit(1)
        engine = AuditEngine(config, logger)
        modules = [args.module] if args.module else None
        engine.run_audit(client, modules=modules, generate_report=not args.no_report,
                         report_format=args.output_format)
        return

    # Interactive menu mode
    menu = MainMenu(config, logger)
    menu.run()


if __name__ == "__main__":
    main()
