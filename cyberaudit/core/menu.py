#!/usr/bin/env python3
"""
Interactive terminal menu system for CyberAudit Pro.
"""

import os
import sys
import time
from datetime import datetime
from pathlib import Path


class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    RESET = '\033[0m'


BANNER = f"""{Colors.CYAN}{Colors.BOLD}
  ██████╗██╗   ██╗██████╗ ███████╗██████╗  █████╗ ██╗   ██╗██████╗ ██╗████████╗
 ██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝
 ██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝███████║██║   ██║██║  ██║██║   ██║   
 ██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗██╔══██║██║   ██║██║  ██║██║   ██║   
 ╚██████╗   ██║   ██████╔╝███████╗██║  ██║██║  ██║╚██████╔╝██████╔╝██║   ██║   
  ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝  
{Colors.RESET}{Colors.YELLOW}                    ██████╗ ██████╗  ██████╗ 
                    ██╔══██╗██╔══██╗██╔═══██╗
                    ██████╔╝██████╔╝██║   ██║
                    ██╔═══╝ ██╔══██╗██║   ██║
                    ██║     ██║  ██║╚██████╔╝
                    ╚═╝     ╚═╝  ╚═╝ ╚═════╝ 
{Colors.RESET}{Colors.DIM}         Multi-Client Cybersecurity Audit Framework v1.0{Colors.RESET}
"""


class MainMenu:
    def __init__(self, config, logger):
        self.config = config
        self.logger = logger
        self.current_client = None
        self._init_managers()

    def _init_managers(self):
        from core.client_manager import ClientManager
        from core.audit_engine import AuditEngine
        self.client_manager = ClientManager(self.config)
        self.audit_engine = AuditEngine(self.config, self.logger)

    def clear(self):
        os.system('clear' if os.name != 'nt' else 'cls')

    def print_header(self):
        print(BANNER)
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        client_str = f"{Colors.GREEN}{self.current_client['name']}{Colors.RESET}" if self.current_client else f"{Colors.YELLOW}None selected{Colors.RESET}"
        print(f"  {Colors.DIM}Date: {now}  |  Active Client: {client_str}{Colors.RESET}")
        print(f"  {Colors.DIM}{'─' * 70}{Colors.RESET}\n")

    def print_menu(self, title, options):
        print(f"\n  {Colors.BOLD}{Colors.CYAN}[ {title} ]{Colors.RESET}\n")
        for key, label in options.items():
            color = Colors.RED if key.lower() in ('q', 'b', '0') else Colors.WHITE
            print(f"    {Colors.YELLOW}[{key}]{Colors.RESET} {color}{label}{Colors.RESET}")
        print()

    def get_input(self, prompt="Select option: "):
        try:
            return input(f"  {Colors.CYAN}➤ {prompt}{Colors.RESET}").strip()
        except (EOFError, KeyboardInterrupt):
            return 'q'

    def success(self, msg):
        print(f"\n  {Colors.GREEN}[✔]{Colors.RESET} {msg}")

    def error(self, msg):
        print(f"\n  {Colors.RED}[✘]{Colors.RESET} {msg}")

    def info(self, msg):
        print(f"\n  {Colors.BLUE}[i]{Colors.RESET} {msg}")

    def warn(self, msg):
        print(f"\n  {Colors.YELLOW}[!]{Colors.RESET} {msg}")

    def pause(self):
        input(f"\n  {Colors.DIM}Press Enter to continue...{Colors.RESET}")

    def run(self):
        while True:
            self.clear()
            self.print_header()
            self.print_menu("MAIN MENU", {
                "1": "Client Management",
                "2": "Run Audit",
                "3": "View / Export Reports",
                "4": "Settings & Configuration",
                "5": "Tool Health Check",
                "q": "Exit"
            })
            choice = self.get_input()

            if choice == "1":
                self.client_management_menu()
            elif choice == "2":
                self.audit_menu()
            elif choice == "3":
                self.reports_menu()
            elif choice == "4":
                self.settings_menu()
            elif choice == "5":
                self.tool_health_check()
            elif choice.lower() == "q":
                print(f"\n  {Colors.CYAN}Goodbye. Stay secure!{Colors.RESET}\n")
                sys.exit(0)
            else:
                self.error("Invalid option. Try again.")
                time.sleep(1)

    # ─────────────────────────────────────────────
    # CLIENT MANAGEMENT
    # ─────────────────────────────────────────────
    def client_management_menu(self):
        while True:
            self.clear()
            self.print_header()
            self.print_menu("CLIENT MANAGEMENT", {
                "1": "List all clients",
                "2": "Add new client",
                "3": "Select active client",
                "4": "Edit client",
                "5": "Remove client",
                "b": "Back"
            })
            choice = self.get_input()

            if choice == "1":
                self._list_clients()
                self.pause()
            elif choice == "2":
                self._add_client()
                self.pause()
            elif choice == "3":
                self._select_client()
                self.pause()
            elif choice == "4":
                self._edit_client()
                self.pause()
            elif choice == "5":
                self._remove_client()
                self.pause()
            elif choice.lower() == "b":
                break

    def _list_clients(self):
        clients = self.client_manager.list_clients()
        if not clients:
            self.warn("No clients configured yet. Add one first.")
            return
        print(f"\n  {Colors.BOLD}{'Name':<20} {'Targets':<30} {'Last Audit':<20}{Colors.RESET}")
        print(f"  {'─'*70}")
        for name in clients:
            c = self.client_manager.load_client(name)
            targets = ", ".join(c.get("targets", []))[:28]
            last = c.get("last_audit", "Never")
            active = f" {Colors.GREEN}◀ ACTIVE{Colors.RESET}" if self.current_client and self.current_client.get("name") == name else ""
            print(f"  {Colors.WHITE}{name:<20}{Colors.RESET} {Colors.CYAN}{targets:<30}{Colors.RESET} {Colors.DIM}{last}{Colors.RESET}{active}")

    def _add_client(self):
        print(f"\n  {Colors.BOLD}Add New Client{Colors.RESET}")
        name = self.get_input("Client name (slug, no spaces): ")
        if not name or " " in name:
            self.error("Invalid name. No spaces allowed.")
            return
        if self.client_manager.client_exists(name):
            self.error(f"Client '{name}' already exists.")
            return

        full_name = self.get_input("Full company name: ")
        targets_raw = self.get_input("Target IPs/domains (comma-separated): ")
        targets = [t.strip() for t in targets_raw.split(",") if t.strip()]
        contact = self.get_input("Contact email (optional): ")
        notes = self.get_input("Notes (optional): ")

        client_data = {
            "name": name,
            "full_name": full_name,
            "targets": targets,
            "contact_email": contact,
            "notes": notes,
            "created": datetime.now().isoformat(),
            "last_audit": None
        }

        self.client_manager.save_client(name, client_data)
        self.success(f"Client '{name}' created successfully!")
        self.logger.info(f"Client '{name}' added")

    def _select_client(self):
        clients = self.client_manager.list_clients()
        if not clients:
            self.warn("No clients configured yet.")
            return
        print(f"\n  {Colors.BOLD}Available Clients:{Colors.RESET}")
        for i, name in enumerate(clients, 1):
            print(f"    {Colors.YELLOW}[{i}]{Colors.RESET} {name}")
        choice = self.get_input("Select client number: ")
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(clients):
                self.current_client = self.client_manager.load_client(clients[idx])
                self.success(f"Active client set to: {clients[idx]}")
                self.logger.info(f"Active client: {clients[idx]}")
            else:
                self.error("Invalid selection.")
        except ValueError:
            self.error("Please enter a number.")

    def _edit_client(self):
        if not self.current_client:
            self.warn("No active client. Select one first.")
            return
        name = self.current_client["name"]
        print(f"\n  Editing: {Colors.CYAN}{name}{Colors.RESET}")
        targets_raw = self.get_input(f"New targets (current: {', '.join(self.current_client.get('targets', []))}): ")
        if targets_raw:
            self.current_client["targets"] = [t.strip() for t in targets_raw.split(",") if t.strip()]
        contact = self.get_input(f"New contact email (current: {self.current_client.get('contact_email', '')}): ")
        if contact:
            self.current_client["contact_email"] = contact
        self.client_manager.save_client(name, self.current_client)
        self.success("Client updated!")

    def _remove_client(self):
        clients = self.client_manager.list_clients()
        if not clients:
            self.warn("No clients to remove.")
            return
        self._list_clients()
        name = self.get_input("Enter client name to remove: ")
        if name not in clients:
            self.error(f"Client '{name}' not found.")
            return
        confirm = self.get_input(f"Type '{name}' to confirm deletion: ")
        if confirm == name:
            self.client_manager.delete_client(name)
            if self.current_client and self.current_client.get("name") == name:
                self.current_client = None
            self.success(f"Client '{name}' removed.")
        else:
            self.warn("Deletion cancelled.")

    # ─────────────────────────────────────────────
    # AUDIT MENU
    # ─────────────────────────────────────────────
    def audit_menu(self):
        if not self.current_client:
            self.clear()
            self.print_header()
            self.warn("No active client selected. Please select a client first.")
            self.pause()
            return

        while True:
            self.clear()
            self.print_header()
            self.print_menu(f"AUDIT MENU — {self.current_client['name']}", {
                "1": "Full Audit (All Modules)",
                "2": "Network & Infrastructure",
                "3": "Web Applications & APIs",
                "4": "Host & System Security",
                "5": "Credentials & Authentication",
                "6": "Cloud & Email (Optional)",
                "7": "Custom Module Selection",
                "b": "Back"
            })
            choice = self.get_input()

            module_map = {
                "2": ["network"],
                "3": ["web"],
                "4": ["host"],
                "5": ["credentials"],
                "6": ["cloud"],
            }

            if choice == "1":
                self._run_audit(modules=None)
            elif choice in module_map:
                self._run_audit(modules=module_map[choice])
            elif choice == "7":
                self._custom_module_selection()
            elif choice.lower() == "b":
                break

    def _custom_module_selection(self):
        all_modules = ["network", "web", "host", "credentials", "cloud"]
        print(f"\n  {Colors.BOLD}Select modules to run:{Colors.RESET}")
        for i, m in enumerate(all_modules, 1):
            print(f"    {Colors.YELLOW}[{i}]{Colors.RESET} {m.capitalize()}")
        selections = self.get_input("Enter numbers (e.g. 1,2,3): ")
        try:
            indices = [int(x.strip()) - 1 for x in selections.split(",")]
            modules = [all_modules[i] for i in indices if 0 <= i < len(all_modules)]
            if modules:
                self._run_audit(modules=modules)
            else:
                self.error("No valid modules selected.")
        except (ValueError, IndexError):
            self.error("Invalid selection.")

    def _run_audit(self, modules=None):
        module_label = ", ".join(modules).upper() if modules else "FULL"
        print(f"\n  {Colors.BOLD}{Colors.GREEN}Starting {module_label} Audit for: {self.current_client['name']}{Colors.RESET}")
        print(f"  {Colors.DIM}Targets: {', '.join(self.current_client.get('targets', []))}{Colors.RESET}\n")

        fmt_choice = self.get_input("Report format? (1=HTML, 2=PDF, 3=Both) [default: 3]: ") or "3"
        fmt_map = {"1": "html", "2": "pdf", "3": "both"}
        report_format = fmt_map.get(fmt_choice, "both")

        confirm = self.get_input("Start audit? (y/N): ").lower()
        if confirm != "y":
            self.warn("Audit cancelled.")
            self.pause()
            return

        self.logger.info(f"Starting audit: client={self.current_client['name']}, modules={modules}")
        results = self.audit_engine.run_audit(
            self.current_client,
            modules=modules,
            generate_report=True,
            report_format=report_format
        )

        # Update last audit timestamp
        self.current_client["last_audit"] = datetime.now().isoformat()
        self.client_manager.save_client(self.current_client["name"], self.current_client)

        if results:
            self.success("Audit complete! Report saved.")
            print(f"\n  {Colors.CYAN}Report location:{Colors.RESET} clients/{self.current_client['name']}/reports/")
        self.pause()

    # ─────────────────────────────────────────────
    # REPORTS MENU
    # ─────────────────────────────────────────────
    def reports_menu(self):
        while True:
            self.clear()
            self.print_header()
            self.print_menu("REPORTS", {
                "1": "List all reports",
                "2": "View latest report (HTML)",
                "3": "Export report (PDF)",
                "4": "Email report",
                "b": "Back"
            })
            choice = self.get_input()

            if choice == "1":
                self._list_reports()
                self.pause()
            elif choice == "2":
                self._view_report()
                self.pause()
            elif choice == "3":
                self._export_pdf()
                self.pause()
            elif choice == "4":
                self._email_report()
                self.pause()
            elif choice.lower() == "b":
                break

    def _list_reports(self):
        from core.report_manager import ReportManager
        rm = ReportManager(self.config)
        reports = rm.list_all_reports()
        if not reports:
            self.warn("No reports found.")
            return
        print(f"\n  {Colors.BOLD}Available Reports:{Colors.RESET}\n")
        for client, files in reports.items():
            print(f"  {Colors.CYAN}{client}:{Colors.RESET}")
            for f in files:
                print(f"    {Colors.DIM}• {f}{Colors.RESET}")

    def _view_report(self):
        if not self.current_client:
            self.warn("Select a client first.")
            return
        from core.report_manager import ReportManager
        rm = ReportManager(self.config)
        report = rm.get_latest_report(self.current_client["name"], "html")
        if report:
            os.system(f"xdg-open '{report}' 2>/dev/null || python3 -m http.server 8899 --directory '{Path(report).parent}' &")
            self.info(f"Report opened: {report}")
        else:
            self.warn("No HTML report found for this client.")

    def _export_pdf(self):
        if not self.current_client:
            self.warn("Select a client first.")
            return
        from core.report_manager import ReportManager
        rm = ReportManager(self.config)
        report = rm.get_latest_report(self.current_client["name"], "pdf")
        if report:
            self.success(f"PDF report at: {report}")
        else:
            self.warn("No PDF report found. Run an audit first.")

    def _email_report(self):
        if not self.current_client:
            self.warn("Select a client first.")
            return
        email = self.current_client.get("contact_email", "")
        if not email:
            email = self.get_input("Enter recipient email: ")
        from core.report_manager import ReportManager
        from core.emailer import send_report_email
        rm = ReportManager(self.config)
        report = rm.get_latest_report(self.current_client["name"], "pdf")
        if not report:
            self.warn("No report to email. Run an audit first.")
            return
        result = send_report_email(self.config, self.current_client, report, email)
        if result:
            self.success(f"Report emailed to {email}")
        else:
            self.error("Email failed. Check SMTP settings in config.yaml.")

    # ─────────────────────────────────────────────
    # SETTINGS
    # ─────────────────────────────────────────────
    def settings_menu(self):
        self.clear()
        self.print_header()
        self.print_menu("SETTINGS", {
            "1": "View current config",
            "2": "Edit SMTP settings",
            "3": "Edit scan timeouts",
            "4": "Reset to defaults",
            "b": "Back"
        })
        choice = self.get_input()
        if choice == "1":
            import yaml
            print(f"\n  {Colors.CYAN}config.yaml:{Colors.RESET}\n")
            with open(self.config.config_path) as f:
                print(f.read())
            self.pause()
        elif choice.lower() == "b":
            return
        else:
            self.info(f"Edit config directly: {self.config.config_path}")
            self.pause()

    # ─────────────────────────────────────────────
    # TOOL HEALTH CHECK
    # ─────────────────────────────────────────────
    def tool_health_check(self):
        self.clear()
        self.print_header()
        print(f"  {Colors.BOLD}Tool Health Check{Colors.RESET}\n")
        tools = {
            "nmap": "Network scanner",
            "nikto": "Web vulnerability scanner",
            "sslscan": "SSL/TLS analyzer",
            "curl": "HTTP client",
            "dig": "DNS lookup",
            "whois": "WHOIS lookup",
            "python3": "Python runtime",
            "wapiti": "Web app scanner",
            "openvas": "Vulnerability scanner (optional)",
            "hydra": "Password auditor (optional)",
        }
        for tool, desc in tools.items():
            result = os.popen(f"which {tool} 2>/dev/null").read().strip()
            if result:
                status = f"{Colors.GREEN}[✔] FOUND{Colors.RESET}"
                path = f"{Colors.DIM}{result}{Colors.RESET}"
            else:
                status = f"{Colors.RED}[✘] MISSING{Colors.RESET}"
                path = f"{Colors.DIM}Install with: sudo apt install {tool}{Colors.RESET}"
            print(f"  {status} {Colors.WHITE}{tool:<12}{Colors.RESET} {Colors.DIM}{desc:<35}{Colors.RESET} {path}")
        print()
        self.pause()
