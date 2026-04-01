#!/usr/bin/env python3
"""Real-time progress display during audits."""

import sys
import time
import threading


class ProgressReporter:
    MODULE_ICONS = {
        "network": "🌐",
        "web": "🕸️",
        "host": "🖥️",
        "credentials": "🔑",
        "cloud": "☁️",
    }

    def __init__(self, modules):
        self.modules = modules
        self.current = None
        self._spinner_running = False
        self._spinner_thread = None

    def start(self):
        print(f"\n  {'═'*50}")
        print(f"  Starting audit with {len(self.modules)} module(s)...")
        print(f"  {'═'*50}\n")

    def update(self, module_name):
        if self.current:
            sys.stdout.write(f"\r  ✔ {self.MODULE_ICONS.get(self.current, '•')} {self.current.upper():<20} COMPLETE\n")
            sys.stdout.flush()
        self.current = module_name
        self._stop_spinner()
        print(f"  ⟳ {self.MODULE_ICONS.get(module_name, '•')} Running {module_name.upper()} scan...", end="", flush=True)
        self._start_spinner()

    def _start_spinner(self):
        self._spinner_running = True
        self._spinner_thread = threading.Thread(target=self._spin, daemon=True)
        self._spinner_thread.start()

    def _stop_spinner(self):
        self._spinner_running = False
        if self._spinner_thread:
            self._spinner_thread.join(timeout=1)

    def _spin(self):
        chars = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        i = 0
        while self._spinner_running:
            sys.stdout.write(f" {chars[i % len(chars)]}")
            sys.stdout.flush()
            time.sleep(0.1)
            sys.stdout.write("\b\b")
            i += 1

    def finish(self):
        self._stop_spinner()
        if self.current:
            sys.stdout.write(f"\r  ✔ {self.MODULE_ICONS.get(self.current, '•')} {self.current.upper():<20} COMPLETE\n")
        print(f"\n  {'═'*50}")
        print(f"  All modules complete.")
        print(f"  {'═'*50}")
