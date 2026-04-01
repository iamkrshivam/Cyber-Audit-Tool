#!/usr/bin/env python3
"""Logging setup for CyberAudit Pro."""

import logging
import sys
from pathlib import Path
from datetime import datetime


def setup_logger(log_file=None, level=logging.INFO):
    Path(log_file).parent.mkdir(parents=True, exist_ok=True) if log_file else None

    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    logger = logging.getLogger("cyberaudit")
    logger.setLevel(level)
    logger.handlers.clear()

    # File handler
    if log_file:
        fh = logging.FileHandler(log_file)
        fh.setFormatter(fmt)
        logger.addHandler(fh)

    # Console handler (warnings+ only)
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.WARNING)
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    return logger


def get_logger(name="cyberaudit"):
    return logging.getLogger(name)
