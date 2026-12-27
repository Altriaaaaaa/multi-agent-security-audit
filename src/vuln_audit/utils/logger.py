"""Structured logging setup."""

from __future__ import annotations

import logging
import sys


def setup_logger(name: str = "vuln_audit", level: int | str = logging.INFO) -> logging.Logger:
    """Create or update a consistent stderr logger."""
    resolved_level = (
        getattr(logging, level.upper(), logging.INFO) if isinstance(level, str) else level
    )
    logger = logging.getLogger(name)
    logger.setLevel(resolved_level)

    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setLevel(resolved_level)
        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    else:
        for handler in logger.handlers:
            handler.setLevel(resolved_level)

    return logger
